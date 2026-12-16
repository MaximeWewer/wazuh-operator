/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controllers

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// ReasonCredentialsRotated is the event of a finished password rotation.
const ReasonCredentialsRotated = "CredentialsRotated"

// appliedCredentials returns the Secret of the passwords the components use.
// A cluster without one, new or from an operator that did not track them, uses
// the desired passwords. Like the credentials Secret, it is not owned: the
// indexer volumes keep the password hashes after the cluster is deleted.
func (r *WazuhClusterV5Reconciler) appliedCredentials(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5,
	desired map[string][]byte) (*corev1.Secret, error) {
	s := &corev1.Secret{}
	key := client.ObjectKey{Namespace: c.Namespace, Name: wazuh5.NamesFor(c.Name).AppliedCredentials()}
	err := r.Get(ctx, key, s)
	if err == nil {
		// A key added later starts from its desired value.
		missing := false
		for _, k := range wazuh5.AllPasswordKeys {
			if len(s.Data[k]) == 0 {
				missing = true
			}
		}
		if !missing {
			return s, nil
		}
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		for _, k := range wazuh5.AllPasswordKeys {
			if len(s.Data[k]) == 0 {
				s.Data[k] = desired[k]
			}
		}
		return s, r.Update(ctx, s)
	}
	if !apierrors.IsNotFound(err) {
		return nil, err
	}
	s = &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: key.Name, Namespace: key.Namespace,
			Labels: wazuh5.Labels(c.Name, "credentials", c.Spec.Version)},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{},
	}
	for _, k := range wazuh5.AllPasswordKeys {
		s.Data[k] = desired[k]
	}
	return s, r.Create(ctx, s)
}

// credentialsStamp returns the restart stamp of a component from the applied Secret.
func credentialsStamp(applied *corev1.Secret, component string) string {
	return applied.Annotations[wazuh5.AnnotationCredentialsHash+"-"+component]
}

// rotateCredentials moves the components from the applied passwords to the
// desired ones: the indexer users through the security REST API with the admin
// certificate, the manager keystores, and the Server API users. The applied
// Secret is updated once every change went through, with restart stamps for
// the components that read a rotated password. It reports whether it rotated.
func (r *WazuhClusterV5Reconciler) rotateCredentials(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5,
	desired map[string][]byte, applied *corev1.Secret) (bool, error) {
	changed := wazuh5.ChangedPasswords(applied.Data, desired)
	if len(changed) == 0 {
		return false, nil
	}
	if r.Exec == nil {
		return false, fmt.Errorf("cannot rotate %s: no pod executor", strings.Join(changed, ", "))
	}
	logger := log.FromContext(ctx)
	logger.Info("rotating the Wazuh 5 passwords", "keys", changed)

	if body, ok := wazuh5.IndexerPasswordsPatch(changed, desired); ok {
		pod, err := r.readyPod(ctx, c.Namespace, wazuh5.SelectorLabels(c.Name, wazuh5.ComponentIndexer))
		if err != nil {
			return false, err
		}
		if err := r.run(ctx, c.Namespace, pod, wazuh5.IndexerContainer, wazuh5.IndexerPasswordsCommand(), body); err != nil {
			return false, fmt.Errorf("indexer passwords: %w", err)
		}
	}

	if !bytes.Equal(applied.Data[wazuh5.KeyIndexerManager], desired[wazuh5.KeyIndexerManager]) {
		// Every manager node keeps the password in its own keystore: all of them
		// must take it, or a node would keep one the indexer no longer accepts.
		pods, err := r.managerPods(ctx, c)
		if err != nil {
			return false, err
		}
		for _, pod := range pods {
			if err := r.run(ctx, c.Namespace, pod, wazuh5.MasterContainer, wazuh5.ManagerKeystoreCommand(),
				append(append([]byte{}, desired[wazuh5.KeyIndexerManager]...), '\n')); err != nil {
				return false, fmt.Errorf("manager keystore on %s: %w", pod, err)
			}
		}
	}

	for _, k := range changed {
		user, ok := wazuh5.APIUser(k)
		if !ok {
			continue
		}
		master := wazuh5.NamesFor(c.Name).ManagerMaster() + "-0"
		if err := r.run(ctx, c.Namespace, master, wazuh5.MasterContainer, wazuh5.APIPasswordCommand(user), desired[k]); err != nil {
			return false, fmt.Errorf("server API user %s: %w", user, err)
		}
	}

	if applied.Annotations == nil {
		applied.Annotations = map[string]string{}
	}
	for component := range wazuh5.RestartKeys {
		if stamp := wazuh5.RestartStamp(component, changed, desired); stamp != "" {
			applied.Annotations[wazuh5.AnnotationCredentialsHash+"-"+component] = stamp
		}
	}
	maps.Copy(applied.Data, desired)
	for k := range applied.Data {
		if !isPasswordKey(k) {
			delete(applied.Data, k)
		}
	}
	if err := r.Update(ctx, applied); err != nil {
		// The components already took the new passwords: the next pass finds
		// nothing left to change and records them.
		return false, fmt.Errorf("applied credentials: %w", err)
	}
	if r.Recorder != nil {
		r.Recorder.Eventf(c, corev1.EventTypeNormal, ReasonCredentialsRotated, "Rotated %s", strings.Join(changed, ", "))
	}
	return true, nil
}

func isPasswordKey(k string) bool {
	return slices.Contains(wazuh5.AllPasswordKeys, k)
}

// run executes a command with stdin in a pod and fails on a non-zero exit.
func (r *WazuhClusterV5Reconciler) run(ctx context.Context, ns, pod, container string, cmd []string, stdin []byte) error {
	res, err := r.Exec.Exec(ctx, ns, pod, container, cmd, bytes.NewReader(stdin))
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		// The output of these tools never holds a password.
		return fmt.Errorf("exit %d: %s", res.ExitCode, strings.TrimSpace(wazuh5.TailOutput(string(res.Stdout)+string(res.Stderr), 400)))
	}
	return nil
}

// readyPod returns a ready pod of the selector.
func (r *WazuhClusterV5Reconciler) readyPod(ctx context.Context, ns string, selector map[string]string) (string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(ns), client.MatchingLabels(selector)); err != nil {
		return "", err
	}
	names := []string{}
	for i := range pods.Items {
		if p := &pods.Items[i]; p.DeletionTimestamp == nil && podReady(p) {
			names = append(names, p.Name)
		}
	}
	if len(names) == 0 {
		return "", fmt.Errorf("no ready pod for %v", selector)
	}
	sort.Strings(names)
	return names[0], nil
}

// managerPods returns every manager pod, all of which must be ready.
func (r *WazuhClusterV5Reconciler) managerPods(ctx context.Context, c *wazuhv1alpha1.WazuhClusterV5) ([]string, error) {
	pods := &corev1.PodList{}
	if err := r.List(ctx, pods, client.InNamespace(c.Namespace), client.MatchingLabels(wazuh5.ManagerSelectorLabels(c.Name, ""))); err != nil {
		return nil, err
	}
	var names []string
	for i := range pods.Items {
		p := &pods.Items[i]
		if !podReady(p) || p.DeletionTimestamp != nil {
			return nil, fmt.Errorf("manager pod %s is not ready", p.Name)
		}
		names = append(names, p.Name)
	}
	sort.Strings(names)
	return names, nil
}

// clustersForCredentials requeues the clusters whose desired passwords are in the Secret.
func (r *WazuhClusterV5Reconciler) clustersForCredentials(ctx context.Context, o client.Object) []reconcile.Request {
	list := &wazuhv1alpha1.WazuhClusterV5List{}
	if err := r.List(ctx, list, client.InNamespace(o.GetNamespace())); err != nil {
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		c := &list.Items[i]
		name := c.Spec.CredentialsSecretName
		if name == "" {
			name = wazuh5.NamesFor(c.Name).Credentials()
		}
		if name == o.GetName() {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(c)})
		}
	}
	return reqs
}
