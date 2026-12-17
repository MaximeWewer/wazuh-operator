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
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/shared/podexec"
)

// fakeExec answers the commands of a migration like the real tool.
type fakeExec struct {
	mu    sync.Mutex
	calls []string
	stdin map[string]string
	// importExit is the exit status of the import.
	importExit int
}

func (f *fakeExec) Exec(_ context.Context, ns, pod, container string, cmd []string, stdin io.Reader) (*podexec.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(cmd, " ")
	f.calls = append(f.calls, fmt.Sprintf("%s/%s/%s: %s", ns, pod, container, line))
	if stdin != nil {
		raw, _ := io.ReadAll(stdin)
		f.stdin[line] = string(raw)
	}
	switch {
	case strings.Contains(line, " export "):
		return &podexec.Result{Stdout: []byte("Exported 2 agent(s) and 1 group(s) from 4.14.1")}, nil
	case strings.Contains(line, "tarfile.open(fileobj=sys.stdout"):
		return &podexec.Result{Stdout: []byte("TARBYTES")}, nil
	case cmd[0] == "cat":
		return &podexec.Result{Stdout: []byte("#!/usr/bin/env python3")}, nil
	case strings.Contains(line, " import "):
		return &podexec.Result{Stdout: []byte("Inserted 2 of 2 agent(s), 2 group membership(s)."), ExitCode: f.importExit}, nil
	case strings.Contains(line, " check "):
		return &podexec.Result{Stdout: []byte("The target matches the bundle.")}, nil
	}
	return &podexec.Result{}, nil
}

func (f *fakeExec) ran(part string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.Contains(c, part) {
			n++
		}
	}
	return n
}

var _ = Describe("WazuhMigration controller", func() {
	var (
		ctx       context.Context
		namespace string
		exec      *fakeExec
		r         *WazuhMigrationReconciler
	)

	reconcile := func() {
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: types.NamespacedName{Namespace: namespace, Name: "move"}})
		Expect(err).NotTo(HaveOccurred())
	}
	get := func(name string, obj client.Object) {
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: name}, obj)).To(Succeed())
	}
	migration := func() *wazuhv1alpha1.WazuhMigration {
		m := &wazuhv1alpha1.WazuhMigration{}
		get("move", m)
		return m
	}
	readyPod := func(name, image string) {
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace},
			// A scheduled pod: the API server keeps it for its grace period.
			Spec: corev1.PodSpec{NodeName: "node", Containers: []corev1.Container{{Name: "c", Image: image}}}}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
	}
	markReady := func(name string) {
		pod := &corev1.Pod{}
		get(name, pod)
		pod.Status.Conditions = []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}
		Expect(k8sClient.Status().Update(ctx, pod)).To(Succeed())
	}
	master := func(replicas int32) {
		sts := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: "old-manager-master", Namespace: namespace},
			Spec: appsv1.StatefulSetSpec{Replicas: new(replicas),
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"a": "b"}},
					Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "wazuh-manager", Image: "registry.local/wazuh-manager:4.14.1"}}}}}}
		Expect(k8sClient.Create(ctx, sts)).To(Succeed())
	}
	stoppedMaster := func() { master(0) }

	BeforeEach(func() {
		ctx = context.Background()
		namespace = fmt.Sprintf("migrate-%d-%s", GinkgoRandomSeed(), randStringRunes(6))
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: namespace}})).To(Succeed())
		exec = &fakeExec{stdin: map[string]string{}}
		r = &WazuhMigrationReconciler{Client: k8sClient, Scheme: scheme.Scheme, Exec: exec,
			Now: func() time.Time { return time.Now().Add(-time.Minute) }}

		Expect(k8sClient.Create(ctx, &wazuhv1.WazuhCluster{ObjectMeta: metav1.ObjectMeta{Name: "old", Namespace: namespace},
			Spec: wazuhv1.WazuhClusterSpec{Version: "4.14.1"}})).To(Succeed())
		target := &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: metav1.ObjectMeta{Name: "lab", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhClusterV5Spec{Version: "5.0.0"}}
		Expect(k8sClient.Create(ctx, target)).To(Succeed())
		target.Status.Phase = PhaseV5Ready
		Expect(k8sClient.Status().Update(ctx, target)).To(Succeed())
	})

	It("accepts a spec with explicit false fields", func() {
		// Unstructured: the Go type would drop the false before it is stored.
		u := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": wazuhv1alpha1.GroupVersion.String(), "kind": "WazuhMigration",
			"metadata": map[string]any{"name": "move", "namespace": namespace},
			"spec": map[string]any{"source": map[string]any{"name": "old"}, "target": map[string]any{"name": "lab"},
				"dryRun": false, "withRBAC": false},
		}}
		Expect(k8sClient.Create(ctx, u)).To(Succeed())
		reconcile()
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseStoppingSource))
		Expect(k8sClient.Delete(ctx, migration())).To(Succeed())
		reconcile()
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKey{Namespace: namespace, Name: "move"}, u))).To(BeTrue())
	})

	It("stops the source, exports, imports, restarts the target, checks, and lets the source go when deleted", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhMigration{ObjectMeta: metav1.ObjectMeta{Name: "move", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhMigrationSpec{Source: corev1.LocalObjectReference{Name: "old"},
				Target: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, WithRBAC: true}})).To(Succeed())

		reconcile()
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseStoppingSource))
		source := &wazuhv1.WazuhCluster{}
		get("old", source)
		Expect(source.Annotations).To(HaveKeyWithValue(wazuhv1.AnnotationManagersStoppedBy, "move"))

		master(1)
		reconcile() // the master StatefulSet is still running
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseStoppingSource))
		sts := &appsv1.StatefulSet{}
		get("old-manager-master", sts)
		sts.Spec.Replicas = new(int32(0))
		Expect(k8sClient.Update(ctx, sts)).To(Succeed())
		reconcile()
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseExporting))
		pod := &corev1.Pod{}
		get("move-export", pod)
		Expect(pod.Spec.Containers[0].Image).To(Equal("registry.local/wazuh-manager:4.14.1"))
		Expect(pod.Spec.Volumes[0].PersistentVolumeClaim.ClaimName).To(Equal("wazuh-data-old-manager-master-0"))
		Expect(pod.Spec.Volumes[0].PersistentVolumeClaim.ReadOnly).To(BeTrue())
		Expect(pod.Spec.Containers[0].Env[0].Value).To(Equal(
			"https://raw.githubusercontent.com/wazuh/wazuh/v5.0.0/tools/migration/wazuh-migrate-identity.py"))

		reconcile() // export pod not ready yet
		Expect(exec.calls).To(BeEmpty())
		markReady("move-export")
		readyPod("lab-manager-master-0", "wazuh/wazuh-manager:5.0.0")
		reconcile()
		m := migration()
		Expect(m.Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseRestarting))
		Expect(m.Status.Message).To(ContainSubstring("Inserted 2 of 2 agent(s)"))
		Expect(exec.ran("move-export/export: /bin/sh -c rm -rf /tmp/identity && exec")).To(Equal(1))
		Expect(exec.ran("--with-rbac")).To(Equal(2))
		Expect(exec.stdin).To(ContainElement("TARBYTES"))
		Expect(exec.ran("lab-manager-master-0/wazuh-manager: rm -rf /tmp/identity")).To(Equal(1))

		reconcile()
		target := &corev1.Pod{}
		get("lab-manager-master-0", target)
		Expect(target.DeletionTimestamp).NotTo(BeNil())
		Expect(*target.DeletionGracePeriodSeconds).To(Equal(int64(120)))
		reconcile() // still terminating
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseRestarting))

		Expect(k8sClient.Delete(ctx, target, client.GracePeriodSeconds(0))).To(Succeed())
		Eventually(func() bool {
			return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(target), &corev1.Pod{}))
		}).Should(BeTrue())
		readyPod("lab-manager-master-0", "wazuh/wazuh-manager:5.0.0")
		reconcile()
		Expect(exec.ran("rbac_control change-password -u wazuh-internal-client")).To(Equal(1))
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseChecking))

		reconcile()
		m = migration()
		Expect(m.Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseCompleted), m.Status.Message)
		Expect(m.Status.Output).To(ContainSubstring("The target matches the bundle."))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), &corev1.Pod{})) ||
			k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), pod) == nil && pod.DeletionTimestamp != nil).To(BeTrue())
		get("old", source)
		Expect(source.Annotations).To(HaveKey(wazuhv1.AnnotationManagersStoppedBy))

		Expect(k8sClient.Delete(ctx, m)).To(Succeed())
		reconcile()
		get("old", source)
		Expect(source.Annotations).NotTo(HaveKey(wazuhv1.AnnotationManagersStoppedBy))
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m))).To(BeTrue())
	})

	It("starts the source again after a dry run", func() {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhMigration{ObjectMeta: metav1.ObjectMeta{Name: "move", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhMigrationSpec{Source: corev1.LocalObjectReference{Name: "old"},
				Target: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, DryRun: true}})).To(Succeed())
		reconcile()
		stoppedMaster()
		reconcile()
		markReady("move-export")
		readyPod("lab-manager-master-0", "wazuh/wazuh-manager:5.0.0")
		reconcile()
		Expect(migration().Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseCompleted))
		Expect(exec.ran("import /tmp/identity --dry-run --api-password-file -")).To(Equal(1))
		source := &wazuhv1.WazuhCluster{}
		get("old", source)
		Expect(source.Annotations).NotTo(HaveKey(wazuhv1.AnnotationManagersStoppedBy))
	})

	It("refuses a source that is not 4.14, and an interrupted import", func() {
		source := &wazuhv1.WazuhCluster{}
		get("old", source)
		source.Spec.Version = "4.12.0"
		Expect(k8sClient.Update(ctx, source)).To(Succeed())
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhMigration{ObjectMeta: metav1.ObjectMeta{Name: "move", Namespace: namespace},
			Spec: wazuhv1alpha1.WazuhMigrationSpec{Source: corev1.LocalObjectReference{Name: "old"},
				Target: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}}})).To(Succeed())
		reconcile()
		m := migration()
		Expect(m.Status.Phase).To(Equal(wazuhv1alpha1.MigrationPhaseFailed))
		Expect(m.Status.Message).To(ContainSubstring("starts from 4.14"))

		m.Status.Phase = wazuhv1alpha1.MigrationPhaseImporting
		Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
		reconcile()
		Expect(migration().Status.Message).To(ContainSubstring("the import was interrupted"))
	})
})
