/*
Copyright 2025.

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
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

func wazuhUserFixture(name, ns, secret string, refs ...wazuhv1.ClusterTargetRef) *wazuhv1.WazuhUser {
	return &wazuhv1.WazuhUser{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Spec: wazuhv1.WazuhUserSpec{
			ClusterRefs:    refs,
			PasswordSecret: &wazuhv1.CredentialsSecretRef{SecretName: secret},
		},
	}
}

func clusterTarget(name, ns, kind string) wazuhv1.ClusterTargetRef {
	return wazuhv1.ClusterTargetRef{WazuhClusterRef: wazuhv1.WazuhClusterRef{Name: name, Namespace: ns}, Kind: kind}
}

func requestNames(reqs []reconcile.Request) []string {
	names := make([]string, 0, len(reqs))
	for _, r := range reqs {
		names = append(names, r.Namespace+"/"+r.Name)
	}
	sort.Strings(names)
	return names
}

func newWazuhUserWatchReconciler(objs ...client.Object) *WazuhUserReconciler {
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	_ = wazuhv1alpha1.AddToScheme(scheme)
	return &WazuhUserReconciler{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()}
}

// A password rotated in the Secret must reconcile the users that read it.
func TestFindUsersForSecret(t *testing.T) {
	r := newWazuhUserWatchReconciler(
		wazuhUserFixture("a", "wazuh", "ar-password"),
		wazuhUserFixture("b", "wazuh", "other"),
		wazuhUserFixture("c", "elsewhere", "ar-password"),
	)
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "ar-password", Namespace: "wazuh"}}
	got := requestNames(r.findUsersForSecret(context.Background(), secret))
	if len(got) != 1 || got[0] != "wazuh/a" {
		t.Fatalf("got %v, want [wazuh/a]", got)
	}
}

// A cluster change reconciles only the users that target that kind.
func TestFindUsersForClusterKinds(t *testing.T) {
	r := newWazuhUserWatchReconciler(
		wazuhUserFixture("v4", "wazuh", "s", clusterTarget("lab", "wazuh", "")),
		wazuhUserFixture("v5", "wazuh", "s", clusterTarget("lab", "wazuh", wazuhv1.ClusterKindWazuhClusterV5)),
	)
	meta := metav1.ObjectMeta{Name: "lab", Namespace: "wazuh"}
	if got := requestNames(r.findUsersForCluster(context.Background(), &wazuhv1.WazuhCluster{ObjectMeta: meta})); len(got) != 1 || got[0] != "wazuh/v4" {
		t.Fatalf("WazuhCluster: got %v, want [wazuh/v4]", got)
	}
	if got := requestNames(r.findUsersForCluster(context.Background(), &wazuhv1alpha1.WazuhClusterV5{ObjectMeta: meta})); len(got) != 1 || got[0] != "wazuh/v5" {
		t.Fatalf("WazuhClusterV5: got %v, want [wazuh/v5]", got)
	}
}
