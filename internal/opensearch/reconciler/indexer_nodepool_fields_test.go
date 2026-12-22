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

package reconciler

import (
	"context"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

func nodePoolFieldsCluster() *wazuhv1.WazuhCluster {
	return &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: "c", Namespace: "ns", UID: "uid"},
		Spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.0",
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{
				UpdateStrategy:           string(appsv1.OnDeleteStatefulSetStrategyType),
				Image:                    &wazuhv1.ImageSpec{Repository: "registry.local/indexer", Tag: "custom", PullPolicy: corev1.PullAlways},
				Env:                      []corev1.EnvVar{{Name: "EXTRA", Value: "1"}},
				EnvFrom:                  []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "env"}}}},
				SecurityContext:          &corev1.PodSecurityContext{FSGroup: new(int64(2000))},
				ContainerSecurityContext: &corev1.SecurityContext{ReadOnlyRootFilesystem: new(true)},
				AntiAffinity:             &wazuhv1.AntiAffinitySpec{TopologyKey: "topology.kubernetes.io/zone"},
				NodePools: []wazuhv1.IndexerNodePoolSpec{
					{Name: "hot", Replicas: 3, Roles: []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleClusterManager, wazuhv1.IndexerNodeRoleData}},
					{Name: "warm", Replicas: 2, Roles: []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleData}},
				},
			},
		},
	}
}

func newNodePoolFieldsReconciler(t *testing.T, cluster *wazuhv1.WazuhCluster) (*IndexerReconciler, client.Client, *record.FakeRecorder) {
	t.Helper()
	scheme := runtime.NewScheme()
	_ = wazuhv1.AddToScheme(scheme)
	_ = appsv1.AddToScheme(scheme)
	_ = corev1.AddToScheme(scheme)
	_ = policyv1.AddToScheme(scheme)
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(cluster).Build()
	recorder := record.NewFakeRecorder(100)
	r := NewIndexerReconciler(c, scheme).WithRecorder(recorder)
	return r, c, recorder
}

func getSts(t *testing.T, c client.Client, name string) *appsv1.StatefulSet {
	t.Helper()
	sts := &appsv1.StatefulSet{}
	if err := c.Get(context.Background(), types.NamespacedName{Name: name, Namespace: "ns"}, sts); err != nil {
		t.Fatal(err)
	}
	return sts
}

// TestNodePoolInheritsIndexerSpec asserts the cluster-level spec.indexer settings reach every
// nodePool StatefulSet and that a second reconcile with the same spec updates nothing.
func TestNodePoolInheritsIndexerSpec(t *testing.T) {
	ctx := context.Background()
	cluster := nodePoolFieldsCluster()
	r, c, _ := newNodePoolFieldsReconciler(t, cluster)

	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	versions := map[string]string{}
	for _, pool := range []string{"hot", "warm"} {
		sts := getSts(t, c, constants.IndexerNodePoolName("c", pool))
		versions[sts.Name] = sts.ResourceVersion
		if sts.Spec.UpdateStrategy.Type != appsv1.OnDeleteStatefulSetStrategyType {
			t.Errorf("%s: updateStrategy = %s, want OnDelete", pool, sts.Spec.UpdateStrategy.Type)
		}
		pod := sts.Spec.Template.Spec
		main := pod.Containers[0]
		if main.Image != "registry.local/indexer:custom" || main.ImagePullPolicy != corev1.PullAlways {
			t.Errorf("%s: image = %s (%s)", pool, main.Image, main.ImagePullPolicy)
		}
		if main.Env[len(main.Env)-1].Name != "EXTRA" || len(main.EnvFrom) != 1 {
			t.Errorf("%s: env/envFrom not applied: %v / %v", pool, main.Env, main.EnvFrom)
		}
		if *pod.SecurityContext.FSGroup != 2000 || !*main.SecurityContext.ReadOnlyRootFilesystem {
			t.Errorf("%s: security contexts not applied", pool)
		}
		if pod.Affinity == nil || pod.Affinity.PodAntiAffinity == nil ||
			pod.Affinity.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution[0].TopologyKey != "topology.kubernetes.io/zone" {
			t.Errorf("%s: antiAffinity not applied: %+v", pool, pod.Affinity)
		}
	}

	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	for name, rv := range versions {
		if got := getSts(t, c, name).ResourceVersion; got != rv {
			t.Errorf("%s updated by a reconcile with an unchanged spec (%s -> %s)", name, rv, got)
		}
	}
}

// TestNodePoolSpecChangesUpdateStatefulSets asserts a change of an inherited field updates
// existing nodePool StatefulSets.
func TestNodePoolSpecChangesUpdateStatefulSets(t *testing.T) {
	ctx := context.Background()
	cluster := nodePoolFieldsCluster()
	r, c, _ := newNodePoolFieldsReconciler(t, cluster)
	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	name := constants.IndexerNodePoolName("c", "warm")

	cluster.Spec.Indexer.UpdateStrategy = string(appsv1.RollingUpdateStatefulSetStrategyType)
	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	if got := getSts(t, c, name).Spec.UpdateStrategy.Type; got != appsv1.RollingUpdateStatefulSetStrategyType {
		t.Errorf("updateStrategy = %s, want RollingUpdate", got)
	}

	cluster.Spec.Indexer.Env = []corev1.EnvVar{{Name: "EXTRA", Value: "2"}}
	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	env := getSts(t, c, name).Spec.Template.Spec.Containers[0].Env
	if env[len(env)-1].Value != "2" {
		t.Errorf("env change not applied: %v", env[len(env)-1])
	}
}

// TestNodePoolStorageClassChangeIsReported asserts a storageClass change is not applied in
// place but reported by a warning event and the nodePool status.
func TestNodePoolStorageClassChangeIsReported(t *testing.T) {
	ctx := context.Background()
	cluster := nodePoolFieldsCluster()
	cluster.Spec.Indexer.NodePools[1].StorageClass = new("standard")
	r, c, recorder := newNodePoolFieldsReconciler(t, cluster)
	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	name := constants.IndexerNodePoolName("c", "warm")
	rv := getSts(t, c, name).ResourceVersion

	cluster.Spec.Indexer.NodePools[1].StorageClass = new("fast")
	if err := r.reconcileAdvancedMode(ctx, cluster, IndexerCertRollout{}); err != nil {
		t.Fatal(err)
	}
	sts := getSts(t, c, name)
	if sts.ResourceVersion != rv || *sts.Spec.VolumeClaimTemplates[0].Spec.StorageClassName != "standard" {
		t.Error("the StatefulSet changed on a storageClass change")
	}
	if msg := cluster.Status.Indexer.NodePoolStatuses["warm"].Message; !strings.Contains(msg, "storageClass fast") {
		t.Errorf("status message = %q", msg)
	}
	found := false
	for len(recorder.Events) > 0 {
		if strings.Contains(<-recorder.Events, "NodePoolStorageClassImmutable") {
			found = true
		}
	}
	if !found {
		t.Error("no NodePoolStorageClassImmutable event")
	}
}

func TestNodePoolAffinity(t *testing.T) {
	cluster := nodePoolFieldsCluster()
	own := &corev1.Affinity{PodAntiAffinity: &corev1.PodAntiAffinity{
		PreferredDuringSchedulingIgnoredDuringExecution: []corev1.WeightedPodAffinityTerm{{Weight: 1}},
	}}
	nodeAffinity := &corev1.Affinity{NodeAffinity: &corev1.NodeAffinity{}}

	if got := nodePoolAffinity(cluster, &wazuhv1.IndexerNodePoolSpec{Affinity: own}); got != own {
		t.Error("the pool's own podAntiAffinity must take precedence")
	}
	got := nodePoolAffinity(cluster, &wazuhv1.IndexerNodePoolSpec{Affinity: nodeAffinity})
	if got.NodeAffinity == nil || got.PodAntiAffinity == nil || len(got.PodAntiAffinity.RequiredDuringSchedulingIgnoredDuringExecution) != 1 {
		t.Errorf("cluster antiAffinity not merged with the pool affinity: %+v", got)
	}
	cluster.Spec.Indexer.AntiAffinity.Enabled = new(false)
	if got := nodePoolAffinity(cluster, &wazuhv1.IndexerNodePoolSpec{}); got != nil {
		t.Errorf("disabled antiAffinity applied: %+v", got)
	}
}
