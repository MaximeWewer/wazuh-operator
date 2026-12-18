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

// Golden tests for Wazuh 5: they reconcile a WazuhClusterV5 and compare every
// object the operator generates with testdata/golden/v5-*.yaml. A diff is a
// change for running 5.x clusters, and most likely a pod restart.
//
// Regenerate after an intended change with:
//
//	UPDATE_GOLDEN=1 make test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

type goldenV5Scenario struct {
	name   string
	spec   wazuhv1alpha1.WazuhClusterV5Spec
	backup *wazuhv1alpha1.WazuhBackupV5Spec
}

var goldenV5Scenarios = []goldenV5Scenario{
	{
		name: "v5-default",
		spec: wazuhv1alpha1.WazuhClusterV5Spec{
			Version: "5.0.0",
			Indexer: wazuhv1alpha1.IndexerV5Spec{Replicas: 3},
			Manager: wazuhv1alpha1.ManagerV5Spec{Workers: wazuhv1alpha1.ManagerWorkersV5Spec{Replicas: 2}},
		},
	},
	{
		// The optional features, so that a change in any of them shows up here.
		name: "v5-features",
		spec: wazuhv1alpha1.WazuhClusterV5Spec{
			Version:          "5.0.0",
			StorageClassName: new("fast"),
			ImagePullSecrets: []corev1.LocalObjectReference{{Name: "registry"}},
			Monitoring:       &wazuhv1alpha1.MonitoringV5Spec{IndexerExporter: true},
			Indexer: wazuhv1alpha1.IndexerV5Spec{
				Replicas:     3,
				StorageSize:  "20Gi",
				JavaOpts:     "-Xms2g -Xmx2g",
				Resources:    &corev1.ResourceRequirements{Requests: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("4Gi")}},
				NodeSelector: map[string]string{"pool": "indexer"},
				Tolerations:  []corev1.Toleration{{Key: "dedicated", Value: "indexer", Effect: corev1.TaintEffectNoSchedule}},
				Service:      &wazuhv1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer},
				Setup: &wazuhv1alpha1.IndexerSetupV5{
					Settings: map[string]apiextensionsv1.JSON{"templates.streams.events.settings.index.number_of_shards": {Raw: []byte(`3`)}},
					Policies: map[string]apiextensionsv1.JSON{"stream-events-policy": {Raw: []byte(`{"policy":{"last_updated_time":2}}`)}},
				},
			},
			Manager: wazuhv1alpha1.ManagerV5Spec{
				LegacyAgents:            new(true),
				VulnerabilityDetection:  new(false),
				AgentsDisconnectionTime: "15m",
				LogFormat:               "json",
				AgentAddresses:          []string{"wazuh.example.com"},
				AgentPurge:              &wazuhv1.AgentPurgeSpec{Enabled: true, Schedule: "0 3 * * *"},
				AgentsService:           &wazuhv1.ServiceSpec{Type: corev1.ServiceTypeLoadBalancer, Annotations: map[string]string{"lb": "internal"}},
				Workers: wazuhv1alpha1.ManagerWorkersV5Spec{
					Replicas:     2,
					DrainTimeout: &metav1.Duration{Duration: 5 * time.Minute},
					Autoscaling:  &wazuhv1.HPASpec{Enabled: true, MinReplicas: new(int32(2)), MaxReplicas: 4},
				},
			},
			Dashboard: wazuhv1alpha1.DashboardV5Spec{Replicas: 2, Service: &wazuhv1.ServiceSpec{Type: corev1.ServiceTypeNodePort}},
		},
		backup: &wazuhv1alpha1.WazuhBackupV5Spec{
			ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: goldenClusterName},
			Schedule:   "0 2 * * *",
			Retention:  &wazuhv1.BackupRetention{MaxBackups: 7},
			Storage: wazuhv1.BackupStorage{Type: "s3", Bucket: "backups", Prefix: "wazuh", Endpoint: "https://s3.example.com",
				ForcePathStyle: true, CredentialsSecret: &wazuhv1.RepositoryCredentialsRef{Name: "s3"}},
		},
	},
}

var _ = Describe("WazuhClusterV5 golden output", func() {
	for _, sc := range goldenV5Scenarios {
		It("matches testdata/golden/"+sc.name+".yaml", func() {
			got := renderGoldenV5(sc)
			path := filepath.Join("testdata", "golden", sc.name+".yaml")

			if os.Getenv("UPDATE_GOLDEN") != "" {
				Expect(os.WriteFile(path, got, 0o600)).To(Succeed())
				return
			}
			want, err := os.ReadFile(path)
			Expect(err).NotTo(HaveOccurred(), "missing golden file, run with UPDATE_GOLDEN=1")
			Expect(string(got)).To(Equal(string(want)),
				"generated Wazuh 5 objects changed; if intended, run with UPDATE_GOLDEN=1")
		})
	}
})

func renderGoldenV5(sc goldenV5Scenario) []byte {
	ctx := context.Background()
	ns := fmt.Sprintf("golden-%s-%s", sc.name, strings.ToLower(randStringRunes(6)))
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
	DeferCleanup(func() {
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})

	rec := record.NewFakeRecorder(1000)
	cluster := &WazuhClusterV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme, Recorder: rec}
	Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhClusterV5{
		ObjectMeta: metav1.ObjectMeta{Name: goldenClusterName, Namespace: ns},
		Spec:       *sc.spec.DeepCopy(),
	})).To(Succeed())
	reconcilers := []reconcile.Reconciler{cluster}
	if sc.backup != nil {
		Expect(k8sClient.Create(ctx, &wazuhv1alpha1.WazuhBackupV5{
			ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: ns},
			Spec:       *sc.backup.DeepCopy(),
		})).To(Succeed())
		reconcilers = append(reconcilers, &WazuhBackupV5Reconciler{Client: k8sClient, Scheme: scheme.Scheme, Recorder: rec})
	}

	for range goldenReconciles {
		// Without pods, the steps that need a live indexer or manager stop
		// there; the objects generated before are what the golden file covers.
		_, _ = cluster.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: goldenClusterName, Namespace: ns}})
		for _, r := range reconcilers[1:] {
			_, _ = r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: "nightly", Namespace: ns}})
		}
	}
	return collectGolden(ctx, ns)
}
