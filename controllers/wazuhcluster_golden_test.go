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

// Golden tests: they reconcile a Wazuh 4 cluster and compare every object the
// operator generates with testdata/golden. They guard the Wazuh 4 output while
// the code is reorganized for Wazuh 5: any diff is a change for running 4.x
// clusters, and most likely a pod restart.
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

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/yaml"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/secrets"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

const (
	goldenClusterName = "golden"
	goldenNamespace   = "NAMESPACE"
	goldenReconciles  = 20
)

// goldenKinds are the kinds the operator creates for a WazuhCluster.
var goldenKinds = []schema.GroupVersionKind{
	{Group: "apps", Version: "v1", Kind: "StatefulSet"},
	{Group: "apps", Version: "v1", Kind: "Deployment"},
	{Version: "v1", Kind: "Service"},
	{Version: "v1", Kind: "ConfigMap"},
	{Version: "v1", Kind: "Secret"},
	{Version: "v1", Kind: "ServiceAccount"},
	{Version: "v1", Kind: "PersistentVolumeClaim"},
	{Group: "policy", Version: "v1", Kind: "PodDisruptionBudget"},
	{Group: "batch", Version: "v1", Kind: "CronJob"},
	{Group: "batch", Version: "v1", Kind: "Job"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "Role"},
	{Group: "rbac.authorization.k8s.io", Version: "v1", Kind: "RoleBinding"},
	{Group: "networking.k8s.io", Version: "v1", Kind: "NetworkPolicy"},
	{Group: "networking.k8s.io", Version: "v1", Kind: "Ingress"},
	{Group: "autoscaling", Version: "v2", Kind: "HorizontalPodAutoscaler"},
}

// goldenVolatileAnnotations hold hashes of generated certificates and passwords,
// which differ on every run.
var goldenVolatileAnnotations = []string{
	"wazuh.com/cert-hash",
	"wazuh.com/config-hash",
	"wazuh.com/pod-template-hash",
}

type goldenScenario struct {
	name string
	spec wazuhv1.WazuhClusterSpec
}

var goldenScenarios = []goldenScenario{
	{
		name: "default",
		spec: wazuhv1.WazuhClusterSpec{
			Version:   "4.14.11",
			Manager:   &wazuhv1.WazuhManagerClusterSpec{Workers: wazuhv1.WazuhWorkerSpec{Replicas: int32Ptr(2)}},
			Indexer:   &wazuhv1.WazuhIndexerClusterSpec{Replicas: 3},
			Dashboard: &wazuhv1.WazuhDashboardClusterSpec{Replicas: 1},
		},
	},
	{
		// The main optional features, so that reorganizing them shows up here too.
		name: "features",
		spec: wazuhv1.WazuhClusterSpec{
			Version: "4.14.11",
			Manager: &wazuhv1.WazuhManagerClusterSpec{
				Workers: wazuhv1.WazuhWorkerSpec{
					Replicas: int32Ptr(2),
					HPA:      &wazuhv1.HPASpec{Enabled: true, MinReplicas: int32Ptr(2), MaxReplicas: 4},
				},
				LogRotation:         &wazuhv1.LogRotationSpec{Enabled: true},
				AgentPurge:          &wazuhv1.AgentPurgeSpec{Enabled: true},
				PodDisruptionBudget: &wazuhv1.PodDisruptionBudgetSpec{Enabled: true, MaxUnavailable: int32Ptr(1)},
				NetworkPolicy:       &wazuhv1.NetworkPolicySpec{Enabled: true},
			},
			Indexer: &wazuhv1.WazuhIndexerClusterSpec{
				NodePools: []wazuhv1.IndexerNodePoolSpec{
					{Name: "masters", Replicas: 3, Roles: []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleClusterManager}},
					{Name: "data", Replicas: 2, Roles: []wazuhv1.IndexerNodeRole{wazuhv1.IndexerNodeRoleData, wazuhv1.IndexerNodeRoleIngest}},
				},
				NetworkPolicy: &wazuhv1.NetworkPolicySpec{Enabled: true},
			},
			Dashboard: &wazuhv1.WazuhDashboardClusterSpec{
				Replicas:      1,
				NetworkPolicy: &wazuhv1.NetworkPolicySpec{Enabled: true},
				Ingress: &wazuhv1.IngressSpec{
					Enabled: true,
					Hosts:   []wazuhv1.IngressHost{{Host: "wazuh.example.com"}},
				},
			},
			Monitoring: &wazuhv1.MonitoringConfig{
				Enabled:         true,
				WazuhExporter:   &wazuhv1.WazuhExporterConfig{Enabled: true},
				IndexerExporter: &wazuhv1.IndexerExporterConfig{Enabled: true},
			},
		},
	},
}

var _ = Describe("WazuhCluster golden output", func() {
	for _, sc := range goldenScenarios {
		It("matches testdata/golden/"+sc.name+".yaml", func() {
			got := renderGolden(sc)
			path := filepath.Join("testdata", "golden", sc.name+".yaml")

			if os.Getenv("UPDATE_GOLDEN") != "" {
				Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
				Expect(os.WriteFile(path, got, 0o600)).To(Succeed())
				return
			}

			want, err := os.ReadFile(path)
			Expect(err).NotTo(HaveOccurred(), "missing golden file, run with UPDATE_GOLDEN=1")
			Expect(string(got)).To(Equal(string(want)),
				"generated Wazuh 4 objects changed; if intended, run with UPDATE_GOLDEN=1")
		})
	}
})

// renderGolden reconciles the scenario in a fresh namespace and returns every
// generated object, normalized, as one YAML document keyed by Kind/name.
func renderGolden(sc goldenScenario) []byte {
	ctx := context.Background()
	ns := fmt.Sprintf("golden-%s-%s", sc.name, strings.ToLower(randStringRunes(6)))
	Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})).To(Succeed())
	DeferCleanup(func() {
		_ = k8sClient.Delete(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}})
	})

	cluster := &wazuhv1.WazuhCluster{
		ObjectMeta: metav1.ObjectMeta{Name: goldenClusterName, Namespace: ns},
		Spec:       *sc.spec.DeepCopy(),
	}
	Expect(k8sClient.Create(ctx, cluster)).To(Succeed())
	createGoldenAPICredentials(ctx, cluster)

	req := reconcile.Request{NamespacedName: types.NamespacedName{Name: goldenClusterName, Namespace: ns}}
	for range goldenReconciles {
		// Components that need a live indexer or manager API fail here; the
		// objects generated before that point are what the golden file covers.
		_, _ = reconciler.Reconcile(ctx, req)
	}
	return collectGolden(ctx, ns)
}

// createGoldenAPICredentials creates the API Secret as the operator does, with a
// fixed password: the dashboard startup script depends on whether YAML needs it
// quoted, which a random password does now and then.
func createGoldenAPICredentials(ctx context.Context, cluster *wazuhv1.WazuhCluster) {
	secret := secrets.NewAPICredentialsSecretBuilder(cluster.Name, cluster.Namespace).
		WithCredentials(constants.DefaultWazuhAPIUsername, "Golden.Api-Passw0rd").
		WithVersion(cluster.Spec.Version).Build()
	Expect(controllerutil.SetControllerReference(cluster, secret, k8sClient.Scheme())).To(Succeed())
	Expect(k8sClient.Create(ctx, secret)).To(Succeed())
}

// collectGolden returns every generated object of the namespace, normalized,
// as one YAML document keyed by Kind/name.
func collectGolden(ctx context.Context, ns string) []byte {
	secrets := goldenSecretValues(ctx, ns)
	objects := map[string]any{}
	for _, gvk := range goldenKinds {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		Expect(k8sClient.List(ctx, list, client.InNamespace(ns))).To(Succeed())
		for i := range list.Items {
			obj := list.Items[i].Object
			normalizeGoldenObject(obj)
			objects[gvk.Kind+"/"+list.Items[i].GetName()] = obj
		}
	}

	out, err := yaml.Marshal(objects)
	Expect(err).NotTo(HaveOccurred())
	text := strings.ReplaceAll(string(out), ns, goldenNamespace)
	for _, s := range secrets {
		text = strings.ReplaceAll(text, s, "<secret>")
	}
	return []byte(text)
}

// goldenSecretValues returns the generated passwords and keys, which can be
// copied into non-secret objects (such as a Filebeat configuration).
func goldenSecretValues(ctx context.Context, ns string) []string {
	list := &corev1.SecretList{}
	Expect(k8sClient.List(ctx, list, client.InNamespace(ns))).To(Succeed())
	var values []string
	for _, s := range list.Items {
		for _, v := range s.Data {
			// Short values (usernames, flags) would replace unrelated text.
			if len(v) >= 12 && !strings.Contains(string(v), "\n") {
				values = append(values, string(v))
			}
		}
	}
	return values
}

func normalizeGoldenObject(obj map[string]any) {
	delete(obj, "status")
	unstructured.RemoveNestedField(obj, "metadata", "uid")
	unstructured.RemoveNestedField(obj, "metadata", "resourceVersion")
	unstructured.RemoveNestedField(obj, "metadata", "creationTimestamp")
	unstructured.RemoveNestedField(obj, "metadata", "managedFields")
	unstructured.RemoveNestedField(obj, "metadata", "generation")
	unstructured.RemoveNestedField(obj, "spec", "clusterIP")
	unstructured.RemoveNestedField(obj, "spec", "clusterIPs")
	// Node ports are allocated at random.
	if ports, ok, _ := unstructured.NestedSlice(obj, "spec", "ports"); ok {
		for _, p := range ports {
			if _, set := p.(map[string]any)["nodePort"]; set {
				p.(map[string]any)["nodePort"] = "<allocated>"
			}
		}
		_ = unstructured.SetNestedSlice(obj, ports, "spec", "ports")
	}

	if refs, ok, _ := unstructured.NestedSlice(obj, "metadata", "ownerReferences"); ok {
		for _, r := range refs {
			delete(r.(map[string]any), "uid")
		}
		_ = unstructured.SetNestedSlice(obj, refs, "metadata", "ownerReferences")
	}

	// Secret contents are generated (certificates, passwords): keep the keys only.
	if obj["kind"] == "Secret" {
		if data, ok, _ := unstructured.NestedMap(obj, "data"); ok {
			for k := range data {
				data[k] = "<secret>"
			}
			_ = unstructured.SetNestedMap(obj, data, "data")
		}
	}

	for _, path := range [][]string{
		{"metadata", "annotations"},
		{"spec", "template", "metadata", "annotations"},
	} {
		ann, ok, _ := unstructured.NestedStringMap(obj, path...)
		if !ok {
			continue
		}
		for _, key := range goldenVolatileAnnotations {
			if _, found := ann[key]; found {
				ann[key] = "<volatile>"
			}
		}
		_ = unstructured.SetNestedStringMap(obj, ann, path...)
	}
}
