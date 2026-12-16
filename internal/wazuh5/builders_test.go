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

package wazuh5

import (
	"maps"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

func testCluster() *wazuhv1alpha1.WazuhClusterV5 {
	return &wazuhv1alpha1.WazuhClusterV5{
		ObjectMeta: metav1.ObjectMeta{Name: "w", Namespace: "ns"},
		Spec: wazuhv1alpha1.WazuhClusterV5Spec{
			Version: "5.0.0",
			Indexer: wazuhv1alpha1.IndexerV5Spec{Replicas: 3},
		},
	}
}

func container(cs []corev1.Container, name string) *corev1.Container {
	for i := range cs {
		if cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}

func env(c *corev1.Container, name string) string {
	for _, e := range c.Env {
		if e.Name == name {
			return e.Value
		}
	}
	return ""
}

func TestIndexerStatefulSet(t *testing.T) {
	c := testCluster()
	sts := BuildIndexerStatefulSet(IndexerParams{Cluster: c, CertHash: "h"})
	pod := sts.Spec.Template.Spec

	if *sts.Spec.Replicas != 3 || sts.Spec.ServiceName != "w-indexer-nodes" {
		t.Errorf("replicas=%d serviceName=%s", *sts.Spec.Replicas, sts.Spec.ServiceName)
	}
	if pod.SecurityContext != nil {
		t.Errorf("the 5.0 indexer must start as root, got %+v", pod.SecurityContext)
	}
	main := container(pod.Containers, "wazuh-indexer")
	if main.Image != "wazuh/wazuh-indexer:5.0.0" || main.SecurityContext != nil {
		t.Errorf("image=%s securityContext=%+v", main.Image, main.SecurityContext)
	}
	if got := env(main, "cluster.initial_cluster_manager_nodes"); got != "w-indexer-0" {
		t.Errorf("initial managers %q", got)
	}
	if got := env(main, "network.publish_host"); got != "$(POD_NAME).w-indexer-nodes.$(POD_NAMESPACE).svc.cluster.local" {
		t.Errorf("publish host %q", got)
	}
	if container(pod.InitContainers, "install-exporter") != nil {
		t.Errorf("exporter installed without monitoring")
	}
	certs := container(pod.InitContainers, "install-certs").Command[2]
	for _, want := range []string{
		"install -o 0 -g 101 -m 0640 /certs-raw/indexer.pem /certs/indexer.pem",
		"install -o 0 -g 0 -m 0600 /certs-raw/admin-key.pem /certs/admin-key.pem",
	} {
		if !strings.Contains(certs, want) {
			t.Errorf("install-certs lacks %q:\n%s", want, certs)
		}
	}
	if sts.Spec.Template.Annotations[AnnotationCertHash] != "h" {
		t.Errorf("cert hash annotation missing")
	}

	withExporter := BuildIndexerStatefulSet(IndexerParams{Cluster: c, ExporterURL: "https://example/p.zip"})
	ex := container(withExporter.Spec.Template.Spec.InitContainers, "install-exporter")
	if ex == nil || !strings.Contains(ex.Command[2], "OPENSEARCH_PATH_CONF=\"$conf\"") {
		t.Errorf("exporter init container: %+v", ex)
	}
}

func TestSelectorsDifferFromWazuh4(t *testing.T) {
	for _, comp := range []string{ComponentIndexer, ComponentDashboard} {
		v5 := SelectorLabels("w", comp)
		v4 := constants.SelectorLabels("w", comp)
		if maps.Equal(v4, v5) {
			t.Errorf("%s: selectors equal %v", comp, v5)
		}
		matches := true
		for k, v := range v4 {
			if v5[k] != v {
				matches = false
			}
		}
		if matches {
			t.Errorf("%s: v4 selector %v matches v5 pods %v", comp, v4, v5)
		}
	}
}

func TestDashboardDeployment(t *testing.T) {
	c := testCluster()
	c.Spec.Dashboard.Replicas = 2
	c.Spec.Dashboard.Enabled = new(false)
	if r := *BuildDashboardDeployment(c, "h").Spec.Replicas; r != 0 {
		t.Errorf("disabled dashboard has %d replicas", r)
	}
	c.Spec.Dashboard.Enabled = nil
	d := BuildDashboardDeployment(c, "h")
	if *d.Spec.Replicas != 2 {
		t.Errorf("replicas %d", *d.Spec.Replicas)
	}
	main := container(d.Spec.Template.Spec.Containers, "wazuh-dashboard")
	if got := env(main, "OPENSEARCH_HOSTS"); got != "https://w-indexer:9200" {
		t.Errorf("OPENSEARCH_HOSTS %q", got)
	}
	certs := container(d.Spec.Template.Spec.InitContainers, "install-certs").Command[2]
	if !strings.Contains(certs, "/certs-raw/root-ca.pem /certs/manager-ca.pem") {
		t.Errorf("install-certs:\n%s", certs)
	}
	svc := BuildDashboardService(c)
	if svc.Spec.Ports[0].Port != 443 || svc.Spec.Ports[0].TargetPort.IntValue() != 5601 {
		t.Errorf("service ports %+v", svc.Spec.Ports)
	}
}
