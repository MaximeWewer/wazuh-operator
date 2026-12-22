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
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

func TestManagerConfig(t *testing.T) {
	c := testCluster()
	c.Spec.Manager.LegacyAgents = new(false)
	c.Spec.Manager.AgentsDisconnectionTime = "10m"
	conf := ManagerConfig(c)

	var parsed struct {
		XMLName xml.Name
		Legacy  string `xml:"remote>legacy>enabled"`
		Host    string `xml:"indexer>hosts>host"`
		Name    string `xml:"cluster>name"`
		Node    string `xml:"cluster>node_name"`
		Nodes   string `xml:"cluster>nodes>node"`
		Disc    string `xml:"global>agents_disconnection_time"`
		Vuln    string `xml:"vulnerability-detection>enabled"`
	}
	if err := xml.Unmarshal([]byte(conf), &parsed); err != nil {
		t.Fatalf("invalid XML: %v\n%s", err, conf)
	}
	want := map[string][2]string{
		"root":    {parsed.XMLName.Local, "wazuh_config"},
		"legacy":  {parsed.Legacy, "no"},
		"host":    {parsed.Host, "https://w-indexer.ns.svc:9200"},
		"name":    {parsed.Name, "w"},
		"node":    {parsed.Node, "to_be_replaced_by_hostname"},
		"nodes":   {parsed.Nodes, "w-manager-master-0.w-manager-cluster.ns.svc"},
		"disc":    {parsed.Disc, "10m"},
		"vulnDef": {parsed.Vuln, "yes"},
	}
	for k, v := range want {
		if v[0] != v[1] {
			t.Errorf("%s = %q, want %q", k, v[0], v[1])
		}
	}
	// The cluster key and node type come from the pod environment, never the ConfigMap.
	if !strings.Contains(conf, "<key></key>") {
		t.Error("the cluster key must not be rendered")
	}
}

func TestManagerStatefulSets(t *testing.T) {
	c := testCluster()
	c.Spec.Manager.Workers.Replicas = 2

	m := BuildManagerStatefulSet(ManagerParams{Cluster: c, NodeType: NodeTypeMaster, CertHash: "c", ConfigHash: "k"})
	w := BuildManagerStatefulSet(ManagerParams{Cluster: c, NodeType: NodeTypeWorker})
	if *m.Spec.Replicas != 1 || *w.Spec.Replicas != 2 || m.Name != "w-manager-master" || w.Name != "w-manager-worker" {
		t.Fatalf("names/replicas: %s %d, %s %d", m.Name, *m.Spec.Replicas, w.Name, *w.Spec.Replicas)
	}
	if m.Spec.Template.Annotations[AnnotationConfigHash] != "k" || m.Spec.Template.Annotations[AnnotationCertHash] != "c" {
		t.Error("master pods must roll on config and certificate changes")
	}
	if m.Spec.Selector.MatchLabels[constants.LabelManagerNodeType] != NodeTypeMaster ||
		w.Spec.Selector.MatchLabels[constants.LabelManagerNodeType] != NodeTypeWorker {
		t.Error("master and worker selectors must not overlap")
	}

	mc := container(m.Spec.Template.Spec.Containers, "wazuh-manager")
	wc := container(w.Spec.Template.Spec.Containers, "wazuh-manager")
	if env(mc, "WAZUH_NODE_TYPE") != NodeTypeMaster || env(wc, "WAZUH_NODE_TYPE") != NodeTypeWorker {
		t.Error("node type env")
	}
	ports := func(c *corev1.Container) string {
		var p []string
		for _, x := range c.Ports {
			p = append(p, x.Name)
		}
		return strings.Join(p, ",")
	}
	if !strings.Contains(ports(mc), "api") || strings.Contains(ports(wc), "api") || strings.Contains(ports(wc), "enrollment") {
		t.Errorf("ports master=%s worker=%s", ports(mc), ports(wc))
	}
	if !strings.Contains(wc.ReadinessProbe.Exec.Command[2], "grep -v apid") {
		t.Error("a worker does not run apid: its probe must ignore it")
	}
	if strings.Contains(mc.ReadinessProbe.Exec.Command[2], "grep -v apid") {
		t.Error("the master must report apid")
	}

	prep := container(m.Spec.Template.Spec.InitContainers, "prepare").Command[2]
	for _, s := range []string{
		"install -o 0 -g 101 -m 0640 /certs-raw/apid.pem /pvc/etc/certs/apid.pem",
		"install -o 0 -g 101 -m 0660 /config/wazuh-manager.conf /pvc/etc/wazuh-manager.conf",
		"/etc/wazuh-manager/wazuh-manager.schema.json /pvc/etc/wazuh-manager.schema.json",
		"install -o 101 -g 101 -m 0640 /enrollment/password /pvc/etc/authd.pass",
	} {
		if !strings.Contains(prep, s) {
			t.Errorf("prepare script lacks %q", s)
		}
	}
}

func TestManagerServices(t *testing.T) {
	c := testCluster()
	agents := BuildManagerAgentsService(c)
	if len(agents.Spec.Ports) != 2 || agents.Spec.Selector[constants.LabelManagerNodeType] != "" {
		t.Errorf("agents Service: %+v", agents.Spec)
	}
	c.Spec.Manager.LegacyAgents = new(false)
	if len(BuildManagerAgentsService(c).Spec.Ports) != 1 {
		t.Error("no 1514 without legacy agents")
	}
	if BuildManagerAPIService(c).Spec.Selector[constants.LabelManagerNodeType] != NodeTypeMaster ||
		BuildManagerEnrollmentService(c).Spec.Selector[constants.LabelManagerNodeType] != NodeTypeMaster {
		t.Error("API and enrollment go to the master")
	}
	if BuildManagerClusterService(c).Spec.ClusterIP != corev1.ClusterIPNone {
		t.Error("cluster Service must be headless")
	}
}

func TestManagerCertData(t *testing.T) {
	ca, _, _, err := EnsureCA("w", nil)
	if err != nil {
		t.Fatal(err)
	}
	n := NamesFor("w")
	data, changed, err := ManagerCertData(trustOf(ca), n, "ns", []string{"agents.example.com", "203.0.113.7"}, nil)
	if err != nil || !changed {
		t.Fatalf("first pass: %v %v", changed, err)
	}
	block, _ := pem.Decode(data[KeyAPICert])
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"w-manager-api.ns.svc", "localhost", "127.0.0.1", "::1"} {
		if err := cert.VerifyHostname(h); err != nil {
			t.Errorf("apid: %v", err)
		}
	}
	block, _ = pem.Decode(data[KeyRemotedCert])
	cert, _ = x509.ParseCertificate(block.Bytes)
	for _, h := range []string{"w-manager-agents.ns.svc", "w-manager-enrollment.ns.svc.cluster.local", "w-manager-worker-1.w-manager-cluster.ns.svc", "agents.example.com", "203.0.113.7"} {
		if err := cert.VerifyHostname(h); err != nil {
			t.Errorf("remoted: %v", err)
		}
	}
	if _, changed, _ := ManagerCertData(trustOf(ca), n, "ns", []string{"agents.example.com", "203.0.113.7"}, data); changed {
		t.Error("valid pairs must be kept")
	}
	if _, changed, _ := ManagerCertData(trustOf(ca), n, "ns", []string{"agents.example.com", "203.0.113.8"}, data); !changed {
		t.Error("a new agent address must renew the remoted pair")
	}
}

func TestGenerateClusterKey(t *testing.T) {
	k, err := GenerateClusterKey()
	if err != nil || len(k) != 32 || strings.Trim(k, "0123456789abcdef") != "" {
		t.Errorf("key %q %v", k, err)
	}
}
