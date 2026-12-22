//go:build e2e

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
	"fmt"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

// clusterV4 comes with its API password: releases up to 2026.12.3 may generate one
// that breaks the wazuh.yml of the dashboard (a leading %, @ or *).
const clusterV4 = `
apiVersion: v1
kind: Secret
metadata: {name: old-api-credentials, namespace: %[1]s}
stringData: {api-username: wazuh, api-password: E2e-lab.Passw0rd1}
---
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata: {name: old, namespace: %[1]s}
spec:
  version: "4.14.1"
  indexer:
    replicas: 1
    storageSize: 3Gi
    javaOpts: "-Xms1g -Xmx1g"
    resources:
      requests: {cpu: 250m, memory: 1536Mi}
      limits: {memory: 2Gi}
  manager:
    master:
      storageSize: 2Gi
      resources:
        requests: {cpu: 250m, memory: 512Mi}
        limits: {memory: 1536Mi}
    workers:
      replicas: 0
  dashboard:
    replicas: 1
`

// agentsV4 are 4.14 agents that reach their manager through a name that the
// migration points to Wazuh 5, as a DNS record would be.
const agentsV4 = `
apiVersion: v1
kind: Service
metadata: {name: agent-gw, namespace: %[1]s}
spec: {type: ExternalName, externalName: old-manager-master.%[1]s.svc.cluster.local}
---
apiVersion: apps/v1
kind: StatefulSet
metadata: {name: agent, namespace: %[1]s}
spec:
  replicas: 2
  serviceName: agent
  selector: {matchLabels: {app: agent}}
  template:
    metadata: {labels: {app: agent}}
    spec:
      terminationGracePeriodSeconds: 5
      containers:
      - name: agent
        image: wazuh/wazuh-agent:4.14.1
        env:
        - {name: WAZUH_MANAGER_SERVER, value: agent-gw.%[1]s.svc.cluster.local}
        - {name: WAZUH_REGISTRATION_SERVER, value: agent-gw.%[1]s.svc.cluster.local}
        - name: WAZUH_AGENT_NAME
          valueFrom: {fieldRef: {fieldPath: metadata.name}}
        resources: {requests: {cpu: 20m, memory: 128Mi}, limits: {memory: 512Mi}}
`

const migration = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhMigration
metadata: {name: %[1]s, namespace: %[2]s}
spec:
  source: {name: old}
  target: {name: lab, namespace: %[3]s}
  withRBAC: true
  dryRun: %[4]t
`

var _ = Describe("4.14 to 5.0", Ordered, Label("migration"), func() {
	const ns4, ns5 = "e2e-w4", "e2e-w4to5"
	// The Wazuh 4 pods; the agents have their own label.
	const selectorV4 = "app.kubernetes.io/instance=old"

	var podsV4 map[string]string
	keys := map[string]string{}
	agentNames := []string{"agent-0", "agent-1"}

	BeforeAll(func() {
		Expect(baselineManifest).NotTo(BeEmpty(), "E2E_BASELINE_MANIFEST is the rendered chart of the release to upgrade from, see run.sh")
		createNamespace(ns4)
		createNamespace(ns5)
	})
	AfterEach(func() { dumpOnFailure(ns4, ns5) })
	AfterAll(func() {
		cleanup(ns4, "wazuhmigration/dry", "wazuhmigration/run", "wazuhcluster/old")
		cleanup(ns5, "wazuhclusterv5/lab")
	})

	master4 := func(body string) (string, error) { return script(ns4, "old-manager-master-0", "wazuh-manager", body) }
	// activeV4 counts the active 4.14 agents, without the manager itself.
	activeV4 := func() string {
		out, _ := master4(`/var/ossec/bin/agent_control -l | grep 'agent-' | grep -c 'Active'`)
		return out
	}
	migrationDone := func(name string) {
		GinkgoHelper()
		Eventually(func(g Gomega) {
			phase := field(ns4, "wazuhmigration/"+name, ".status.phase")
			if phase == "Failed" {
				StopTrying("the migration failed: " + field(ns4, "wazuhmigration/"+name, ".status.message")).Now()
			}
			g.Expect(phase).To(Equal("Completed"))
		}, 20*time.Minute).Should(Succeed())
	}

	It("installs 4.14 with the released operator", func() {
		installOperator(baselineManifest)
		apply(fmt.Sprintf(clusterV4, ns4))
		Eventually(func() string { return field(ns4, "wazuhcluster/old", ".status.phase") }, 20*time.Minute).Should(Equal("Running"))
		for _, w := range []string{"statefulset/old-indexer", "statefulset/old-manager-master", "deployment/old-dashboard"} {
			must("", "-n", ns4, "rollout", "status", w, "--timeout=280s")
		}
	})

	It("enrolls 4.14 agents", func() {
		apply(fmt.Sprintf(agentsV4, ns4))
		Eventually(activeV4).Should(Equal("2"))
		Eventually(func() error {
			_, err := master4("set -e; B=/var/ossec/bin/agent_groups; [ -d /var/ossec/etc/shared/linux ] || $B -a -g linux -q; for i in 001 002; do $B -a -i $i -g linux -q; done")
			return err
		}, 3*time.Minute).Should(Succeed())
		for _, a := range agentNames {
			k, err := script(ns4, a, "agent", "cat /var/ossec/etc/client.keys")
			Expect(err).NotTo(HaveOccurred())
			Expect(k).To(ContainSubstring(a))
			keys[a] = k
		}
	})

	It("upgrades the operator without restarting a 4.14 pod", func() {
		// The released operator may still be rolling a 4.14 workload: take the snapshot once
		// the pods have stayed the same for a minute.
		Eventually(func(g Gomega) {
			before, err := podIdentities(ns4, selectorV4)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(before).To(HaveLen(3), "indexer, master and dashboard only")
			time.Sleep(time.Minute)
			after, err := podIdentities(ns4, selectorV4)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(after).To(Equal(before))
			podsV4 = after
		}, 15*time.Minute, time.Second).Should(Succeed())
		installOperator(currentManifest)
		Consistently(func() (map[string]string, error) { return podIdentities(ns4, selectorV4) }, 3*time.Minute, 10*time.Second).Should(Equal(podsV4))
		for _, s := range []string{"old-indexer", "old-manager-master"} {
			Expect(field(ns4, "statefulset/"+s, ".status.updateRevision")).To(Equal(field(ns4, "statefulset/"+s, ".status.currentRevision")), "%s has no pending rollout", s)
		}
		Expect(activeV4()).To(Equal("2"))
	})

	It("runs 5.0 next to 4.14", func() {
		apply(clusterV5(ns5, 1, false))
		waitClusterV5Ready(ns5, "lab", 1, 0)
		Expect(podIdentities(ns4, selectorV4)).To(Equal(podsV4), "4.14 is untouched")
		Expect(field(ns4, "wazuhcluster/old", ".status.phase")).To(Equal("Running"))
		Expect(activeV4()).To(Equal("2"))
	})

	It("reports a dry run and starts 4.14 again", func() {
		apply(fmt.Sprintf(migration, "dry", ns4, ns5, true))
		migrationDone("dry")
		Expect(agents(ns5, "lab")).NotTo(HaveKey("agent-0"), "a dry run imports nothing")
		must("", "-n", ns4, "delete", "wazuhmigration/dry", "--timeout=120s")
		Eventually(activeV4).Should(Equal("2"))
	})

	It("migrates the agents", func() {
		apply(fmt.Sprintf(migration, "run", ns4, ns5, false))
		migrationDone("run")
		Expect(field(ns4, "statefulset/old-manager-master", ".spec.replicas")).To(Equal("0"), "4.14 stays stopped")
		waitClusterV5Ready(ns5, "lab", 1, 0)
		imported, err := agents(ns5, "lab")
		Expect(err).NotTo(HaveOccurred())
		for _, a := range agentNames {
			Expect(imported).To(HaveKey(a))
			Expect(imported[a].Group).To(ContainElements("default", "linux"))
			Expect(imported[a].ID).To(Equal(strings.Fields(keys[a])[0]), "%s keeps its id", a)
		}
	})

	It("connects the 4.14 agents to 5.0 without enrolling again", func() {
		before, err := podIdentities(ns4, "app=agent")
		Expect(err).NotTo(HaveOccurred())
		must(fmt.Sprintf(`{"spec":{"externalName":"lab-manager-agents.%s.svc.cluster.local"}}`, ns5),
			"-n", ns4, "patch", "svc", "agent-gw", "--type", "merge", "--patch-file", "/dev/stdin")
		for _, a := range agentNames {
			got := waitAgentActive(ns5, "lab", a)
			Expect(got.Version).To(ContainSubstring("4.14.1"))
			Expect(script(ns4, a, "agent", "cat /var/ossec/etc/client.keys")).To(Equal(keys[a]), "%s keeps its key", a)
		}
		Expect(podIdentities(ns4, "app=agent")).To(Equal(before), "no agent restarted")
		all, err := agents(ns5, "lab")
		Expect(err).NotTo(HaveOccurred())
		for name := range all {
			Expect(append([]string{"000"}, agentNames...)).To(ContainElement(name), "no agent enrolled twice")
		}
	})

	It("deletes 4.14 and keeps 5.0 running", func() {
		id := podIdentity(ns5, "lab-manager-master-0")
		must("", "-n", ns4, "delete", "wazuhcluster/old", "--timeout=180s")
		Eventually(func() (map[string]string, error) { return podIdentities(ns4, selectorV4) }, 4*time.Minute).Should(BeEmpty())
		Expect(podIdentity(ns5, "lab-manager-master-0")).To(Equal(id))
		for _, a := range agentNames {
			waitAgentActive(ns5, "lab", a)
		}
	})
})
