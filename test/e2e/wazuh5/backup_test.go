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

// s3Server is an S3 endpoint for the archives: rclone from the backup image
// serves the directories of /data as buckets.
const s3Server = `
apiVersion: v1
kind: Secret
metadata: {name: s3, namespace: %[1]s}
stringData: {access-key: e2e-access, secret-key: e2e-secret-key-0123}
---
apiVersion: v1
kind: Service
metadata: {name: s3, namespace: %[1]s}
spec:
  selector: {app: s3}
  ports: [{port: 9000}]
---
apiVersion: v1
kind: Pod
metadata: {name: s3, namespace: %[1]s, labels: {app: s3}}
spec:
  terminationGracePeriodSeconds: 2
  containers:
  - name: s3
    image: ghcr.io/maximewewer/wazuh-operator/backup-tools:latest
    # run.sh loads this tag built from the tree: never pull the released one over it.
    imagePullPolicy: IfNotPresent
    command: [sh, -c, "mkdir -p /data/backups && exec rclone serve s3 --addr :9000 --auth-key e2e-access,e2e-secret-key-0123 /data"]
    readinessProbe: {tcpSocket: {port: 9000}}
    resources: {requests: {cpu: 20m, memory: 64Mi}, limits: {memory: 256Mi}}
`

const backupV5 = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhBackupV5
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  clusterRef: {name: lab}
  schedule: "%[3]s"
  retention: {maxBackups: 2}
  storage:
    type: s3
    bucket: backups
    region: us-east-1
    endpoint: http://s3.%[1]s.svc:9000
    forcePathStyle: true
    credentialsSecret: {name: s3}
`

const restoreV5 = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhRestoreV5
metadata: {name: back, namespace: %s}
spec:
  clusterRef: {name: lab}
  source: {backupRef: now}
`

// s3Shell runs a command in the S3 pod, which has sh but not bash.
func s3Shell(ns, command string) (string, error) {
	return kubectl("", "-n", ns, "exec", "s3", "--", "sh", "-c", command)
}

var _ = Describe("Wazuh 5 backup", Ordered, Label("backup"), func() {
	const ns = "e2e-w5bk"
	var agentA agentV5

	BeforeAll(func() {
		installOperator(currentManifest)
		createNamespace(ns)
	})
	AfterEach(func() { dumpOnFailure(ns) })
	AfterAll(func() {
		cleanup(ns, "wazuhrestorev5/back", "wazuhbackupv5/now", "wazuhbackupv5/nightly", "wazuhenrollmenttoken/agents", "wazuhclusterv5/lab")
	})

	clientKeys := func() string {
		out, _ := script(ns, "lab-manager-master-0", "wazuh-manager", "cat /etc/wazuh-manager/client.keys")
		return out
	}
	lastBackup := func(name string) string { return field(ns, "wazuhbackupv5/"+name, ".status.lastBackup.name") }

	It("installs a cluster with an agent in a group", func() {
		apply(fmt.Sprintf(s3Server, ns))
		apply(clusterV5(ns, 1, false))
		waitClusterV5Ready(ns, "lab", 1, 0)
		apply(fmt.Sprintf(enrollmentTokenV5, ns))
		Eventually(func() string { return field(ns, "secret/agents", ".data.token") }, 2*time.Minute).NotTo(BeEmpty())
		apply(fmt.Sprintf(agentPodV5, ns, "agent-a"))
		agentA = waitAgentActive(ns, "lab", "agent-a")

		_, err := apiCall(ns, "lab", "POST", "/groups", `{"group_id":"linux"}`)
		Expect(err).NotTo(HaveOccurred())
		_, err = apiCall(ns, "lab", "PUT", "/agents/"+agentA.ID+"/group/linux", "")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() ([]string, error) {
			all, err := agents(ns, "lab")
			return all["agent-a"].Group, err
		}).Should(ContainElement("linux"))
		Expect(must("", "-n", ns, "get", "pod", "s3", "-o", "jsonpath={.status.containerStatuses[0].ready}")).To(Equal("true"))
	})

	It("backs up on demand", func() {
		apply(fmt.Sprintf(backupV5, ns, "now", ""))
		Eventually(func() string {
			if field(ns, "wazuhbackupv5/now", ".status.phase") == "Failed" {
				StopTrying("the backup failed: " + field(ns, "wazuhbackupv5/now", ".status.message")).Now()
			}
			return lastBackup("now")
		}, 10*time.Minute).Should(HaveSuffix(".tar.gz"))
		out, err := s3Shell(ns, "find /data/backups -name '*.tar.gz'")
		Expect(err).NotTo(HaveOccurred())
		Expect(out).To(ContainSubstring(lastBackup("now")), "the archive is in the bucket")
		Expect(must("", "-n", ns, "logs", "job/"+field(ns, "wazuhbackupv5/now", ".status.lastBackup.job"))).To(
			ContainSubstring("global.db taken from a snapshot wazuh-db took now"))
	})

	It("restores an agent and its group that were deleted", func() {
		By("stopping the agent and deleting it from the manager")
		must("", "-n", ns, "delete", "pod", "agent-a", "--timeout=60s")
		_, err := apiCall(ns, "lab", "DELETE", "/agents?agents_list="+agentA.ID+"&status=all&older_than=0s", "")
		Expect(err).NotTo(HaveOccurred())
		_, err = apiCall(ns, "lab", "DELETE", "/groups?groups_list=linux", "")
		Expect(err).NotTo(HaveOccurred())
		Eventually(func() (map[string]agentV5, error) { return agents(ns, "lab") }).ShouldNot(HaveKey("agent-a"))
		Expect(clientKeys()).NotTo(ContainSubstring(" agent-a "))

		By("restoring the archive")
		apply(fmt.Sprintf(restoreV5, ns))
		Eventually(func() string {
			phase := field(ns, "wazuhrestorev5/back", ".status.phase")
			if phase == "Failed" {
				StopTrying("the restore failed: " + field(ns, "wazuhrestorev5/back", ".status.message")).Now()
			}
			return phase
		}, 15*time.Minute).Should(Equal("Completed"))
		Expect(field(ns, "wazuhrestorev5/back", ".status.archive")).To(Equal(lastBackup("now")))
		waitClusterV5Ready(ns, "lab", 1, 0)

		Eventually(func(g Gomega) {
			all, err := agents(ns, "lab")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(all).To(HaveKey("agent-a"))
			g.Expect(all["agent-a"].ID).To(Equal(agentA.ID), "the agent keeps its id")
			g.Expect(all["agent-a"].Group).To(ContainElement("linux"))
		}, 5*time.Minute).Should(Succeed())
		Expect(clientKeys()).To(ContainSubstring(agentA.ID + " agent-a "))
		out, err := s3Shell(ns, "find /data/backups -path '*pre-restore*' -name '*.tar.gz'")
		Expect(err).NotTo(HaveOccurred())
		Expect(strings.TrimSpace(out)).NotTo(BeEmpty(), "the data before the restore is kept")
	})

	It("runs scheduled backups and keeps the newest ones", func() {
		apply(fmt.Sprintf(backupV5, ns, "nightly", "*/1 * * * *"))
		Eventually(func() string { return field(ns, "cronjob/nightly", ".metadata.name") }).NotTo(BeEmpty())
		first := ""
		Eventually(func() string { first = lastBackup("nightly"); return first }, 4*time.Minute).NotTo(BeEmpty())
		Eventually(lastBackup, 3*time.Minute).WithArguments("nightly").ShouldNot(Equal(first), "a second run")
		Eventually(func() (int, error) {
			out, err := s3Shell(ns, "find /data/backups -name '*.tar.gz' -not -path '*pre-restore*' | wc -l")
			n := 0
			_, _ = fmt.Sscan(strings.TrimSpace(out), &n)
			return n, err
		}, 4*time.Minute).Should(BeNumerically("<=", 3), "retention removes the oldest archives (2 of nightly, 1 of now)")
		must("", "-n", ns, "delete", "wazuhbackupv5/nightly", "--timeout=60s")
	})
})
