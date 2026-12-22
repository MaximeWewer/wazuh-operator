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
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	certcommon "github.com/MaximeWewer/wazuh-operator/internal/certificates"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// clusterV5 returns a WazuhClusterV5 with this many indexers.
func clusterV5(ns string, indexers int, dashboard bool) string {
	return fmt.Sprintf(clusterV5Manifest, ns, indexers, dashboard)
}

const clusterV5Manifest = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhClusterV5
metadata: {name: lab, namespace: %s}
spec:
  version: 5.0.0
  indexer:
    replicas: %d
    storageSize: 3Gi
    javaOpts: "-Xms1g -Xmx1g"
    resources:
      requests: {cpu: 250m, memory: 1536Mi}
      limits: {memory: 2Gi}
  manager:
    vulnerabilityDetection: false
    master:
      resources:
        requests: {cpu: 250m, memory: 512Mi}
        limits: {memory: 1536Mi}
    workers:
      replicas: 0
      resources:
        requests: {cpu: 100m, memory: 512Mi}
        limits: {memory: 1536Mi}
  dashboard:
    enabled: %t
`

const enrollmentTokenV5 = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhEnrollmentToken
metadata: {name: agents, namespace: %s}
spec:
  clusterRef: {name: lab}
  ttl: 1d
`

const agentPodV5 = `
apiVersion: v1
kind: Pod
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  terminationGracePeriodSeconds: 5
  containers:
  - name: agent
    image: wazuh/wazuh-agent:5.0.0
    env:
    - {name: WAZUH_AGENT_NAME, value: %[2]s}
    - name: WAZUH_ENROLLMENT_TOKEN
      valueFrom: {secretKeyRef: {name: agents, key: token}}
    resources: {requests: {cpu: 50m, memory: 64Mi}, limits: {memory: 256Mi}}
`

var _ = Describe("Wazuh 5 cluster", Ordered, Label("cluster"), func() {
	const ns = "e2e-w5"

	BeforeAll(func() {
		installOperator(currentManifest)
		createNamespace(ns)
	})
	AfterEach(func() { dumpOnFailure(ns) })
	AfterAll(func() { cleanup(ns, "wazuhenrollmenttoken/agents", "wazuhclusterv5/lab") })

	// indexerCode is the HTTP status of an authenticated request on the indexer.
	indexerCode := func(user, password string) string {
		out, _ := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
			`curl -sk -o /dev/null -w '%%{http_code}' -u '%s:%s' https://localhost:9200/_plugins/_security/authinfo`, user, password))
		return out
	}
	apiCode := func(user, password string) string {
		out, _ := script(ns, "lab-manager-master-0", "wazuh-manager", fmt.Sprintf(
			`curl -sk -o /dev/null -w '%%{http_code}' -u '%s:%s' -X POST https://localhost:55000/security/user/authenticate`, user, password))
		return out
	}
	// dashboardStatus logs in on the dashboard and returns its overall state.
	dashboardStatus := func(password string) string {
		out, _ := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
			`curl -sk -u 'admin:%s' https://lab-dashboard.%s.svc/api/status | grep -o '"overall":{[^}]*}' | grep -o '"state":"[a-z]*"' | cut -d'"' -f4`, password, ns))
		return out
	}
	// inventoryDocs counts the inventory documents of an agent in the indexer;
	// shards that are not started yet are an error, not zero documents.
	inventoryDocs := func(agent string) (int, error) {
		pw := secret(ns, "lab-credentials-applied")[wazuh5.KeyIndexerAdmin]
		out, err := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
			`curl -sSfk -u 'admin:%s' 'https://localhost:9200/wazuh-states-inventory-*/_count?allow_no_indices=false&q=wazuh.agent.name:%s'`, pw, agent))
		if err != nil {
			return 0, err
		}
		var res struct {
			Count  int `json:"count"`
			Shards struct {
				Total      int `json:"total"`
				Successful int `json:"successful"`
			} `json:"_shards"`
		}
		if err := json.Unmarshal([]byte(out), &res); err != nil {
			return 0, err
		}
		if res.Shards.Successful != res.Shards.Total {
			return 0, fmt.Errorf("%d of %d shards answered", res.Shards.Successful, res.Shards.Total)
		}
		return res.Count, nil
	}

	It("installs", func() {
		apply(clusterV5(ns, indexers, true))
		waitClusterV5Ready(ns, "lab", indexers, 0)
		pw := secret(ns, "lab-credentials")
		Expect(secret(ns, "lab-credentials-applied")).To(Equal(pw))
		Expect(indexerCode("admin", pw[wazuh5.KeyIndexerAdmin])).To(Equal("200"))
		Expect(apiCode("wazuh", pw[wazuh5.KeyManagerAPI])).To(Equal("200"))
		Eventually(func() string { return dashboardStatus(pw[wazuh5.KeyIndexerAdmin]) }, 2*time.Minute).Should(Equal("green"))
	})

	It("enrolls an agent with a token and indexes its inventory", func() {
		apply(fmt.Sprintf(enrollmentTokenV5, ns))
		Eventually(func() string { return field(ns, "secret/agents", ".data.token") }, 2*time.Minute).NotTo(BeEmpty())
		apply(fmt.Sprintf(agentPodV5, ns, "agent-a"))
		waitAgentActive(ns, "lab", "agent-a")
		Eventually(func() (int, error) { return inventoryDocs("agent-a") }).Should(BeNumerically(">", 0))
	})

	It("adds a worker", func() {
		must("", "-n", ns, "scale", "wazuhclusterv5/lab", "--replicas=1")
		waitClusterV5Ready(ns, "lab", indexers, 1)
		Eventually(func() (string, error) {
			return apiGet(ns, "lab", "wazuh", secret(ns, "lab-credentials-applied")[wazuh5.KeyManagerAPI], "/cluster/nodes?select=name,type")
		}, 3*time.Minute).Should(ContainSubstring(`"worker"`))
	})

	It("rotates every password", func() {
		old := secret(ns, "lab-credentials")
		indexer, master, worker := podIdentity(ns, "lab-indexer-0"), podIdentity(ns, "lab-manager-master-0"), podIdentity(ns, "lab-manager-worker-0")
		dashboards, err := podIdentities(ns, "app.kubernetes.io/name=wazuh5-dashboard")
		Expect(err).NotTo(HaveOccurred())

		next := map[string]string{}
		for _, k := range wazuh5.AllPasswordKeys {
			next[k], err = wazuh5.GeneratePassword()
			Expect(err).NotTo(HaveOccurred())
		}
		patchSecret(ns, "lab-credentials", next)
		Eventually(func() map[string]string { return secret(ns, "lab-credentials-applied") }, 3*time.Minute).Should(Equal(next))
		Eventually(func(g Gomega) {
			g.Expect(podIdentity(ns, "lab-manager-master-0")).NotTo(Equal(master))
			g.Expect(podIdentity(ns, "lab-manager-worker-0")).NotTo(Equal(worker))
		}).Should(Succeed())
		waitClusterV5Ready(ns, "lab", indexers, 1)
		Expect(podIdentity(ns, "lab-indexer-0")).To(Equal(indexer), "the indexer keeps running")
		Eventually(func(g Gomega) {
			now, err := podIdentities(ns, "app.kubernetes.io/name=wazuh5-dashboard")
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(now).To(HaveLen(1))
			for name := range dashboards {
				g.Expect(now).NotTo(HaveKey(name), "the dashboard restarts")
			}
		}, time.Minute).Should(Succeed())

		for user, key := range map[string]string{"admin": wazuh5.KeyIndexerAdmin, "kibanaserver": wazuh5.KeyIndexerKibanaserver, "wazuh-manager": wazuh5.KeyIndexerManager} {
			Expect(indexerCode(user, next[key])).To(Equal("200"), "new password of %s", user)
			Expect(indexerCode(user, old[key])).To(Equal("401"), "old password of %s", user)
		}
		for user, key := range map[string]string{"wazuh": wazuh5.KeyManagerAPI, "wazuh-internal-client": wazuh5.KeyManagerWUI} {
			Expect(apiCode(user, next[key])).To(Equal("200"), "new password of %s", user)
			Expect(apiCode(user, old[key])).To(Equal("401"), "old password of %s", user)
		}
		for _, pod := range []string{"lab-manager-master-0", "lab-manager-worker-0"} {
			out, err := kubectl("", append([]string{"-n", ns, "exec", pod, "-c", "wazuh-manager", "--"}, append(wazuh5.ManagerKeystoreCommand(), "-g")...)...)
			Expect(err).NotTo(HaveOccurred())
			Expect(out).To(Equal(next[wazuh5.KeyIndexerManager]), "keystore of %s", pod)
		}
		Eventually(func() string { return dashboardStatus(next[wazuh5.KeyIndexerAdmin]) }, 2*time.Minute).Should(Equal("green"))

		By("indexing the inventory of a new agent with the rotated passwords")
		waitAgentActive(ns, "lab", "agent-a")
		apply(fmt.Sprintf(agentPodV5, ns, "agent-b"))
		waitAgentActive(ns, "lab", "agent-b")
		Eventually(func() (int, error) { return inventoryDocs("agent-b") }).Should(BeNumerically(">", 0))
	})

	It("renews certificates close to their expiry", func() {
		ca := secret(ns, "lab-ca")
		pair, err := certcommon.ParseCA([]byte(ca[wazuh5.KeyCACert]), []byte(ca[wazuh5.KeyCAKey]))
		Expect(err).NotTo(HaveOccurred())
		for _, tc := range []struct {
			secret, key, host, pod string
			port                   int
		}{
			{"lab-manager-certs", wazuh5.KeyRemotedCert, "localhost", "lab-manager-master-0", 1517},
			{"lab-indexer-certs", wazuh5.KeyIndexerCert, "lab-indexer." + ns + ".svc", "lab-indexer-0", 9200},
		} {
			By("replacing " + tc.key + " with one that expires in 10 days")
			before := podIdentity(ns, tc.pod)
			cert := parseCert(secret(ns, tc.secret)[tc.key])
			short := *cert
			short.SerialNumber = big.NewInt(time.Now().UnixNano())
			short.NotAfter = time.Now().Add(10 * 24 * time.Hour)
			der, err := x509.CreateCertificate(rand.Reader, &short, pair.Certificate, cert.PublicKey, pair.PrivateKey)
			Expect(err).NotTo(HaveOccurred())
			patchSecret(ns, tc.secret, map[string]string{tc.key: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})

			Eventually(func(g Gomega) {
				renewed := parseCert(secret(ns, tc.secret)[tc.key])
				g.Expect(renewed.NotAfter).To(BeTemporally(">", time.Now().Add(60*24*time.Hour)))
				g.Expect(renewed.SerialNumber.Cmp(cert.SerialNumber)).NotTo(BeZero())
			}, 2*time.Minute).Should(Succeed())
			Eventually(func() string { return field(ns, "pod/"+tc.pod, ".metadata.uid") }).ShouldNot(
				Or(BeEmpty(), Equal(strings.Split(before, "/")[0])), "%s restarts", tc.pod)
			waitClusterV5Ready(ns, "lab", indexers, 1)
			Eventually(func(g Gomega) {
				served, err := servedCert(ns, "lab", tc.host, tc.port)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(served.SerialNumber).To(Equal(parseCert(secret(ns, tc.secret)[tc.key]).SerialNumber))
			}, 3*time.Minute).Should(Succeed())
		}
		waitAgentActive(ns, "lab", "agent-a")
	})

	It("rotates the CA close to its expiry", func() {
		By("re-issuing the CA so that it expires in 30 days")
		ca := secret(ns, "lab-ca")
		pair, err := certcommon.ParseCA([]byte(ca[wazuh5.KeyCACert]), []byte(ca[wazuh5.KeyCAKey]))
		Expect(err).NotTo(HaveOccurred())
		short := *pair.Certificate
		short.SerialNumber = big.NewInt(time.Now().UnixNano())
		short.NotAfter = time.Now().Add(30 * 24 * time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, &short, &short, pair.Certificate.PublicKey, pair.PrivateKey)
		Expect(err).NotTo(HaveOccurred())
		oldCA := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		patchSecret(ns, "lab-ca", map[string]string{wazuh5.KeyCACert: oldCA})

		By("trusting both CAs, then re-signing every certificate with the new one")
		var newCA *x509.Certificate
		Eventually(func(g Gomega) {
			now := secret(ns, "lab-ca")
			g.Expect(now[wazuh5.KeyCAPrevious]).To(Equal(oldCA))
			newCA = parseCert(now[wazuh5.KeyCACert])
			g.Expect(newCA.NotAfter).To(BeTemporally(">", time.Now().Add(365*24*time.Hour)))
		}, 2*time.Minute).Should(Succeed())
		for _, tc := range []struct{ secret, key string }{
			{"lab-indexer-certs", wazuh5.KeyIndexerCert}, {"lab-indexer-certs", wazuh5.KeyAdminCert},
			{"lab-manager-certs", wazuh5.KeyRemotedCert}, {"lab-manager-certs", wazuh5.KeyAPICert},
			{"lab-dashboard-certs", wazuh5.KeyDashCert},
		} {
			Eventually(func(g Gomega) {
				data := secret(ns, tc.secret)
				g.Expect(strings.Count(data[wazuh5.KeyRootCA], "BEGIN CERTIFICATE")).To(Equal(2), "%s trusts both CAs", tc.secret)
				g.Expect(parseCert(data[tc.key]).CheckSignatureFrom(newCA)).To(Succeed(), "%s/%s signed by the new CA", tc.secret, tc.key)
			}, 15*time.Minute, 10*time.Second).Should(Succeed())
		}
		waitClusterV5Ready(ns, "lab", indexers, 1)

		By("serving the new certificates")
		for _, tc := range []struct {
			host string
			port int
		}{{"lab-indexer." + ns + ".svc", 9200}, {"localhost", 1517}, {"localhost", 55000}} {
			Eventually(func(g Gomega) {
				served, err := servedCert(ns, "lab", tc.host, tc.port)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(served.CheckSignatureFrom(newCA)).To(Succeed(), "%s:%d", tc.host, tc.port)
			}, 5*time.Minute).Should(Succeed())
		}
		pw := secret(ns, "lab-credentials-applied")
		Expect(indexerCode("admin", pw[wazuh5.KeyIndexerAdmin])).To(Equal("200"))
		Eventually(func() string { return dashboardStatus(pw[wazuh5.KeyIndexerAdmin]) }, 3*time.Minute).Should(Equal("green"))
		waitAgentActive(ns, "lab", "agent-a")
		Eventually(func() (int, error) { return inventoryDocs("agent-a") }, 3*time.Minute).Should(BeNumerically(">", 0))
	})

	It("recovers from the loss of the master and of an indexer", func() {
		last := fmt.Sprintf("lab-indexer-%d", indexers-1)
		master, indexer := podIdentity(ns, "lab-manager-master-0"), podIdentity(ns, last)
		must("", "-n", ns, "delete", "pod", "lab-manager-master-0", last, "--wait=false")
		Eventually(func(g Gomega) {
			g.Expect(podIdentity(ns, "lab-manager-master-0")).NotTo(Equal(master))
			g.Expect(podIdentity(ns, last)).NotTo(Equal(indexer))
		}).Should(Succeed())
		waitClusterV5Ready(ns, "lab", indexers, 1)
		Eventually(func() (string, error) {
			pw := secret(ns, "lab-credentials-applied")[wazuh5.KeyIndexerAdmin]
			return script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
				`curl -sSfk -u 'admin:%s' 'https://localhost:9200/_cluster/health?wait_for_status=yellow&timeout=50s' | grep -o '"status":"[a-z]*"'`, pw))
		}, 5*time.Minute).Should(Or(Equal(`"status":"green"`), Equal(`"status":"yellow"`)))
		Eventually(func() (string, error) {
			return apiGet(ns, "lab", "wazuh", secret(ns, "lab-credentials-applied")[wazuh5.KeyManagerAPI], "/cluster/nodes?select=name,type")
		}, 3*time.Minute).Should(ContainSubstring(`"worker"`), "the worker joins the new master")
		waitAgentActive(ns, "lab", "agent-a")
		waitAgentActive(ns, "lab", "agent-b")
		Eventually(func() (int, error) { return inventoryDocs("agent-a") }, 3*time.Minute).Should(BeNumerically(">", 0))
	})

	It("drains and removes the worker", func() {
		must("", "-n", ns, "scale", "wazuhclusterv5/lab", "--replicas=0")
		waitClusterV5Ready(ns, "lab", indexers, 0)
		events := must("", "-n", ns, "get", "events", "--field-selector", "involvedObject.name=lab", "-o", "jsonpath={.items[*].reason}")
		Expect(events).To(ContainSubstring("WorkerRemoved"))
		Expect(events).NotTo(ContainSubstring("WorkerDrainTimeout"), "the worker is removed because it is drained, not after the timeout")
		waitAgentActive(ns, "lab", "agent-a")
		waitAgentActive(ns, "lab", "agent-b")
	})

	It("scales the indexer out and back without losing documents", func() {
		Expect(inventoryDocs("agent-a")).To(BeNumerically(">", 0))
		scale := func(n int) {
			must("", "-n", ns, "patch", "wazuhclusterv5/lab", "--type", "merge", "-p", fmt.Sprintf(`{"spec":{"indexer":{"replicas":%d}}}`, n))
			waitClusterV5Ready(ns, "lab", n, 0)
		}
		nodes := func() string {
			pw := secret(ns, "lab-credentials-applied")[wazuh5.KeyIndexerAdmin]
			out, _ := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(`curl -sk -u 'admin:%s' 'https://localhost:9200/_cat/nodes?h=name' | sort | tr '\n' ' '`, pw))
			return out
		}
		names := func(n int) string {
			list := make([]string, n)
			for i := range n {
				list[i] = fmt.Sprintf("lab-indexer-%d", i)
			}
			return strings.Join(list, " ")
		}
		scale(indexers + 1)
		Expect(nodes()).To(Equal(names(indexers + 1)))
		scale(indexers)
		Eventually(nodes, 2*time.Minute).Should(Equal(names(indexers)))
		Eventually(func() (int, error) { return inventoryDocs("agent-a") }, 2*time.Minute).Should(BeNumerically(">", 0))
		Expect(apiCode("wazuh", secret(ns, "lab-credentials-applied")[wazuh5.KeyManagerAPI])).To(Equal("200"))
	})

	It("keeps the passwords and the volumes when the cluster is deleted", func() {
		must("", "-n", ns, "delete", "pod", "agent-a", "agent-b", "--wait=false")
		must("", "-n", ns, "delete", "wazuhenrollmenttoken/agents", "--timeout=120s")
		must("", "-n", ns, "delete", "wazuhclusterv5/lab", "--timeout=180s")
		Eventually(func() string { return must("", "-n", ns, "get", "statefulset,deployment,service", "-o", "name") }, 3*time.Minute).Should(BeEmpty())
		Expect(secret(ns, "lab-credentials")).To(Equal(secret(ns, "lab-credentials-applied")))
		Expect(must("", "-n", ns, "get", "pvc", "-o", "name")).To(ContainSubstring("lab-indexer-0"))

		By("creating it again on its volumes")
		apply(clusterV5(ns, indexers, false))
		waitClusterV5Ready(ns, "lab", indexers, 0)
		Eventually(func() (int, error) { return inventoryDocs("agent-a") }, 3*time.Minute).Should(BeNumerically(">", 0), "the documents are still there")
		all, err := agents(ns, "lab")
		Expect(err).NotTo(HaveOccurred())
		Expect(all).To(HaveKey("agent-a"))
	})
})
