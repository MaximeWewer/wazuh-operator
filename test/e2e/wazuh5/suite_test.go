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

// Package wazuh5 runs Wazuh 5 and the 4.14 migration on a real cluster. run.sh
// builds the operator and starts it; see docs/dev/e2e-wazuh5.md.
package wazuh5

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

const operatorNamespace = "wazuh-operator"

var (
	// kubeContext is always passed to kubectl: the current context is never used.
	kubeContext = os.Getenv("E2E_CONTEXT")
	// currentManifest and baselineManifest are the rendered charts of the
	// operator under test and of the release it upgrades from.
	currentManifest  = os.Getenv("E2E_MANIFEST")
	baselineManifest = os.Getenv("E2E_BASELINE_MANIFEST")
	// indexers is the size of the Wazuh 5 indexer in the cluster scenario.
	indexers = envInt("E2E_INDEXERS", 1)
)

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			panic(name + " is not a positive number: " + v)
		}
		return n
	}
	return def
}

func TestWazuh5(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "Wazuh 5 e2e")
}

var _ = BeforeSuite(func() {
	Expect(kubeContext).NotTo(BeEmpty(), "set E2E_CONTEXT to the kube context of a throwaway cluster")
	Expect(currentManifest).NotTo(BeEmpty(), "E2E_MANIFEST is the rendered chart of the operator, see run.sh")
	SetDefaultEventuallyTimeout(10 * time.Minute)
	SetDefaultEventuallyPollingInterval(5 * time.Second)
})

// kubectl runs kubectl against the test context and returns its stdout.
func kubectl(stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "kubectl", append([]string{"--context", kubeContext}, args...)...)
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &out, &errOut
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("kubectl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(errOut.String()))
	}
	return strings.TrimSpace(out.String()), nil
}

func must(stdin string, args ...string) string {
	GinkgoHelper()
	out, err := kubectl(stdin, args...)
	Expect(err).NotTo(HaveOccurred())
	return out
}

func apply(manifest string) {
	GinkgoHelper()
	must(manifest, "apply", "-f", "-")
}

// field returns a jsonpath of an object, or "" when it cannot be read.
func field(ns, object, path string) string {
	out, err := kubectl("", "-n", ns, "get", object, "-o", "jsonpath={"+path+"}")
	if err != nil {
		return ""
	}
	return out
}

// script runs a shell script in a pod; it is sent on stdin, so that what it
// holds is in no argument list.
func script(ns, pod, container, body string) (string, error) {
	return kubectl(body, "-n", ns, "exec", "-i", pod, "-c", container, "--", "bash", "-s")
}

// secret returns the decoded data of a Secret.
func secret(ns, name string) map[string]string {
	GinkgoHelper()
	var s struct {
		Data map[string]string `json:"data"`
	}
	Expect(json.Unmarshal([]byte(must("", "-n", ns, "get", "secret", name, "-o", "json")), &s)).To(Succeed())
	out := map[string]string{}
	for k, v := range s.Data {
		raw, err := base64.StdEncoding.DecodeString(v)
		Expect(err).NotTo(HaveOccurred())
		out[k] = string(raw)
	}
	return out
}

// patchSecret sets keys of a Secret.
func patchSecret(ns, name string, data map[string]string) {
	GinkgoHelper()
	body, err := json.Marshal(map[string]any{"stringData": data})
	Expect(err).NotTo(HaveOccurred())
	must(string(body), "-n", ns, "patch", "secret", name, "--type", "merge", "--patch-file", "/dev/stdin")
}

// podIdentity is what changes when a pod is replaced or its container restarts.
func podIdentity(ns, pod string) string {
	GinkgoHelper()
	return must("", "-n", ns, "get", "pod", pod, "-o", "jsonpath={.metadata.uid}/{.status.containerStatuses[*].restartCount}")
}

// podIdentities returns the identity of every pod of a selector, by name.
func podIdentities(ns, selector string) (map[string]string, error) {
	out, err := kubectl("", "-n", ns, "get", "pods", "-l", selector, "-o",
		`jsonpath={range .items[*]}{.metadata.name}={.metadata.uid}/{.status.containerStatuses[*].restartCount}{"\n"}{end}`)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	for l := range strings.SplitSeq(out, "\n") {
		if name, id, ok := strings.Cut(l, "="); ok {
			ids[name] = id
		}
	}
	return ids, nil
}

// installOperator applies a rendered chart and waits for its rollout.
func installOperator(manifest string) {
	GinkgoHelper()
	must("", "apply", "--server-side", "--force-conflicts", "-f", manifest)
	must("", "-n", operatorNamespace, "rollout", "restart", "deploy/wazuh-operator-controller-manager")
	must("", "-n", operatorNamespace, "rollout", "status", "deploy/wazuh-operator-controller-manager", "--timeout=180s")
}

// createNamespace starts from an empty namespace.
func createNamespace(ns string) {
	GinkgoHelper()
	_, err := kubectl("", "get", "ns", ns)
	Expect(err).To(HaveOccurred(), "namespace %s is left from an earlier run: delete it first", ns)
	must("", "create", "ns", ns)
}

// cleanup deletes the namespace of a scenario, unless it failed and E2E_KEEP is set.
func cleanup(ns string, objects ...string) {
	if os.Getenv("E2E_KEEP") != "" && CurrentSpecReport().Failed() {
		return
	}
	for _, o := range objects {
		_, _ = kubectl("", "-n", ns, "delete", o, "--ignore-not-found", "--timeout=180s")
	}
	_, _ = kubectl("", "delete", "ns", ns, "--ignore-not-found", "--timeout=240s")
}

// dumpOnFailure prints what explains a failure, before the cleanup removes it.
func dumpOnFailure(namespaces ...string) {
	if !CurrentSpecReport().Failed() {
		return
	}
	show := func(args ...string) {
		out, err := kubectl("", args...)
		_, _ = fmt.Fprintf(GinkgoWriter, "\n--- kubectl %s (%v)\n%s\n", strings.Join(args, " "), err, out)
	}
	for _, ns := range namespaces {
		show("-n", ns, "get", "pods", "-o", "wide")
		show("-n", ns, "get", "wazuhclusterv5,wazuhcluster,wazuhmigration,wazuhenrollmenttoken", "-o", "jsonpath={range .items[*]}{.kind}/{.metadata.name}: {.status}{\"\\n\"}{end}")
		show("-n", ns, "get", "events", "--sort-by=.lastTimestamp")
	}
	show("-n", operatorNamespace, "logs", "deploy/wazuh-operator-controller-manager", "--tail=60")
}

// apiCall sends a request to the Server API of the master and returns the body.
func apiCall(ns, cluster, method, path, body string) (string, error) {
	pw := secret(ns, cluster+"-credentials-applied")["WAZUH_MANAGER_API_PASSWORD"]
	return script(ns, cluster+"-manager-master-0", "wazuh-manager", fmt.Sprintf(`
set -e
BODY=$(cat <<'E2E_BODY'
%s
E2E_BODY
)
T=$(curl -sSf -k -u 'wazuh:%s' -X POST 'https://localhost:55000/security/user/authenticate?raw=true')
curl -sSf -k -X %s -H "Authorization: Bearer $T" -H 'Content-Type: application/json' ${BODY:+-d "$BODY"} 'https://localhost:55000%s'`,
		body, pw, method, path))
}

// apiGet reads the Server API of a Wazuh 5 cluster, from its master.
func apiGet(ns, cluster, user, password, path string) (string, error) {
	return script(ns, cluster+"-manager-master-0", "wazuh-manager", fmt.Sprintf(`
set -e
T=$(curl -sSf -k -u '%s:%s' -X POST 'https://localhost:55000/security/user/authenticate?raw=true')
curl -sSf -k -H "Authorization: Bearer $T" 'https://localhost:55000%s'`, user, password, path))
}

// agentV5 is an agent as the Server API lists it.
type agentV5 struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Version string   `json:"version"`
	Group   []string `json:"group"`
}

// agents returns the agents of a Wazuh 5 cluster by name.
func agents(ns, cluster string) (map[string]agentV5, error) {
	s, err := kubectl("", "-n", ns, "get", "secret", cluster+"-credentials-applied", "-o", "jsonpath={.data.WAZUH_MANAGER_API_PASSWORD}")
	if err != nil {
		return nil, err
	}
	pw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	out, err := apiGet(ns, cluster, "wazuh", string(pw), "/agents?limit=100")
	if err != nil {
		return nil, err
	}
	var res struct {
		Data struct {
			Items []agentV5 `json:"affected_items"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		return nil, fmt.Errorf("agents: %w: %s", err, out)
	}
	byName := map[string]agentV5{}
	for _, a := range res.Data.Items {
		byName[a.Name] = a
	}
	return byName, nil
}

// waitAgentActive waits until an agent of this name is active.
func waitAgentActive(ns, cluster, name string) agentV5 {
	GinkgoHelper()
	var found agentV5
	Eventually(func(g Gomega) {
		all, err := agents(ns, cluster)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(all).To(HaveKey(name))
		g.Expect(all[name].Status).To(Equal("active"))
		found = all[name]
	}).Should(Succeed())
	return found
}

// waitClusterV5Ready waits for a Ready WazuhClusterV5 with these worker and indexer counts.
func waitClusterV5Ready(ns, name string, indexers, workers int) {
	GinkgoHelper()
	want := fmt.Sprintf("Ready %d/%d %d/%d", indexers, indexers, workers, workers)
	Eventually(func() string {
		return field(ns, "wazuhclusterv5/"+name, ".status.phase") + " " +
			orZero(field(ns, "wazuhclusterv5/"+name, ".status.indexer.readyReplicas")) + "/" + field(ns, "statefulset/"+name+"-indexer", ".spec.replicas") + " " +
			orZero(field(ns, "wazuhclusterv5/"+name, ".status.manager.workers.readyReplicas")) + "/" + field(ns, "statefulset/"+name+"-manager-worker", ".spec.replicas")
	}, 15*time.Minute).Should(Equal(want))
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// parseCert returns the first certificate of a PEM.
func parseCert(s string) *x509.Certificate {
	GinkgoHelper()
	b, _ := pem.Decode([]byte(s))
	Expect(b).NotTo(BeNil(), "no PEM in %q", s)
	c, err := x509.ParseCertificate(b.Bytes)
	Expect(err).NotTo(HaveOccurred())
	return c
}

// servedCert returns the certificate a server presents, read from the master pod.
func servedCert(ns, cluster, host string, port int) (*x509.Certificate, error) {
	out, err := script(ns, cluster+"-manager-master-0", "wazuh-manager", fmt.Sprintf(
		`/var/wazuh-manager/framework/python/bin/python3 -c 'import ssl; print(ssl.get_server_certificate(("%s", %d), timeout=10))'`, host, port))
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode([]byte(out))
	if b == nil {
		return nil, fmt.Errorf("no certificate from %s:%d", host, port)
	}
	return x509.ParseCertificate(b.Bytes)
}
