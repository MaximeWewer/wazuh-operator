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
	"os"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/MaximeWewer/wazuh-operator/internal/wazuh5"
)

// detectionContent is the example of docs/usage/CRD-REFERENCE.md: a root decoder,
// an integration with its decoder, and a rule.
const detectionContent = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhIntegrationV5
metadata: {name: custom-core, namespace: %[1]s}
spec:
  clusterRef: {name: lab}
  category: unclassified
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhDecoderV5
metadata: {name: core-wazuh-message, namespace: %[1]s}
spec:
  integrationRef: {name: custom-core}
  root: true
  decoder:
    name: decoder/core-wazuh-message/0
    metadata: {title: Wazuh message decoder, author: e2e}
    normalize:
      - map:
          - _tmp_json: parse_json($event.original)
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhIntegrationV5
metadata: {name: myapp, namespace: %[1]s}
spec:
  clusterRef: {name: lab}
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhDecoderV5
metadata: {name: myapp, namespace: %[1]s}
spec:
  integrationRef: {name: myapp}
  decoder:
    name: decoder/myapp/0
    parents: [decoder/core-wazuh-message/0]
    metadata: {title: myapp decoder, author: e2e}
    check:
      - event.original: starts_with(MYAPP)
    parse|event.original:
      - "MYAPP <user.name> <message>"
    normalize:
      - map:
          - event.category: [authentication]
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhRuleV5
metadata: {name: myapp-login, namespace: %[1]s}
spec:
  integrationRef: {name: myapp}
  rule:
    metadata: {title: myapp login, author: e2e}
    level: low
    detection:
      selection:
        event.category: authentication
      condition: selection
`

// badDecoder calls a helper that does not exist.
const badDecoder = `
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhDecoderV5
metadata: {name: broken, namespace: %s}
spec:
  integrationRef: {name: myapp}
  decoder:
    name: decoder/broken/0
    parents: [decoder/core-wazuh-message/0]
    metadata: {title: broken decoder, author: e2e}
    check:
      - event.original: no_such_helper(MYAPP)
`

// apiAccess is a read-only Server API user, on Wazuh 5.
const apiAccess = `
apiVersion: v1
kind: Secret
metadata: {name: reader-password, namespace: %[1]s}
stringData: {password: "Reader.e2e-Passw0rd"}
---
apiVersion: resources.wazuh.com/v1
kind: WazuhRole
metadata: {name: agent-reader, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  policies:
    - name: agent-reader-agents
      effect: allow
      actions: [agent:read]
      resources: ["agent:id:*", "agent:group:*"]
---
apiVersion: resources.wazuh.com/v1
kind: WazuhUser
metadata: {name: reader, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  username: reader
  passwordSecret: {secretName: reader-password, passwordKey: password}
  roles: [agent-reader]
`

// agentGroups puts every agent named agent-* in the group web.
const agentGroups = `
apiVersion: resources.wazuh.com/v1
kind: WazuhAgentGroup
metadata: {name: web, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  groupName: web
  description: web servers
  agentConf: |
    <agent_config>
      <syscheck><frequency>600</frequency></syscheck>
    </agent_config>
---
apiVersion: resources.wazuh.com/v1
kind: WazuhAgentGroupAssignment
metadata: {name: web, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  groups: [web]
  selector: {namePatterns: ["agent-*"]}
  reconcileIntervalSeconds: 30
`

// indexerAccess is an indexer user that reads the agent states only.
const indexerAccess = `
apiVersion: v1
kind: Secret
metadata: {name: analyst-password, namespace: %[1]s}
stringData: {password: "Kx7-Nightly.Read3r-2026"}
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata: {name: states-reader, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  indexPermissions:
    - indexPatterns: ["wazuh-states-*"]
      allowedActions: [read]
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata: {name: analyst, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  passwordSecret: {secretName: analyst-password, passwordKey: password}
  openSearchRoles: [states-reader]
`

// alerting is the Active Response example of docs/usage/CRD-REFERENCE.md.
const alerting = `
apiVersion: resources.wazuh.com/v1
kind: OpenSearchNotificationChannel
metadata: {name: block-ip, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  type: active_response
  config: {type: stateless, executable: firewall-drop, location: local}
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchMonitor
metadata: {name: web-attack-ar, namespace: %[1]s}
spec:
  clusterRefs: [{name: lab, namespace: %[1]s, kind: WazuhClusterV5}]
  monitor:
    monitor_type: active_response_monitor
    enabled: true
    schedule: {period: {interval: 1, unit: MINUTES}}
    inputs:
    - doc_level_input:
        indices: [wazuh-findings-v5-applications]
        queries:
        - {id: xss, name: xss, query: "wazuh.rule.title:*scripting*", tags: []}
    triggers:
    - document_level_trigger:
        name: xss
        severity: "1"
        condition: {script: {source: "query[name=xss]", lang: painless}}
        actions:
        - name: block
          destination_id: block-ip
          message_template: {source: "{{ctx.monitor.name}}"}
          action_execution_policy: {action_execution_scope: {per_alert: {actionable_alerts: [DEDUPED, NEW]}}}
`

// orphanUser targets a cluster that does not exist.
const orphanUser = `
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata: {name: orphan, namespace: %[1]s}
spec:
  clusterRefs: [{name: ghost, namespace: %[1]s, kind: WazuhClusterV5}]
  passwordSecret: {secretName: analyst-password, passwordKey: password}
`

var _ = Describe("Wazuh 5 resources", Ordered, Label("content"), func() {
	const ns = "e2e-w5c"
	kinds := "wazuhrulev5,wazuhdecoderv5,wazuhintegrationv5,wazuhuser,wazuhrole,wazuhagentgroupassignment,wazuhagentgroup," +
		"opensearchmonitor,opensearchnotificationchannel,opensearchuser,opensearchrole"

	BeforeAll(func() {
		installOperator(currentManifest)
		createNamespace(ns)
	})
	AfterEach(func() { dumpOnFailure(ns) })
	AfterAll(func() {
		if os.Getenv("E2E_KEEP") == "" || !CurrentSpecReport().Failed() {
			_, _ = kubectl("", "-n", ns, "delete", kinds, "--all", "--timeout=180s")
		}
		cleanup(ns, "wazuhenrollmenttoken/agents", "wazuhclusterv5/lab")
	})

	phase := func(object string) func() string {
		return func() string {
			p := field(ns, object, ".status.phase")
			if p == "Failed" {
				StopTrying(object + " failed: " + field(ns, object, ".status.message")).Now()
			}
			return p
		}
	}
	adminPassword := func() string { return secret(ns, "lab-credentials-applied")[wazuh5.KeyIndexerAdmin] }
	// indexer sends a request to the indexer and returns the HTTP status and the body.
	indexer := func(user, password, path string) string {
		out, _ := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
			`curl -sk -w ' %%{http_code}' -u '%s:%s' 'https://localhost:9200%s'`, user, password, path))
		return out
	}
	// monitors returns the monitors of this name, as the Alerting plugin finds them.
	monitors := func(name string) string {
		out, _ := script(ns, "lab-indexer-0", "wazuh-indexer", fmt.Sprintf(
			`curl -sk -w ' %%{http_code}' -u 'admin:%s' -H 'Content-Type: application/json' -X GET `+
				`'https://localhost:9200/_plugins/_alerting/monitors/_search' -d '{"query":{"match_phrase":{"monitor.name":"%s"}}}'`,
			adminPassword(), name))
		return out
	}
	// apiAs logs in on the Server API and returns the HTTP status of a request.
	apiAs := func(user, password, method, path string) string {
		out, _ := script(ns, "lab-manager-master-0", "wazuh-manager", fmt.Sprintf(`
T=$(curl -sk -u '%s:%s' -X POST 'https://localhost:55000/security/user/authenticate?raw=true')
curl -sk -o /dev/null -w '%%{http_code}' -X %s -H "Authorization: Bearer $T" 'https://localhost:55000%s'`, user, password, method, path))
		return out
	}

	It("installs a cluster with an agent", func() {
		apply(clusterV5(ns, 1, false))
		waitClusterV5Ready(ns, "lab", 1, 0)
		apply(fmt.Sprintf(enrollmentTokenV5, ns))
		Eventually(func() string { return field(ns, "secret/agents", ".data.token") }, 2*time.Minute).NotTo(BeEmpty())
		apply(fmt.Sprintf(agentPodV5, ns, "agent-a"))
		waitAgentActive(ns, "lab", "agent-a")
	})

	It("syncs detection content and reports a broken decoder", func() {
		apply(fmt.Sprintf(detectionContent, ns))
		for _, o := range []string{"wazuhintegrationv5/custom-core", "wazuhintegrationv5/myapp", "wazuhdecoderv5/core-wazuh-message",
			"wazuhdecoderv5/myapp", "wazuhrulev5/myapp-login"} {
			Eventually(phase(o), 10*time.Minute).Should(Equal("Synced"), o)
			Expect(field(ns, o, ".status.id")).NotTo(BeEmpty(), "%s has a Content Manager id", o)
		}

		By("adding a decoder the Content Manager refuses")
		apply(fmt.Sprintf(badDecoder, ns))
		Eventually(func() string { return field(ns, "wazuhdecoderv5/broken", ".status.phase") }, 10*time.Minute).Should(Equal("Failed"))
		Expect(field(ns, "wazuhdecoderv5/broken", ".status.message")).NotTo(BeEmpty())
		Expect(field(ns, "wazuhclusterv5/lab", ".status.phase")).To(Equal("Ready"), "a content error does not touch the cluster")

		By("removing it")
		must("", "-n", ns, "delete", "wazuhdecoderv5/broken", "--timeout=180s")
		for _, o := range []string{"wazuhdecoderv5/myapp", "wazuhrulev5/myapp-login"} {
			Eventually(phase(o), 10*time.Minute).Should(Equal("Synced"), o)
		}
	})

	It("manages a Server API user with a role", func() {
		apply(fmt.Sprintf(apiAccess, ns))
		Eventually(phase("wazuhrole/agent-reader"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(phase("wazuhuser/reader"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(func() string { return apiAs("reader", "Reader.e2e-Passw0rd", "GET", "/agents") }, 3*time.Minute).Should(Equal("200"))
		// List endpoints answer 200 with the items the role allows; an action
		// outside the role is refused.
		Expect(apiAs("reader", "Reader.e2e-Passw0rd", "GET", "/cluster/status")).To(Equal("403"), "the role grants agent:read only")
	})

	It("creates an agent group and assigns the agents to it", func() {
		apply(fmt.Sprintf(agentGroups, ns))
		Eventually(phase("wazuhagentgroup/web"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(func() ([]string, error) {
			all, err := agents(ns, "lab")
			return all["agent-a"].Group, err
		}, 5*time.Minute).Should(ContainElement("web"))
	})

	It("manages an indexer user with a role", func() {
		apply(fmt.Sprintf(indexerAccess, ns))
		Eventually(phase("opensearchrole/states-reader"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(phase("opensearchuser/analyst"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(func() string {
			return indexer("analyst", "Kx7-Nightly.Read3r-2026", "/wazuh-states-inventory-*/_count")
		}, 3*time.Minute).Should(HaveSuffix(" 200"))
		Expect(indexer("analyst", "Kx7-Nightly.Read3r-2026", "/_cluster/settings")).To(HaveSuffix(" 403"), "no cluster permission")
	})

	It("creates an Active Response channel and monitor", func() {
		apply(fmt.Sprintf(alerting, ns))
		Eventually(phase("opensearchnotificationchannel/block-ip"), 5*time.Minute).Should(Equal("Ready"))
		Eventually(phase("opensearchmonitor/web-attack-ar"), 5*time.Minute).Should(Equal("Ready"))
		out := monitors("web-attack-ar")
		Expect(out).To(ContainSubstring("active_response_monitor"))
		Expect(out).To(HaveSuffix(" 200"))
	})

	It("reports a resource whose cluster does not exist", func() {
		apply(fmt.Sprintf(orphanUser, ns))
		Eventually(func() string { return field(ns, "opensearchuser/orphan", ".status.message") }, 3*time.Minute).NotTo(BeEmpty())
		Expect(field(ns, "opensearchuser/orphan", ".status.phase")).NotTo(Equal("Ready"))
		must("", "-n", ns, "delete", "opensearchuser/orphan", "--timeout=120s")
	})

	It("removes everything from the cluster when the objects are deleted", func() {
		must("", "-n", ns, "delete", kinds, "--all", "--timeout=300s")
		Eventually(func() string { return apiAs("reader", "Reader.e2e-Passw0rd", "GET", "/agents") }, 3*time.Minute).Should(Equal("401"))
		Eventually(func() string { return indexer("analyst", "Kx7-Nightly.Read3r-2026", "/_plugins/_security/authinfo") }, 3*time.Minute).Should(HaveSuffix(" 401"))
		Eventually(monitors, 3*time.Minute).WithArguments("web-attack-ar").Should(
			And(HaveSuffix(" 200"), Not(ContainSubstring("active_response_monitor"))))
		Eventually(func() (string, error) { return apiCall(ns, "lab", "GET", "/groups", "") }, 3*time.Minute).
			ShouldNot(ContainSubstring(`"web"`), "the group is deleted")
	})
})
