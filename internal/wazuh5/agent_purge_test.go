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
	"strings"
	"testing"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

func TestBuildAgentPurgeCronJob(t *testing.T) {
	c := testCluster()
	if BuildAgentPurgeCronJob(c) != nil {
		t.Fatal("no CronJob without agentPurge")
	}
	c.Spec.Manager.AgentPurge = &wazuhv1.AgentPurgeSpec{Enabled: true, DisconnectedDays: new(int32(7)), Statuses: []string{"disconnected", "never_connected"}}
	cj := BuildAgentPurgeCronJob(c)
	if cj == nil || cj.Spec.Schedule != "0 3 * * *" {
		t.Fatalf("cronjob %+v", cj)
	}
	pod := cj.Spec.JobTemplate.Spec.Template.Spec
	script := pod.Containers[0].Command[2]
	for _, want := range []string{"-X DELETE", "status=disconnected,never_connected&older_than=7d", "--cacert", ManagerAPIURL(NamesFor(c.Name), c.Namespace)} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, " -k") || strings.Contains(script, "--insecure") {
		t.Error("the API must be verified")
	}
	if v := pod.Volumes[0].Secret; v.SecretName != NamesFor(c.Name).ManagerCerts() || len(v.Items) != 1 || v.Items[0].Key != KeyRootCA {
		t.Errorf("only the manager CA bundle may be mounted: %+v", v)
	}

	c.Spec.Manager.AgentPurge.DryRun = true
	if s := BuildAgentPurgeCronJob(c).Spec.JobTemplate.Spec.Template.Spec.Containers[0].Command[2]; strings.Contains(s, "DELETE") || strings.Contains(s, "agents_list") {
		t.Errorf("dry-run must not delete:\n%s", s)
	}
}
