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

package jobs

import (
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

func TestRestoreScript_DoesNotMaskFailures(t *testing.T) {
	restore := &wazuhv1.WazuhRestore{
		ObjectMeta: metav1.ObjectMeta{Name: "r", Namespace: "wazuh"},
		Spec: wazuhv1.WazuhRestoreSpec{
			ClusterRef: wazuhv1.WazuhClusterRef{Name: "wazuh"},
			Source: wazuhv1.RestoreSource{S3: &wazuhv1.S3RestoreSource{
				Bucket: "b", Key: "wazuh/wazuh/daily-20260101-020000.tar.gz",
			}},
		},
	}
	script := NewRestoreJobBuilder(restore).buildRestoreScript()

	for _, bad := range []string{"2>/dev/null", `|| echo "Warning: Service status check failed"`, "tar -xzf /tmp/${ARCHIVE_NAME} etc/client.keys"} {
		if strings.Contains(script, bad) {
			t.Errorf("script still contains %q", bad)
		}
	}
	for _, want := range []string{
		"set -e",
		"tar -tzf ${TEMP_DIR}/${ARCHIVE_NAME} > ${TEMP_DIR}/entries",
		"for p in etc/client.keys queue/fim/db/ queue/db/; do",
		"ERROR: backup archive contains none of the paths to restore",
		`tar -xzf /tmp/${ARCHIVE_NAME} ${MEMBERS}"; then`,
		"chown -R wazuh:wazuh /var/ossec/etc/ /var/ossec/queue/\n",
		"tar -czf /tmp/${PRE_RESTORE_ARCHIVE}",
		"WARNING: data restored but the manager did not restart cleanly",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
	assertShellSyntax(t, script)
}
