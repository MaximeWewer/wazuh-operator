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
	"os/exec"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// assertShellSyntax checks the script parses with sh -n.
func assertShellSyntax(t *testing.T, script string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.CommandContext(t.Context(), sh, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("script syntax error: %v\n%s", err, out)
	}
}

func TestBackupScript_DoesNotMaskFailures(t *testing.T) {
	backup := &wazuhv1.WazuhBackup{
		ObjectMeta: metav1.ObjectMeta{Name: "daily", Namespace: "wazuh"},
		Spec: wazuhv1.WazuhBackupSpec{
			ClusterRef: wazuhv1.WazuhClusterRef{Name: "wazuh"},
			Storage:    wazuhv1.BackupStorage{Type: constants.RepositoryTypeS3, Bucket: "b"},
		},
	}
	script := NewBackupJobBuilder(backup).buildBackupScript()

	for _, bad := range []string{"2>/dev/null || true", "tar -czf /tmp/${ARCHIVE_NAME} etc/client.keys"} {
		if strings.Contains(script, bad) {
			t.Errorf("script still contains %q", bad)
		}
	}
	for _, want := range []string{
		"set -e",
		"for p in etc/client.keys queue/fim/db/ queue/db/; do",
		"ERROR: none of the backup paths exist",
		"ERROR: tar failed with exit code",
		"tar -tzf ${TEMP_DIR}/${ARCHIVE_NAME}",
		"ERROR: backup archive is empty",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script missing %q", want)
		}
	}
	assertShellSyntax(t, script)
}
