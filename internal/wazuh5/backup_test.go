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
	"os/exec"
	"path"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
)

func checkShell(t *testing.T, name, script string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: invalid shell: %v %s\n%s", name, err, out, script)
	}
}

func testBackup() *wazuhv1alpha1.WazuhBackupV5 {
	return &wazuhv1alpha1.WazuhBackupV5{
		ObjectMeta: metav1.ObjectMeta{Name: "nightly", Namespace: "wazuh", Generation: 2},
		Spec: wazuhv1alpha1.WazuhBackupV5Spec{
			ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"},
			Storage:    wazuhv1.BackupStorage{Type: "s3", Bucket: "bk", Endpoint: "http://minio:9000"},
			Retention:  &wazuhv1.BackupRetention{MaxBackups: 3, MaxAge: "30d"},
		},
	}
}

func TestBackupJob(t *testing.T) {
	c, b := testCluster(), testBackup()
	job := BuildBackupJob(c, b)
	if job.Name != "nightly-g2" {
		t.Errorf("job name %s", job.Name)
	}
	pod := job.Spec.Template.Spec
	script := pod.Containers[0].Command[2]
	checkShell(t, "backup", script)
	for _, want := range []string{
		"S3_PREFIX='" + c.Name + "/" + c.Namespace + "'",
		`sqlite3 "file:/manager/queue/db/global.db?mode=ro"`, "backup/db/global.db-backup-",
		"'etc/client.keys' 'queue/rids' 'queue/agents-timestamp' 'etc/shared' 'multigroups'",
		`rclone copyto "/tmp/$ARCHIVE" "$REMOTE/$ARCHIVE"`, "keep=3", "--min-age '30d'", "/dev/termination-log",
		"--include '" + ArchiveGlob("nightly") + "'",
		`WARNINGS="global.db taken from the periodic snapshot`, `printf '\nWARNING: %s' "$WARNINGS"`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("backup script lacks %q:\n%s", want, script)
		}
	}
	if pod.Volumes[0].PersistentVolumeClaim.ClaimName != "data-"+c.Name+"-manager-master-0" || !pod.Volumes[0].PersistentVolumeClaim.ReadOnly {
		t.Errorf("the master volume must be mounted read-only: %+v", pod.Volumes[0])
	}
	if pod.Affinity == nil || pod.Affinity.PodAffinity == nil {
		t.Error("a backup runs on the node of the master")
	}
	if *pod.SecurityContext.RunAsUser != 101 {
		t.Error("the job runs as wazuh-manager")
	}

	b.Spec.Components.AgentDatabase = new(false)
	b.Spec.Components.Groups = new(false)
	b.Spec.Retention = nil
	script = BuildBackupJob(c, b).Spec.Template.Spec.Containers[0].Command[2]
	checkShell(t, "backup without database", script)
	if strings.Contains(script, "sqlite3") || strings.Contains(script, "etc/shared") || strings.Contains(script, "deletefile") {
		t.Errorf("disabled components or retention still in the script:\n%s", script)
	}
}

func TestBackupCronJob(t *testing.T) {
	b := testBackup()
	b.Spec.Schedule, b.Spec.Suspend = "0 2 * * *", true
	cj := BuildBackupCronJob(testCluster(), b)
	if cj.Spec.Schedule != "0 2 * * *" || !*cj.Spec.Suspend || cj.Name != "nightly" {
		t.Errorf("cronjob %+v", cj.Spec)
	}
}

func TestRestoreJob(t *testing.T) {
	c := testCluster()
	rs := &wazuhv1alpha1.WazuhRestoreV5{
		ObjectMeta: metav1.ObjectMeta{Name: "back", Namespace: "wazuh"},
		Spec:       wazuhv1alpha1.WazuhRestoreV5Spec{ClusterRef: wazuhv1alpha1.ClusterV5Ref{Name: "lab"}, Source: wazuhv1alpha1.RestoreV5Source{BackupRef: "nightly"}},
	}
	storage := testBackup().Spec.Storage
	job := BuildRestoreJob(c, rs, storage, "lab/wazuh", "nightly")
	pod := job.Spec.Template.Spec
	script := pod.Containers[0].Command[2]
	checkShell(t, "restore", script)
	for _, want := range []string{
		`--include 'nightly-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9][0-9][0-9][0-9].tar.gz' "$REMOTE" | sort | tail -1`,
		`"$REMOTE/pre-restore/$PRE"`, "|| touch /tmp/read-failed; } | tar -xpf -", `[ ! -e /tmp/read-failed ] ||`,
		"rm -f /manager/queue/db/global.db-journal", "'queue/db/global.db'", "-type f -o -type l",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("restore script lacks %q:\n%s", want, script)
		}
	}
	if pod.Volumes[0].PersistentVolumeClaim.ReadOnly || pod.Affinity != nil {
		t.Error("a restore writes the volume of the stopped master")
	}
	if *job.Spec.BackoffLimit != 0 {
		t.Error("a restore is not retried")
	}

	rs.Spec.Source.Archive, rs.Spec.PreRestoreBackup = "nightly-20261216-020000.tar.gz", new(false)
	script = BuildRestoreJob(c, rs, storage, "lab/wazuh", "nightly").Spec.Template.Spec.Containers[0].Command[2]
	checkShell(t, "restore of an archive", script)
	if !strings.Contains(script, "ARCHIVE='nightly-20261216-020000.tar.gz'") || strings.Contains(script, "pre-restore") {
		t.Errorf("explicit archive without pre-restore backup:\n%s", script)
	}
}

func TestArchiveGlob(t *testing.T) {
	glob := ArchiveGlob("nightly")
	for name, want := range map[string]bool{
		"nightly-20261216-020000.tar.gz":      true,
		"nightly-eu-20261216-020000.tar.gz":   false,
		"nightly-2026121-020000.tar.gz":       false,
		"nightly-20261216-020000.tar.gz.part": false,
	} {
		if got, _ := path.Match(glob, name); got != want {
			t.Errorf("%s matches %s: %v, want %v", glob, name, got, want)
		}
	}
}

func TestSplitTerminationMessage(t *testing.T) {
	tests := []struct {
		msg      string
		archive  string
		warnings []string
	}{
		{"nightly-20261216-020000.tar.gz", "nightly-20261216-020000.tar.gz", nil},
		{"nightly-20261216-020000.tar.gz\nWARNING: global.db taken from the periodic snapshot x", "nightly-20261216-020000.tar.gz",
			[]string{"global.db taken from the periodic snapshot x"}},
	}
	for _, tt := range tests {
		archive, warnings := SplitTerminationMessage(tt.msg)
		if archive != tt.archive || !slices.Equal(warnings, tt.warnings) {
			t.Errorf("SplitTerminationMessage(%q) = %q, %q", tt.msg, archive, warnings)
		}
	}
}

func TestResolveBackupPrefix(t *testing.T) {
	if p := ResolveBackupPrefix(wazuhv1.BackupStorage{}, "lab", "w5"); p != "lab/w5" {
		t.Errorf("default prefix %q", p)
	}
	if p := ResolveBackupPrefix(wazuhv1.BackupStorage{Prefix: "/wazuh/{{ .Namespace }}/{{ .ClusterName }}/"}, "lab", "w5"); p != "wazuh/w5/lab" {
		t.Errorf("templated prefix %q", p)
	}
}
