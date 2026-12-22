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

package deployments

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

func vctNames(sts *appsv1.StatefulSet) []string {
	var names []string
	for _, vct := range sts.Spec.VolumeClaimTemplates {
		names = append(names, vct.Name)
	}
	return names
}

func findVCT(sts *appsv1.StatefulSet, name string) *corev1.PersistentVolumeClaim {
	for i := range sts.Spec.VolumeClaimTemplates {
		if sts.Spec.VolumeClaimTemplates[i].Name == name {
			return &sts.Spec.VolumeClaimTemplates[i]
		}
	}
	return nil
}

// mainMounts returns the main container's volume mounts.
func mainMounts(sts *appsv1.StatefulSet) []corev1.VolumeMount {
	return sts.Spec.Template.Spec.Containers[0].VolumeMounts
}

func findMount(mounts []corev1.VolumeMount, mountPath string) (corev1.VolumeMount, int) {
	for i, m := range mounts {
		if m.MountPath == mountPath {
			return m, i
		}
	}
	return corev1.VolumeMount{}, -1
}

func findInit(sts *appsv1.StatefulSet, name string) (corev1.Container, int) {
	for i, c := range sts.Spec.Template.Spec.InitContainers {
		if c.Name == name {
			return c, i
		}
	}
	return corev1.Container{}, -1
}

func TestSplitVolumeName(t *testing.T) {
	cases := map[string]string{
		"/var/ossec/queue/db": "wazuh-data-queue-db",
		"/var/ossec/logs":     "wazuh-data-logs",
		"/var/ossec/queue":    "wazuh-data-queue",
	}
	for path, want := range cases {
		if got := SplitVolumeName(path); got != want {
			t.Errorf("SplitVolumeName(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestVolumeClaims_DefaultUnchanged(t *testing.T) {
	sts := NewManagerStatefulSetBuilder("cluster", "ns", "master").WithVersion("4.9.0").Build()

	if names := vctNames(sts); len(names) != 1 || names[0] != constants.VolumeNameWazuhData {
		t.Fatalf("expected a single %q VCT, got %v", constants.VolumeNameWazuhData, names)
	}
	// /var/ossec/queue must still be a wazuh-data subPath mount.
	m, idx := findMount(mainMounts(sts), constants.PathWazuhQueue)
	if idx < 0 {
		t.Fatal("missing /var/ossec/queue mount")
	}
	if m.Name != constants.VolumeNameWazuhData || m.SubPath != constants.SubPathWazuhQueue {
		t.Errorf("queue mount = %+v, want wazuh-data subPath %q", m, constants.SubPathWazuhQueue)
	}
	if _, i := findInit(sts, constants.InitContainerNameMigrateData); i >= 0 {
		t.Error("migrate-data init container must be absent when no volumeClaims are declared")
	}
}

func TestVolumeClaims_SplitNested(t *testing.T) {
	block := "block"
	sts := NewManagerStatefulSetBuilder("cluster", "ns", "master").
		WithVolumeClaims([]ManagerVolumeClaimRef{
			{Path: "/var/ossec/queue/db", Size: "5Gi", StorageClass: &block, AccessMode: corev1.ReadWriteOnce},
		}).Build()

	// Two VCTs: default + the dedicated queue/db one.
	vct := findVCT(sts, "wazuh-data-queue-db")
	if vct == nil {
		t.Fatalf("missing dedicated VCT, got %v", vctNames(sts))
	}
	if vct.Spec.StorageClassName == nil || *vct.Spec.StorageClassName != block {
		t.Errorf("dedicated VCT storageClass = %v, want %q", vct.Spec.StorageClassName, block)
	}
	if got := vct.Spec.Resources.Requests.Storage().String(); got != "5Gi" {
		t.Errorf("dedicated VCT size = %s, want 5Gi", got)
	}

	// The dedicated mount has NO subPath and comes AFTER the parent /var/ossec/queue mount.
	mounts := mainMounts(sts)
	child, ci := findMount(mounts, "/var/ossec/queue/db")
	parent, pi := findMount(mounts, constants.PathWazuhQueue)
	if ci < 0 || pi < 0 {
		t.Fatalf("missing queue (%d) or queue/db (%d) mount", pi, ci)
	}
	if child.SubPath != "" || child.Name != "wazuh-data-queue-db" {
		t.Errorf("queue/db mount = %+v, want dedicated PVC with no subPath", child)
	}
	if pi >= ci {
		t.Errorf("parent /var/ossec/queue (idx %d) must precede child /var/ossec/queue/db (idx %d)", pi, ci)
	}
	_ = parent

	// migrate-data init container present, first, copies from the old wazuh-data subpath.
	mig, mi := findInit(sts, constants.InitContainerNameMigrateData)
	if mi != 0 {
		t.Fatalf("migrate-data must be the first init container, index=%d", mi)
	}
	script := strings.Join(mig.Command, " ")
	if !strings.Contains(script, "/wazuh-data/wazuh/queue/db") {
		t.Errorf("migrate script missing source /wazuh-data/wazuh/queue/db:\n%s", script)
	}
	if !strings.Contains(script, ".migrated") {
		t.Error("migrate script missing idempotency marker")
	}
}

func TestVolumeClaims_SplitExactBase(t *testing.T) {
	sts := NewWorkerStatefulSetBuilder("cluster", "ns").
		WithVolumeClaims([]ManagerVolumeClaimRef{
			{Path: constants.PathWazuhLogs, Size: "20Gi"},
		}).Build()

	m, idx := findMount(mainMounts(sts), constants.PathWazuhLogs)
	if idx < 0 {
		t.Fatal("missing /var/ossec/logs mount")
	}
	if m.SubPath != "" || m.Name != "wazuh-data-logs" {
		t.Errorf("logs mount = %+v, want dedicated PVC with no subPath (subPath replaced)", m)
	}
}

func TestBoundedVolumeName(t *testing.T) {
	// Short name: unchanged.
	if got := boundedVolumeName("wazuh-activeresponse", "firewall-drop"); got != "wazuh-activeresponse-firewall-drop" {
		t.Errorf("short name changed: %q", got)
	}
	// Long name (the prod case): must be <=63 and stay DNS-1123.
	long := boundedVolumeName("wazuh-activeresponse", "wazuh-cluster-prod-ar-block-dest-ip-activeresponse")
	if len(long) > 63 {
		t.Errorf("bounded name too long (%d): %q", len(long), long)
	}
	if strings.HasSuffix(long, "-") {
		t.Errorf("name ends with dash: %q", long)
	}
	// Deterministic + distinct keys -> distinct names.
	k1 := boundedVolumeName("agentgroup-files", "wazuh-cluster-prod-machine-admin-agentgroup-files")
	k2 := boundedVolumeName("agentgroup-files", "wazuh-cluster-prod-machine-admin-agentgroup-files")
	k3 := boundedVolumeName("agentgroup-files", "wazuh-cluster-prod-other-group-name-longlong-agentgroup-files")
	if k1 != k2 {
		t.Error("not deterministic")
	}
	if k1 == k3 || len(k3) > 63 {
		t.Errorf("collision or too long: %q vs %q", k1, k3)
	}
}

// migrationScript returns the migrate-data script with its /wazuh-data and /migrate mount
// points moved under root, so it can run against a temporary directory.
func migrationScript(t *testing.T, root string) string {
	t.Helper()
	sts := NewWorkerStatefulSetBuilder("cluster", "ns").
		WithVolumeClaims([]ManagerVolumeClaimRef{{Path: constants.PathWazuhLogs, Size: "20Gi"}}).Build()
	mig, mi := findInit(sts, constants.InitContainerNameMigrateData)
	if mi < 0 {
		t.Fatal("missing migrate-data init container")
	}
	script := mig.Command[len(mig.Command)-1]
	script = strings.ReplaceAll(script, `"/wazuh-data/`, `"`+root+`/wazuh-data/`)
	return strings.ReplaceAll(script, `"/migrate/`, `"`+root+`/migrate/`)
}

func TestMigrationScript_Content(t *testing.T) {
	script := migrationScript(t, "")
	for _, want := range []string{"set -eu", "lost+found", `cp -a "$SRC/." "$DST/"` + "\n", ".migrating", `touch "$DST/.migrated"`} {
		if !strings.Contains(script, want) {
			t.Errorf("migrate script missing %q:\n%s", want, script)
		}
	}
	if strings.Contains(script, "cp -a \"$SRC/.\" \"$DST/\" 2>/dev/null || true") {
		t.Error("migrate script must not swallow copy errors")
	}
	if strings.Index(script, "cp -a") > strings.Index(script, `touch "$DST/.migrated"`) {
		t.Error(".migrated must be written after the copy")
	}
}

func runMigration(t *testing.T, root string) error {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "sh", "-c", migrationScript(t, root))
	out, err := cmd.CombinedOutput()
	t.Logf("migrate-data output:\n%s", out)
	return err
}

func TestMigrationScript_CopiesIntoVolumeWithLostFound(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	root := t.TempDir()
	src := filepath.Join(root, "wazuh-data", "wazuh", "logs")
	dst := filepath.Join(root, "migrate", "wazuh-data-logs")
	for _, d := range []string{src, filepath.Join(dst, "lost+found")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(src, "ossec.log"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := runMigration(t, root); err != nil {
		t.Fatalf("migration failed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "ossec.log")); err != nil || string(b) != "data" {
		t.Errorf("ossec.log not copied: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".migrated")); err != nil {
		t.Errorf(".migrated not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".migrating")); err == nil {
		t.Error(".migrating left behind after a successful copy")
	}
}

func TestMigrationScript_FailedCopyFailsAndRetries(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can read the unreadable file")
	}
	root := t.TempDir()
	src := filepath.Join(root, "wazuh-data", "wazuh", "logs")
	dst := filepath.Join(root, "migrate", "wazuh-data-logs")
	for _, d := range []string{src, dst} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"a.log", "b.log"} {
		if err := os.WriteFile(filepath.Join(src, f), []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	unreadable := filepath.Join(src, "b.log")
	if err := os.Chmod(unreadable, 0o000); err != nil {
		t.Fatal(err)
	}

	if err := runMigration(t, root); err == nil {
		t.Fatal("migration must fail when the copy fails")
	}
	if _, err := os.Stat(filepath.Join(dst, ".migrated")); err == nil {
		t.Fatal(".migrated written after a failed copy")
	}

	// The retry copies again over the partial copy and completes.
	if err := os.Chmod(unreadable, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runMigration(t, root); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "b.log")); err != nil || string(b) != "b.log" {
		t.Errorf("b.log not copied on retry: %q, %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".migrated")); err != nil {
		t.Errorf(".migrated not written on retry: %v", err)
	}
}
