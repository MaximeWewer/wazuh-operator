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

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/internal/wazuh/builder/jobs"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// Backup and restore components.
const (
	ComponentBackup  = "backup"
	ComponentRestore = "restore"

	// managerVolumeMount is where backup and restore jobs mount the master volume.
	managerVolumeMount = "/manager"
	// globalDB is the wazuh-db global database, relative to the master volume.
	globalDB = "queue/db/global.db"
	// wdbSocket is the wazuh-db socket, relative to the master volume.
	wdbSocket = "queue/sockets/wdb.sock"
)

// BackupPaths returns the paths of the master volume the components cover; the global
// database is handled apart, see BackupCoversDatabase.
func BackupPaths(c wazuhv1alpha1.BackupV5Components) []string {
	on := func(b *bool) bool { return b == nil || *b }
	var paths []string
	if on(c.AgentKeys) {
		paths = append(paths, "etc/client.keys", "queue/rids", "queue/agents-timestamp")
	}
	if on(c.Groups) {
		paths = append(paths, "etc/shared", "multigroups")
	}
	return append(paths, c.CustomPaths...)
}

// BackupCoversDatabase tells whether the components include the global database.
func BackupCoversDatabase(c wazuhv1alpha1.BackupV5Components) bool {
	return c.AgentDatabase == nil || *c.AgentDatabase
}

// MasterVolumeClaim is the PVC of the master node.
func MasterVolumeClaim(n Names) string { return volData + "-" + n.ManagerMaster() + "-0" }

// ResolveBackupPrefix returns the storage prefix with its templates filled.
func ResolveBackupPrefix(storage wazuhv1.BackupStorage, cluster, namespace string) string {
	p := storage.Prefix
	if p == "" {
		p = "{{ .ClusterName }}/{{ .Namespace }}"
	}
	p = strings.ReplaceAll(p, "{{ .ClusterName }}", cluster)
	return strings.Trim(strings.ReplaceAll(p, "{{ .Namespace }}", namespace), "/")
}

func backupImage(img *wazuhv1.BackupImage) (string, corev1.PullPolicy) {
	image, pull := constants.DefaultBackupImage, corev1.PullIfNotPresent
	if img != nil && img.Repository != "" {
		image = img.Repository
		if img.Tag != "" {
			image += ":" + img.Tag
		}
	}
	if img != nil && img.PullPolicy != "" {
		pull = img.PullPolicy
	}
	return image, pull
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func shellWords(paths []string) string {
	q := make([]string, len(paths))
	for i, p := range paths {
		q[i] = shellQuote(p)
	}
	return strings.Join(q, " ")
}

// storageScriptHead configures rclone and REMOTE, the directory of the archives.
func storageScriptHead(access jobs.StorageAccess, prefix string) string {
	return fmt.Sprintf(`set -eu
S3_PREFIX=%s
%s
REMOTE="%s"
mkdir -p /tmp/work
`, shellQuote(prefix), access.ConfigCommand, access.RemotePath)
}

// archiveCommands copies the database into /tmp/work and writes $1 from the selected
// paths. live tells the database may be written meanwhile.
func archiveCommands(paths []string, database, live bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "cd %s\nFILES=\"\"\nfor p in %s; do [ -e \"$p\" ] && FILES=\"$FILES $p\"; done\n",
		managerVolumeMount, shellWords(paths))
	b.WriteString("DB=\"\"\n")
	if database {
		b.WriteString("mkdir -p /tmp/work/queue/db\n")
		switch {
		case !live:
			fmt.Fprintf(&b, "[ -f %[1]s ] && cp %[1]s /tmp/work/%[1]s && DB=%[1]s\n", globalDB)
		default:
			// In order: a snapshot wazuh-db takes now, through its socket on the
			// volume; a read-only copy with sqlite3; the last periodic snapshot,
			// which misses the changes since it was taken.
			fmt.Fprintf(&b, `SNAP=""
if command -v socat >/dev/null && [ -S %[1]s/%[3]s ]; then
  SNAP=$(printf '\024\000\000\000global backup create' | socat -t 30 - UNIX-CONNECT:%[1]s/%[3]s | grep -ao 'global.db-backup-[^"]*\.gz' | head -1 || true)
  if [ -n "$SNAP" ]; then SNAP=%[1]s/backup/db/$SNAP; fi
fi
if [ -n "$SNAP" ] && [ -f "$SNAP" ]; then
  gunzip -c "$SNAP" > /tmp/work/%[2]s
  echo "global.db taken from a snapshot wazuh-db took now"
elif command -v sqlite3 >/dev/null; then
  sqlite3 "file:%[1]s/%[2]s?mode=ro" ".backup /tmp/work/%[2]s"
  echo "global.db copied online"
else
  SNAP=$(ls -1 %[1]s/backup/db/global.db-backup-*.gz 2>/dev/null | sort | tail -1)
  [ -n "$SNAP" ] || { echo "no socat, no sqlite3 and no wazuh-db snapshot: cannot copy global.db" >&2; exit 1; }
  gunzip -c "$SNAP" > /tmp/work/%[2]s
  WARNINGS="global.db taken from the periodic snapshot $SNAP: agents changed since are not in this backup"
  echo "WARNING: $WARNINGS"
fi
DB=%[2]s
`, managerVolumeMount, globalDB, wdbSocket)
		}
	}
	b.WriteString(`# shellcheck disable=SC2086
tar -czf "$1" -C ` + managerVolumeMount + ` $FILES ${DB:+-C /tmp/work $DB}
cd /tmp
`)
	return b.String()
}

// BuildBackupScript returns the script of a backup run.
func BuildBackupScript(b *wazuhv1alpha1.WazuhBackupV5, prefix string) string {
	access := jobs.BackupStorageAccess(b.Spec.Storage)
	var s strings.Builder
	s.WriteString(storageScriptHead(access, prefix))
	fmt.Fprintf(&s, "ARCHIVE=%s-$(date -u +%%Y%%m%%d-%%H%%M%%S).tar.gz\nWARNINGS=\"\"\n", shellQuote(b.Name))
	s.WriteString("make_archive() {\n" + archiveCommands(BackupPaths(b.Spec.Components), BackupCoversDatabase(b.Spec.Components), true) + "}\n")
	s.WriteString(`make_archive "/tmp/$ARCHIVE"
rclone copyto "/tmp/$ARCHIVE" "$REMOTE/$ARCHIVE"
echo "uploaded $ARCHIVE ($(wc -c < "/tmp/$ARCHIVE") bytes)"
`)
	if r := b.Spec.Retention; r != nil {
		include := shellQuote(ArchiveGlob(b.Name))
		if r.MaxBackups > 0 {
			fmt.Fprintf(&s, `rclone lsf --files-only --include %s "$REMOTE" | sort | awk -v keep=%d '{a[NR]=$0} END {for (i = 1; i <= NR-keep; i++) print a[i]}' |
  while read -r old; do rclone deletefile "$REMOTE/$old" && echo "deleted $old"; done
`, include, r.MaxBackups)
		}
		if r.MaxAge != "" {
			fmt.Fprintf(&s, "rclone delete --min-age %s --include %s \"$REMOTE\"\n", shellQuote(r.MaxAge), include)
		}
	}
	// The archive name, then the warnings of the run on the next lines.
	s.WriteString(`{ printf '%s' "$ARCHIVE"; [ -z "$WARNINGS" ] || printf '\nWARNING: %s' "$WARNINGS"; } > /dev/termination-log` + "\n")
	return s.String()
}

// ArchiveGlob is the rclone filter matching the archives of backup name only:
// NAME-YYYYMMDD-HHMMSS.tar.gz, not those of a backup named NAME-<suffix>.
func ArchiveGlob(name string) string {
	return name + "-" + strings.Repeat("[0-9]", 8) + "-" + strings.Repeat("[0-9]", 6) + ".tar.gz"
}

// SplitTerminationMessage splits the termination message of a successful
// backup run into the archive name and its warnings.
func SplitTerminationMessage(msg string) (archive string, warnings []string) {
	lines := strings.Split(strings.TrimSpace(msg), "\n")
	for _, l := range lines[1:] {
		if l = strings.TrimSpace(l); l != "" {
			warnings = append(warnings, strings.TrimPrefix(l, "WARNING: "))
		}
	}
	return strings.TrimSpace(lines[0]), warnings
}

// BuildRestoreScript returns the script of a restore: archive is the file to restore,
// or empty for the newest archive of backupName.
func BuildRestoreScript(r *wazuhv1alpha1.WazuhRestoreV5, storage wazuhv1.BackupStorage, prefix, backupName string) string {
	access := jobs.BackupStorageAccess(storage)
	paths := BackupPaths(r.Spec.Components)
	database := BackupCoversDatabase(r.Spec.Components)
	var s strings.Builder
	s.WriteString(storageScriptHead(access, prefix))
	if r.Spec.Source.Archive != "" {
		s.WriteString("ARCHIVE=" + shellQuote(r.Spec.Source.Archive) + "\n")
	} else {
		fmt.Fprintf(&s, `ARCHIVE=$(rclone lsf --files-only --include %s "$REMOTE" | sort | tail -1)
[ -n "$ARCHIVE" ] || { echo "no archive of %s in $REMOTE" >&2; exit 1; }
`, shellQuote(ArchiveGlob(backupName)), backupName)
	}
	s.WriteString(`echo "restoring $ARCHIVE"
rclone copyto "$REMOTE/$ARCHIVE" /tmp/restore.tar.gz
`)
	if r.Spec.PreRestoreBackup == nil || *r.Spec.PreRestoreBackup {
		s.WriteString("make_archive() {\n" + archiveCommands(paths, database, false) + "}\n")
		fmt.Fprintf(&s, `PRE=%s-$(date -u +%%Y%%m%%d-%%H%%M%%S).tar.gz
make_archive "/tmp/$PRE"
rclone copyto "/tmp/$PRE" "$REMOTE/pre-restore/$PRE"
echo "current data saved as pre-restore/$PRE"
`, shellQuote(r.Name))
	}
	s.WriteString(`mkdir -p /tmp/extract
tar -xzf /tmp/restore.tar.gz -C /tmp/extract
cd /tmp/extract
`)
	all := paths
	if database {
		all = append(append([]string{}, paths...), globalDB)
		fmt.Fprintf(&s, "[ -f %s ] && rm -f %s/%s-journal\n", globalDB, managerVolumeMount, globalDB)
	}
	fmt.Fprintf(&s, `FILES=""
for p in %s; do [ -e "$p" ] && FILES="$FILES $p"; done
[ -n "$FILES" ] || { echo "the archive holds none of the selected components" >&2; exit 1; }
# Files and links only: some directories belong to root, whose mode the job cannot set.
# shellcheck disable=SC2086
find $FILES \( -type f -o -type l \) > /tmp/files
# No pipefail in sh: a failure of the reading tar is recorded in a file.
rm -f /tmp/read-failed
{ tar -cf - -T /tmp/files || touch /tmp/read-failed; } | tar -xpf - -C %s -m --no-same-owner
[ ! -e /tmp/read-failed ] || { echo "reading the extracted files failed" >&2; exit 1; }
echo "restored:$FILES"
printf '%%s' "$ARCHIVE" > /dev/termination-log
`, shellWords(all), managerVolumeMount)
	return s.String()
}

// backupPodSpec is the pod of a backup or restore job. readOnly mounts the master volume
// read-only; the pod then runs on the node of the master, which keeps the volume.
func backupPodSpec(c *wazuhv1alpha1.WazuhClusterV5, img *wazuhv1.BackupImage, res *corev1.ResourceRequirements,
	storage wazuhv1.BackupStorage, script string, readOnly bool) corev1.PodSpec {
	n := NamesFor(c.Name)
	access := jobs.BackupStorageAccess(storage)
	image, pull := backupImage(img)
	resources := corev1.ResourceRequirements{
		Requests: corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("64Mi")},
		Limits:   corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("512Mi")},
	}
	if res != nil {
		resources = *res
	}
	mounts := append([]corev1.VolumeMount{
		{Name: volData, MountPath: managerVolumeMount, ReadOnly: readOnly},
		{Name: "tmp", MountPath: "/tmp"},
	}, access.Mounts...)
	volumes := append([]corev1.Volume{
		{Name: volData, VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{
			ClaimName: MasterVolumeClaim(n), ReadOnly: readOnly,
		}}},
		{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
	}, access.Volumes...)
	spec := corev1.PodSpec{
		RestartPolicy:                corev1.RestartPolicyNever,
		AutomountServiceAccountToken: new(false),
		// The manager files belong to wazuh-manager (101); the job reads and writes as it.
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: new(true), RunAsUser: new(int64(serviceGID)), RunAsGroup: new(int64(serviceGID)),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		Containers: []corev1.Container{{
			Name:            "run",
			Image:           image,
			ImagePullPolicy: pull,
			Command:         []string{"/bin/sh", "-c", script},
			Env:             append([]corev1.EnvVar{{Name: "HOME", Value: "/tmp"}}, access.Env...),
			Resources:       resources,
			VolumeMounts:    mounts,
			SecurityContext: &corev1.SecurityContext{
				AllowPrivilegeEscalation: new(false), ReadOnlyRootFilesystem: new(true),
				Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
			},
			// The archive name on success, the end of the log on failure.
			TerminationMessagePolicy: corev1.TerminationMessageFallbackToLogsOnError,
		}},
		Volumes: volumes,
	}
	if readOnly {
		spec.Affinity = &corev1.Affinity{PodAffinity: &corev1.PodAffinity{
			RequiredDuringSchedulingIgnoredDuringExecution: []corev1.PodAffinityTerm{{
				LabelSelector: &metav1.LabelSelector{MatchLabels: ManagerSelectorLabels(c.Name, NodeTypeMaster)},
				TopologyKey:   "kubernetes.io/hostname",
			}},
		}}
	}
	return spec
}

func jobSpec(timeout *metav1.Duration, labels map[string]string, pod corev1.PodSpec) batchv1.JobSpec {
	deadline := int64(1800)
	if timeout != nil {
		deadline = int64(timeout.Seconds())
	}
	return batchv1.JobSpec{
		BackoffLimit:            new(int32(1)),
		ActiveDeadlineSeconds:   &deadline,
		TTLSecondsAfterFinished: new(int32(7 * 86400)),
		Template:                corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: pod},
	}
}

// BuildBackupJob returns the Job of a one-off backup, run once per generation of b.
func BuildBackupJob(c *wazuhv1alpha1.WazuhClusterV5, b *wazuhv1alpha1.WazuhBackupV5) *batchv1.Job {
	labels := backupLabels(c, b.Name, ComponentBackup)
	pod := backupPodSpec(c, b.Spec.Image, b.Spec.Resources, b.Spec.Storage,
		BuildBackupScript(b, ResolveBackupPrefix(b.Spec.Storage, c.Name, c.Namespace)), true)
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("%s-g%d", b.Name, b.Generation), Namespace: b.Namespace, Labels: labels},
		Spec:       jobSpec(b.Spec.Timeout, labels, pod),
	}
}

// BuildBackupCronJob returns the CronJob of a scheduled backup.
func BuildBackupCronJob(c *wazuhv1alpha1.WazuhClusterV5, b *wazuhv1alpha1.WazuhBackupV5) *batchv1.CronJob {
	labels := backupLabels(c, b.Name, ComponentBackup)
	pod := backupPodSpec(c, b.Spec.Image, b.Spec.Resources, b.Spec.Storage,
		BuildBackupScript(b, ResolveBackupPrefix(b.Spec.Storage, c.Name, c.Namespace)), true)
	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{Name: b.Name, Namespace: b.Namespace, Labels: labels},
		Spec: batchv1.CronJobSpec{
			Schedule:                   b.Spec.Schedule,
			Suspend:                    new(b.Spec.Suspend),
			ConcurrencyPolicy:          batchv1.ForbidConcurrent,
			SuccessfulJobsHistoryLimit: new(int32(3)),
			FailedJobsHistoryLimit:     new(int32(3)),
			JobTemplate:                batchv1.JobTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: jobSpec(b.Spec.Timeout, labels, pod)},
		},
	}
}

// BuildRestoreJob returns the Job of a restore; the master must be stopped.
func BuildRestoreJob(c *wazuhv1alpha1.WazuhClusterV5, r *wazuhv1alpha1.WazuhRestoreV5, storage wazuhv1.BackupStorage, prefix, backupName string) *batchv1.Job {
	labels := backupLabels(c, r.Name, ComponentRestore)
	pod := backupPodSpec(c, r.Spec.Image, r.Spec.Resources, storage, BuildRestoreScript(r, storage, prefix, backupName), false)
	spec := jobSpec(r.Spec.Timeout, labels, pod)
	spec.BackoffLimit = new(int32(0))
	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{Name: r.Name + "-restore", Namespace: r.Namespace, Labels: labels},
		Spec:       spec,
	}
}

func backupLabels(c *wazuhv1alpha1.WazuhClusterV5, owner, component string) map[string]string {
	l := Labels(c.Name, component, c.Spec.Version)
	l["resources.wazuh.com/"+component] = owner
	return l
}
