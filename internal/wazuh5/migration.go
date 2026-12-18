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
	"regexp"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1alpha1 "github.com/MaximeWewer/wazuh-operator/api/v1alpha1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// Paths of the migration, in the export pod (Wazuh 4) and the target master (Wazuh 5).
const (
	MigrationScriptPath = "/tmp/wazuh-migrate-identity.py"
	MigrationBundleDir  = "/tmp/identity"
	migrationScriptDir  = "/opt/migration"
	migrationReadyFile  = "/tmp/migration-ready"
	sourcePython        = "/var/ossec/framework/python/bin/python3"
	targetPython        = managerHome + "/framework/python/bin/python3"
	// MasterContainer is the manager container of a Wazuh 5 master pod.
	MasterContainer = "wazuh-manager"
	// ExportContainer is the container of the export pod.
	ExportContainer = "export"
)

// MigrationScriptURL is the official script of a Wazuh 5 version.
func MigrationScriptURL(m *wazuhv1alpha1.WazuhMigration, targetVersion string) string {
	if m.Spec.Script != nil && m.Spec.Script.URL != "" {
		return m.Spec.Script.URL
	}
	return fmt.Sprintf("https://raw.githubusercontent.com/wazuh/wazuh/v%s/tools/migration/wazuh-migrate-identity.py", targetVersion)
}

// ExportPodName is the pod that reads the stopped 4.14 master volume.
func ExportPodName(m *wazuhv1alpha1.WazuhMigration) string {
	return m.Name + "-export"
}

// SourceMasterClaim is the data volume of the 4.14 master.
func SourceMasterClaim(source string) string {
	return fmt.Sprintf("%s-%s-manager-master-0", constants.VolumeNameWazuhData, source)
}

// BuildExportPod runs the 4.14 manager image with the stopped master volume
// read-only, and the migration script ready in /tmp. It does nothing by
// itself: the operator runs the export in it.
func BuildExportPod(m *wazuhv1alpha1.WazuhMigration, image, scriptURL string) *corev1.Pod {
	mounts := []corev1.VolumeMount{
		{Name: "source", MountPath: constants.PathWazuhConfig, SubPath: constants.SubPathWazuhEtc, ReadOnly: true},
		{Name: "source", MountPath: constants.PathWazuhQueue, SubPath: constants.SubPathWazuhQueue, ReadOnly: true},
		{Name: "source", MountPath: constants.PathWazuhVarMultigroups, SubPath: constants.SubPathWazuhVarMultigroups, ReadOnly: true},
		{Name: "source", MountPath: constants.PathWazuhAPIConfig, SubPath: constants.SubPathWazuhAPIConfig, ReadOnly: true},
	}
	volumes := []corev1.Volume{{Name: "source", VolumeSource: corev1.VolumeSource{
		PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: SourceMasterClaim(m.Spec.Source.Name), ReadOnly: true}}}}
	if m.Spec.Script != nil && m.Spec.Script.ConfigMapRef != nil {
		ref := m.Spec.Script.ConfigMapRef
		volumes = append(volumes, corev1.Volume{Name: "script", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: ref.LocalObjectReference,
			Items:                []corev1.KeyToPath{{Key: ref.Key, Path: "wazuh-migrate-identity.py"}},
		}}})
		mounts = append(mounts, corev1.VolumeMount{Name: "script", MountPath: migrationScriptDir, ReadOnly: true})
	}
	script := fmt.Sprintf(`set -e
if [ -s %[1]s/wazuh-migrate-identity.py ]; then
  cp %[1]s/wazuh-migrate-identity.py %[2]s
else
  curl -fsSL --retry 3 -o %[2]s "$SCRIPT_URL"
fi
touch %[3]s
while :; do sleep 3600; done
`, migrationScriptDir, MigrationScriptPath, migrationReadyFile)

	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      ExportPodName(m),
			Namespace: m.Namespace,
			Labels:    map[string]string{"app.kubernetes.io/managed-by": "wazuh-operator", "resources.wazuh.com/migration": m.Name},
		},
		Spec: corev1.PodSpec{
			RestartPolicy:                 corev1.RestartPolicyNever,
			TerminationGracePeriodSeconds: new(int64(5)),
			Volumes:                       volumes,
			Containers: []corev1.Container{{
				Name:         ExportContainer,
				Image:        image,
				Command:      []string{"/bin/sh", "-c", script},
				Env:          []corev1.EnvVar{{Name: "SCRIPT_URL", Value: scriptURL}},
				VolumeMounts: mounts,
				ReadinessProbe: &corev1.Probe{
					ProbeHandler:  corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"test", "-s", MigrationScriptPath}}},
					PeriodSeconds: 3,
				},
				Resources: corev1.ResourceRequirements{Requests: corev1.ResourceList{
					corev1.ResourceCPU: resource.MustParse("50m"), corev1.ResourceMemory: resource.MustParse("128Mi")}},
			}},
		},
	}
}

func migrationFlags(m *wazuhv1alpha1.WazuhMigration) string {
	var flags []string
	if m.Spec.WithRBAC {
		flags = append(flags, "--with-rbac")
	}
	if m.Spec.WithPassword {
		flags = append(flags, "--with-password")
	}
	return strings.Join(flags, " ")
}

// ExportCommand writes the bundle in the export pod.
func ExportCommand(m *wazuhv1alpha1.WazuhMigration) []string {
	return []string{"/bin/sh", "-c", fmt.Sprintf("rm -rf %[1]s && exec %[2]s %[3]s export %[1]s %[4]s",
		MigrationBundleDir, sourcePython, MigrationScriptPath, migrationFlags(m))}
}

// BundleTarCommand writes the bundle as a tar stream on standard output: the
// images have Python but no tar.
func BundleTarCommand() []string {
	return []string{sourcePython, "-c", fmt.Sprintf(
		"import sys, tarfile\nt = tarfile.open(fileobj=sys.stdout.buffer, mode='w|')\nt.add(%q, arcname='identity')\nt.close()",
		MigrationBundleDir)}
}

// ReadScriptCommand prints the script of the export pod.
func ReadScriptCommand() []string {
	return []string{"cat", MigrationScriptPath}
}

// StageScriptCommand writes the script read on standard input in the target master.
func StageScriptCommand() []string {
	return []string{"/bin/sh", "-c", fmt.Sprintf("umask 077 && cat > %s", MigrationScriptPath)}
}

// UnpackBundleCommand unpacks the tar stream read on standard input into the
// target master.
func UnpackBundleCommand() []string {
	return []string{targetPython, "-c", fmt.Sprintf(
		"import os, shutil, sys, tarfile\nos.umask(0o077)\nshutil.rmtree(%q, True)\ntarfile.open(fileobj=sys.stdin.buffer, mode='r|').extractall('/tmp', filter='data')",
		MigrationBundleDir)}
}

func targetTool(command, flags string) []string {
	return []string{"/bin/sh", "-c", fmt.Sprintf(
		"sed -n 's/^WAZUH_MANAGER_API_PASSWORD=//p' %s | %s %s %s %s %s --api-password-file -",
		CredentialsFilePath, targetPython, MigrationScriptPath, command, MigrationBundleDir, flags)}
}

// ImportCommand imports the bundle through the local API of the target master.
func ImportCommand(m *wazuhv1alpha1.WazuhMigration) []string {
	flags := migrationFlags(m)
	if m.Spec.DryRun {
		flags = strings.TrimSpace(flags + " --dry-run")
	}
	return targetTool("import", flags)
}

// CheckCommand compares the target with the bundle.
func CheckCommand() []string {
	return targetTool("check", "")
}

// CleanupCommand removes the bundle and the script from the target master.
func CleanupCommand() []string {
	return []string{"rm", "-rf", MigrationBundleDir, MigrationScriptPath}
}

// ResetAPIPasswordsCommand sets the wazuh and wazuh-internal-client users back
// to the passwords of the credentials file: an import with RBAC carries the
// 4.14 ones, which the dashboard does not know.
func ResetAPIPasswordsCommand() []string {
	reset := func(user, key string) string {
		return fmt.Sprintf("sed -n 's/^%s=//p' %s | %s/bin/rbac_control change-password -u %s -p -",
			key, CredentialsFilePath, managerHome, user)
	}
	return []string{"/bin/sh", "-c", "set -e; " + reset("wazuh", "WAZUH_MANAGER_API_PASSWORD") + "; " +
		reset("wazuh-internal-client", "WAZUH_MANAGER_WUI_PASSWORD")}
}

var insertedRe = regexp.MustCompile(`Inserted (\d+) of (\d+) agent`)

// ImportSummary returns the "Inserted N of M agent(s)" line of an import, if any.
func ImportSummary(output string) string {
	if m := insertedRe.FindString(output); m != "" {
		return m + "(s)"
	}
	return ""
}

// TailOutput keeps the end of a tool output for a status field.
func TailOutput(output string, limit int) string {
	output = strings.TrimSpace(output)
	if len(output) <= limit {
		return output
	}
	return "..." + output[len(output)-limit:]
}
