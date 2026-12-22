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

// Package jobs provides Kubernetes Job and CronJob builders for Wazuh backup operations
package jobs

import (
	"fmt"
	"maps"
	"strings"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
	"github.com/MaximeWewer/wazuh-operator/pkg/constants"
)

// BackupJobBuilder builds Job/CronJob resources for Wazuh Manager backups
type BackupJobBuilder struct {
	backup         *wazuhv1.WazuhBackup
	clusterName    string
	namespace      string
	managerPodName string
	labels         map[string]string
}

// NewBackupJobBuilder creates a new BackupJobBuilder
func NewBackupJobBuilder(backup *wazuhv1.WazuhBackup) *BackupJobBuilder {
	return &BackupJobBuilder{
		backup:      backup,
		clusterName: backup.Spec.ClusterRef.Name,
		namespace:   backup.Namespace,
		labels:      make(map[string]string),
	}
}

// WithManagerPodName sets the manager pod to backup from
func (b *BackupJobBuilder) WithManagerPodName(podName string) *BackupJobBuilder {
	b.managerPodName = podName
	return b
}

// WithLabels adds custom labels
func (b *BackupJobBuilder) WithLabels(labels map[string]string) *BackupJobBuilder {
	maps.Copy(b.labels, labels)
	return b
}

// buildLabels creates the standard labels for backup resources
func (b *BackupJobBuilder) buildLabels() map[string]string {
	labels := map[string]string{
		"app.kubernetes.io/name":       "wazuh-backup",
		"app.kubernetes.io/instance":   b.backup.Name,
		"app.kubernetes.io/component":  "backup",
		"app.kubernetes.io/managed-by": "wazuh-operator",
		"wazuh.com/backup":             b.backup.Name,
		"wazuh.com/cluster":            b.clusterName,
	}
	maps.Copy(labels, b.labels)
	return labels
}

// resourceName returns the base name for backup resources
func (b *BackupJobBuilder) resourceName() string {
	return fmt.Sprintf("%s-backup", b.backup.Name)
}

func (b *BackupJobBuilder) serviceAccountConfig() *wazuhv1.ServiceAccountConfig {
	return b.backup.Spec.ServiceAccount
}

// serviceAccountName returns the ServiceAccount name
func (b *BackupJobBuilder) serviceAccountName() string {
	if cfg := b.serviceAccountConfig(); cfg != nil && cfg.Name != "" {
		return cfg.Name
	}
	return b.resourceName()
}

func (b *BackupJobBuilder) ShouldCreateServiceAccount() bool {
	cfg := b.serviceAccountConfig()
	if cfg == nil {
		return true
	}
	return cfg.Create
}

// buildBackupPaths returns the list of paths to backup based on components
func (b *BackupJobBuilder) buildBackupPaths() []string {
	var paths []string

	components := b.backup.Spec.Components

	if ptr.Deref(components.AgentKeys, true) {
		paths = append(paths, constants.WazuhBackupPathAgentKeys)
	}
	if ptr.Deref(components.FIMDatabase, true) {
		paths = append(paths, constants.WazuhBackupPathFIMDatabase)
	}
	if ptr.Deref(components.AgentDatabase, true) {
		paths = append(paths, constants.WazuhBackupPathAgentDatabase)
	}
	if components.Integrations {
		paths = append(paths, constants.WazuhBackupPathIntegrations)
	}
	if components.AlertLogs {
		paths = append(paths, constants.WazuhBackupPathAlertLogs)
	}

	// Add custom paths
	paths = append(paths, components.CustomPaths...)

	return paths
}

// buildRcloneConfig returns the rclone configuration commands for the storage backend
func (b *BackupJobBuilder) buildRcloneConfig() string {
	storage := b.backup.Spec.Storage

	switch storage.Type {
	case constants.RepositoryTypeS3:
		endpoint := ""
		if storage.Endpoint != "" {
			endpoint = fmt.Sprintf("endpoint=%s ", storage.Endpoint)
		}
		region := ""
		if storage.Region != "" {
			region = fmt.Sprintf("region=%s ", storage.Region)
		}
		forcePathStyle := ""
		if storage.ForcePathStyle {
			forcePathStyle = "force_path_style=true "
		}
		return fmt.Sprintf(`rclone config create remote s3 env_auth=true %s%s%sprovider=Other`, endpoint, region, forcePathStyle)

	case constants.RepositoryTypeGCS:
		project := ""
		if storage.GCS != nil && storage.GCS.Project != "" {
			project = fmt.Sprintf("project_number=%s ", storage.GCS.Project)
		}
		if storage.CredentialsSecret != nil {
			return fmt.Sprintf(`rclone config create remote gcs %sservice_account_file=/mnt/credentials/credentials-file bucket_policy_only=true`, project)
		}
		// Workload Identity / ADC: use env_auth to avoid OAuth prompt
		return fmt.Sprintf(`rclone config create remote gcs %senv_auth=true bucket_policy_only=true`, project)

	case constants.RepositoryTypeAzure:
		account := ""
		if storage.Azure != nil && storage.Azure.AccountName != "" {
			account = fmt.Sprintf("account=%s ", storage.Azure.AccountName)
		}
		endpoint := ""
		if storage.Azure != nil && storage.Azure.EndpointSuffix != "" {
			endpoint = fmt.Sprintf("endpoint_suffix=%s ", storage.Azure.EndpointSuffix)
		}
		return fmt.Sprintf(`rclone config create remote azureblob %s%senv_auth=true`, account, endpoint)

	case constants.RepositoryTypeHDFS:
		if storage.HDFS != nil {
			return fmt.Sprintf(`rclone config create remote webdav url=%s`, storage.HDFS.URI)
		}
		return `echo "ERROR: HDFS config is required for hdfs storage type"; exit 1`

	default:
		return fmt.Sprintf(`echo "ERROR: Unknown storage type: %s"; exit 1`, storage.Type)
	}
}

// buildRemotePath returns the rclone remote path for upload
func (b *BackupJobBuilder) buildRemotePath() string {
	storage := b.backup.Spec.Storage

	switch storage.Type {
	case constants.RepositoryTypeHDFS:
		if storage.HDFS != nil {
			return fmt.Sprintf("remote:%s/${S3_PREFIX}", storage.HDFS.Path)
		}
		return "remote:/${S3_PREFIX}"
	case constants.RepositoryTypeAzure:
		container := storage.Bucket
		if storage.Azure != nil && storage.Azure.Container != "" {
			container = storage.Azure.Container
		}
		return fmt.Sprintf("remote:%s/${S3_PREFIX}", container)
	default:
		return fmt.Sprintf("remote:%s/${S3_PREFIX}", storage.Bucket)
	}
}

// buildBackupScript builds the shell script for the backup job
func (b *BackupJobBuilder) buildBackupScript() string {
	paths := b.buildBackupPaths()
	storage := b.backup.Spec.Storage

	// Build tar include arguments
	var tarPaths []string
	for _, path := range paths {
		// Strip /var/ossec/ prefix for tar relative paths
		relPath := strings.TrimPrefix(path, "/var/ossec/")
		tarPaths = append(tarPaths, relPath)
	}

	// Build prefix with template substitution
	prefix := storage.Prefix
	if prefix == "" {
		prefix = "{{ .ClusterName }}/{{ .Namespace }}"
	}

	rcloneConfig := b.buildRcloneConfig()
	remotePath := b.buildRemotePath()

	script := fmt.Sprintf(`#!/bin/sh
set -e

echo "========================================"
echo "Wazuh Backup Job"
echo "Cluster: %s"
echo "Namespace: %s"
echo "Backup Name: %s"
echo "Storage Type: %s"
echo "Started at: $(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"
echo "========================================"

# Variables
BACKUP_NAME="%s"
CLUSTER_NAME="%s"
NAMESPACE="%s"
TIMESTAMP=$(date -u +%%Y%%m%%d-%%H%%M%%S)
ARCHIVE_NAME="${BACKUP_NAME}-${TIMESTAMP}.tar.gz"
TEMP_DIR="/tmp/backup"
S3_PREFIX="%s"

# Resolve prefix template
S3_PREFIX=$(echo "$S3_PREFIX" | sed "s/{{ .ClusterName }}/${CLUSTER_NAME}/g" | sed "s/{{ .Namespace }}/${NAMESPACE}/g" | sed "s/{{ .Date }}/${TIMESTAMP}/g")

echo "Backup paths: %s"
echo "Remote prefix: ${S3_PREFIX}"

# Configure rclone remote
%s

# Create temp directory
mkdir -p ${TEMP_DIR}

# Get manager pod name (master or first manager)
MANAGER_POD=$(kubectl get pods -n ${NAMESPACE} -l app.kubernetes.io/component=manager,app.kubernetes.io/instance=${CLUSTER_NAME} -o jsonpath='{.items[0].metadata.name}')

if [ -z "$MANAGER_POD" ]; then
    echo "ERROR: No Wazuh Manager pod found"
    exit 1
fi

echo "Using manager pod: ${MANAGER_POD}"

# Create backup archive on the manager pod. Missing paths are skipped with a
# warning; tar exit 1 (files changed while read) is a warning, >1 is fatal.
echo "Creating backup archive on manager pod..."
kubectl exec -n ${NAMESPACE} ${MANAGER_POD} -c wazuh-manager -- sh -c "%s"

# Copy backup from pod to local temp
echo "Copying backup archive from pod..."
kubectl cp ${NAMESPACE}/${MANAGER_POD}:/tmp/${ARCHIVE_NAME} ${TEMP_DIR}/${ARCHIVE_NAME} -c wazuh-manager

# Refuse to upload an unreadable or empty archive
if ! tar -tzf ${TEMP_DIR}/${ARCHIVE_NAME} > ${TEMP_DIR}/entries; then
    echo "ERROR: backup archive is corrupt or unreadable"
    exit 1
fi
ENTRIES=$(wc -l < ${TEMP_DIR}/entries)
if [ "$ENTRIES" -eq 0 ]; then
    echo "ERROR: backup archive is empty"
    exit 1
fi
echo "Archive entries: ${ENTRIES}"

# Get backup size
BACKUP_SIZE=$(ls -lh ${TEMP_DIR}/${ARCHIVE_NAME} | awk '{print $5}')
echo "Backup size: ${BACKUP_SIZE}"

# Upload via rclone
echo "Uploading backup..."
rclone copy ${TEMP_DIR}/${ARCHIVE_NAME} %s

# Verify upload
echo "Verifying upload..."
rclone ls %s/${ARCHIVE_NAME}

# Cleanup temp archive on manager pod
echo "Cleaning up temporary files..."
kubectl exec -n ${NAMESPACE} ${MANAGER_POD} -c wazuh-manager -- rm -f /tmp/${ARCHIVE_NAME} || true

# Cleanup local temp
rm -rf ${TEMP_DIR}

echo "========================================"
echo "Backup completed successfully!"
echo "Location: %s/${ARCHIVE_NAME}"
echo "Size: ${BACKUP_SIZE}"
echo "Finished at: $(date -u +%%Y-%%m-%%dT%%H:%%M:%%SZ)"
echo "========================================"
`,
		b.clusterName,
		b.namespace,
		b.backup.Name,
		storage.Type,
		b.backup.Name,
		b.clusterName,
		b.namespace,
		prefix,
		strings.Join(paths, ", "),
		rcloneConfig,
		managerArchiveScript("/tmp/${ARCHIVE_NAME}", tarPaths),
		remotePath,
		remotePath,
		remotePath,
	)

	return script
}

// managerArchiveScript returns the shell snippet run in the manager pod
// (inside a double-quoted sh -c "...") that archives tarPaths, relative to
// /var/ossec, into archive. Missing paths are skipped with a warning; it fails
// when none exists or tar fails (exit 1, files changed while read, is only a
// warning).
func managerArchiveScript(archive string, tarPaths []string) string {
	return fmt.Sprintf(`
cd /var/ossec || exit 1
set --
for p in %s; do
  if [ -e \"\$p\" ]; then set -- \"\$@\" \"\$p\"; else echo \"WARNING: \$p not found, skipped\" >&2; fi
done
if [ \$# -eq 0 ]; then echo 'ERROR: none of the backup paths exist' >&2; exit 1; fi
rc=0
tar -czf %s \"\$@\" || rc=\$?
if [ \$rc -gt 1 ]; then echo \"ERROR: tar failed with exit code \$rc\" >&2; exit \$rc; fi
if [ \$rc -eq 1 ]; then echo 'WARNING: some files changed while being archived' >&2; fi
exit 0
`, strings.Join(tarPaths, " "), archive)
}

// getImage returns the backup container image
func (b *BackupJobBuilder) getImage() string {
	if b.backup.Spec.Image != nil && b.backup.Spec.Image.Repository != "" {
		repo := b.backup.Spec.Image.Repository
		tag := b.backup.Spec.Image.Tag
		if tag == "" {
			tag = "latest"
		}
		return fmt.Sprintf("%s:%s", repo, tag)
	}
	return constants.DefaultBackupImage
}

// getImagePullPolicy returns the image pull policy
func (b *BackupJobBuilder) getImagePullPolicy() corev1.PullPolicy {
	if b.backup.Spec.Image != nil && b.backup.Spec.Image.PullPolicy != "" {
		return b.backup.Spec.Image.PullPolicy
	}
	return corev1.PullIfNotPresent
}

// getResources returns resource requirements for the backup container
func (b *BackupJobBuilder) getResources() corev1.ResourceRequirements {
	if b.backup.Spec.Resources != nil {
		return *b.backup.Spec.Resources
	}
	return corev1.ResourceRequirements{
		Requests: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("100m"),
			corev1.ResourceMemory: resource.MustParse("128Mi"),
		},
		Limits: corev1.ResourceList{
			corev1.ResourceCPU:    resource.MustParse("500m"),
			corev1.ResourceMemory: resource.MustParse("512Mi"),
		},
	}
}

// buildEnvVars returns environment variables based on storage backend
func (b *BackupJobBuilder) buildEnvVars() []corev1.EnvVar {
	storage := b.backup.Spec.Storage

	var envVars []corev1.EnvVar

	// Rclone config directory
	envVars = append(envVars, corev1.EnvVar{
		Name:  "RCLONE_CONFIG",
		Value: "/tmp/.rclone.conf",
	})

	if storage.CredentialsSecret == nil {
		return envVars
	}

	creds := storage.CredentialsSecret
	accessKeyKey := creds.AccessKeyKey
	secretKeyKey := creds.SecretKeyKey
	if accessKeyKey == "" {
		accessKeyKey = constants.DefaultAccessKeyKey
	}
	if secretKeyKey == "" {
		secretKeyKey = constants.DefaultSecretKeyKey
	}

	switch storage.Type {
	case constants.RepositoryTypeS3:
		envVars = append(envVars,
			corev1.EnvVar{
				Name: "AWS_ACCESS_KEY_ID",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: creds.Name},
						Key:                  accessKeyKey,
					},
				},
			},
			corev1.EnvVar{
				Name: "AWS_SECRET_ACCESS_KEY",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: creds.Name},
						Key:                  secretKeyKey,
					},
				},
			},
		)

	case constants.RepositoryTypeAzure:
		envVars = append(envVars,
			corev1.EnvVar{
				Name: "AZURE_STORAGE_ACCOUNT",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: creds.Name},
						Key:                  accessKeyKey,
					},
				},
			},
			corev1.EnvVar{
				Name: "AZURE_STORAGE_KEY",
				ValueFrom: &corev1.EnvVarSource{
					SecretKeyRef: &corev1.SecretKeySelector{
						LocalObjectReference: corev1.LocalObjectReference{Name: creds.Name},
						Key:                  secretKeyKey,
					},
				},
			},
		)

	case constants.RepositoryTypeGCS:
		// GCS uses a credentials file mounted as a volume, not env vars
		// (unless using Workload Identity, which needs no credentials)

	case constants.RepositoryTypeHDFS:
		// HDFS typically uses no credentials for backup jobs
	}

	return envVars
}

// buildVolumes returns additional volumes needed for credentials
func (b *BackupJobBuilder) buildVolumes() []corev1.Volume {
	storage := b.backup.Spec.Storage

	// GCS needs a volume mount for the service account JSON file
	if storage.Type == constants.RepositoryTypeGCS && storage.CredentialsSecret != nil {
		return []corev1.Volume{
			{
				Name: "gcs-credentials",
				VolumeSource: corev1.VolumeSource{
					Secret: &corev1.SecretVolumeSource{
						SecretName: storage.CredentialsSecret.Name,
					},
				},
			},
		}
	}

	return nil
}

// buildVolumeMounts returns additional volume mounts for credentials
func (b *BackupJobBuilder) buildVolumeMounts() []corev1.VolumeMount {
	storage := b.backup.Spec.Storage

	if storage.Type == constants.RepositoryTypeGCS && storage.CredentialsSecret != nil {
		return []corev1.VolumeMount{
			{
				Name:      "gcs-credentials",
				MountPath: "/mnt/credentials",
				ReadOnly:  true,
			},
		}
	}

	return nil
}

// buildPodSpec creates the common PodSpec for backup jobs
func (b *BackupJobBuilder) buildPodSpec(script string) corev1.PodSpec {
	container := corev1.Container{
		Name:            "backup",
		Image:           b.getImage(),
		ImagePullPolicy: b.getImagePullPolicy(),
		Command:         []string{"/bin/sh", "-c"},
		Args:            []string{script},
		Env:             b.buildEnvVars(),
		Resources:       b.getResources(),
		VolumeMounts:    b.buildVolumeMounts(),
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: func() *bool { b := false; return &b }(),
			ReadOnlyRootFilesystem:   func() *bool { b := false; return &b }(),
			Capabilities: &corev1.Capabilities{
				Drop: []corev1.Capability{"ALL"},
			},
		},
	}

	return corev1.PodSpec{
		ServiceAccountName: b.serviceAccountName(),
		RestartPolicy:      corev1.RestartPolicyOnFailure,
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: func() *bool { b := true; return &b }(),
			RunAsUser:    func() *int64 { u := int64(1000); return &u }(),
			FSGroup:      func() *int64 { g := int64(1000); return &g }(),
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		Containers: []corev1.Container{container},
		Volumes:    b.buildVolumes(),
	}
}

// BuildJob creates a one-shot Job for immediate backup
func (b *BackupJobBuilder) BuildJob() *batchv1.Job {
	labels := b.buildLabels()
	script := b.buildBackupScript()

	backoffLimit := int32(2)
	ttlSeconds := int32(86400) // 24 hours

	return &batchv1.Job{
		ObjectMeta: metav1.ObjectMeta{
			Name:      b.resourceName(),
			Namespace: b.namespace,
			Labels:    labels,
		},
		Spec: batchv1.JobSpec{
			BackoffLimit:            &backoffLimit,
			TTLSecondsAfterFinished: &ttlSeconds,
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
				},
				Spec: b.buildPodSpec(script),
			},
		},
	}
}

// BuildCronJob creates a scheduled CronJob for periodic backups
func (b *BackupJobBuilder) BuildCronJob() *batchv1.CronJob {
	labels := b.buildLabels()
	script := b.buildBackupScript()

	backoffLimit := int32(2)
	successfulJobsHistoryLimit := int32(3)
	failedJobsHistoryLimit := int32(1)

	return &batchv1.CronJob{
		ObjectMeta: metav1.ObjectMeta{
			Name:      b.resourceName(),
			Namespace: b.namespace,
			Labels:    labels,
		},
		Spec: batchv1.CronJobSpec{
			Schedule:                   b.backup.Spec.Schedule,
			Suspend:                    &b.backup.Spec.Suspend,
			SuccessfulJobsHistoryLimit: &successfulJobsHistoryLimit,
			FailedJobsHistoryLimit:     &failedJobsHistoryLimit,
			ConcurrencyPolicy:          batchv1.ForbidConcurrent,
			JobTemplate: batchv1.JobTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Labels: labels,
				},
				Spec: batchv1.JobSpec{
					BackoffLimit: &backoffLimit,
					Template: corev1.PodTemplateSpec{
						ObjectMeta: metav1.ObjectMeta{
							Labels: labels,
						},
						Spec: b.buildPodSpec(script),
					},
				},
			},
		},
	}
}

// BuildServiceAccount creates the ServiceAccount for backup jobs
func (b *BackupJobBuilder) BuildServiceAccount() *corev1.ServiceAccount {
	labels := b.buildLabels()

	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:      b.serviceAccountName(),
			Namespace: b.namespace,
			Labels:    labels,
		},
	}

	if cfg := b.serviceAccountConfig(); cfg != nil {
		if len(cfg.Labels) > 0 {
			maps.Copy(sa.Labels, cfg.Labels)
		}
		if len(cfg.Annotations) > 0 {
			sa.Annotations = make(map[string]string, len(cfg.Annotations))
			maps.Copy(sa.Annotations, cfg.Annotations)
		}
	}

	return sa
}

// BuildRole creates the Role for backup jobs (pods, pods/exec, pods/cp permissions)
func (b *BackupJobBuilder) BuildRole() *rbacv1.Role {
	labels := b.buildLabels()

	return &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:      b.resourceName(),
			Namespace: b.namespace,
			Labels:    labels,
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"pods"},
				Verbs:     []string{"get", "list"},
			},
			{
				APIGroups: []string{""},
				Resources: []string{"pods/exec"},
				Verbs:     []string{"create"},
			},
		},
	}
}

// BuildRoleBinding creates the RoleBinding for backup jobs
func (b *BackupJobBuilder) BuildRoleBinding() *rbacv1.RoleBinding {
	labels := b.buildLabels()

	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      b.resourceName(),
			Namespace: b.namespace,
			Labels:    labels,
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     b.resourceName(),
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      b.serviceAccountName(),
				Namespace: b.namespace,
			},
		},
	}
}

// GetResourceNames returns all resource names for the backup
func (b *BackupJobBuilder) GetResourceNames() (jobOrCronJobName, saName, roleName, roleBindingName string) {
	name := b.resourceName()
	return name, b.serviceAccountName(), name, name
}
