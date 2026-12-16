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
	corev1 "k8s.io/api/core/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// StorageAccess is how a job reaches a backup storage with rclone.
type StorageAccess struct {
	// ConfigCommand creates the rclone remote named "remote".
	ConfigCommand string
	// RemotePath is the directory of the archives, with ${S3_PREFIX} left to the script.
	RemotePath string
	Env        []corev1.EnvVar
	Volumes    []corev1.Volume
	Mounts     []corev1.VolumeMount
}

// BackupStorageAccess returns the rclone access to a backup storage, as the WazuhBackup
// job builds it, for jobs of other kinds.
func BackupStorageAccess(storage wazuhv1.BackupStorage) StorageAccess {
	b := NewBackupJobBuilder(&wazuhv1.WazuhBackup{Spec: wazuhv1.WazuhBackupSpec{Storage: storage}})
	return StorageAccess{
		ConfigCommand: b.buildRcloneConfig(),
		RemotePath:    b.buildRemotePath(),
		Env:           b.buildEnvVars(),
		Volumes:       b.buildVolumes(),
		Mounts:        b.buildVolumeMounts(),
	}
}
