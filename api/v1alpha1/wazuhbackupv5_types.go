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
package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// BackupV5Components selects the manager data of a backup or a restore. The indexer
// data is backed up with OpenSearch snapshots, and the certificates and passwords are
// Kubernetes Secrets.
type BackupV5Components struct {
	// AgentKeys covers the agent keys (etc/client.keys) and their message counters.
	// +optional
	// +kubebuilder:default=true
	AgentKeys *bool `json:"agentKeys,omitempty"`
	// AgentDatabase covers the global database of wazuh-db: agents and their groups.
	// +optional
	// +kubebuilder:default=true
	AgentDatabase *bool `json:"agentDatabase,omitempty"`
	// Groups covers the shared files of the agent groups.
	// +optional
	// +kubebuilder:default=true
	Groups *bool `json:"groups,omitempty"`
	// CustomPaths are extra paths of the manager volume: etc/... (/etc/wazuh-manager) or
	// queue/..., data/..., multigroups/... (/var/wazuh-manager).
	// +optional
	// +kubebuilder:validation:MaxItems=32
	// +kubebuilder:validation:items:Pattern=`^(etc|queue|data|multigroups|api-configuration)(/[A-Za-z0-9._-]+)*$`
	CustomPaths []string `json:"customPaths,omitempty"`
}

// WazuhBackupV5Spec defines a backup of the manager of a WazuhClusterV5.
type WazuhBackupV5Spec struct {
	// ClusterRef names the WazuhClusterV5 to back up.
	ClusterRef ClusterV5Ref `json:"clusterRef"`
	// Components selects the data to back up.
	// +optional
	// +kubebuilder:default={}
	Components BackupV5Components `json:"components,omitempty"`
	// Schedule is a cron expression; without it the backup runs once.
	// +optional
	Schedule string `json:"schedule,omitempty"`
	// Suspend stops scheduling new backups.
	// +optional
	Suspend bool `json:"suspend,omitempty"`
	// Retention deletes old archives of this backup after each run.
	// +optional
	Retention *wazuhv1.BackupRetention `json:"retention,omitempty"`
	// Storage is where the archives go. Its prefix may use {{ .ClusterName }} and
	// {{ .Namespace }}; the default is <cluster>/<namespace>.
	Storage wazuhv1.BackupStorage `json:"storage"`
	// Timeout bounds one run.
	// +optional
	// +kubebuilder:default="30m"
	Timeout *metav1.Duration `json:"timeout,omitempty"`
	// Image overrides the backup-tools image (rclone, tar, sqlite3).
	// +optional
	Image *wazuhv1.BackupImage `json:"image,omitempty"`
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
}

// BackupV5Archive is one archive written to the storage.
type BackupV5Archive struct {
	// Name is the archive file name under the storage prefix.
	Name string `json:"name"`
	// Job is the Job that wrote it.
	// +optional
	Job string `json:"job,omitempty"`
	// CompletedAt is when the upload finished.
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
}

// WazuhBackupV5Status reports the runs of the backup.
type WazuhBackupV5Status struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is Pending, Scheduled, Running, Completed or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// LastBackup is the last archive written.
	// +optional
	LastBackup *BackupV5Archive `json:"lastBackup,omitempty"`
	// LastFailedJob is the last Job that failed.
	// +optional
	LastFailedJob string `json:"lastFailedJob,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wazuhbackupsv5,shortName=wbk5,categories=wazuh5
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Schedule",type=string,JSONPath=`.spec.schedule`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Last",type=string,JSONPath=`.status.lastBackup.name`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhBackupV5 backs up the manager of a Wazuh 5 cluster to object storage. Alpha.
type WazuhBackupV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhBackupV5Spec   `json:"spec,omitempty"`
	Status WazuhBackupV5Status `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhBackupV5List contains a list of WazuhBackupV5.
type WazuhBackupV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhBackupV5 `json:"items"`
}

// RestoreV5Source is the archive to restore.
// +kubebuilder:validation:XValidation:rule="has(self.backupRef) != has(self.storage)",message="set exactly one of backupRef and storage"
// +kubebuilder:validation:XValidation:rule="has(self.backupRef) || has(self.archive)",message="archive is required with storage"
type RestoreV5Source struct {
	// BackupRef names a WazuhBackupV5 of this namespace whose storage holds the archive.
	// +optional
	BackupRef string `json:"backupRef,omitempty"`
	// Storage holds the archive, when no WazuhBackupV5 describes it.
	// +optional
	Storage *wazuhv1.BackupStorage `json:"storage,omitempty"`
	// Archive is the file name under the storage prefix; with backupRef, the newest
	// archive of that backup by default.
	// +optional
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9._-]+\.tar\.gz$`
	Archive string `json:"archive,omitempty"`
}

// WazuhRestoreV5Spec defines a restore of the manager of a WazuhClusterV5. It runs once.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="a restore cannot be changed: create another one"
type WazuhRestoreV5Spec struct {
	// ClusterRef names the WazuhClusterV5 to restore.
	ClusterRef ClusterV5Ref    `json:"clusterRef"`
	Source     RestoreV5Source `json:"source"`
	// Components selects the data to restore from the archive.
	// +optional
	// +kubebuilder:default={}
	Components BackupV5Components `json:"components,omitempty"`
	// PreRestoreBackup uploads the current data next to the archive, under pre-restore/,
	// before overwriting it.
	// +optional
	// +kubebuilder:default=true
	PreRestoreBackup *bool `json:"preRestoreBackup,omitempty"`
	// Timeout bounds the restore Job.
	// +optional
	// +kubebuilder:default="30m"
	Timeout *metav1.Duration `json:"timeout,omitempty"`
	// +optional
	Image *wazuhv1.BackupImage `json:"image,omitempty"`
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
}

// WazuhRestoreV5Status reports the restore.
type WazuhRestoreV5Status struct {
	// Phase is Pending, Stopping (the master is stopped), Restoring, Completed or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// Archive is the archive restored.
	// +optional
	Archive string `json:"archive,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// Restore phases.
const (
	RestoreV5Pending   = "Pending"
	RestoreV5Stopping  = "Stopping"
	RestoreV5Restoring = "Restoring"
	RestoreV5Completed = "Completed"
	RestoreV5Failed    = "Failed"
)

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wazuhrestoresv5,shortName=wrs5,categories=wazuh5
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Archive",type=string,JSONPath=`.status.archive`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhRestoreV5 restores the manager of a Wazuh 5 cluster from an archive. Alpha.
type WazuhRestoreV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhRestoreV5Spec   `json:"spec,omitempty"`
	Status WazuhRestoreV5Status `json:"status,omitempty"`
}

// Active tells whether the restore holds the master of its cluster stopped.
func (r *WazuhRestoreV5) Active() bool {
	return r.Status.Phase == RestoreV5Stopping || r.Status.Phase == RestoreV5Restoring
}

// +kubebuilder:object:root=true

// WazuhRestoreV5List contains a list of WazuhRestoreV5.
type WazuhRestoreV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhRestoreV5 `json:"items"`
}

func init() {
	SchemeBuilder.Register(&WazuhBackupV5{}, &WazuhBackupV5List{}, &WazuhRestoreV5{}, &WazuhRestoreV5List{})
}
