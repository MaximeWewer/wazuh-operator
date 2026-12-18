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
)

// Phases of a migration.
const (
	MigrationPhasePending        = "Pending"
	MigrationPhaseStoppingSource = "StoppingSource"
	MigrationPhaseExporting      = "Exporting"
	MigrationPhaseImporting      = "Importing"
	MigrationPhaseRestarting     = "Restarting"
	MigrationPhaseChecking       = "Checking"
	MigrationPhaseCompleted      = "Completed"
	MigrationPhaseFailed         = "Failed"
)

// MigrationScript says where wazuh-migrate-identity.py comes from.
type MigrationScript struct {
	// ConfigMapRef names a ConfigMap key in the migration's namespace that
	// holds the script, for clusters without access to GitHub.
	// +optional
	ConfigMapRef *corev1.ConfigMapKeySelector `json:"configMapRef,omitempty"`
	// URL to download the script from. Defaults to the script of the target
	// version in the wazuh/wazuh repository.
	// +optional
	URL string `json:"url,omitempty"`
}

// WazuhMigrationSpec moves the agent identity of a Wazuh 4.14 cluster to a
// Wazuh 5 cluster with wazuh-migrate-identity.py: agent ids, names and keys,
// groups and their files, and optionally the API users and the enrollment
// password. Agents then connect to the 5 cluster without enrolling again.
// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="spec is immutable: create another WazuhMigration"
type WazuhMigrationSpec struct {
	// Source names the Wazuh 4.14 WazuhCluster, in the migration's namespace.
	// Its managers are stopped from the start of the migration until the
	// WazuhMigration is deleted.
	Source corev1.LocalObjectReference `json:"source"`

	// Target names the WazuhClusterV5 to import into. It must be ready.
	Target ClusterV5Ref `json:"target"`

	// WithRBAC carries the API users, roles and policies (password hashes).
	// The passwords of the wazuh and wazuh-internal-client users are set back
	// to the target's afterwards, so that the dashboard keeps working.
	// +optional
	WithRBAC bool `json:"withRBAC,omitempty"`

	// WithPassword carries the enrollment password of the source.
	// +optional
	WithPassword bool `json:"withPassword,omitempty"`

	// DryRun reports what the import would do, changes nothing on the target,
	// and starts the source managers again at the end.
	// +optional
	DryRun bool `json:"dryRun,omitempty"`

	// +optional
	Script *MigrationScript `json:"script,omitempty"`
}

// WazuhMigrationStatus is the progress of a migration.
type WazuhMigrationStatus struct {
	// Phase is Pending, StoppingSource, Exporting, Importing, Restarting,
	// Checking, Completed or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// +optional
	StartedAt *metav1.Time `json:"startedAt,omitempty"`
	// RestartedAt is when the target master was restarted to save the
	// group memberships.
	// +optional
	RestartedAt *metav1.Time `json:"restartedAt,omitempty"`
	// +optional
	CompletedAt *metav1.Time `json:"completedAt,omitempty"`
	// Output is the end of the output of the last tool run.
	// +optional
	Output string `json:"output,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=wmig,categories=wazuh5
// +kubebuilder:printcolumn:name="Source",type=string,JSONPath=`.spec.source.name`
// +kubebuilder:printcolumn:name="Target",type=string,JSONPath=`.spec.target.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhMigration moves agents from a Wazuh 4.14 cluster to a Wazuh 5 cluster. Alpha.
type WazuhMigration struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhMigrationSpec   `json:"spec,omitempty"`
	Status WazuhMigrationStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhMigrationList contains a list of WazuhMigration.
type WazuhMigrationList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhMigration `json:"items"`
}

func init() {
	SchemeBuilder.Register(&WazuhMigration{}, &WazuhMigrationList{})
}
