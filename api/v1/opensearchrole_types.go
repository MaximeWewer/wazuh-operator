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

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// OpenSearchRoleSpec defines the desired state of OpenSearchRole
type OpenSearchRoleSpec struct {
	// ClusterRefs lists the WazuhCluster instances this resource targets.
	// Each entry must specify both name and namespace.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	ClusterRefs []ClusterTargetRef `json:"clusterRefs"`

	// RoleName is the OpenSearch role name. Defaults to metadata.name.
	// Set this when the role name is not a valid Kubernetes object name - e.g. it
	// contains underscores like "all_access".
	// +optional
	// +kubebuilder:validation:MaxLength=255
	RoleName string `json:"roleName,omitempty"`

	// ClusterPermissions are cluster-level permissions
	// +optional
	ClusterPermissions []string `json:"clusterPermissions,omitempty"`

	// IndexPermissions define index-level permissions
	// +optional
	IndexPermissions []IndexPermission `json:"indexPermissions,omitempty"`

	// TenantPermissions define tenant-level permissions
	// +optional
	TenantPermissions []TenantPermission `json:"tenantPermissions,omitempty"`

	// Description is a human-readable description of the role
	// +optional
	// +kubebuilder:validation:MaxLength=1024
	Description string `json:"description,omitempty"`
}

// IndexPermission defines permissions for indices
type IndexPermission struct {
	// IndexPatterns are index name patterns (e.g., "logs-*")
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	IndexPatterns []string `json:"indexPatterns"`

	// AllowedActions are the permitted actions
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	AllowedActions []string `json:"allowedActions"`

	// DLS is the document-level security query
	// +optional
	DLS string `json:"dls,omitempty"`

	// FLS is the field-level security configuration
	// +optional
	FLS []string `json:"fls,omitempty"`

	// MaskedFields are fields to be masked
	// +optional
	MaskedFields []string `json:"maskedFields,omitempty"`
}

// TenantPermission defines permissions for tenants
type TenantPermission struct {
	// TenantPatterns are tenant name patterns
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	TenantPatterns []string `json:"tenantPatterns"`

	// AllowedActions are the permitted actions (e.g., "kibana_all_read", "kibana_all_write")
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	AllowedActions []string `json:"allowedActions"`
}

// OpenSearchRoleStatus defines the observed state of OpenSearchRole
type OpenSearchRoleStatus struct {
	// Phase is the current phase of the role (Pending, Ready, Failed, Conflict)
	// +optional
	Phase OpenSearchResourcePhase `json:"phase,omitempty"`

	// Message provides additional information about the current phase
	// +optional
	Message string `json:"message,omitempty"`

	// Conditions represent the latest available observations
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastSyncTime is when the resource was last synced to OpenSearch
	// +optional
	LastSyncTime *metav1.Time `json:"lastSyncTime,omitempty"`

	// ObservedGeneration is the last observed generation
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ClusterStatuses reports per-target-cluster reconciliation state.
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	// +optional
	ClusterStatuses []OpenSearchClusterStatus `json:"clusterStatuses,omitempty"`

	// LastAppliedHash is the hash of the last applied spec for drift detection
	// +optional
	LastAppliedHash string `json:"lastAppliedHash,omitempty"`

	// DriftDetected is true when the last reconcile applied a spec that differs from the previous one.
	// It does not compare with the object stored in OpenSearch.
	// +optional
	DriftDetected bool `json:"driftDetected,omitempty"`

	// LastDriftTime is when the last such spec change was applied
	// +optional
	LastDriftTime *metav1.Time `json:"lastDriftTime,omitempty"`

	// ConflictsWith is the namespace/name of a conflicting CRD
	// +optional
	ConflictsWith string `json:"conflictsWith,omitempty"`

	// OwnershipClaimed indicates if this CRD owns the OpenSearch resource
	// +optional
	OwnershipClaimed bool `json:"ownershipClaimed,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=osrole
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Drift",type=boolean,JSONPath=`.status.driftDetected`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OpenSearchRole is the Schema for the opensearchroles API
type OpenSearchRole struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OpenSearchRoleSpec   `json:"spec,omitempty"`
	Status OpenSearchRoleStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OpenSearchRoleList contains a list of OpenSearchRole
type OpenSearchRoleList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenSearchRole `json:"items"`
}

// ResolveRoleName returns the OpenSearch role name (spec.roleName, or
// metadata.name when unset).
func (r *OpenSearchRole) ResolveRoleName() string {
	if r.Spec.RoleName != "" {
		return r.Spec.RoleName
	}
	return r.Name
}

func init() {
	SchemeBuilder.Register(&OpenSearchRole{}, &OpenSearchRoleList{})
}
