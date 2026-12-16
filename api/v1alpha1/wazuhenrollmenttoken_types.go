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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// WazuhEnrollmentTokenSpec describes an enrollment token for Wazuh 5 agents.
type WazuhEnrollmentTokenSpec struct {
	// ClusterRef names the WazuhClusterV5 that mints the token.
	// +kubebuilder:validation:Required
	ClusterRef ClusterV5Ref `json:"clusterRef"`

	// Address agents connect to, written into the token. It must be a name of the agent
	// listener certificate: the agents Service (the default) or one of the cluster's
	// spec.manager.agentAddresses.
	// +optional
	// +kubebuilder:validation:MaxLength=253
	Address string `json:"address,omitempty"`

	// TTL of the token: a number followed by d, h, m or s. The operator mints a new token
	// when a fifth of the lifetime is left, and revokes the previous one.
	// +optional
	// +kubebuilder:default="30d"
	// +kubebuilder:validation:Pattern=`^[0-9]+[dhms]$`
	TTL string `json:"ttl,omitempty"`

	// MaxUses is the number of enrollments the token allows; 0 means unlimited.
	// +optional
	// +kubebuilder:validation:Minimum=0
	MaxUses int64 `json:"maxUses,omitempty"`

	// Description shown when listing the tokens on the manager.
	// +optional
	// +kubebuilder:validation:MaxLength=256
	// +kubebuilder:validation:Pattern=`^[^\x00-\x1f\x7f]*$`
	Description string `json:"description,omitempty"`

	// SecretName of the Secret the token is written to, under the "token" key. Defaults to
	// the name of this resource. Pass it to agents as WAZUH_ENROLLMENT_TOKEN.
	// +optional
	SecretName string `json:"secretName,omitempty"`
}

// ClusterV5Ref names a WazuhClusterV5. The namespace defaults to the namespace of the
// referencing resource.
type ClusterV5Ref struct {
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
	// +optional
	Namespace string `json:"namespace,omitempty"`
}

// WazuhEnrollmentTokenStatus reports the current token.
type WazuhEnrollmentTokenStatus struct {
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
	// Phase is Pending, Ready or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// TokenID of the current token on the manager.
	// +optional
	TokenID string `json:"tokenID,omitempty"`
	// Address the current token carries.
	// +optional
	Address string `json:"address,omitempty"`
	// IssuedAt and ExpiresAt of the current token.
	// +optional
	IssuedAt *metav1.Time `json:"issuedAt,omitempty"`
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
	// SpecHash of the spec the current token was minted for.
	// +optional
	SpecHash string `json:"specHash,omitempty"`
	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=wet,categories=wazuh5
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Expires",type=string,JSONPath=`.status.expiresAt`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhEnrollmentToken keeps a Wazuh 5 agent enrollment token in a Secret.
type WazuhEnrollmentToken struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhEnrollmentTokenSpec   `json:"spec,omitempty"`
	Status WazuhEnrollmentTokenStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhEnrollmentTokenList contains a list of WazuhEnrollmentToken.
type WazuhEnrollmentTokenList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhEnrollmentToken `json:"items"`
}

func init() {
	SchemeBuilder.Register(&WazuhEnrollmentToken{}, &WazuhEnrollmentTokenList{})
}
