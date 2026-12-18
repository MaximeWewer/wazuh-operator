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
	"k8s.io/apimachinery/pkg/runtime"
)

// Phases of detection content.
const (
	ContentPhasePending = "Pending"
	ContentPhaseSynced  = "Synced"
	ContentPhaseFailed  = "Failed"
)

// IntegrationV5Ref names a WazuhIntegrationV5 in the same namespace.
type IntegrationV5Ref struct {
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`
}

// ContentMetadata describes a resource in the Content Manager.
type ContentMetadata struct {
	// Author of the resource.
	// +kubebuilder:default="wazuh-operator"
	// +optional
	Author string `json:"author,omitempty"`
	// +optional
	Description string `json:"description,omitempty"`
	// +optional
	Documentation string `json:"documentation,omitempty"`
	// +optional
	References []string `json:"references,omitempty"`
}

// ContentV5Status is the state of a resource in the Content Manager.
type ContentV5Status struct {
	// Phase is Pending, Synced (promoted to the custom space) or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`
	// +optional
	Message string `json:"message,omitempty"`
	// ID is the id the Content Manager gave the resource.
	// +optional
	ID string `json:"id,omitempty"`
	// Hash of the draft copy after the last write by the operator: another
	// value means the resource was changed outside the operator.
	// +optional
	Hash string `json:"hash,omitempty"`
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`
}

// WazuhIntegrationV5Spec is a Wazuh 5 integration: the container of the
// decoders, rules and KVDBs of one log source.
type WazuhIntegrationV5Spec struct {
	// ClusterRef names the WazuhClusterV5 holding the integration.
	ClusterRef ClusterV5Ref `json:"clusterRef"`

	// Title is the name of the integration in the Content Manager, unique in
	// the cluster; rules match it in logsource.product. Defaults to the
	// object name.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][A-Za-z0-9._-]*$`
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="title is immutable"
	// +optional
	Title string `json:"title,omitempty"`

	// Category of the log source, such as cloud-services or other.
	// +kubebuilder:default="other"
	// +optional
	Category string `json:"category,omitempty"`

	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	ContentMetadata `json:",inline"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wazuhintegrationsv5,shortName=wint5,categories=wazuh5
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="ID",type=string,JSONPath=`.status.id`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhIntegrationV5 is an integration of the Wazuh 5 Content Manager. It is
// not the Wazuh 4 integration (integratord script). Alpha.
type WazuhIntegrationV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhIntegrationV5Spec `json:"spec,omitempty"`
	Status ContentV5Status        `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhIntegrationV5List contains a list of WazuhIntegrationV5.
type WazuhIntegrationV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhIntegrationV5 `json:"items"`
}

// WazuhDecoderV5Spec is a Wazuh 5 decoder.
type WazuhDecoderV5Spec struct {
	// IntegrationRef names the integration of the decoder.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="integrationRef is immutable"
	IntegrationRef IntegrationV5Ref `json:"integrationRef"`

	// Root makes this decoder the entry point of every event of the cluster's
	// custom content. A cluster needs exactly one as soon as it has decoders or KVDBs.
	// +optional
	Root bool `json:"root,omitempty"`

	// Decoder is the decoder definition, as in the Wazuh dashboard YAML
	// editor: name (decoder/<name>/<version>), parents, check, parse|<field>,
	// normalize, metadata.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=object
	// +kubebuilder:pruning:PreserveUnknownFields
	Decoder runtime.RawExtension `json:"decoder"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wazuhdecodersv5,shortName=wdec5,categories=wazuh5
// +kubebuilder:printcolumn:name="Integration",type=string,JSONPath=`.spec.integrationRef.name`
// +kubebuilder:printcolumn:name="Root",type=boolean,JSONPath=`.spec.root`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhDecoderV5 is a decoder of the Wazuh 5 Content Manager. Alpha.
type WazuhDecoderV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhDecoderV5Spec `json:"spec,omitempty"`
	Status ContentV5Status    `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhDecoderV5List contains a list of WazuhDecoderV5.
type WazuhDecoderV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhDecoderV5 `json:"items"`
}

// WazuhRuleV5Spec is a Wazuh 5 rule.
type WazuhRuleV5Spec struct {
	// IntegrationRef names the integration of the rule.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="integrationRef is immutable"
	IntegrationRef IntegrationV5Ref `json:"integrationRef"`

	// Rule is the Sigma-like rule definition: metadata (title, unique in the
	// cluster), enabled, status, level, logsource, detection, mitre,
	// compliance. logsource.product defaults to the integration title, enabled
	// to true and status to experimental.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=object
	// +kubebuilder:pruning:PreserveUnknownFields
	Rule runtime.RawExtension `json:"rule"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:path=wazuhrulesv5,shortName=wrule5,categories=wazuh5
// +kubebuilder:printcolumn:name="Integration",type=string,JSONPath=`.spec.integrationRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhRuleV5 is a rule of the Wazuh 5 Content Manager. Rules run in the
// indexer: they produce findings once a Security Analytics detector uses them. Alpha.
type WazuhRuleV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhRuleV5Spec `json:"spec,omitempty"`
	Status ContentV5Status `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhRuleV5List contains a list of WazuhRuleV5.
type WazuhRuleV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhRuleV5 `json:"items"`
}

// WazuhKVDBSpec is a key-value database of Wazuh 5, the successor of CDB lists.
type WazuhKVDBSpec struct {
	// IntegrationRef names the integration of the KVDB.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="integrationRef is immutable"
	IntegrationRef IntegrationV5Ref `json:"integrationRef"`

	// Title is the name decoders use to refer to the KVDB, unique in the
	// cluster. Defaults to the object name.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Title string `json:"title,omitempty"`

	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	ContentMetadata `json:",inline"`

	// Content is the whole key-value map; a value may be any JSON value.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Type=object
	// +kubebuilder:pruning:PreserveUnknownFields
	Content runtime.RawExtension `json:"content"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=wkvdb,categories=wazuh5
// +kubebuilder:printcolumn:name="Integration",type=string,JSONPath=`.spec.integrationRef.name`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// WazuhKVDB is a key-value database of the Wazuh 5 Content Manager. Alpha.
type WazuhKVDB struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhKVDBSpec   `json:"spec,omitempty"`
	Status ContentV5Status `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhKVDBList contains a list of WazuhKVDB.
type WazuhKVDBList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhKVDB `json:"items"`
}

func init() {
	SchemeBuilder.Register(&WazuhIntegrationV5{}, &WazuhIntegrationV5List{},
		&WazuhDecoderV5{}, &WazuhDecoderV5List{},
		&WazuhRuleV5{}, &WazuhRuleV5List{},
		&WazuhKVDB{}, &WazuhKVDBList{})
}
