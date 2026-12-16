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
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	wazuhv1 "github.com/MaximeWewer/wazuh-operator/api/v1"
)

// WazuhClusterV5Spec defines a Wazuh 5 deployment.
type WazuhClusterV5Spec struct {
	// Version of Wazuh 5 to deploy. A WazuhClusterV5 deploys Wazuh 5.x only: Wazuh 4 is
	// deployed through the WazuhCluster kind, and 4.x is not upgraded in place to 5.x.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Pattern=`^[0-9]+\.[0-9]+\.[0-9]+$`
	// +kubebuilder:validation:XValidation:rule="self.startsWith('5.')",message="WazuhClusterV5 deploys Wazuh 5.x only; use the WazuhCluster kind for Wazuh 4"
	Version string `json:"version"`

	// Indexer settings.
	// +optional
	// +kubebuilder:default={}
	Indexer IndexerV5Spec `json:"indexer,omitempty"`

	// Manager settings: one master and optional workers.
	// +optional
	// +kubebuilder:default={}
	Manager ManagerV5Spec `json:"manager,omitempty"`

	// Dashboard settings.
	// +optional
	// +kubebuilder:default={}
	Dashboard DashboardV5Spec `json:"dashboard,omitempty"`

	// CredentialsSecretName names an existing Secret holding the deployment passwords
	// (WAZUH_INDEXER_ADMIN_PASSWORD, WAZUH_INDEXER_KIBANASERVER_PASSWORD,
	// WAZUH_INDEXER_MANAGER_PASSWORD, WAZUH_MANAGER_API_PASSWORD, WAZUH_MANAGER_WUI_PASSWORD).
	// The operator never writes it. When empty, the operator generates <name>-credentials.
	// The passwords are read once, when each component first starts: changing them later
	// does not rotate them.
	// +optional
	CredentialsSecretName string `json:"credentialsSecretName,omitempty"`

	// ImagePullSecrets for private registries.
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`

	// StorageClassName used by every PVC unless a component sets its own.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`

	// Monitoring settings.
	// +optional
	Monitoring *MonitoringV5Spec `json:"monitoring,omitempty"`
}

// IndexerV5Spec defines the Wazuh 5 indexer nodes.
type IndexerV5Spec struct {
	// Replicas is the number of indexer nodes.
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	Replicas int32 `json:"replicas,omitempty"`

	// Resources of the indexer container.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// StorageSize of each indexer data volume.
	// +optional
	// +kubebuilder:default="10Gi"
	StorageSize string `json:"storageSize,omitempty"`

	// StorageClassName overrides spec.storageClassName for the indexer volumes.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`

	// Image overrides the indexer image.
	// +optional
	Image *wazuhv1.ImageSpec `json:"image,omitempty"`

	// JavaOpts sets OPENSEARCH_JAVA_OPTS.
	// +optional
	// +kubebuilder:default="-Xms1g -Xmx1g"
	JavaOpts string `json:"javaOpts,omitempty"`

	// Setup customizes the Wazuh index templates and replaces default ISM
	// policies, through the setup.yml of the indexer Setup module. A change
	// restarts the indexer nodes one at a time.
	// +optional
	Setup *IndexerSetupV5 `json:"setup,omitempty"`

	// Service settings of the indexer client Service.
	// +optional
	Service *wazuhv1.ServiceSpec `json:"service,omitempty"`

	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
}

// DashboardV5Spec defines the Wazuh 5 dashboard.
type DashboardV5Spec struct {
	// Enabled deploys the dashboard.
	// +optional
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`

	// Replicas is the number of dashboard pods.
	// +optional
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=0
	Replicas int32 `json:"replicas,omitempty"`

	// Resources of the dashboard container.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// Image overrides the dashboard image.
	// +optional
	Image *wazuhv1.ImageSpec `json:"image,omitempty"`

	// Service settings of the dashboard Service.
	// +optional
	Service *wazuhv1.ServiceSpec `json:"service,omitempty"`

	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
}

// MonitoringV5Spec defines the metrics exporters.
type MonitoringV5Spec struct {
	// IndexerExporter installs the OpenSearch prometheus-exporter plugin in the indexer.
	// +optional
	IndexerExporter bool `json:"indexerExporter,omitempty"`
}

// ComponentV5Status reports the replicas of one component.
// ManagerV5Spec configures the Wazuh 5 manager nodes.
type ManagerV5Spec struct {
	// Master node settings. The master serves the Server API and agent enrollment.
	// +optional
	// +kubebuilder:default={}
	Master ManagerNodeV5Spec `json:"master,omitempty"`

	// Workers settings. Agents connect to every manager node.
	// +optional
	// +kubebuilder:default={}
	Workers ManagerWorkersV5Spec `json:"workers,omitempty"`

	// LegacyAgents keeps the 4.x agent listener (TCP 1514) open, for agents not yet
	// upgraded to 5.x.
	// +optional
	// +kubebuilder:default=true
	LegacyAgents *bool `json:"legacyAgents,omitempty"`

	// VulnerabilityDetection enables the vulnerability detection module.
	// +optional
	// +kubebuilder:default=true
	VulnerabilityDetection *bool `json:"vulnerabilityDetection,omitempty"`

	// AgentsDisconnectionTime after which an agent without keepalive is disconnected.
	// +optional
	// +kubebuilder:default="15m"
	// +kubebuilder:validation:Pattern=`^[0-9]+[smhd]?$`
	AgentsDisconnectionTime string `json:"agentsDisconnectionTime,omitempty"`

	// LogFormat of the manager internal logs.
	// +optional
	// +kubebuilder:default=plain
	// +kubebuilder:validation:Enum=plain;json;"plain,json"
	LogFormat string `json:"logFormat,omitempty"`

	// AgentAddresses are extra names or IP addresses agents reach the manager on, such
	// as a load balancer name. They are added to the agent listener certificate, and an
	// enrollment token can only carry an address the certificate holds.
	// +optional
	// +kubebuilder:validation:MaxItems=32
	AgentAddresses []string `json:"agentAddresses,omitempty"`

	// AgentPurge deletes agents that have not reached the manager for a while, on a
	// schedule, through the Server API.
	// +optional
	AgentPurge *wazuhv1.AgentPurgeSpec `json:"agentPurge,omitempty"`

	// AgentsService settings of the Service agents connect to (1517, plus 1514 with
	// legacyAgents, and enrollment on 1515).
	// +optional
	AgentsService *wazuhv1.ServiceSpec `json:"agentsService,omitempty"`

	// APIService settings of the Server API Service (55000).
	// +optional
	APIService *wazuhv1.ServiceSpec `json:"apiService,omitempty"`
}

// LegacyAgentsEnabled reports whether the 4.x agent listener is open.
func (m *ManagerV5Spec) LegacyAgentsEnabled() bool {
	return m.LegacyAgents == nil || *m.LegacyAgents
}

// VulnerabilityDetectionEnabled reports whether the module is enabled.
func (m *ManagerV5Spec) VulnerabilityDetectionEnabled() bool {
	return m.VulnerabilityDetection == nil || *m.VulnerabilityDetection
}

// ManagerNodeV5Spec configures the pods of one manager node type.
type ManagerNodeV5Spec struct {
	// Resources of the manager container.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`

	// StorageSize of the volume of each node.
	// +optional
	// +kubebuilder:default="5Gi"
	StorageSize string `json:"storageSize,omitempty"`

	// StorageClassName overrides spec.storageClassName for these nodes.
	// +optional
	StorageClassName *string `json:"storageClassName,omitempty"`

	// Image overrides the manager image.
	// +optional
	Image *wazuhv1.ImageSpec `json:"image,omitempty"`

	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`

	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`

	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
}

// IndexerSetupV5 is the setup.yml of the indexer Setup module.
type IndexerSetupV5 struct {
	// Settings are setup.yml keys and their values, such as
	// templates.streams.events.settings.index.number_of_shards: 3. The
	// supported settings are index.number_of_shards, number_of_replicas,
	// auto_expand_replicas, refresh_interval, codec and translog.durability.
	// They apply to indices created afterwards.
	// +optional
	Settings map[string]apiextensionsv1.JSON `json:"settings,omitempty"`

	// Policies replace default ISM policies: the key is the policy id, the
	// value the policy as in its <id>.json file. Raise last_updated_time with
	// every change, or the indexer keeps the version it has.
	// +optional
	Policies map[string]apiextensionsv1.JSON `json:"policies,omitempty"`
}

// ManagerWorkersV5Spec configures the worker nodes.
// +kubebuilder:validation:XValidation:rule="!(has(self.autoscaling) && self.autoscaling.enabled) || (has(self.replicas) && self.replicas >= 1)",message="autoscaling needs replicas >= 1: a HorizontalPodAutoscaler does nothing on zero replicas"
type ManagerWorkersV5Spec struct {
	// Replicas is the number of worker nodes.
	// +optional
	// +kubebuilder:default=0
	// +kubebuilder:validation:Minimum=0
	Replicas int32 `json:"replicas,omitempty"`

	// DrainTimeout bounds how long a worker leaving with a scale-down may take to empty
	// its event queues; it is removed anyway past it.
	// +optional
	// +kubebuilder:default="10m"
	DrainTimeout *metav1.Duration `json:"drainTimeout,omitempty"`

	// Autoscaling creates a HorizontalPodAutoscaler on the scale subresource of the
	// cluster: it sets replicas, and workers leave through the drain.
	// +optional
	Autoscaling *wazuhv1.HPASpec `json:"autoscaling,omitempty"`

	ManagerNodeV5Spec `json:",inline"`
}

type ComponentV5Status struct {
	Replicas      int32 `json:"replicas,omitempty"`
	ReadyReplicas int32 `json:"readyReplicas,omitempty"`
	// RemovingNode is the node being emptied before a scale-down removes it.
	// +optional
	RemovingNode string `json:"removingNode,omitempty"`
	// RemovingSince is when the removal of RemovingNode started.
	// +optional
	RemovingSince *metav1.Time `json:"removingSince,omitempty"`
	// Selector selects the pods of the component, for the scale subresource.
	// +optional
	Selector string `json:"selector,omitempty"`
	// Message tells what the component waits for.
	// +optional
	Message string `json:"message,omitempty"`
}

// WazuhClusterV5Status is the observed state of a WazuhClusterV5.
// ManagerV5Status reports the manager nodes.
type ManagerV5Status struct {
	// +optional
	Master ComponentV5Status `json:"master,omitempty"`
	// +optional
	Workers ComponentV5Status `json:"workers,omitempty"`
}

type WazuhClusterV5Status struct {
	// ObservedGeneration is the generation the status was computed for.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Phase summarizes the cluster state: Pending, Progressing, Ready or Failed.
	// +optional
	Phase string `json:"phase,omitempty"`

	// Version is the Wazuh version deployed.
	// +optional
	Version string `json:"version,omitempty"`

	// +optional
	Indexer ComponentV5Status `json:"indexer,omitempty"`

	// +optional
	Manager ManagerV5Status `json:"manager,omitempty"`

	// +optional
	Dashboard ComponentV5Status `json:"dashboard,omitempty"`

	// +optional
	// +listType=map
	// +listMapKey=type
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// WazuhClusterV5 deploys a Wazuh 5.x cluster: indexer, dashboard and, in a later release,
// manager nodes. Wazuh 4.x is deployed through the WazuhCluster kind.
// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:subresource:scale:specpath=.spec.manager.workers.replicas,statuspath=.status.manager.workers.replicas,selectorpath=.status.manager.workers.selector
// +kubebuilder:resource:path=wazuhclustersv5,shortName=wc5,categories=wazuh5
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.spec.version`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Indexer",type=integer,JSONPath=`.status.indexer.readyReplicas`
// +kubebuilder:printcolumn:name="Master",type=integer,JSONPath=`.status.manager.master.readyReplicas`
// +kubebuilder:printcolumn:name="Workers",type=integer,JSONPath=`.status.manager.workers.readyReplicas`
// +kubebuilder:printcolumn:name="Dashboard",type=integer,JSONPath=`.status.dashboard.readyReplicas`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
type WazuhClusterV5 struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   WazuhClusterV5Spec   `json:"spec,omitempty"`
	Status WazuhClusterV5Status `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// WazuhClusterV5List contains a list of WazuhClusterV5.
type WazuhClusterV5List struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []WazuhClusterV5 `json:"items"`
}

// DashboardEnabled reports whether the dashboard is deployed.
func (s *DashboardV5Spec) DashboardEnabled() bool {
	return s.Enabled == nil || *s.Enabled
}

func init() {
	SchemeBuilder.Register(&WazuhClusterV5{}, &WazuhClusterV5List{})
}
