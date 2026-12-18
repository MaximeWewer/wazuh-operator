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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// OpenSearchAlertingStatus is the status of a notification channel or a monitor.
type OpenSearchAlertingStatus struct {
	// Phase is Pending, Ready or Failed.
	// +optional
	Phase OpenSearchResourcePhase `json:"phase,omitempty"`

	// +optional
	Message string `json:"message,omitempty"`

	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ClusterStatuses reports each target cluster.
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	// +optional
	ClusterStatuses []OpenSearchClusterStatus `json:"clusterStatuses,omitempty"`
}

// OpenSearchNotificationChannelSpec is a channel of the Notifications plugin.
// +kubebuilder:validation:XValidation:rule="!has(self.urlSecretRef) || self.type in ['slack', 'chime', 'microsoft_teams', 'mattermost', 'webhook']",message="urlSecretRef applies to slack, chime, microsoft_teams, mattermost and webhook channels"
type OpenSearchNotificationChannelSpec struct {
	// ClusterRefs lists the clusters that get the channel.
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	ClusterRefs []ClusterTargetRef `json:"clusterRefs"`

	// ChannelID is the channel id that monitor actions reference
	// (destination_id); the resource name when empty.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9_-]+$`
	// +kubebuilder:validation:MaxLength=128
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="channelID is immutable"
	// +optional
	ChannelID string `json:"channelID,omitempty"`

	// DisplayName is the channel name shown in the dashboard; the resource name when empty.
	// +optional
	DisplayName string `json:"displayName,omitempty"`

	// +optional
	Description string `json:"description,omitempty"`

	// +kubebuilder:default=true
	// +optional
	Enabled *bool `json:"enabled,omitempty"`

	// Type is the channel type. active_response writes execution requests for
	// the Wazuh 5 manager to the wazuh-active-responses data stream.
	// +kubebuilder:validation:Enum=slack;chime;microsoft_teams;mattermost;webhook;email;sns;smtp_account;ses_account;email_group;active_response
	Type string `json:"type"`

	// Config is the object of the type, as the Notifications API takes it,
	// such as {"url": "..."} for slack or {"type": "stateless",
	// "executable": "firewall-drop", "location": "local"} for active_response.
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	// +optional
	Config *runtime.RawExtension `json:"config,omitempty"`

	// URLSecretRef sets config.url from a Secret, for webhook URLs that carry a token.
	// +optional
	URLSecretRef *corev1.SecretKeySelector `json:"urlSecretRef,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=oschannel
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.type`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OpenSearchNotificationChannel is a channel of the Notifications plugin:
// Slack, webhook, email, or a Wazuh 5 active response.
type OpenSearchNotificationChannel struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OpenSearchNotificationChannelSpec `json:"spec,omitempty"`
	Status OpenSearchAlertingStatus          `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OpenSearchNotificationChannelList contains a list of OpenSearchNotificationChannel.
type OpenSearchNotificationChannelList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenSearchNotificationChannel `json:"items"`
}

// OpenSearchMonitorSpec is a monitor of the Alerting plugin.
type OpenSearchMonitorSpec struct {
	// ClusterRefs lists the clusters that get the monitor.
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	ClusterRefs []ClusterTargetRef `json:"clusterRefs"`

	// MonitorName identifies the monitor on the cluster; the resource name when
	// empty. The operator owns the monitor of that name.
	// +kubebuilder:validation:XValidation:rule="self == oldSelf",message="monitorName is immutable"
	// +optional
	MonitorName string `json:"monitorName,omitempty"`

	// Monitor is the monitor as POST _plugins/_alerting/monitors takes it. Its
	// name is set to MonitorName. Actions reference channels by their channelID.
	// +kubebuilder:pruning:PreserveUnknownFields
	// +kubebuilder:validation:Type=object
	Monitor runtime.RawExtension `json:"monitor"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=osmonitor
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OpenSearchMonitor is a monitor of the Alerting plugin, including Wazuh 5
// Active Response monitors.
type OpenSearchMonitor struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OpenSearchMonitorSpec    `json:"spec,omitempty"`
	Status OpenSearchAlertingStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OpenSearchMonitorList contains a list of OpenSearchMonitor.
type OpenSearchMonitorList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenSearchMonitor `json:"items"`
}

// ChannelID returns the id of the channel on the clusters.
func (c *OpenSearchNotificationChannel) ChannelID() string {
	if c.Spec.ChannelID != "" {
		return c.Spec.ChannelID
	}
	return c.Name
}

// MonitorName returns the name of the monitor on the clusters.
func (m *OpenSearchMonitor) MonitorName() string {
	if m.Spec.MonitorName != "" {
		return m.Spec.MonitorName
	}
	return m.Name
}

func init() {
	SchemeBuilder.Register(&OpenSearchNotificationChannel{}, &OpenSearchNotificationChannelList{},
		&OpenSearchMonitor{}, &OpenSearchMonitorList{})
}
