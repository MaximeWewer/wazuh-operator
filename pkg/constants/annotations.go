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

package constants

// Wazuh operator annotations (wazuh.com/*)
const (
	// AnnotationLastAppliedConfig stores the last applied configuration hash
	AnnotationLastAppliedConfig = "wazuh.com/last-applied-config"

	// AnnotationRestartedAt stores the timestamp when a pod was last restarted
	AnnotationRestartedAt = "wazuh.com/restarted-at"

	// AnnotationManagedBy indicates which CR manages this resource (namespace/name)
	AnnotationManagedBy = "wazuh.com/managed-by"

	// AnnotationOwnership tracks resource ownership for conflict detection
	AnnotationOwnership = "wazuh.com/ownership"

	// AnnotationSecurityConfigUpdated indicates when security config was last synced
	AnnotationSecurityConfigUpdated = "wazuh.com/security-config-updated"

	// AnnotationVolumeSubPath records, on a per-path dedicated PVC, the subPath under the
	// default wazuh-data volume where its data lives. Used by the reverse migration to copy
	// the data back into wazuh-data when the per-path PVC is removed.
	AnnotationVolumeSubPath = "wazuh.com/volume-subpath"

	// AnnotationCertificateExpiry stores certificate expiration timestamp
	AnnotationCertificateExpiry = "wazuh.com/certificate-expiry"

	// AnnotationCertificateRenewalTime stores when certificate should be renewed
	AnnotationCertificateRenewalTime = "wazuh.com/certificate-renewal-time"

	// AnnotationConfigGeneration tracks config version for rolling updates
	AnnotationConfigGeneration = "wazuh.com/config-generation"

	// AnnotationSecretGeneration tracks secret version for cert rotation
	AnnotationSecretGeneration = "wazuh.com/secret-generation"

	// AnnotationPauseReconciliation pauses reconciliation when set to "true"
	AnnotationPauseReconciliation = "wazuh.com/pause-reconciliation"

	// AnnotationRollingRestartTriggered indicates a rolling restart is in progress
	AnnotationRollingRestartTriggered = "wazuh.com/rolling-restart-triggered"

	// AnnotationClusterInitialized indicates cluster initialization is complete
	AnnotationClusterInitialized = "wazuh.com/cluster-initialized"

	// AnnotationSecurityInitialized indicates security config has been applied
	AnnotationSecurityInitialized = "wazuh.com/security-initialized"
)

// OpenSearch specific annotations (opensearch.com/*)
const (
	// AnnotationOpenSearchLastAppliedHash stores the last applied resource hash in OpenSearch
	AnnotationOpenSearchLastAppliedHash = "opensearch.com/last-applied-hash"

	// AnnotationOpenSearchSyncStatus indicates sync status with OpenSearch
	AnnotationOpenSearchSyncStatus = "opensearch.com/sync-status"

	// AnnotationOpenSearchDriftDetected indicates drift was detected
	AnnotationOpenSearchDriftDetected = "opensearch.com/drift-detected"

	// AnnotationOpenSearchConflict indicates resource ownership conflict
	AnnotationOpenSearchConflict = "opensearch.com/conflict"
)

// Resource Patch Detection annotations (wazuh.com/*)
const (
	// AnnotationAppliedGeneration stores the CRD generation when resources were last applied
	AnnotationAppliedGeneration = "wazuh.com/applied-generation"

	// AnnotationSpecHash stores the hash of CRD spec fields that affect this resource
	AnnotationSpecHash = "wazuh.com/spec-hash"

	// AnnotationPodTemplateHash stores the hash of the rendered pod template spec.
	// Unlike AnnotationSpecHash (derived from CR fields), this is computed from the
	// fully-built PodSpec, so it also detects drift from operator-internal sources
	// such as the versions table (e.g. the bundled plugin version in an init
	// container) that change the template without any CR change.
	AnnotationPodTemplateHash = "wazuh.com/pod-template-hash"

	// AnnotationIndexerJoinExistingCluster marks the opensearch.yml ConfigMap of indexer
	// nodes a topology migration created next to a running cluster: they join it (no
	// cluster.initial_master_nodes, the shared headless Service as seed host) and keep that
	// configuration once the migration ends, so it does not change and restart them.
	AnnotationIndexerJoinExistingCluster = "wazuh.com/indexer-join-existing-cluster"

	// AnnotationCertsUpdatedAt records (RFC 3339) when the operator last copied a new
	// user-provided certificate into a component certs Secret. A user certificate is
	// usually issued long before it is uploaded, so its NotBefore says nothing of when
	// the pods could have picked it up.
	AnnotationCertsUpdatedAt = "wazuh.com/certs-updated-at"

	// AnnotationCARotatedAt records (RFC 3339), on the CA Secret, when the operator last
	// replaced its CA.
	AnnotationCARotatedAt = "wazuh.com/ca-rotated-at"

	// AnnotationCAUpdatedAt records (RFC 3339) when the operator last copied a new
	// user-provided CA into a component certs Secret.
	AnnotationCAUpdatedAt = "wazuh.com/ca-updated-at"

	// AnnotationConfigHash stores the hash of ConfigMap/Secret content for pod restart detection
	AnnotationConfigHash = "wazuh.com/config-hash"

	// AnnotationFilebeatSource names the WazuhFilebeat (namespace/name) whose filebeat.yml,
	// template and pipeline a manager ConfigMap carries. Absent when the files come from
	// the WazuhCluster spec.
	AnnotationFilebeatSource = "wazuh.com/filebeat-source"

	// AnnotationFilebeatGeneration is the generation of that WazuhFilebeat
	AnnotationFilebeatGeneration = "wazuh.com/filebeat-generation"

	// AnnotationRuleHash stores the hash of WazuhRule content for pod restart detection
	// This triggers rolling update when custom detection rules are added, modified, or deleted
	AnnotationRuleHash = "wazuh.com/rule-hash"

	// AnnotationDecoderHash stores the hash of WazuhDecoder content for pod restart detection
	// This triggers rolling update when custom log decoders are added, modified, or deleted
	AnnotationDecoderHash = "wazuh.com/decoder-hash"

	// AnnotationAgentGroupFilesHash stores the hash of WazuhAgentGroup files for pod restart detection
	// This triggers rolling update when agent group shared files are added, modified, or deleted
	AnnotationAgentGroupFilesHash = "wazuh.com/agentgroup-files-hash"

	// AnnotationIntegrationHash stores the hash of WazuhIntegration scripts and config for pod restart detection
	// This triggers rolling update when custom integrations are added, modified, or deleted
	AnnotationIntegrationHash = "wazuh.com/integration-hash"

	// AnnotationCDBListHash stores the hash of the set of WazuhCDBLists mounted on the
	// manager pods. It triggers a rolling update when a list is added or removed, or when
	// an init-fetch list's source changes. A content change of a ConfigMap-delivered list
	// is applied in place instead (see AnnotationRulesetContentHash).
	AnnotationCDBListHash = "wazuh.com/cdblist-hash"

	// AnnotationRulesetContentHash, on the master StatefulSet, stores the hash of the rule,
	// decoder and CDB list content the manager nodes last loaded. When it changes, the
	// operator updates the files through the Wazuh API and reloads (4.13+) or restarts the
	// manager nodes, instead of recreating the pods.
	AnnotationRulesetContentHash = "wazuh.com/ruleset-content-hash"

	// AnnotationRulesetReloadPendingSince, on the master StatefulSet, records when the
	// operator first saw ruleset content waiting to be loaded (RFC 3339).
	AnnotationRulesetReloadPendingSince = "wazuh.com/ruleset-reload-pending-since"

	// AnnotationActiveResponseHash stores the hash of WazuhActiveResponse scripts and config
	// for pod restart detection. Triggers rolling update when active responses change.
	AnnotationActiveResponseHash = "wazuh.com/activeresponse-hash"

	// NOTE: AnnotationCertHash is defined in labels.go as "wazuh.com/cert-hash"
)

// Prometheus annotations
const (
	// AnnotationPrometheusPort specifies the metrics port
	AnnotationPrometheusPort = "prometheus.io/port"

	// AnnotationPrometheusScrape enables prometheus scraping
	AnnotationPrometheusScrape = "prometheus.io/scrape"

	// AnnotationPrometheusPath specifies the metrics path
	AnnotationPrometheusPath = "prometheus.io/path"
)

// Volume expansion annotations
const (
	// AnnotationRequestedStorageSize tracks the requested storage size for expansion
	// This is used to detect when a storage size change has been requested
	AnnotationRequestedStorageSize = "wazuh.com/requested-storage-size"

	// AnnotationLastExpansionTime tracks when expansion was last requested
	// Format: RFC3339 timestamp
	AnnotationLastExpansionTime = "wazuh.com/last-expansion-time"
)

// Configuration change tracking annotations (Phase 2)
const (
	// AnnotationEnvFromHash stores the hash of envFrom references (ConfigMaps/Secrets)
	// Used to detect changes in environment variable sources
	AnnotationEnvFromHash = "wazuh.com/envfrom-hash"

	// AnnotationTLSConfigHash stores the hash of TLS/certificate configuration
	// Used to detect certificate changes that require pod restart
	AnnotationTLSConfigHash = "wazuh.com/tls-config-hash"

	// AnnotationCompositeHash stores the combined hash of all monitored configurations
	// This single hash can be used to detect any configuration change
	AnnotationCompositeHash = "wazuh.com/composite-hash"

	// AnnotationConfigChangeDetected indicates a configuration change was detected
	// Value contains the change type (e.g., "EnvFrom", "TLSConfig", "Certificate")
	AnnotationConfigChangeDetected = "wazuh.com/config-change-detected"

	// AnnotationConfigChangeTimestamp stores when the last config change was detected
	// Format: RFC3339 timestamp
	AnnotationConfigChangeTimestamp = "wazuh.com/config-change-timestamp"

	// AnnotationRequiredAction stores the required action for detected changes
	// Values: "None", "HotReload", "RollingRestart", "FullRestart"
	AnnotationRequiredAction = "wazuh.com/required-action"
)
