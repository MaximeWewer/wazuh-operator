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

// Wazuh Manager paths
const (
	// PathWazuhBase is the base path for Wazuh installation
	PathWazuhBase = "/var/ossec"

	// PathWazuhData is the data directory
	PathWazuhData = "/var/ossec/data"

	// PathWazuhLogs is the logs directory
	PathWazuhLogs = "/var/ossec/logs"

	// PathWazuhConfig is the configuration directory
	PathWazuhConfig = "/var/ossec/etc"

	// PathWazuhOssecConf is the main configuration file
	PathWazuhOssecConf = "/var/ossec/etc/ossec.conf"

	// PathWazuhRulesLocal is the local rules directory
	PathWazuhRulesLocal = "/var/ossec/etc/rules"

	// PathWazuhDecodersLocal is the local decoders directory
	PathWazuhDecodersLocal = "/var/ossec/etc/decoders"

	// PathWazuhQueue is the queue directory
	PathWazuhQueue = "/var/ossec/queue"

	// PathWazuhSharedGroups is the shared groups directory
	PathWazuhSharedGroups = "/var/ossec/etc/shared"

	// PathWazuhAPIConfig is the API configuration directory
	PathWazuhAPIConfig = "/var/ossec/api/configuration"

	// PathWazuhVarMultigroups is the agent multigroup configs directory
	PathWazuhVarMultigroups = "/var/ossec/var/multigroups"

	// PathWazuhIntegrations is the integration scripts directory
	PathWazuhIntegrations = "/var/ossec/integrations"

	// PathWazuhActiveResponse is the active response scripts directory
	PathWazuhActiveResponse = "/var/ossec/active-response/bin"

	// PathWazuhContentSources is where the fix-permissions init container mounts the rule,
	// decoder and CDB list ConfigMaps it copies into /var/ossec/etc.
	PathWazuhContentSources = "/content-src"

	// PathWazuhAgentless is the agentless configs directory
	PathWazuhAgentless = "/var/ossec/agentless"

	// PathWazuhWodles is the wodle scripts directory
	PathWazuhWodles = "/var/ossec/wodles"
)

// PVC subPath values for Wazuh data volume
const (
	SubPathWazuhAPIConfig      = "wazuh/api/configuration"
	SubPathWazuhEtc            = "wazuh/etc"
	SubPathWazuhLogs           = "wazuh/logs"
	SubPathWazuhQueue          = "wazuh/queue"
	SubPathWazuhVarMultigroups = "wazuh/var/multigroups"
	SubPathWazuhIntegrations   = "wazuh/integrations"
	SubPathWazuhActiveResponse = "wazuh/active-response/bin"
	SubPathWazuhAgentless      = "wazuh/agentless"
	SubPathWazuhWodles         = "wazuh/wodles"
	SubPathFilebeatConfig      = "filebeat/config"
	SubPathFilebeatData        = "filebeat/data"
)

// OpenSearch Indexer paths (using Wazuh Indexer paths)
const (
	// PathIndexerBase is the base path for Wazuh Indexer
	PathIndexerBase = "/usr/share/wazuh-indexer"

	// PathIndexerData is the data directory
	PathIndexerData = "/var/lib/wazuh-indexer"

	// PathIndexerConfig is the configuration directory
	PathIndexerConfig = "/usr/share/wazuh-indexer/config"

	// PathIndexerLogs is the logs directory
	PathIndexerLogs = "/var/log/wazuh-indexer"

	// PathIndexerSecurityConfig is the security plugin config directory
	PathIndexerSecurityConfig = "/usr/share/wazuh-indexer/config/opensearch-security"

	// PathIndexerCerts is the certificates directory
	PathIndexerCerts = "/usr/share/wazuh-indexer/config/certs"

	// PathIndexerAdminCerts is the admin certificates directory (for securityadmin tool)
	PathIndexerAdminCerts = "/usr/share/wazuh-indexer/config/certs/admin"

	// PathIndexerKerberos is the directory where the Kerberos krb5.conf and keytab are
	// mounted (must live under the OpenSearch config dir; the *_filepath settings are
	// stored relative to it).
	PathIndexerKerberos = PathIndexerConfig + "/kerberos"

	// PathIndexerPlugins is the plugins directory
	PathIndexerPlugins = "/usr/share/wazuh-indexer/plugins"

	// PathIndexerLegacyCerts is the legacy certificates directory (Wazuh < 4.14.0)
	PathIndexerLegacyCerts = "/usr/share/wazuh-indexer/certs"

	// PathIndexerLegacySecurityConfig is the legacy security config directory (Wazuh < 4.14.0)
	PathIndexerLegacySecurityConfig = "/usr/share/wazuh-indexer/opensearch-security"
)

// OpenSearch Dashboard paths (using Wazuh Dashboard paths)
const (
	// PathDashboardBase is the base path for Wazuh Dashboard
	PathDashboardBase = "/usr/share/wazuh-dashboard"

	// PathDashboardConfig is the configuration directory
	PathDashboardConfig = "/usr/share/wazuh-dashboard/config"

	// PathDashboardData is the data directory
	PathDashboardData = "/usr/share/wazuh-dashboard/data"

	// PathDashboardStatusAPI is the dashboard's health endpoint, used for the pod probes rather
	// than /app/login (which only answers 200 under basicauth). It answers 200 unauthenticated
	// only because the generated opensearch_dashboards.yml lists it in
	// opensearch_security.auth.unauthenticated_routes - the security plugin defaults that list
	// to empty, so without it every route, this one included, answers 401.
	PathDashboardStatusAPI = "/api/status"

	// PathDashboardCerts is the certificates directory
	PathDashboardCerts = "/usr/share/wazuh-dashboard/certs"

	// PathDashboardPlugins is the plugins directory
	PathDashboardPlugins = "/usr/share/wazuh-dashboard/plugins"
)

// Filebeat paths
const (
	// PathFilebeatBase is the base path for Filebeat
	PathFilebeatBase = "/usr/share/filebeat"

	// PathFilebeatConfig is the configuration directory
	PathFilebeatConfig = "/etc/filebeat"

	// PathFilebeatData is the data directory
	PathFilebeatData = "/var/lib/filebeat"

	// PathFilebeatCerts is the certificates directory
	PathFilebeatCerts = "/etc/filebeat/certs"

	// PathFilebeatLogs is the logs directory for Filebeat
	PathFilebeatLogs = "/var/log/filebeat"
)

// TLS Secret key names (Kubernetes convention)
const (
	// SecretKeyTLSCert is the standard Kubernetes TLS certificate key
	SecretKeyTLSCert = "tls.crt"

	// SecretKeyTLSKey is the standard Kubernetes TLS private key
	SecretKeyTLSKey = "tls.key"

	// SecretKeyCACert is the CA certificate key in secrets
	SecretKeyCACert = "ca.crt"

	// SecretKeyCAKey is the CA private key in secrets
	SecretKeyCAKey = "ca.key"
	// SecretKeyCAPrevious holds, in the CA Secret, the CA that the last rotation replaced,
	// trusted next to the current one until it expires.
	SecretKeyCAPrevious = "ca-previous.crt"
)

// Certificate file names
const (
	// FilenameCACert is the CA certificate filename
	FilenameCACert = "ca.crt"

	// FilenameCAKey is the CA private key filename
	FilenameCAKey = "ca.key"

	// FilenameNodeCert is the node certificate filename
	FilenameNodeCert = "node.crt"

	// FilenameNodeKey is the node private key filename
	FilenameNodeKey = "node.key"

	// FilenameAdminCert is the admin certificate filename
	FilenameAdminCert = "admin.crt"

	// FilenameAdminKey is the admin private key filename
	FilenameAdminKey = "admin.key"

	// FilenameDashboardCert is the dashboard certificate filename
	FilenameDashboardCert = "dashboard.crt"

	// FilenameDashboardKey is the dashboard private key filename
	FilenameDashboardKey = "dashboard.key"

	// FilenameFilebeatCert is the filebeat certificate filename
	FilenameFilebeatCert = "filebeat.crt"

	// FilenameFilebeatKey is the filebeat private key filename
	FilenameFilebeatKey = "filebeat.key"
)

// ConfigMap key names
const (
	// ConfigMapKeyOssecConf is the key for ossec.conf in ConfigMap
	ConfigMapKeyOssecConf = "ossec.conf"

	// ConfigMapKeyOpenSearchYml is the key for opensearch.yml in ConfigMap
	ConfigMapKeyOpenSearchYml = "opensearch.yml"

	// ConfigMapKeyDashboardYml is the key for opensearch_dashboards.yml in ConfigMap
	ConfigMapKeyDashboardYml = "opensearch_dashboards.yml"

	// ConfigMapKeyFilebeatYml is the key for filebeat.yml in ConfigMap
	ConfigMapKeyFilebeatYml = "filebeat.yml"

	// ConfigMapKeyLocalInternalOptions is the key for local_internal_options.conf in ConfigMap
	ConfigMapKeyLocalInternalOptions = "local_internal_options.conf"
)

// Secret key names
const (
	// SecretKeyAdminUsername is the key for admin username in indexer credentials secret
	SecretKeyAdminUsername = "admin-username"

	// SecretKeyAdminPassword is the key for admin password in indexer credentials secret
	SecretKeyAdminPassword = "admin-password"

	// SecretKeyClusterKey is the key for Wazuh cluster key
	SecretKeyClusterKey = "cluster-key"

	// SecretKeyAPIUsername is the key for Wazuh API username
	SecretKeyAPIUsername = "api-username"

	// SecretKeyAPIPassword is the key for Wazuh API password
	SecretKeyAPIPassword = "api-password"
)

// Container mount paths
const (
	// PathMountFilebeat is the mount path for Filebeat configuration
	PathMountFilebeat = "/etc/filebeat"

	// PathMountConfigSource is the source path for config files in init containers
	PathMountConfigSource = "/config-source"

	// PathMountWazuhConfig is the mount path for Wazuh configuration
	PathMountWazuhConfig = "/wazuh-config-mount"

	// PathMountSSLCertsWazuh is the mount path for Wazuh SSL certificates
	PathMountSSLCertsWazuh = "/etc/ssl/certs/wazuh"

	// PathMountSSLCertsIndexer is the mount path for Indexer CA certificate
	PathMountSSLCertsIndexer = "/etc/ssl/certs/indexer"
)

// Dashboard configuration paths
const (
	// PathDashboardWazuhConfig is the path to wazuh.yml in dashboard config
	PathDashboardWazuhConfig = "/usr/share/wazuh-dashboard/config/wazuh.yml"

	// PathDashboardWazuhDataConfig is the path to wazuh.yml in dashboard data
	PathDashboardWazuhDataConfig = "/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml"

	// PathDashboardConfigCerts is the path to certificates in dashboard config
	PathDashboardConfigCerts = "/usr/share/wazuh-dashboard/config/certs"
)

// Indexer binary paths
const (
	// PathIndexerBin is the path to Wazuh Indexer binaries
	PathIndexerBin = "/usr/share/wazuh-indexer/bin"
)

// Filebeat specific paths
const (
	// PathFilebeatTemplate is the path to Wazuh template file for Filebeat
	PathFilebeatTemplate = "/etc/filebeat/wazuh-template.json"

	// PathFilebeatPipeline is the path to the ingest pipeline file for Filebeat
	PathFilebeatPipeline = "/etc/filebeat/pipeline.json"

	// PathFilebeatAlertsPipeline is the ingest pipeline of the Wazuh Filebeat module's
	// alerts fileset, as shipped in the Wazuh 4.x manager image
	PathFilebeatAlertsPipeline = "/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json"

	// PathFilebeatCertFile is the path to Filebeat certificate
	PathFilebeatCertFile = "/etc/ssl/certs/wazuh/filebeat.pem"

	// PathFilebeatKeyFile is the path to Filebeat private key
	PathFilebeatKeyFile = "/etc/ssl/certs/wazuh/filebeat-key.pem"

	// PathFilebeatCAFile is the path to CA certificate for Filebeat
	// Uses root-ca.pem to match the manager secrets builder format
	PathFilebeatCAFile = "/etc/ssl/certs/indexer/root-ca.pem"
)

// ConfigMap key names for WazuhFilebeat CRD
const (
	// ConfigMapKeyWazuhTemplate is the key for wazuh-template.json in ConfigMap
	ConfigMapKeyWazuhTemplate = "wazuh-template.json"

	// ConfigMapKeyPipeline is the key for pipeline.json in ConfigMap
	ConfigMapKeyPipeline = "pipeline.json"
)
