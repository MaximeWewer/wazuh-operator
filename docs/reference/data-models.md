# Data Models

## Overview

The Wazuh Operator defines 40 Custom Resource Definitions (CRDs) in 10 categories. All CRDs use the API group `resources.wazuh.com`:

- 31 kinds in `v1`, for Wazuh 4.x and shared resources (categories 1 to 9)
- 9 kinds in `v1alpha1`, for Wazuh 5.0 (category 10, alpha)

## CRD Categories

### 1. Wazuh Core CRDs (1)

These CRDs define the main Wazuh cluster components.

#### WazuhCluster

- **Purpose**: Main orchestrating CRD for deploying a complete Wazuh cluster
- **Key Fields**:
  - `version`: Wazuh version (format: `X.Y.Z`)
  - `manager`: Manager configuration (master + workers)
  - `indexer`: Indexer configuration (replicas, node pools, storage)
  - `dashboard`: Dashboard configuration (replicas, ingress)
  - `tls`: TLS/certificate configuration
  - `monitoring`: Prometheus monitoring integration
  - `drain`: Safe scale-down strategy configuration
- **Short Names**: `wc`, `wc4`

### 2. Wazuh Configuration CRDs (9)

These CRDs manage Wazuh configuration and operations.

#### WazuhRule

- **Purpose**: Manage Wazuh detection rules declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhCluster
  - `groups`: Rule group name (e.g., "ssh", "web")
  - `targetNodes`: Deploy to "all", "master", or "workers"
  - `priority`: Rule precedence (higher = applied later)
  - `rules`: XML rule definitions
- **Short Name**: `wrule`

#### WazuhDecoder

- **Purpose**: Manage Wazuh log decoders declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhCluster
  - `decoderName`: Decoder identifier
  - `targetNodes`: Deploy to "all", "master", or "workers"
  - `decoders`: XML decoder definitions
- **Short Name**: `wdecoder`

#### WazuhCDBList

- **Purpose**: Manage Wazuh [CDB lists](https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html) (key/value lookup files) declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters (cross-namespace)
  - `listName`: List filename (no extension) under `/var/ossec/etc/lists/`
  - `entries` / `content` / `source`: mutually-exclusive content sources (inline pairs, raw text, or a fetched URL)
  - `format`: raw-content converter (`cdb`, `iplist`, or `keylist`)
  - `skipLines`: drop N header lines before conversion
  - `targetNodes`: Deploy to "all", "master", or "workers"
- **Behavior**: Writes `/var/ossec/etc/lists/<listName>` and auto-injects `<list>etc/lists/<listName></list>` into ossec.conf
- **Short Name**: `wcdb`

#### WazuhActiveResponse

- **Purpose**: Provision custom active response scripts and triggers declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters (cross-namespace)
  - `name`: Command name (`<command><name>`); `<executable>` = `name[.scriptExtension]`
  - `script`: Response script content (shebang required)
  - `timeoutAllowed`, `extraArgs`: `<command>` options
  - `disabled`, `location`, `agentID`, `level`, `rulesID`, `rulesGroup`, `timeout`, `repeatedOffenders`: `<active-response>` trigger options
  - `targetNodes`: Deploy to "all", "master", or "workers"
- **Behavior**: Installs `/var/ossec/active-response/bin/<script>` (`root:wazuh` mode 0750) and injects the `<command>` + `<active-response>` blocks into ossec.conf
- **Short Name**: `war`

#### WazuhIntegration

- **Purpose**: Provision Wazuh custom integrations (external API forwarding) declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters (cross-namespace)
  - `name`: Logical name without the `custom-` prefix (operator forces it)
  - `script`: Integration script content (shebang required)
  - `scriptExtension`: Optional file extension → `custom-<name>.<ext>`
  - `hookURL` / `hookURLSecretRef`, `apiKeySecretRef`: endpoint and credential (rendered into ossec.conf)
  - `level`, `ruleID`, `group`, `eventLocation`, `alertFormat`, `options`: `<integration>` alert filters
  - `targetNodes`: Deploy to "all", "master", or "workers"
- **Behavior**: Installs `/var/ossec/integrations/custom-<name>[.<ext>]` (read-only ConfigMap subPath mount, `root:wazuh` mode 0750 via DefaultMode + the pod fsGroup) and injects the matching `<integration>` block into ossec.conf
- **Short Name**: `wintegration`

#### WazuhCertificate

- **Purpose**: TLS certificate management with auto-generation and hot reload
- **Key Fields**:
  - `clusterRef`: Target WazuhCluster
  - `type`: Certificate type (ca, node, admin, filebeat, indexer, dashboard)
  - `distinguishedName`: X.509 DN configuration
  - `validity`: Certificate validity as duration string (e.g., "365d", "24h", "30m")
  - `autoRenewal`: Auto-renewal configuration with threshold
  - `hotReload`: Enable cert reload without pod restart (Wazuh 4.9+)
  - `secretName`: Secret name to store the certificate
  - `keyConfig`: Key algorithm and size configuration
- **Short Name**: `wzcert`

#### WazuhFilebeat

- **Purpose**: Declarative Filebeat configuration for log forwarding
- **Key Fields**:
  - `clusterRefs`: Target WazuhCluster
  - `output`: Output configuration (OpenSearch, Logstash, etc.)
  - `template`: Index template definitions
  - `pipeline`: Ingest pipeline definitions
- **Short Name**: `wfb`

#### WazuhAgentGroup

- **Purpose**: Manage Wazuh agent groups declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhCluster
  - `groupName`: Agent group name (defaults to metadata.name)
  - `description`: Group description
  - `agentConf`: XML agent configuration content
  - `files`: Map of extra files (e.g. `ar.conf`, `rootcheck.txt`) to place in `/var/ossec/etc/shared/<groupName>/` via ConfigMap
- **Short Name**: `wagentgroup`

#### WazuhAgentGroupAssignment

- **Purpose**: Assign agents to groups by name or OS, authoritatively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters
  - `groups`: Agent groups to assign
  - `selector`: Agent selection (names, OS filters, exclusions)
  - `reconcileIntervalSeconds`: Period of the re-check
- **Validation**: admission webhook
- **Short Name**: `waga`

### 3. Wazuh Backup/Restore CRDs (2)

These CRDs handle Wazuh Manager data protection.

#### WazuhBackup

- **Purpose**: Schedule or trigger Wazuh Manager backups to S3/MinIO
- **Key Fields**:
  - `clusterRef`: Target WazuhCluster
  - `schedule`: Cron expression (for scheduled backups)
  - `components`: What to backup (agentKeys, fimDatabase, agentDatabase, integrations, alertLogs)
  - `storage`: S3/MinIO configuration (bucket, endpoint, credentials)
  - `retention`: Backup retention policy
- **Short Name**: `wbak`

#### WazuhRestore

- **Purpose**: Restore Wazuh Manager data from S3/MinIO backup
- **Key Fields**:
  - `clusterRef`: Target WazuhCluster
  - `source`: Name/path of backup to restore
  - `components`: What to restore
  - `preRestoreBackup`: Create safety backup before restore
- **Short Name**: `wrest`

### 4. Wazuh API RBAC CRDs (2)

These CRDs manage Wazuh Manager API access control (users and roles).

#### WazuhRole

- **Purpose**: Manage Wazuh API roles, RBAC policies and auth-context matcher rules declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters (name + namespace, cross-namespace)
  - `roleName`: Wazuh API role name (defaults to `metadata.name`; avoid reserved roles)
  - `policies`: Inline RBAC policies linked to this role
  - `rules`: Auth-context matcher rules (used with `run_as` to map a dashboard user onto this role)
- **Short Name**: `wrole`

#### WazuhUser

- **Purpose**: Manage internal Wazuh API users and their role assignments declaratively
- **Key Fields**:
  - `clusterRefs`: Target WazuhClusters (name + namespace)
  - `username`: Wazuh API username (defaults to `metadata.name`)
  - `passwordSecret`: Secret holding the user password (key `password`)
  - `roles`: Wazuh API role names to assign (match a `WazuhRole.roleName` or existing role)
  - `allowRunAs`: Permit impersonation via `run_as` / auth-context
- **Short Name**: `wuser`

### 5. OpenSearch Security CRDs (6)

These CRDs manage OpenSearch security configuration (users, roles, permissions, authentication).

#### OpenSearchUser

- **Purpose**: Define OpenSearch users
- **Key Fields**:
  - `clusterRefs`: Target WazuhCluster
  - `passwordSecret`: Reference to Secret containing password
  - `backendRoles`: Backend role assignments
  - `attributes`: Custom user attributes
- **Short Name**: `osuser`

#### OpenSearchRole

- **Purpose**: Define OpenSearch roles with index/cluster permissions
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `clusterPermissions`: Cluster-level permissions
  - `indexPermissions`: Per-index permissions with patterns and actions
  - `tenantPermissions`: Multi-tenancy permissions
- **Short Name**: `osrole`

#### OpenSearchRoleMapping

- **Purpose**: Map backend roles to OpenSearch roles
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `backendRoles`: Backend role names
  - `hosts`: Host-based mapping
  - `users`: User-based mapping
- **Short Name**: `osrmap`

#### OpenSearchActionGroup

- **Purpose**: Define reusable action groups
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `allowedActions`: List of allowed actions
- **Short Name**: `osag`

#### OpenSearchTenant

- **Purpose**: Multi-tenancy tenant definitions
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `description`: Tenant description
- **Short Name**: `ostenant`

#### OpenSearchAuthConfig

- **Purpose**: Manages authentication configuration (Basic, OIDC, SAML, LDAP)
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `basicAuth`: Basic auth config
  - `oidc`: OIDC config
  - `saml`: SAML config
  - `ldap`: LDAP config
- **Short Names**: `osauthconfig`, `osauth`

### 6. OpenSearch Index Management CRDs (5)

These CRDs manage OpenSearch indices, templates, and lifecycle policies.

#### OpenSearchIndex

- **Purpose**: Create and manage OpenSearch indices
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `settings`: Index settings (shards, replicas, refresh interval, etc.)
  - `mappings`: Field mappings
  - `aliases`: Index aliases
- **Short Name**: `osidx`

#### OpenSearchIndexTemplate

- **Purpose**: Define index templates for automatic index configuration
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `indexPatterns`: Patterns matching target indices
  - `priority`: Template precedence
  - `template`: Settings, mappings, aliases to apply
  - `composedOf`: Component templates to include
- **Short Name**: `osidxt`

#### OpenSearchComponentTemplate

- **Purpose**: Reusable template components
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `template`: Settings/mappings fragment
- **Short Name**: `osctpl`

#### OpenSearchISMPolicy (Index State Management)

- **Purpose**: Automate index lifecycle (rollover, deletion, snapshots)
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `states`: ISM states with actions and transitions
  - `defaultState`: Initial state name
  - `ismTemplate`: Index patterns the policy auto-applies to
- **Short Name**: `osism`

#### OpenSearchSnapshotPolicy

- **Purpose**: Automated snapshot scheduling
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `schedule`: Cron expression for snapshots
  - `repository`: Target snapshot repository
  - `indices`: Index patterns to snapshot
  - `deletion`: Snapshot retention rules
- **Short Name**: `ossnap`

### 7. OpenSearch Backup/Restore CRDs (3)

These CRDs handle OpenSearch snapshot-based backup and restore.

#### OpenSearchSnapshotRepository

- **Purpose**: Configure snapshot repositories (S3, MinIO, Azure, FS)
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `type`: Repository type (s3, azure, fs)
  - `settings`: Type-specific settings (bucket, endpoint, credentials, etc.)
- **Short Name**: `osrepo`

#### OpenSearchSnapshot

- **Purpose**: Trigger manual snapshots
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `repository`: Target repository name
  - `indices`: Indices to snapshot (supports patterns)
  - `ignoreUnavailable`: Skip missing indices
- **Short Name**: `ossnapshot`

#### OpenSearchRestore

- **Purpose**: Restore indices from snapshots
- **Key Fields**:
  - `clusterRefs`: Target cluster
  - `repository`: Source repository
  - `snapshot`: Snapshot name
  - `indices`: Indices to restore
  - `renamePattern`/`renameReplacement`: Rename restored indices
- **Short Name**: `osrestore`

### 8. OpenSearch Alerting CRDs (2)

#### OpenSearchMonitor

- **Purpose**: Manage OpenSearch Alerting monitors
- **Key Fields**:
  - `clusterRefs`: Target clusters
  - `monitorName`: Monitor name
  - `monitor`: Monitor definition
- **Short Name**: `osmonitor`

#### OpenSearchNotificationChannel

- **Purpose**: Manage OpenSearch Notifications channels used by monitors
- **Key Fields**:
  - `clusterRefs`: Target clusters
  - `channelID`, `displayName`, `description`, `enabled`: channel identity
  - `type`, `config`: channel type and settings
  - `urlSecretRef`: Secret holding the webhook URL
- **Short Name**: `oschannel`

### 9. OpenSearch Dashboards CRDs (1)

#### OpenSearchDashboardObject

- **Purpose**: Dashboards, visualizations, index patterns and saved searches as code, imported from an NDJSON saved objects export (Git is the source of truth)
- **Key Fields**:
  - `clusterRefs`: Target clusters
  - `tenant`: Dashboards tenant (`global` by default, `private`, or a custom tenant)
  - `source.ndjson` / `source.configMapRef`: The export, inline or from a ConfigMap
  - `resyncInterval`: Period of the forced re-import that reverts UI edits (default `10m`)
  - `prune`: Delete objects removed from the export (default `true`)
- **Status**: managed `objects`, `objectCount`, `tenant`, per-cluster `clusterStatuses`
- **Short Name**: `osdashobj`

### 10. Wazuh 5 CRDs (9, `v1alpha1`, alpha)

These CRDs deploy and operate Wazuh 5.0 clusters. Wazuh 4.x kinds do not apply to a `WazuhClusterV5`.

#### WazuhClusterV5

- **Purpose**: Deploy a Wazuh 5.0 cluster (indexer, manager, dashboard)
- **Key Fields**: `version`, `indexer`, `manager` (master, workers, agent purge, autoscaling), `dashboard`, `credentialsSecretName`, `monitoring`
- **Versions**: from `pkg/versions/wazuh5.go` (5.0.0); no fallback to a neighboring release
- **Short Name**: `wc5`

#### WazuhEnrollmentToken

- **Purpose**: Issue an agent enrollment token
- **Key Fields**: `clusterRef`, `address`, `ttl`, `maxUses`, `secretName`
- **Short Name**: `wet`

#### WazuhBackupV5 / WazuhRestoreV5

- **Purpose**: Back up and restore a Wazuh 5 cluster
- **Key Fields**: `clusterRef`, `components`, `schedule`, `retention`, `storage` (backup); `source`, `preRestoreBackup` (restore)
- **Short Names**: `wbk5`, `wrs5`

#### WazuhIntegrationV5 / WazuhDecoderV5 / WazuhRuleV5 / WazuhKVDB

- **Purpose**: Custom detection content stored in the indexer's Content Manager
- **Key Fields**: `clusterRef`, `title`, `category` (integration); `integrationRef` plus `decoder`, `rule` or `content`
- **Short Names**: `wint5`, `wdec5`, `wrule5`, `wkvdb`

#### WazuhMigration

- **Purpose**: Migrate agents from a Wazuh 4.14 cluster to a Wazuh 5.0 cluster
- **Key Fields**: `source`, `target`, `withRBAC`, `withPassword`, `dryRun`, `script`
- **Short Name**: `wmig`

## Common Type Patterns

### Reference Types

- `WazuhClusterReference`: Cross-CRD reference to WazuhCluster
- `SecretKeyRef`: Reference to Secret key for sensitive data
- `ConfigMapReference`: Reference to ConfigMap data

### Shared Specifications

- `ImageSpec`: Container image configuration (repository, tag, pullPolicy)
- `ResourceRequirements`: CPU/memory requests and limits
- `PersistentVolumeClaimSpec`: Storage configuration
- `TLSConfig`: TLS/certificate settings
- `MonitoringConfig`: Prometheus ServiceMonitor/PodMonitor configuration
- `DrainConfiguration`: Safe scale-down settings (timeout, grace period, drain strategy)

### Status Patterns

All CRDs follow the same status pattern:

```go
type Status struct {
    Conditions []metav1.Condition  // Standard K8s conditions
    Phase      string               // Overall phase (Pending/Running/Ready/Failed)
    // Resource-specific status fields
}
```

**Standard Conditions**:

- `Ready`: Resource is fully operational
- `Progressing`: Changes are being applied
- `Degraded`: Resource is running but degraded
- `Failed`: Irrecoverable error

## CRD Validation

All CRDs use Kubebuilder validation markers:

- `+kubebuilder:validation:Required`: Field is mandatory
- `+kubebuilder:validation:Pattern`: Regex pattern matching
- `+kubebuilder:validation:Minimum`: Numeric minimum
- `+kubebuilder:validation:Enum`: Restricted value set
- `+kubebuilder:default`: Default value if not specified

## Relationships

```text
WazuhCluster (1) ─┬─> (1..N) Manager Pods (master + workers)
                  ├─> (1..N) Indexer Pods (StatefulSet)
                  └─> (1..N) Dashboard Pods (Deployment)

WazuhCluster (1) <──── (0..N) WazuhRule ────> Manager ConfigMaps
WazuhCluster (1) <──── (0..N) WazuhDecoder ─> Manager ConfigMaps
WazuhCluster (1) <──── (0..N) WazuhCDBList ─> Manager lists + ossec.conf <list>
WazuhCluster (1) <──── (0..N) WazuhActiveResponse ─> Manager AR scripts + ossec.conf <command>/<active-response>
WazuhCluster (1) <──── (0..N) WazuhIntegration ─> Manager scripts + ossec.conf <integration>
WazuhCluster (1) <──── (0..N) WazuhAgentGroup ─> Manager Agent Groups + File ConfigMaps
WazuhCluster (1) <──── (0..1) WazuhCertificate ─> TLS Secrets

WazuhCluster (1) <──── (0..N) OpenSearchUser ──┐
WazuhCluster (1) <──── (0..N) OpenSearchRole ──┤─> OpenSearch Security API
WazuhCluster (1) <──── (0..N) OpenSearchRoleMapping ┘

WazuhCluster (1) <──── (0..N) OpenSearchIndex ──┐
WazuhCluster (1) <──── (0..N) OpenSearchIndexTemplate ─┤─> OpenSearch Index API
WazuhCluster (1) <──── (0..N) OpenSearchISMPolicy ─────┘

WazuhCluster (1) <──── (0..N) OpenSearchSnapshotRepository ──┐
WazuhCluster (1) <──── (0..N) OpenSearchSnapshot ────────────┤─> OpenSearch Snapshot API
WazuhCluster (1) <──── (0..N) OpenSearchRestore ─────────────┘

WazuhCluster (1) <──── (0..N) WazuhBackup ──> S3/MinIO (tar archives)
WazuhCluster (1) <──── (0..N) WazuhRestore ─> S3/MinIO (tar archives)
```

## API Group and Versioning

- **API Group**: `resources.wazuh.com`
- **`v1`**: storage and served version of the Wazuh 4.x and shared kinds
- **`v1alpha1`**: storage and served version of the Wazuh 5 kinds (alpha)

## Storage Locations

- **CRD Manifests**: `config/crd/bases/` (generated by controller-gen)
- **Sample Resources**: `docs/usage/examples/` (curated example CRs)
- **Type Definitions**: `api/v1/*_types.go`, `api/v1alpha1/*_types.go`
- **Generated Code**: `api/v1/zz_generated.deepcopy.go`, `api/v1alpha1/zz_generated.deepcopy.go`
