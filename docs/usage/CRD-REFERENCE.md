# Wazuh Operator CRD Reference

Every custom resource the operator manages, with its fields and defaults. For a guided tour, start with the [Quick Start](getting-started/quick-start.md) (Wazuh 4) or [Getting started with Wazuh 5](getting-started/wazuh5.md).

## Wazuh versions

`WazuhCluster` deploys **Wazuh 4.x only** (4.9.0 or later). Wazuh 5 is not an in-place
upgrade of 4.x: it is deployed through its own [`WazuhClusterV5`](#wazuhclusterv5) kind
(alpha), and a `WazuhCluster` refuses a 5.x `spec.version`. A `WazuhCluster` and a
`WazuhClusterV5` cannot share a name in the same namespace.

The CRDs that only work with Wazuh 4.x are in the `wazuh4` category:

```bash
kubectl get wazuh4 -A   # WazuhCluster, WazuhRule, WazuhDecoder, WazuhCDBList, WazuhFilebeat,
                        # WazuhIntegration, WazuhActiveResponse, WazuhBackup, WazuhRestore, WazuhCertificate
kubectl get wc4 -A      # WazuhCluster (also: wc)
```

## Cluster references

Resource CRDs reference the WazuhCluster they apply to via either
`spec.clusterRefs` (list, multi-cluster) or `spec.clusterRef` (single, one-shot
operations). Both forms require `name` **and** `namespace`; cross-namespace
references are supported.

| Form | CRDs |
|------|------|
| `clusterRefs: [{name, namespace}]` (MinItems=1) | WazuhAgentGroup, WazuhRule, WazuhDecoder, WazuhFilebeat, WazuhIntegration, WazuhCDBList, WazuhActiveResponse, WazuhRole, WazuhUser, OpenSearchUser, OpenSearchRole, OpenSearchRoleMapping, OpenSearchTenant, OpenSearchActionGroup, OpenSearchAuthConfig, OpenSearchISMPolicy, OpenSearchIndexTemplate, OpenSearchComponentTemplate, OpenSearchIndex, OpenSearchSnapshotPolicy, OpenSearchSnapshotRepository, OpenSearchSnapshot, OpenSearchRestore, OpenSearchDashboardObject, OpenSearchNotificationChannel, OpenSearchMonitor |
| `clusterRef: {name, namespace}` | WazuhBackup, WazuhRestore, WazuhCertificate |

The OpenSearch CRDs and the Server API CRDs (WazuhUser, WazuhRole, WazuhAgentGroup,
WazuhAgentGroupAssignment) accept an optional `kind` in each `clusterRefs` entry:
`WazuhCluster` (the default) or `WazuhClusterV5`. `spec.files` of a WazuhAgentGroup does
not support `WazuhClusterV5` yet. The other CRDs reference Wazuh 4 clusters only.

```yaml
clusterRefs:
  - name: lab
    namespace: wazuh
    kind: WazuhClusterV5
```

Multi-cluster CRDs report per-target-cluster reconciliation state via
`status.clusterStatuses[]` (each entry: `name`, `namespace`, `phase`,
`lastSyncTime`, `lastAppliedHash`, `message`). The top-level `status.phase`
is the aggregate (`Failed` if any failed, `Pending` if any pending,
`Ready` only when every target is ready).

For OpenSearchSnapshot and OpenSearchRestore the operator currently runs the
one-shot operation against the first entry only; submit a separate CR per
additional cluster when targeting more than one.

## Table of Contents

- [WazuhCluster](#wazuhcluster)
- [WazuhClusterV5](#wazuhclusterv5)
- [WazuhEnrollmentToken](#wazuhenrollmenttoken)
- [WazuhBackupV5 and WazuhRestoreV5](#wazuhbackupv5-and-wazuhrestorev5)
- [Wazuh 5 detection content](#wazuh-5-detection-content)
- [WazuhMigration](#wazuhmigration)
- [OpenSearch Security CRDs](#opensearch-security-crds)
  - [OpenSearchUser](#opensearchuser)
  - [OpenSearchRole](#opensearchrole)
  - [OpenSearchRoleMapping](#opensearchrolemapping)
  - [OpenSearchTenant](#opensearchtenant)
  - [OpenSearchActionGroup](#opensearchactiongroup)
  - [OpenSearchAuthConfig](#opensearchauthconfig)
- [OpenSearch Index Management CRDs](#opensearch-index-management-crds)
  - [OpenSearchIndex](#opensearchindex)
  - [OpenSearchIndexTemplate](#opensearchindextemplate)
  - [OpenSearchComponentTemplate](#opensearchcomponenttemplate)
  - [OpenSearchISMPolicy](#opensearchismpolicy)
  - [OpenSearchSnapshotPolicy](#opensearchsnapshotpolicy)
- [OpenSearch Alerting CRDs](#opensearch-alerting-crds)
  - [OpenSearchNotificationChannel](#opensearchnotificationchannel)
  - [OpenSearchMonitor](#opensearchmonitor)
- [OpenSearch Backup CRDs](#opensearch-backup-crds)
  - [OpenSearchSnapshotRepository](#opensearchsnapshotrepository)
  - [OpenSearchSnapshot](#opensearchsnapshot)
  - [OpenSearchRestore](#opensearchrestore)
- [OpenSearch Dashboards CRDs](#opensearch-dashboards-crds)
  - [OpenSearchDashboardObject](#opensearchdashboardobject)
- [Wazuh Configuration CRDs](#wazuh-configuration-crds)
  - [WazuhRule](#wazuhrule)
  - [WazuhAgentGroup](#wazuhagentgroup)
  - [WazuhAgentGroupAssignment](#wazuhagentgroupassignment)
  - [WazuhDecoder](#wazuhdecoder)
  - [WazuhIntegration](#wazuhintegration)
  - [WazuhCDBList](#wazuhcdblist)
  - [WazuhActiveResponse](#wazuhactiveresponse)
  - [WazuhCertificate](#wazuhcertificate)
  - [WazuhFilebeat](#wazuhfilebeat)
- [Wazuh API RBAC CRDs](#wazuh-api-rbac-crds)
  - [WazuhRole](#wazuhrole)
  - [WazuhUser](#wazuhuser)
- [Wazuh Backup CRDs](#wazuh-backup-crds)
  - [WazuhBackup](#wazuhbackup)
  - [WazuhRestore](#wazuhrestore)

---

## WazuhCluster

The main CRD for deploying a complete Wazuh stack (Manager, Indexer, Dashboard).

**API Group:** `resources.wazuh.com/v1`
**Kind:** `WazuhCluster`
**Short Names:** `wc`, `wc4` · **Category:** `wazuh4`

### Spec Fields

| Field              | Type                                      | Required | Default | Description                   |
| ------------------ | ----------------------------------------- | -------- | ------- | ----------------------------- |
| `version`          | string                                    | **Yes**  | -       | Wazuh 4.x version (format: 4.Y.Z) |
| `storageClassName` | string                                    | No       | -       | Storage class for all PVCs    |
| `imagePullSecrets` | []LocalObjectReference                    | No       | -       | Image pull secrets            |
| `tls`              | [TLSConfig](#tlsconfig)                   | No       | -       | TLS configuration             |
| `monitoring`       | [MonitoringConfig](#monitoringconfig)     | No       | -       | Prometheus monitoring         |
| `drain`            | [DrainConfiguration](#drainconfiguration) | No       | -       | Drain strategy configuration  |
| `manager`          | [ManagerSpec](#managerspec)               | No       | -       | Manager configuration         |
| `indexer`          | [IndexerSpec](#indexerspec)               | No       | -       | Indexer configuration         |
| `dashboard`        | [DashboardSpec](#dashboardspec)           | No       | -       | Dashboard configuration       |

### TLSConfig

| Field        | Type                                    | Required | Default | Description                         |
| ------------ | --------------------------------------- | -------- | ------- | ----------------------------------- |
| `enabled`    | bool                                    | No       | `true`  | Enable TLS                          |
| `certConfig` | [CertificateConfig](#certificateconfig) | No       | -       | Auto-generated certificate settings |
| `hotReload`  | [HotReloadConfig](#hotreloadconfig)     | No       | -       | Hot reload settings                 |

> **Note**: Custom certificates (BYO certs) are supported. See [TLS Configuration](features/tls.md#custom-certificates) for details.

### CertificateConfig

| Field                | Type   | Required | Default      | Description                                             |
| -------------------- | ------ | -------- | ------------ | ------------------------------------------------------- |
| `country` | string | No | `US` | X.509 Country |
| `state` | string | No | `California` | X.509 State |
| `locality` | string | No | `San Francisco` | X.509 Locality |
| `organization` | string | No | `Wazuh` | X.509 Organization |
| `organizationalUnit` | string | No | `Security` | X.509 OU |
| `caValidity` | string | No | `3650d` | CA validity (`3650d` is 10 years) |
| `caRenewalThreshold` | string | No | `60d` | Renew the CA when less than this is left |
| `indexerValidity`, `adminValidity`, `dashboardValidity`, `filebeatValidity` | string | No | `365d` | Validity of each certificate (`365d`, `24h`, `30m`) |
| `indexerRenewalThreshold`, `adminRenewalThreshold`, `dashboardRenewalThreshold`, `filebeatRenewalThreshold` | string | No | `30d` | Renew each certificate when less than this is left |
| `keyAlgorithm` | string | No | `RSA` | `RSA` or `ECDSA` |
| `ecdsaCurve` | string | No | `P256` | Curve when `keyAlgorithm` is `ECDSA` |

### HotReloadConfig

| Field            | Type | Required | Default | Description       |
| ---------------- | ---- | -------- | ------- | ----------------- |
| `enabled`        | bool | No       | `true`  | Enable hot reload |
| `forceAPIReload` | bool | No       | `false` | Force the reload certificates API; ignored on Wazuh >= 4.12 (OpenSearch 2.19+), which reloads automatically and has no such API |

### MonitoringConfig

| Field             | Type                                            | Required | Default | Description             |
| ----------------- | ----------------------------------------------- | -------- | ------- | ----------------------- |
| `enabled`         | bool                                            | No       | `false` | Enable monitoring       |
| `wazuhExporter`   | [WazuhExporterConfig](#wazuhexporterconfig)     | No       | -       | Wazuh exporter sidecar  |
| `indexerExporter` | [IndexerExporterConfig](#indexerexporterconfig) | No       | -       | OpenSearch plugin       |
| `serviceMonitor`  | [ServiceMonitorConfig](#servicemonitorconfig)   | No       | -       | ServiceMonitor settings |

### DrainConfiguration

Configuration for safe scale-down operations. See [Drain Strategy](features/drain-strategy.md) for detailed documentation.

| Field     | Type                                      | Required | Default | Description                           |
| --------- | ----------------------------------------- | -------- | ------- | ------------------------------------- |
| `dryRun`  | bool                                      | No       | `false` | Preview mode without making changes   |
| `indexer` | [IndexerDrainConfig](#indexerdrainconfig) | No       | -       | Indexer drain settings                |
| `manager` | [ManagerDrainConfig](#managerdrainconfig) | No       | -       | Manager drain settings                |
| `retry`   | [DrainRetryConfig](#drainretryconfig)     | No       | -       | Retry configuration for failed drains |

### IndexerDrainConfig

| Field                   | Type     | Required | Default | Description                          |
| ----------------------- | -------- | -------- | ------- | ------------------------------------ |
| `timeout`               | Duration | No       | `30m`   | Maximum time for shard relocation    |
| `healthCheckInterval`   | Duration | No       | `10s`   | Interval between shard status checks |
| `minGreenHealthTimeout` | Duration | No       | `5m`    | Wait time for cluster green health   |

### ManagerDrainConfig

| Field                | Type     | Required | Default | Description                         |
| -------------------- | -------- | -------- | ------- | ----------------------------------- |
| `timeout`            | Duration | No       | `15m`   | Maximum time for queue drain        |
| `queueCheckInterval` | Duration | No       | `5s`    | Interval between queue depth checks |
| `gracePeriod`        | Duration | No       | `30s`   | Wait time after queue is empty      |

### DrainRetryConfig

| Field               | Type     | Required | Default | Description                      |
| ------------------- | -------- | -------- | ------- | -------------------------------- |
| `maxAttempts`       | int32    | No       | `3`     | Maximum retry attempts           |
| `initialDelay`      | Duration | No       | `5m`    | Initial delay before first retry |
| `backoffMultiplier` | float64  | No       | `2.0`   | Exponential backoff factor       |
| `maxDelay`          | Duration | No       | `30m`   | Maximum delay between retries    |

### WazuhExporterConfig

| Field          | Type                 | Required | Default                              | Description         |
| -------------- | -------------------- | -------- | ------------------------------------ | ------------------- |
| `enabled`      | bool                 | No       | `false`                                              | Enable exporter                                  |
| `image`        | string               | No       | `ghcr.io/maximewewer/wazuh-prometheus-exporter:2026.12.1` | Exporter image                                 |
| `port`         | int32                | No       | `9555`                                               | Metrics port                                     |
| `apiProtocol`  | string               | No       | `https`                                              | API protocol (builds the Wazuh API URL)          |
| `apiVerifySSL` | bool                 | No       | `true`                                               | Verify Wazuh API TLS cert (false skips verify)   |
| `apiCASecretRef` | SecretKeyRef       | No       | cluster common CA                                    | CA bundle to verify the API cert (when apiVerifySSL=true); defaults to the manager certs `ca.crt` |
| `logLevel`     | string               | No       | `info`                                               | Log level (trace/debug/info/warn/error)          |
| `cacheTTL`     | string               | No       | 2 × ServiceMonitor interval                          | Metrics cache TTL (WAZUH_CACHE_TTL, 5s–5m); the exporter's 30s without a ServiceMonitor |
| `cacheMaxStale` | string              | No       | exporter's 2m                                        | Serve a cached response this long past the TTL while it refreshes in the background (WAZUH_CACHE_MAX_STALE, 0–1h) |
| `backgroundFetchTimeout` | string     | No       | exporter's 30s                                       | Time budget of a background cache refresh (WAZUH_BACKGROUND_FETCH_TIMEOUT, 1s–5m) |
| `scrapeTimeout` | string              | No       | exporter's 10s                                       | Time budget of the Wazuh API calls of one scrape; keep it below the ServiceMonitor scrapeTimeout (WAZUH_SCRAPE_TIMEOUT) |
| `startupGrace` | string               | No       | `60s`                                                | Quiet-startup window (warn vs error) for a slow Wazuh API; 0–10m |
| `resources`    | ResourceRequirements | No       | -                                                    | Container resources                              |

### IndexerExporterConfig

| Field     | Type   | Required | Default | Description     |
| --------- | ------ | -------- | ------- | --------------- |
| `enabled` | bool   | No       | `false` | Enable exporter |
| `version` | string | No       | Auto    | Plugin version  |

### ServiceMonitorConfig

| Field           | Type              | Required | Default | Description           |
| --------------- | ----------------- | -------- | ------- | --------------------- |
| `enabled`       | bool              | No       | `false` | Create ServiceMonitor |
| `labels`        | map[string]string | No       | -       | ServiceMonitor labels |
| `interval`      | string            | No       | `30s`   | Scrape interval       |
| `scrapeTimeout` | string            | No       | `10s`   | Scrape timeout        |

### ManagerSpec

| Field                         | Type                                          | Required | Default | Description                      |
| ----------------------------- | --------------------------------------------- | -------- | ------- | -------------------------------- |
| `image`                       | [ImageSpec](#imagespec)                       | No       | -       | Image override                   |
| `clusterKeySecretRef`         | SecretKeySelector                             | No       | -       | Cluster key secret               |
| `apiCredentials`              | [CredentialsSecretRef](#credentialssecretref) | No       | -       | API credentials                  |
| `api`                         | [WazuhAPIServerSpec](#wazuhapiserverspec)     | No       | -       | Wazuh API server settings        |
| `authdPasswordSecretRef`      | SecretKeySelector                             | No       | -       | Authd password                   |
| `filebeatSSLVerificationMode` | string                                        | No       | `full`  | SSL mode (full/none/certificate) |
| `config`                      | [WazuhConfigSpec](#wazuhconfigspec)           | No       | -       | OSSEC configuration              |
| `logRotation`                 | [LogRotationSpec](#logrotationspec)           | No       | -       | Log rotation CronJob             |
| `agentPurge`                  | [AgentPurgeSpec](#agentpurgespec)             | No       | -       | Stale-agent purge CronJob        |
| `master`                      | [MasterSpec](#masterspec)                     | **Yes**  | -       | Master node config               |
| `workers`                     | [WorkerSpec](#workerspec)                     | **Yes**  | -       | Worker nodes config              |

### WazuhAPIServerSpec

Settings the operator writes to the Wazuh API `api.yaml` on every manager node (master and workers), at pod start, through the `seed-api-config` init container. `api.yaml` lives on the manager PVC: without this field it keeps the image defaults it was seeded with.

| Field                   | Type  | Required | Default | Description                                                                                       |
| ----------------------- | ----- | -------- | ------- | ------------------------------------------------------------------------------------------------- |
| `requestTimeoutSeconds` | int32 | No       | -       | API `intervals.request_timeout` (5 to 25 s; Wazuh default 10). Changing it rolls the manager pods |

Before installing a WazuhRule or WazuhDecoder, the operator asks the master API to validate the configuration, which loads the whole ruleset. On a large ruleset this can exceed the 10 s default and the API answers error 3021 ("Timeout executing API request"): the CR then stays `Pending` and is retried, it is not marked `Failed`. Raise `requestTimeoutSeconds` when the operator logs these timeouts repeatedly. The value is capped at 25 s, under the operator's own 30 s API client timeout.

The operator owns a `# BEGIN wazuh-operator intervals` block in `api.yaml`. If `api.yaml` already has an `intervals:` section written by hand, it is left untouched and the init container logs a warning.

```yaml
spec:
  manager:
    api:
      requestTimeoutSeconds: 20
```

### LogRotationSpec

| Field             | Type     | Required | Default                  | Description                                                               |
| ----------------- | -------- | -------- | ------------------------ | ------------------------------------------------------------------------- |
| `enabled`         | bool     | No       | `false`                  | Enable log rotation CronJob                                               |
| `schedule`        | string   | No       | `0 0 * * 1`              | Cron schedule (default: weekly on Monday at midnight)                     |
| `retentionDays`   | int32    | No       | `7`                      | Days to retain log files                                                  |
| `maxFileSizeMB`   | int32    | No       | `0`                      | Max file size in MB (0 = disabled)                                        |
| `combinationMode` | string   | No       | `or`                     | How age/size filters combine: `or` (delete if old OR large), `and` (both) |
| `paths`           | []string | No       | alerts/, archives/       | Log paths to clean                                                        |
| `image`           | string   | No       | `bitnami/kubectl:latest` | kubectl image for CronJob                                                 |

### AgentPurgeSpec

Configures a CronJob (managed by the operator) that periodically deletes stale agents via the Wazuh Manager API (`DELETE /agents?agents_list=all&status=<status>&older_than=<X>d`). The job curls the manager master service directly and reads the API credentials from the operator-managed secret, so no extra RBAC is required.

> **Destructive:** purging deletes an agent's registration on the manager. A purged agent must **re-enroll** to reappear. Always run with `dryRun: true` first to review which agents match before enabling real deletion. The manager itself (agent id `000`) is never matched by the status/`older_than` filters.

| Field              | Type     | Required | Default                | Description                                                                          |
| ------------------ | -------- | -------- | ---------------------- | ------------------------------------------------------------------------------------ |
| `enabled`          | bool     | No       | `false`                | Enable the stale-agent purge CronJob                                                  |
| `schedule`         | string   | No       | `0 3 * * *`            | Cron schedule (default: daily at 03:00)                                               |
| `disconnectedDays` | int32    | No       | `30`                   | Minimum age in days (`older_than`) an agent must be stale before being purged (min 1) |
| `statuses`         | []string | No       | `["disconnected"]`     | Agent states to purge: `disconnected`, `never_connected`                              |
| `dryRun`           | bool     | No       | `false`                | List agents that WOULD be deleted without deleting anything                           |
| `image`            | string   | No       | `curlimages/curl:latest` | curl-capable image for the CronJob                                                  |

### WazuhConfigSpec

| Field                  | Type                                  | Required | Default | Description                 |
| ---------------------- | ------------------------------------- | -------- | ------- | --------------------------- |
| `global`               | [OSSECGlobalSpec](#ossecglobalspec)       | No       | -       | Global section              |
| `alerts`               | [OSSECAlertsSpec](#ossecalertsspec)       | No       | -       | Alerts section              |
| `logging`              | [OSSECLoggingSpec](#ossecloggingspec)     | No       | -       | Logging section             |
| `remote`               | [OSSECRemoteSpec](#ossecremotespec)       | No       | -       | Remote section              |
| `auth`                 | [OSSECAuthSpec](#ossecauthspec)           | No       | -       | Auth section                |
| `ruleset`              | [OSSECRulesetSpec](#ossecrulesetspec)     | No       | -       | Ruleset section             |

### OSSECGlobalSpec

| Field                          | Type   | Required | Default | Description             |
| ------------------------------ | ------ | -------- | ------- | ----------------------- |
| `jsonoutOutput`                | bool   | No       | `true`  | JSON output             |
| `alertsLog`                    | bool   | No       | `true`  | Enable alerts.log       |
| `logAll`                       | bool   | No       | `false` | Log all events          |
| `logAllJson`                   | bool   | No       | `false` | Log all in JSON         |
| `emailNotification`            | bool   | No       | `false` | Email notifications     |
| `smtpServer`                   | string | No       | -       | SMTP server             |
| `emailFrom`                    | string | No       | -       | From address            |
| `emailTo`                      | string | No       | -       | To address              |
| `emailMaxPerHour`              | int    | No       | `12`    | Max emails/hour         |
| `agentsDisconnectionTime`      | string | No       | `10m`   | Disconnection time      |
| `agentsDisconnectionAlertTime` | string | No       | `0`     | Alert time (0=disabled) |

### OSSECAlertsSpec

| Field             | Type | Required | Default | Description            |
| ----------------- | ---- | -------- | ------- | ---------------------- |
| `logAlertLevel`   | int  | No       | `3`     | Min log level (0-16)   |
| `emailAlertLevel` | int  | No       | `12`    | Min email level (0-16) |

### OSSECLoggingSpec

| Field       | Type   | Required | Default | Description                               |
| ----------- | ------ | -------- | ------- | ----------------------------------------- |
| `logFormat` | string | No       | `plain` | Log format: `plain`, `json`, `plain,json` |

### OSSECRemoteSpec

| Field        | Type   | Required | Default  | Description        |
| ------------ | ------ | -------- | -------- | ------------------ |
| `connection` | string | No       | `secure` | Connection type    |
| `port`       | int    | No       | `1514`   | Port               |
| `protocol`   | string | No       | `tcp`    | Protocol (tcp/udp) |
| `queueSize`  | int    | No       | `131072` | Queue size         |

### OSSECAuthSpec

| Field                 | Type         | Required | Default | Description      |
| --------------------- | ------------ | -------- | ------- | ---------------- |
| `disabled`            | bool                                          | No       | `false` | Disable authd    |
| `port`                | int                                           | No       | `1515`  | Port             |
| `useSourceIP`         | bool                                          | No       | `false` | Use source IP    |
| `purge`               | bool                                          | No       | `true`  | Purge old keys   |
| `usePassword`         | bool                                          | No       | `false` | Require password |
| `passwordSecretRef`   | SecretKeyRef                                  | No       | -       | Password secret  |
| `enabledOnMasterOnly` | bool                                          | No       | `true`  | Master only      |
| `force`               | [OSSECAuthForceSpec](#ossecauthforcespec)      | No       | -       | Agent replacement policy |

### OSSECAuthForceSpec

Controls agent replacement when duplicate names or IP addresses are detected. All configured conditions must be satisfied to perform the replacement. If omitted, the `<force>` block is not generated (Wazuh defaults apply).

| Field                     | Type   | Required | Default | Description                                                                 |
| ------------------------- | ------ | -------- | ------- | --------------------------------------------------------------------------- |
| `enabled`                 | bool   | No       | `true`  | Toggle forced insertion on duplicate name/IP                                |
| `disconnectedTime`        | string | No       | `1h`    | Min time agent must be disconnected before replacement (e.g. `0`, `30m`, `1h`, `1d`) |
| `disconnectedTimeEnabled` | bool   | No       | `true`  | Toggle the disconnected time condition                                      |
| `afterRegistrationTime`   | string | No       | `1h`    | Min time since registration before replacement (e.g. `0`, `30m`, `1h`)     |
| `keyMismatch`             | bool   | No       | `true`  | Replace when agent key differs from registered key                          |

### OSSECRulesetSpec

Configures the `<ruleset>` section of `ossec.conf`, which tells Wazuh where to load rules, decoders, and CDB lists from. Default directories include both built-in (`ruleset/`) and custom (`etc/`) paths.

| Field             | Type     | Required | Default                              | Description                                        |
| ----------------- | -------- | -------- | ------------------------------------ | -------------------------------------------------- |
| `ruleDirs`        | []string | No       | `["ruleset/rules", "etc/rules"]`     | Directories to load rules from                     |
| `decoderDirs`     | []string | No       | `["ruleset/decoders", "etc/decoders"]` | Directories to load decoders from                |
| `ruleExcludes`    | []string | No       | `[]`                                 | Rule files to exclude from loading                 |
| `decoderExcludes` | []string | No       | `[]`                                 | Decoder files to exclude from loading              |
| `lists`           | []string | No       | `[]`                                 | CDB list files to load (without `.cdb` extension)  |

### MasterSpec

| Field                      | Type                              | Required | Default | Description             |
| -------------------------- | --------------------------------- | -------- | ------- | ----------------------- |
| `storageSize`              | string                            | No       | `50Gi`  | Storage size of the default `wazuh-data` PVC |
| `storageClass`             | \*string                          | No       | -       | StorageClass for the default `wazuh-data` PVC (else cluster-level `storageClassName`) |
| `volumeClaims`             | [][ManagerVolumeClaim](#managervolumeclaim) | No | -    | Per-path dedicated PVCs (e.g. put `queue/db` SQLite on block storage) |
| `resources`                | ResourceRequirements              | No       | -       | Resources               |
| `service`                  | [ServiceSpec](#servicespec)       | No       | -       | Service config          |
| `nodeSelector`             | map[string]string                 | No       | -       | Node selector           |
| `tolerations`              | []Toleration                      | No       | -       | Tolerations             |
| `affinity`                 | Affinity                          | No       | -       | Affinity rules          |
| `extraConfig`              | string                            | No       | -       | Extra ossec.conf XML    |
| `localInternalOptions`     | string                            | No       | -       | local_internal_options.conf |
| `extraVolumes`             | []Volume                          | No       | -       | Extra volumes           |
| `extraVolumeMounts`        | []VolumeMount                     | No       | -       | Extra mounts            |
| `extraInitContainers`      | []Container                       | No       | -       | Extra init containers   |
| `extraContainers`          | []Container                       | No       | -       | Extra sidecar containers|
| `podAnnotations`           | map[string]string                 | No       | -       | Pod annotations         |
| `annotations`              | map[string]string                 | No       | -       | StatefulSet annotations |
| `ingress`                  | [IngressSpec](#ingressspec)       | No       | -       | Ingress config          |
| `gatewayAPI`               | [GatewayAPISpec](#gatewayapispec) | No       | -       | Gateway API config      |
| `env`                      | []EnvVar                          | No       | -       | Environment variables   |
| `envFrom`                  | []EnvFromSource                   | No       | -       | Env from sources        |
| `securityContext`          | PodSecurityContext                | No       | -       | Pod security            |
| `containerSecurityContext` | SecurityContext                   | No       | -       | Container security      |
| `serviceAccount`           | [ServiceAccountConfig](#serviceaccountconfig) | No       | -       | ServiceAccount config   |

### WorkerSpec

Includes all fields from [MasterSpec](#masterspec) (including `extraVolumes`, `extraVolumeMounts`, `extraInitContainers`, `extraContainers`, `serviceAccount`), plus:

| Field                 | Type                                | Required | Default | Description               |
| --------------------- | ----------------------------------- | -------- | ------- | ------------------------- |
| `replicas`            | int32                               | No       | `2`     | Number of workers         |
| `podDisruptionBudget` | [PDBSpec](#pdbspec)                 | No       | -       | PDB config                |
| `overrides`           | [][WorkerOverride](#workeroverride) | No       | -       | Per-pod overrides         |
| `hpa`                 | [HPASpec](#hpaspec)                 | No       | -       | Horizontal Pod Autoscaler |

### WorkerOverride

| Field         | Type   | Required | Default | Description                  |
| ------------- | ------ | -------- | ------- | ---------------------------- |
| `index`       | int32  | **Yes**  | -       | Worker index (0-based)       |
| `extraConfig` | string | No       | -       | Extra config for this worker |
| `description` | string | No       | -       | Description                  |

### ManagerVolumeClaim

Declares a dedicated PVC for a specific path under `/var/ossec`, carved out of the default `wazuh-data` volume. Available on both `manager.master.volumeClaims` and `manager.workers.volumeClaims`. The primary use case is placing the Wazuh SQLite databases (`/var/ossec/queue/db` — `global.db` and per-agent DBs) on **block/local** storage while the rest stays on the default class, because SQLite corrupts on network filesystems (NFS and friends).

| Field          | Type     | Required | Default         | Description                                                              |
| -------------- | -------- | -------- | --------------- | ------------------------------------------------------------------------ |
| `path`         | string   | **Yes**  | -               | Absolute directory under `/var/ossec` mounted as the whole PVC (no subPath), e.g. `/var/ossec/queue/db` |
| `size`         | string   | **Yes**  | -               | Requested storage size (e.g. `5Gi`)                                      |
| `storageClass` | \*string | No       | -               | StorageClass for this PVC (else the master/worker `storageClass`, then cluster-level) |
| `accessMode`   | string   | No       | `ReadWriteOnce` | One of `ReadWriteOnce`, `ReadWriteMany`, `ReadWriteOncePod`              |

**Behavior**

- **Default volume unchanged.** Everything not explicitly split stays on the `wazuh-data` PVC (`storageSize`/`storageClass`). An empty `volumeClaims` is the current single-PVC behavior (backward compatible).
- **Automatic in-cluster migration (forward).** On first introduction of a split path, a `migrate-data` init container copies the existing data from `wazuh-data` into the new PVC once (idempotent via a `.migrated` marker). A new volume holding only `lost+found` counts as empty. If the copy fails (e.g. full disk), the init container fails and the pod does not start; the next attempt copies again. The source is **never deleted** (implicit backup); the `wazuh-data` volume does not shrink.
- **Automatic in-cluster migration (reverse).** When a path is **removed** from `volumeClaims`, during the recreation window (StatefulSet absent, PVCs detached) the operator runs a one-shot Job that copies the dedicated PVC's current data **back into `wazuh-data`** at its original subPath, then **deletes** the now-orphaned PVC. No data is stranded. If the Job fails, the PVC is kept for manual recovery (a `ReverseMigrationFailed` event is emitted).
- **Recreation on layout change.** Adding/removing a path, or changing a `storageClass`/`accessMode`, recreates the manager StatefulSet (VolumeClaimTemplates are immutable). The `wazuh-data` PVC (holding `client.keys`) is always **preserved** and re-adopted. This causes **downtime** for the master (single replica); workers roll per replica.
- **Per-path expansion.** Increasing a `size` (the default `storageSize` or any per-path `size`) is applied **in place** (no recreation): the operator resizes each PVC to its own declared size, provided its StorageClass has `allowVolumeExpansion: true`. Shrinking is rejected by Kubernetes.
- **Caveats.** Splitting `/var/ossec/etc` moves `client.keys` onto the dedicated PVC (use reliable storage). `/var/ossec/api/configuration` is seeded into `wazuh-data` and is not supported as a dedicated PVC (webhook warns).

**Example** — put SQLite on block storage, keep the rest on NFS:

```yaml
spec:
  storageClassName: nfs           # default class for the bulk of /var/ossec
  manager:
    master:
      storageSize: 10Gi
      volumeClaims:
        - path: /var/ossec/queue/db  # SQLite (global.db, per-agent DBs)
          size: 5Gi
          storageClass: block        # reliable block/local storage
          accessMode: ReadWriteOnce
    workers:
      storageSize: 10Gi
      volumeClaims:
        - path: /var/ossec/queue/db
          size: 5Gi
          storageClass: block
```

### IndexerSpec

| Field                      | Type                                          | Required | Default            | Description                                                        |
| -------------------------- | --------------------------------------------- | -------- | ------------------ | ------------------------------------------------------------------ |
| `replicas`                 | int32                                         | No       | `3`                | Number of replicas (simple mode)                                   |
| `nodePools`                | [][IndexerNodePoolSpec](#indexernodepoolspec) | No       | -                  | NodePools for advanced topology (mutually exclusive with replicas) |
| `storageSize`              | string                                        | No       | `50Gi`             | Storage size                                                       |
| `javaOpts`                 | string                                        | No       | `-Xms1g -Xmx1g...` | Java options                                                       |
| `image`                    | [ImageSpec](#imagespec)                       | No       | -                  | Image override                                                     |
| `resources`                | ResourceRequirements                          | No       | -                  | Resources                                                          |
| `credentials`              | [CredentialsSecretRef](#credentialssecretref) | No       | -                  | Admin credentials                                                  |
| `service`                  | [ServiceSpec](#servicespec)                   | No       | -                  | Service config                                                     |
| `nodeSelector`             | map[string]string                             | No       | -                  | Node selector                                                      |
| `tolerations`              | []Toleration                                  | No       | -                  | Tolerations                                                        |
| `affinity`                 | Affinity                                      | No       | -                  | Affinity rules                                                     |
| `podDisruptionBudget`      | [PDBSpec](#pdbspec)                           | No       | -                  | PDB config                                                         |
| `annotations`              | map[string]string                             | No       | -                  | StatefulSet annotations                                            |
| `podAnnotations`           | map[string]string                             | No       | -                  | Pod annotations                                                    |
| `ingress`                  | [IngressSpec](#ingressspec)                   | No       | -                  | Ingress config                                                     |
| `gatewayAPI`               | [GatewayAPISpec](#gatewayapispec)             | No       | -                  | Gateway API config                                                 |
| `updateStrategy`           | string                                        | No       | `RollingUpdate`    | `RollingUpdate` (Kubernetes) or `OnDelete` (operator-driven)      |
| `extraVolumes`             | []Volume                                      | No       | -                  | Extra volumes                                                      |
| `extraVolumeMounts`        | []VolumeMount                                 | No       | -                  | Extra volume mounts                                                |
| `extraInitContainers`      | []Container                                   | No       | -                  | Extra init containers                                              |
| `extraContainers`          | []Container                                   | No       | -                  | Extra sidecar containers                                           |
| `env`                      | []EnvVar                                      | No       | -                  | Environment variables                                              |
| `envFrom`                  | []EnvFromSource                               | No       | -                  | Env from sources                                                   |
| `securityContext`          | PodSecurityContext                            | No       | -                  | Pod security                                                       |
| `containerSecurityContext` | SecurityContext                               | No       | -                  | Container security                                                 |
| `antiAffinity`             | [AntiAffinitySpec](#antiaffinityspec)         | No       | -                  | Pod anti-affinity for HA                                           |
| `hpa`                      | [HPASpec](#hpaspec)                           | No       | -                  | Horizontal Pod Autoscaler (use with caution for StatefulSet)       |
| `repositoryPlugins`        | [][RepositoryPluginConfig](#repositorypluginconfig) | No | -                  | Auto-install OpenSearch repository plugins + keystore              |
| `serviceAccount`           | [ServiceAccountConfig](#serviceaccountconfig)       | No       | -                  | ServiceAccount for cloud identity integrations                     |

> **Note**: `replicas` and `nodePools` are mutually exclusive. Use `replicas` for simple mode (all nodes have all roles) or `nodePools` for advanced mode (dedicated node roles). See [Advanced Indexer Topology](features/advanced-indexer-topology.md) for details.

### IndexerNodePoolSpec

Configuration for a nodePool in advanced indexer topology mode. Each nodePool becomes a separate StatefulSet with its own configuration.

| Field            | Type                 | Required | Default | Description                                    |
| ---------------- | -------------------- | -------- | ------- | ---------------------------------------------- |
| `name`           | string               | **Yes**  | -       | Unique name for the nodePool (DNS-compatible)  |
| `replicas`       | int32                | **Yes**  | -       | Number of replicas in this pool                |
| `roles`          | []IndexerNodeRole    | **Yes**  | -       | OpenSearch node roles                          |
| `attributes`     | map[string]string    | No       | -       | Node attributes for shard allocation awareness |
| `storageSize`    | string               | No       | `50Gi`  | Storage size for this pool                     |
| `storageClass`   | \*string             | No       | -       | StorageClass for this pool                     |
| `javaOpts`       | string               | No       | -       | Java options for this pool                     |
| `resources`      | ResourceRequirements | No       | -       | Resource requests/limits                       |
| `nodeSelector`   | map[string]string    | No       | -       | Kubernetes node selector                       |
| `tolerations`    | []Toleration         | No       | -       | Kubernetes tolerations                         |
| `affinity`       | \*Affinity           | No       | -       | Kubernetes affinity rules                      |
| `annotations`         | map[string]string    | No       | -       | StatefulSet annotations                        |
| `podAnnotations`      | map[string]string    | No       | -       | Pod annotations                                |
| `extraVolumes`        | []Volume             | No       | -       | Extra volumes                                  |
| `extraVolumeMounts`   | []VolumeMount        | No       | -       | Extra volume mounts                            |
| `extraInitContainers` | []Container          | No       | -       | Extra init containers                          |
| `extraContainers`     | []Container          | No       | -       | Extra sidecar containers                       |
| `serviceAccount`      | [ServiceAccountConfig](#serviceaccountconfig) | No       | -       | SA config (inherits from indexer if nil)     |

### IndexerNodeRole

Valid values for OpenSearch node roles:

| Role                    | Description                                           |
| ----------------------- | ----------------------------------------------------- |
| `cluster_manager`       | Manages cluster state and metadata (minimum 3 needed) |
| `data`                  | Stores data and executes search/indexing              |
| `ingest`                | Pre-processes documents before indexing               |
| `search`                | Dedicated search nodes                                |
| `ml`                    | Machine learning workloads                            |
| `remote_cluster_client` | Cross-cluster search support                          |
| `coordinating_only`     | Routes requests, aggregates results (no data)         |

### DashboardSpec

| Field                      | Type                              | Required | Default | Description               |
| -------------------------- | --------------------------------- | -------- | ------- | ------------------------- |
| `replicas`                 | int32                             | No       | `2`     | Number of replicas        |
| `enableSSL`                | bool                              | No       | `true`  | Enable SSL for dashboard  |
| `image`                    | [ImageSpec](#imagespec)           | No       | -       | Image override            |
| `resources`                | ResourceRequirements              | No       | -       | Resources                 |
| `wazuhPlugin`              | object                            | No       | -       | Wazuh plugin config       |
| `service`                  | [ServiceSpec](#servicespec)       | No       | -       | Service config            |
| `nodeSelector`             | map[string]string                 | No       | -       | Node selector             |
| `tolerations`              | []Toleration                      | No       | -       | Tolerations               |
| `affinity`                 | Affinity                          | No       | -       | Affinity rules            |
| `podDisruptionBudget`      | [PDBSpec](#pdbspec)               | No       | -       | PDB config                |
| `annotations`              | map[string]string                 | No       | -       | Deployment annotations    |
| `podAnnotations`           | map[string]string                 | No       | -       | Pod annotations           |
| `ingress`                  | [IngressSpec](#ingressspec)       | No       | -       | Ingress config            |
| `gatewayAPI`               | [GatewayAPISpec](#gatewayapispec) | No       | -       | Gateway API config        |
| `env`                      | []EnvVar                          | No       | -       | Environment variables     |
| `envFrom`                  | []EnvFromSource                   | No       | -       | Env from sources          |
| `extraVolumes`             | []Volume                          | No       | -       | Extra volumes             |
| `extraVolumeMounts`        | []VolumeMount                     | No       | -       | Extra volume mounts       |
| `extraInitContainers`      | []Container                       | No       | -       | Extra init containers     |
| `extraContainers`          | []Container                       | No       | -       | Extra sidecar containers  |
| `securityContext`          | PodSecurityContext                | No       | -       | Pod security              |
| `containerSecurityContext` | SecurityContext                   | No       | -       | Container security        |
| `hpa`                      | [HPASpec](#hpaspec)               | No       | -       | Horizontal Pod Autoscaler |
| `serviceAccount`           | [ServiceAccountConfig](#serviceaccountconfig) | No       | -       | ServiceAccount config   |

### Common Types

#### ImageSpec

| Field        | Type   | Required | Default        | Description      |
| ------------ | ------ | -------- | -------------- | ---------------- |
| `repository` | string | No       | -              | Image repository |
| `tag`        | string | No       | -              | Image tag        |
| `pullPolicy` | string | No       | `IfNotPresent` | Pull policy      |

#### ServiceSpec

| Field            | Type              | Required | Default     | Description  |
| ---------------- | ----------------- | -------- | ----------- | ------------ |
| `type`           | string            | No       | `ClusterIP` | Service type |
| `annotations`    | map[string]string | No       | -           | Annotations  |
| `loadBalancerIP` | string            | No       | -           | LB IP        |
| `nodePort`       | int32             | No       | -           | Node port    |
| `ports`          | []ServicePortSpec | No       | -           | Custom ports |

#### ServiceAccountConfig

Configuration for component ServiceAccounts. Supports cloud identity integrations (GKE Workload Identity, AWS IRSA, Azure Workload Identity).

| Field         | Type              | Required | Default | Description                                                                                 |
| ------------- | ----------------- | -------- | ------- | ------------------------------------------------------------------------------------------- |
| `create`      | bool              | No       | `false` | If true, the operator creates and manages the ServiceAccount                                |
| `name`        | string            | No       | -       | SA name. Auto-generated as `{cluster}-{component}` if empty and `create=true`               |
| `annotations` | map[string]string | No       | -       | SA annotations (e.g., `iam.gke.io/gcp-service-account`, `eks.amazonaws.com/role-arn`)       |
| `labels`      | map[string]string | No       | -       | SA labels (e.g., `azure.workload.identity/use: "true"`)                                     |

#### IngressSpec

| Field              | Type              | Required | Default | Description    |
| ------------------ | ----------------- | -------- | ------- | -------------- |
| `enabled`          | bool              | No       | `false` | Enable ingress |
| `ingressClassName` | string            | No       | -       | Ingress class  |
| `annotations`      | map[string]string | No       | -       | Annotations    |
| `hosts`            | []IngressHost     | No       | -       | Host rules     |
| `tls`              | []IngressTLS      | No       | -       | TLS config     |

#### PDBSpec

| Field            | Type  | Required | Default | Description     |
| ---------------- | ----- | -------- | ------- | --------------- |
| `enabled`        | bool  | No       | `false` | Enable PDB      |
| `maxUnavailable` | int32 | No       | -       | Max unavailable |
| `minAvailable`   | int32 | No       | -       | Min available   |

#### CredentialsSecretRef

| Field               | Type                                    | Required | Default    | Description                         |
| ------------------- | --------------------------------------- | -------- | ---------- | ----------------------------------- |
| `secretName`        | string                                  | No       | -          | Native K8s Secret name              |
| `externalSecretRef` | [ExternalSecretRef](#externalsecretref) | No       | -          | External Secrets Operator reference |
| `usernameKey`       | string                                  | No       | `username` | Username key in secret              |
| `passwordKey`       | string                                  | No       | `password` | Password key in secret              |

> **Note:** Use either `secretName` for native K8s Secrets or `externalSecretRef` for External Secrets Operator (ESO) integration.

#### ExternalSecretRef

Support for External Secrets Operator (ESO) to integrate with Vault, AWS Secrets Manager, Azure Key Vault, etc.

| Field             | Type                                          | Required | Default | Description                              |
| ----------------- | --------------------------------------------- | -------- | ------- | ---------------------------------------- |
| `name`            | string                                        | **Yes**  | -       | ExternalSecret name (creates K8s Secret) |
| `namespace`       | string                                        | No       | -       | Namespace (defaults to parent resource)  |
| `secretStoreRef`  | [SecretStoreReference](#secretstorereference) | No       | -       | SecretStore or ClusterSecretStore ref    |
| `remoteRef`       | [RemoteSecretRef](#remotesecretref)           | No       | -       | Remote secret location in provider       |
| `refreshInterval` | string                                        | No       | `1h`    | Sync interval (e.g., "1h", "30m")        |

#### SecretStoreReference

| Field  | Type   | Required | Default       | Description                                 |
| ------ | ------ | -------- | ------------- | ------------------------------------------- |
| `name` | string | **Yes**  | -             | SecretStore or ClusterSecretStore name      |
| `kind` | string | No       | `SecretStore` | Kind: `SecretStore` or `ClusterSecretStore` |

#### RemoteSecretRef

| Field      | Type   | Required | Default | Description                               |
| ---------- | ------ | -------- | ------- | ----------------------------------------- |
| `key`      | string | **Yes**  | -       | Key/path in external provider             |
| `property` | string | No       | -       | Specific property within the secret       |
| `version`  | string | No       | -       | Version of the secret (provider-specific) |

#### HPASpec

Configuration for Horizontal Pod Autoscaler (supported on Dashboard, Workers, Indexer).

| Field                               | Type                        | Required | Default | Description                       |
| ----------------------------------- | --------------------------- | -------- | ------- | --------------------------------- |
| `enabled`                           | bool                        | No       | `false` | Enable HPA                        |
| `minReplicas`                       | \*int32                     | No       | `1`     | Minimum replicas                  |
| `maxReplicas`                       | int32                       | No       | `10`    | Maximum replicas                  |
| `targetCPUUtilizationPercentage`    | \*int32                     | No       | `80`    | Target CPU utilization (1-100)    |
| `targetMemoryUtilizationPercentage` | \*int32                     | No       | -       | Target memory utilization (1-100) |
| `behavior`                          | [HPABehavior](#hpabehavior) | No       | -       | Scaling behavior configuration    |

#### HPABehavior

| Field       | Type                                | Required | Default | Description              |
| ----------- | ----------------------------------- | -------- | ------- | ------------------------ |
| `scaleDown` | [HPAScalingRules](#hpascalingrules) | No       | -       | Scale down configuration |
| `scaleUp`   | [HPAScalingRules](#hpascalingrules) | No       | -       | Scale up configuration   |

#### HPAScalingRules

| Field                        | Type    | Required | Default | Description                                |
| ---------------------------- | ------- | -------- | ------- | ------------------------------------------ |
| `stabilizationWindowSeconds` | \*int32 | No       | -       | Stabilization window (0-3600)              |
| `selectPolicy`               | string  | No       | -       | Policy selection: `Max`, `Min`, `Disabled` |

#### AntiAffinitySpec

| Field         | Type   | Required | Default                  | Description                                   |
| ------------- | ------ | -------- | ------------------------ | --------------------------------------------- |
| `enabled`     | bool   | No       | `false`                  | Enable anti-affinity                          |
| `type`        | string | No       | `required`               | Anti-affinity type: `required` or `preferred` |
| `topologyKey` | string | No       | `kubernetes.io/hostname` | Topology key for spreading                    |
| `weight`      | int32  | No       | `100`                    | Weight for preferred anti-affinity (1-100)    |

#### RepositoryPluginConfig

Automatically installs OpenSearch repository plugins and configures the keystore. See [Repository Plugins & Keystore](features/repository-plugins.md).

| Field               | Type                                                        | Required | Default     | Description                                                             |
| ------------------- | ----------------------------------------------------------- | -------- | ----------- | ----------------------------------------------------------------------- |
| `name`              | string                                                      | **Yes**  | -           | Plugin name: `repository-s3`, `repository-gcs`, `repository-azure`, `repository-hdfs` |
| `clientName`        | string                                                      | No       | `default`   | Named client for keystore entries                                       |
| `credentialsSecret` | [RepositoryPluginCredentials](#repositoryplugincredentials) | No       | -           | Secret containing plugin credentials                                    |

#### RepositoryPluginCredentials

| Field  | Type              | Required | Default | Description                                                                                     |
| ------ | ----------------- | -------- | ------- | ----------------------------------------------------------------------------------------------- |
| `name` | string            | **Yes**  | -       | Secret name                                                                                     |
| `keys` | map[string]string | No       | -       | Custom key mappings. Defaults: S3=`access-key`/`secret-key`, GCS=`credentials-file`, Azure=`account`/`key` |

#### GatewayAPISpec

Configuration for exposing services via Gateway API (HTTPRoute, TCPRoute, UDPRoute) instead of legacy Ingress.

| Field        | Type                                    | Required | Default | Description                 |
| ------------ | --------------------------------------- | -------- | ------- | --------------------------- |
| `enabled`    | bool                                    | No       | `false` | Enable Gateway API          |
| `gatewayRef` | [GatewayReference](#gatewayreference)   | No       | -       | Reference to parent Gateway |
| `hostnames`  | []string                                | No       | -       | Hostnames for HTTPRoute     |
| `http`       | [GatewayHTTPConfig](#gatewayhttpconfig) | No       | -       | HTTP route configuration    |
| `tcp`        | [GatewayTCPConfig](#gatewaytcpconfig)   | No       | -       | TCP route configuration     |
| `udp`        | [GatewayUDPConfig](#gatewayudpconfig)   | No       | -       | UDP route configuration     |

#### GatewayReference

| Field         | Type   | Required | Default | Description                     |
| ------------- | ------ | -------- | ------- | ------------------------------- |
| `name`        | string | **Yes**  | -       | Name of the Gateway             |
| `namespace`   | string | No       | -       | Namespace of the Gateway        |
| `sectionName` | string | No       | -       | Section name within the Gateway |

#### GatewayHTTPConfig

| Field         | Type              | Required | Default | Description                |
| ------------- | ----------------- | -------- | ------- | -------------------------- |
| `annotations` | map[string]string | No       | -       | HTTPRoute annotations      |
| `pathPrefix`  | string            | No       | `/`     | Path prefix for HTTP route |

#### GatewayTCPConfig

| Field               | Type              | Required | Default | Description                            |
| ------------------- | ----------------- | -------- | ------- | -------------------------------------- |
| `enabled`           | bool              | No       | `false` | Enable TCP routes                      |
| `enrollmentEnabled` | bool              | No       | `false` | TCP route for enrollment (port 1515)   |
| `eventsEnabled`     | bool              | No       | `false` | TCP route for agent events (port 1514) |
| `clusterEnabled`    | bool              | No       | `false` | TCP route for cluster comm (port 1516) |
| `annotations`       | map[string]string | No       | -       | TCPRoute annotations                   |

#### GatewayUDPConfig

| Field         | Type              | Required | Default | Description                 |
| ------------- | ----------------- | -------- | ------- | --------------------------- |
| `enabled`     | bool              | No       | `false` | Enable UDP route for syslog |
| `syslogPort`  | int32             | No       | `514`   | UDP port for syslog         |
| `annotations` | map[string]string | No       | -       | UDPRoute annotations        |

---

## WazuhClusterV5

Deploys a Wazuh 5.x cluster: indexer, manager (master and workers) and dashboard. **Alpha.**

**API Group:** `resources.wazuh.com/v1alpha1`
**Kind:** `WazuhClusterV5`
**Short Name:** `wc5` · **Category:** `wazuh5`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `version` | string | required | Wazuh 5.x version (supported: 5.0.0) |
| `indexer.replicas` | int | 1 | Indexer nodes, all cluster manager eligible |
| `indexer.storageSize` | string | `10Gi` | Data volume of each node |
| `indexer.storageClassName` | string | | Overrides `storageClassName` |
| `indexer.javaOpts` | string | `-Xms1g -Xmx1g` | `OPENSEARCH_JAVA_OPTS` |
| `indexer.resources`, `image`, `service`, `nodeSelector`, `tolerations`, `affinity` | | | As for `WazuhCluster` |
| `manager.master.resources`, `storageSize` (`5Gi`), `storageClassName`, `image`, `nodeSelector`, `tolerations`, `affinity` | | | Master node |
| `manager.workers.replicas` | int | 0 | Worker nodes; same fields as the master |
| `manager.workers.drainTimeout` | duration | `10m` | Longest wait for a worker leaving with a scale-down to empty its queues |
| `manager.workers.autoscaling` | object | | HorizontalPodAutoscaler of the workers: `enabled`, `minReplicas`, `maxReplicas`, `targetCPUUtilizationPercentage`, `targetMemoryUtilizationPercentage`, `behavior`; needs `replicas` >= 1 |
| `manager.legacyAgents` | bool | true | Keep the 4.x agent listener (TCP 1514) open |
| `manager.vulnerabilityDetection` | bool | true | Vulnerability detection module |
| `manager.agentsDisconnectionTime` | string | `15m` | Disconnect agents without keepalive after this time |
| `manager.logFormat` | string | `plain` | `plain`, `json` or `plain,json` |
| `manager.agentAddresses` | list | | Extra names or IPs agents reach the manager on (load balancer, DNS); added to the agent listener certificate |
| `manager.agentPurge` | object | | Deletes stale agents on a schedule: `enabled`, `schedule` (`0 3 * * *`), `disconnectedDays` (30), `statuses` (`disconnected`), `dryRun` |
| `manager.agentsService`, `manager.apiService` | ServiceSpec | | Type, annotations, load balancer IP |
| `dashboard.enabled` | bool | true | Deploy the dashboard |
| `dashboard.replicas` | int | 1 | Dashboard pods |
| `dashboard.resources`, `image`, `service`, `nodeSelector`, `tolerations`, `affinity` | | | As for `WazuhCluster` |
| `credentialsSecretName` | string | | Existing Secret with the deployment passwords (see below) |
| `storageClassName` | string | | Storage class of every volume |
| `imagePullSecrets` | list | | Pull secrets |
| `monitoring.indexerExporter` | bool | false | Install the OpenSearch prometheus-exporter plugin |

**Passwords.** The 5.0 images read their passwords once, when each component first starts.
The operator generates them in the `<name>-credentials` Secret, unless
`credentialsSecretName` names a Secret that holds all of `WAZUH_INDEXER_ADMIN_PASSWORD`,
`WAZUH_INDEXER_KIBANASERVER_PASSWORD`, `WAZUH_INDEXER_MANAGER_PASSWORD`,
`WAZUH_MANAGER_API_PASSWORD` and `WAZUH_MANAGER_WUI_PASSWORD`: 12 to 64 characters from
`A-Z a-z 0-9 . , _ + : @ % ^ = ~ -`, with at least one of each class. The generated Secret
is kept when the cluster is deleted, like the indexer volumes that hold the password hashes.
The manager nodes share a cluster key, generated once in `<name>-manager-cluster-key`.

**Rotating a password.** Change it in the credentials Secret. Once the cluster is `Ready`, the
operator sets the indexer users (`admin`, `kibanaserver`, `wazuh-manager`) through the security
REST API with the admin certificate, writes the `wazuh-manager` password to the keystore of every
manager node (all of them must be ready), and sets the Server API users (`wazuh`,
`wazuh-internal-client`) with `rbac_control`. It then restarts the manager nodes when one of
their passwords changed, and the dashboard when `kibanaserver` or `wazuh-internal-client` did;
the indexer keeps running. `<name>-credentials-applied` holds the passwords in use, which the
operator's own clients read: do not edit it. A `CredentialsRotated` event lists the rotated
keys; a `CredentialsRotationFailed` event says what failed, and the operator retries.

**Manager.** The operator renders `wazuh-manager.conf` from the spec; it is rewritten on every
pod start, so edits inside the pod are lost. Services:

| Service | Ports | Pods |
|---------|-------|------|
| `<name>-manager-agents` | 1517 (5.x agents), 1514 (4.x agents, with `legacyAgents`) | all manager nodes |
| `<name>-manager-enrollment` | 1515 (4.x agent enrollment) | master |
| `<name>-manager-api` | 55000 (Server API) | master |
| `<name>-manager-cluster` | 1516, headless | all manager nodes |

5.x agents enroll with a token: create a [WazuhEnrollmentToken](#wazuhenrollmenttoken) and
pass its Secret to the agent as `WAZUH_ENROLLMENT_TOKEN`. 4.x agents enroll on 1515 with the password in the
`<name>-manager-enrollment` Secret (key `password`); a new value restarts the manager. A 4.x
agent stays connected to a 5.0 manager, but its events and inventory do not reach the indexer:
upgrade the agents.

**Certificates.** The operator creates a CA (`<name>-ca`) and the indexer, admin, dashboard
and manager (`remoted`, `apid`) certificates. A certificate is renewed 30 days before it expires, or when its CA
changes; the pods using it are then restarted. To sign them with your own CA, create the
`<name>-ca` Secret with `ca.crt` and `ca.key` (an intermediate CA, PEM) before the cluster; the
operator keeps it. `manager.agentAddresses` adds names to the agent listener certificate.
`WazuhCertificate` applies to Wazuh 4 clusters only.

**Pods.** The 5.0 indexer, manager and dashboard images must start as root: their entrypoint reads
the credentials, then runs the service as its own user. Do not set `runAsNonRoot` on them
through a policy. The indexer also runs a privileged init container that sets
`vm.max_map_count`.

**Scaling down the indexer.** The operator removes one node at a time, from the highest
ordinal. It excludes the node from shard allocation (`cluster.routing.allocation.exclude._name`,
a persistent setting it owns during the scale-down) and from the voting configuration, waits
until the node holds no primary and no shard without a started copy elsewhere, then removes
it, and lifts both exclusions once its pod is gone. `status.indexer.removingNode` and
`status.indexer.message` show the progress. Indices whose replicas cannot fit on the remaining
nodes stay yellow; lower their `number_of_replicas` first. An indexer pod is ready only when
its node sees an elected cluster manager.

**Autoscaling the workers.** `WazuhClusterV5` has a `scale` subresource on
`spec.manager.workers.replicas`, and the HorizontalPodAutoscaler `<name>-manager-worker` scales
the cluster rather than the StatefulSet: a scale-down then goes through the drain above. The
autoscaler writes `replicas`: leave it out of GitOps comparisons. CPU and memory targets need
metrics-server, and the workers need resource requests.

**Agent purge.** A CronJob `<name>-agent-purge` calls `DELETE /agents` on the Server API
with the CA of the cluster, as a non-root user with only the CA certificate mounted. With
`dryRun` it lists the agents it would delete.

**Logs.** The manager rotates, compresses and expires its own logs (`modulesd`), and 5.0 sends
alerts and archives to the indexer instead of files: the 4.x log rotation CronJob has no
equivalent here.

**Metrics.** The operator exports the replicas of each component, the cluster status, the
agent counts and whether the Server API answers, under the same names as for 4.x clusters
(`wazuh_operator_cluster_ready_replicas`, `wazuh_operator_wazuh_agents_connected`, ...). The
agent counts refresh every 5 minutes.

**Scaling down the workers.** The operator removes one worker at a time, from the highest
ordinal, once it holds no queued event (remoted input queue, analysisd router and indexer
queues, read from `/cluster/{node}/daemons/stats`), or once `drainTimeout` has passed, with a
`WorkerDrainTimeout` warning event. Its agents reconnect to the other nodes through the agents
Service and resend what they buffered. `status.manager.workers.removingNode` and `message`
show the progress.

**Index templates and ISM policies.** `indexer.setup` writes the `setup.yml` of the indexer
Setup module. `settings` takes its flat keys, such as
`templates.streams.events.settings.index.number_of_shards`; the supported settings are
`index.number_of_shards`, `number_of_replicas`, `auto_expand_replicas`, `refresh_interval`,
`codec` and `translog.durability`. `policies` replaces default ISM policies: the key is the
policy id, the value the policy JSON, and the operator sets `policies.<id>.custom: true`. Raise
`last_updated_time` with each policy change. A change restarts the indexer nodes one at a time;
new values apply to indices created afterwards, and to a data stream at its next rollover. A
wrong key stops the setup: the indexer log names it.

**Status.** `phase` is `Progressing`, `Ready` or `Failed`; the `Ready` condition explains
why (`NameConflict`, `CredentialsInvalid`, `UnsupportedVersion`).

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhClusterV5
metadata:
  name: lab
  namespace: wazuh
spec:
  version: 5.0.0
  indexer:
    replicas: 3
    setup:
      settings:
        templates.streams.events.settings.index.number_of_shards: 3
        templates.streams.events.settings.index.auto_expand_replicas: "0-2"
  manager:
    workers:
      replicas: 2
  monitoring:
    indexerExporter: true
```

---

## WazuhEnrollmentToken

Keeps a Wazuh 5 agent enrollment token in a Secret. **Alpha.**

**API Group:** `resources.wazuh.com/v1alpha1`
**Kind:** `WazuhEnrollmentToken`
**Short Name:** `wet` · **Category:** `wazuh5`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `clusterRef.name` | string | required | WazuhClusterV5 that mints the token |
| `clusterRef.namespace` | string | this namespace | Namespace of the cluster |
| `address` | string | `<cluster>-manager-agents.<namespace>.svc` | Address agents connect to; must be in the agent listener certificate (see `manager.agentAddresses`) |
| `ttl` | string | `30d` | Lifetime: a number followed by `d`, `h`, `m` or `s` |
| `maxUses` | int | 0 | Enrollments allowed; 0 is unlimited |
| `description` | string | | Shown when listing tokens on the manager |
| `secretName` | string | this resource's name | Secret that receives the token, key `token` |

The operator mints a new token when a fifth of the lifetime is left, when the spec changes, or
when the token was revoked or used up on the manager; it then revokes the previous one. The
token is revoked when the resource is deleted. Agents already enrolled keep working: the token
only matters for new enrollments.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhEnrollmentToken
metadata:
  name: agents
  namespace: wazuh
spec:
  clusterRef:
    name: lab
  ttl: 7d
---
# In the agent pod
env:
  - name: WAZUH_ENROLLMENT_TOKEN
    valueFrom:
      secretKeyRef: {name: agents, key: token}
```

---

## WazuhBackupV5 and WazuhRestoreV5

Back up the manager of a WazuhClusterV5 to object storage, and restore it. **Alpha.** The
indexer data is backed up with OpenSearch snapshots, and the certificates and passwords are
Secrets: these kinds cover the manager state only.

**API Group:** `resources.wazuh.com/v1alpha1`
**Short Names:** `wbk5`, `wrs5` · **Category:** `wazuh5`

### Components

| Field | Default | Files of the master volume |
|-------|---------|----------------------------|
| `components.agentKeys` | `true` | `etc/client.keys`, `queue/rids`, `queue/agents-timestamp` |
| `components.agentDatabase` | `true` | `queue/db/global.db`: agents and their groups |
| `components.groups` | `true` | `etc/shared`, `multigroups` |
| `components.customPaths` | | Extra paths under `etc/`, `queue/`, `data/`, `multigroups/` or `api-configuration/` |

### WazuhBackupV5

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `clusterRef.name` | string | required | WazuhClusterV5 of the same namespace |
| `components` | object | all | See above |
| `schedule` | string | | Cron expression; without it the backup runs once (again on each spec change) |
| `suspend` | bool | `false` | Stops scheduling |
| `retention.maxBackups` | int | | Archives of this backup kept |
| `retention.maxAge` | string | | Older archives are deleted (`30d`) |
| `storage` | object | required | Same as `WazuhBackup.spec.storage` (S3, GCS, Azure); `prefix` may use `{{ .ClusterName }}` and `{{ .Namespace }}`, default `<cluster>/<namespace>` |
| `timeout` | duration | `30m` | Longest run |
| `image` | object | `backup-tools` | Image with `rclone`, `tar`, `socat` and `sqlite3` |

A backup Job mounts the master volume read-only on the node of the master (no `exec` into the
manager, which has no `tar`) and runs as the `wazuh-manager` user. It asks wazuh-db for a fresh
snapshot of `global.db` through its socket (`socat`). If that fails, it copies the file online
with `sqlite3 .backup`. As a last resort, it takes the newest periodic snapshot under `backup/db`
(once a day by default) and logs a warning: agents enrolled since then are not in the archive. Archives are named
`<backup>-<YYYYMMDD-HHMMSS>.tar.gz`; `status.lastBackup` names the last one.

### WazuhRestoreV5

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `clusterRef.name` | string | required | WazuhClusterV5 of the same namespace |
| `source.backupRef` | string | | WazuhBackupV5 whose storage holds the archive (its cluster may differ) |
| `source.storage` | object | | Storage, without a WazuhBackupV5; needs `source.archive` |
| `source.archive` | string | newest | Archive file name; with `backupRef`, the newest archive of that backup by default |
| `components` | object | all | Parts of the archive to restore |
| `preRestoreBackup` | bool | `true` | Uploads the current data under `pre-restore/` first |
| `timeout` | duration | `30m` | Longest restore |

A restore runs once and cannot be changed. It stops the master (`Stopping`), runs the restore
Job on its volume (`Restoring`), then the master starts again, also when the restore fails
(`Failed`): the master then keeps its previous data. Workers keep running and receive the agent
keys from the master. Files of the volume that the archive does not hold stay in place.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhBackupV5
metadata:
  name: nightly
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
  schedule: "0 2 * * *"
  retention:
    maxBackups: 7
  storage:
    type: s3
    bucket: wazuh-backups
    region: eu-west-1
    credentialsSecret:
      name: s3-creds
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhRestoreV5
metadata:
  name: restore-nightly
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
  source:
    backupRef: nightly
```

---

## Wazuh 5 detection content

Wazuh 5 keeps custom detection content in the indexer's Content Manager, not in files on the
manager. The operator writes it to the draft space, then promotes draft to test and test to
custom; the manager loads the custom space within a minute or two. Rules run in the indexer and
produce findings only once a Security Analytics detector uses them: create detectors in the
Wazuh dashboard.

| Kind | Short name | Content |
| --- | --- | --- |
| `WazuhIntegrationV5` | `wint5` | Container of the content of one log source; names a `WazuhClusterV5` |
| `WazuhDecoderV5` | `wdec5` | Decoder, as written in the dashboard YAML editor |
| `WazuhKVDB` | `wkvdb` | Key-value database, the successor of CDB lists |
| `WazuhRuleV5` | `wrule5` | Sigma-like rule |

`WazuhIntegrationV5` is not the Wazuh 4 `WazuhIntegration` (integratord script). Decoders, KVDBs
and rules name their integration with `integrationRef`, in the same namespace; it cannot change.

| Field | Kind | Default | Description |
| --- | --- | --- | --- |
| `clusterRef` | integration | | The `WazuhClusterV5` (`name`, optional `namespace`) |
| `title` | integration, KVDB | object name | Name in the Content Manager, unique per kind in the cluster; immutable on integrations |
| `category` | integration | `other` | Log source category |
| `enabled` | integration, KVDB | `true` | |
| `author`, `description`, `documentation`, `references` | integration, KVDB | `wazuh-operator` author | Metadata |
| `root` | decoder | `false` | Entry point of every event of the custom space: exactly one per cluster as soon as it has decoders or KVDBs |
| `decoder` | decoder | | `name` (`decoder/<name>/<version>`), `parents`, `check`, `parse\|<field>`, `normalize`, `metadata` |
| `content` | KVDB | | The whole key-value map |
| `rule` | rule | | `metadata.title` (unique), `detection`, `level`, `status`, `logsource`, `mitre`, `compliance`. `logsource.product` defaults to the integration title, `enabled` to `true`, `status` to `experimental` |

The status gives `phase` (`Pending`, `Synced` once promoted to the custom space, `Failed`),
`message`, and the `id` the Content Manager gave the resource.

**Ownership.** All the content of a cluster is handled in one pass: integrations, KVDBs,
decoders, rules, then one promotion. Promotions move a whole space: drafts left in the dashboard
are promoted with the operator's content. A resource changed outside the operator is rewritten
from its object within 5 minutes; a resource with the same name that already exists is taken
over. Deleting an object deletes the resource, children before their integration.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhIntegrationV5
metadata:
  name: custom-core
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
  category: unclassified
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhDecoderV5
metadata:
  name: core-wazuh-message
  namespace: wazuh
spec:
  integrationRef:
    name: custom-core
  root: true
  decoder:
    name: decoder/core-wazuh-message/0
    metadata: {title: Wazuh message decoder, author: ops}
    normalize:
      - map:
          - _tmp_json: parse_json($event.original)
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhIntegrationV5
metadata:
  name: myapp
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhDecoderV5
metadata:
  name: myapp
  namespace: wazuh
spec:
  integrationRef:
    name: myapp
  decoder:
    name: decoder/myapp/0
    parents: [decoder/core-wazuh-message/0]
    metadata: {title: myapp decoder, author: ops}
    check:
      - event.original: starts_with(MYAPP)
    parse|event.original:
      - "MYAPP <user.name> <message>"
    normalize:
      - map:
          - event.category: [authentication]
---
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhRuleV5
metadata:
  name: myapp-login
  namespace: wazuh
spec:
  integrationRef:
    name: myapp
  rule:
    metadata: {title: myapp login, author: ops}
    level: low
    detection:
      selection:
        event.category: authentication
      condition: selection
```

Wazuh 4 custom integrations (Slack, PagerDuty, scripts) and active responses are gone from the
manager. Wazuh 5 replaces them with indexer Notifications channels and Alerting monitors on the
`wazuh-findings-v5-*` indices: see [OpenSearchNotificationChannel](#opensearchnotificationchannel)
and [OpenSearchMonitor](#opensearchmonitor).

---

## WazuhMigration

Moves the agents of a Wazuh 4.14 `WazuhCluster` to a `WazuhClusterV5`, with the official
`wazuh-migrate-identity.py`: agent ids, names and keys, groups with their `agent.conf` and files,
and optionally the API users, roles and policies, and the enrollment password. The agents then
connect to Wazuh 5 on port 1514 with their 4.14 key, without enrolling again. Short name `wmig`.

| Field | Default | Description |
| --- | --- | --- |
| `source.name` | | The 4.14 `WazuhCluster`, in the namespace of the `WazuhMigration` |
| `target.name`, `target.namespace` | namespace of the migration | The `WazuhClusterV5`; it must be `Ready` |
| `withRBAC` | `false` | Carry the API users, roles and policies (password hashes) |
| `withPassword` | `false` | Carry the enrollment password |
| `dryRun` | `false` | Report what the import would do, change nothing, start the source again |
| `script.url` | script of the target version on GitHub | Where the export pod downloads the script from |
| `script.configMapRef` | | ConfigMap key holding the script, for clusters without access to GitHub |

The spec cannot change. The status gives `phase`, `message` and the end of the tool output.

**Steps.**

1. `StoppingSource`: the source gets the `resources.wazuh.com/managers-stopped-by` annotation, and
   its managers scale to zero. The volumes stay.
2. `Exporting`: a pod running the 4.14 manager image reads the master volume read-only and writes
   the bundle. The bundle holds agent keys and password hashes. It only exists in that pod, in the
   operator's memory, and in `/tmp` of the Wazuh 5 master during the import.
3. `Importing`: the bundle is imported in the Wazuh 5 master through its local API.
4. `Restarting`: the Wazuh 5 master restarts with a 120 s grace period, so that it saves the group
   memberships. With `withRBAC`, the `wazuh` and `wazuh-internal-client` passwords are then set
   back to the cluster's: the import carries the 4.14 ones.
5. `Checking`: the tool compares the target with the bundle; `Completed` when they match.

An import cut short leaves the migration `Failed`: it is not run twice on its own. The 4.14
managers stay stopped until the `WazuhMigration` is deleted: delete it to go back to 4.14, or delete
the source `WazuhCluster` once the agents run on Wazuh 5.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhMigration
metadata:
  name: to-wazuh5
  namespace: wazuh        # namespace of the 4.14 cluster
spec:
  source:
    name: wazuh
  target:
    name: wazuh5
    namespace: wazuh5
  withRBAC: true
  dryRun: true            # first run; then create one without it
```

**Order.** Deploy the `WazuhClusterV5`, run a dry run and read its output, run the migration, then
point the agents to the Wazuh 5 agent Service (`<cluster>-manager-agents`, port 1514), for
instance by changing the DNS record they use. Agents can then be upgraded to 5.0 and enrolled with
a `WazuhEnrollmentToken`. Keep agents from enrolling on Wazuh 5 before the import: they would take
ids the import needs.

**Not migrated.** Manager configuration (`ossec.conf`), rules, decoders and CDB lists (rewrite them
as `WazuhRuleV5`, `WazuhDecoderV5`, `WazuhKVDB`), integrations and active responses, indexer users
and roles, dashboard objects, agent inventory and scan results (agents send them again), and the
4.x agent labels, which 5.0 ignores. The rootcheck files of the 4.x `default` group are not in the
5.0 one: the tool output lists them.

**Alerts.** The Wazuh 5 indexer does not read 4.14 indices. Copy them with a reindex from remote
from the 4.14 indexer, as in the [migration guide](https://documentation.wazuh.com/current/migration-guide/docker-kubernetes-deployments.html):
allow the 4.14 indexer in `reindex.remote.allowlist`, trust its CA, then reindex
`wazuh-alerts-4.x-*` into `restored-` indices.

---

## OpenSearch Security CRDs

### OpenSearchUser

Manages OpenSearch internal users.

**Short Name:** `osuser`

| Field             | Type                  | Required | Default | Description           |
| ----------------- | --------------------- | -------- | ------- | --------------------- |
| `clusterRefs`      | []WazuhClusterReference | **Yes**  | -       | Cluster reference     |
| `defaultAdmin`    | bool                  | No       | `false` | Mark as default admin |
| `passwordSecret`  | CredentialsSecretRef  | No       | -       | Password secret       |
| `hash`            | string                | No       | -       | Pre-computed hash     |
| `backendRoles`    | []string              | No       | -       | Backend roles         |
| `openSearchRoles` | []string              | No       | -       | OpenSearch roles      |
| `attributes`      | map[string]string     | No       | -       | Custom attributes     |
| `description`     | string                | No       | -       | Description           |

### OpenSearchRole

Manages OpenSearch security roles.

**Short Name:** `osrole`

| Field                | Type                  | Required | Default | Description         |
| -------------------- | --------------------- | -------- | ------- | ------------------- |
| `clusterRefs`         | []WazuhClusterReference | **Yes**  | -       | Cluster reference   |
| `roleName`           | string                | No       | `metadata.name` | OpenSearch role name; set when the name isn't a valid k8s object name (e.g. `all_access`) |
| `clusterPermissions` | []string              | No       | -       | Cluster permissions |
| `indexPermissions`   | []IndexPermission     | No       | -       | Index permissions   |
| `tenantPermissions`  | []TenantPermission    | No       | -       | Tenant permissions  |
| `description`        | string                | No       | -       | Description         |

#### IndexPermission

| Field            | Type     | Required | Default | Description             |
| ---------------- | -------- | -------- | ------- | ----------------------- |
| `indexPatterns`  | []string | **Yes**  | -       | Index patterns          |
| `allowedActions` | []string | **Yes**  | -       | Allowed actions         |
| `dls`            | string   | No       | -       | Document-level security |
| `fls`            | []string | No       | -       | Field-level security    |
| `maskedFields`   | []string | No       | -       | Masked fields           |

### OpenSearchRoleMapping

Maps users/roles to OpenSearch roles.

**Short Name:** `osrmap`

| Field             | Type                  | Required | Default | Description       |
| ----------------- | --------------------- | -------- | ------- | ----------------- |
| `clusterRefs`      | []WazuhClusterReference | **Yes**  | -       | Cluster reference |
| `roleName`        | string                | No       | `metadata.name` | Target role name; set when invalid as a k8s object name (e.g. `kibana_user`) |
| `users`           | []string              | No       | -       | Internal users    |
| `backendRoles`    | []string              | No       | -       | Backend roles     |
| `hosts`           | []string              | No       | -       | Host patterns     |
| `andBackendRoles` | []string              | No       | -       | AND backend roles |
| `description`     | string                | No       | -       | Description       |

### OpenSearchTenant

Manages multi-tenancy for dashboards.

**Short Name:** `ostenant`

| Field         | Type                  | Required | Default | Description       |
| ------------- | --------------------- | -------- | ------- | ----------------- |
| `clusterRefs`  | []WazuhClusterReference | **Yes**  | -       | Cluster reference |
| `description` | string                | No       | -       | Description       |

### OpenSearchActionGroup

Creates custom action groups.

**Short Name:** `osag`

| Field            | Type                  | Required | Default | Description              |
| ---------------- | --------------------- | -------- | ------- | ------------------------ |
| `clusterRefs`     | []WazuhClusterReference | **Yes**  | -       | Cluster reference        |
| `allowedActions` | []string              | **Yes**  | -       | Actions/groups           |
| `type`           | string                | No       | -       | Type (cluster/index/all) |
| `description`    | string                | No       | -       | Description              |

### OpenSearchAuthConfig

Manages authentication configuration (Basic, OIDC, SAML, LDAP, JWT, Proxy, Kerberos).
Each enabled method becomes a separate `authc` domain ordered by its `order` field.

> **Which config surface each backend drives.** `basic`/`jwt`/`oidc`/`saml`/`ldap`/`proxy`/`kerberos`
> are all indexer `config.yml` `authc` domains. Additionally `oidc`/`saml`/`jwt` drive the dashboard
> `opensearch_dashboards.yml` `opensearch_security.auth.type`, so the dashboard sign-in switches to SSO.
> `ldap`/`proxy`/`kerberos` are indexer/API-only - the dashboard keeps basic auth.

> **Internal basic auth is always kept.** The operator always emits
> `basic_internal_auth_domain` (HTTP + transport), regardless of `basicAuth`. The
> dashboard (`kibanaserver`), the operator's own API client (`admin`) and
> `securityadmin` all authenticate via HTTP Basic - removing it locks them out and
> breaks the cluster (symptom: dashboard logs *"Unable to retrieve version
> information from OpenSearch nodes"*). `basicAuth.enabled: false` is therefore
> **ignored** (the operator warns); use `basicAuth.order`/`challenge` to tune it.
>
> When adding SSO, keep the canonical layout: the SSO domain with `challenge: false`
> (its default) and basic with `challenge: true` (its default) so local accounts
> stay reachable - only one domain may issue the challenge. You do **not** need to
> declare `basicAuth`; it is injected after the SSO domain automatically.

**Short Names:** `osauthconfig`, `osauth`

| Field        | Type                  | Required | Default | Description       |
| ------------ | --------------------- | -------- | ------- | ----------------- |
| `clusterRefs`| []WazuhClusterRef     | **Yes**  | -       | Cluster references|
| `basicAuth`  | BasicAuthSpec         | No       | (always on) | Optional tuning of the always-present internal basic auth domain |
| `oidc`       | OIDCAuthSpec          | No       | -       | OIDC config       |
| `saml`       | SAMLAuthSpec          | No       | -       | SAML config       |
| `ldap`       | LDAPAuthSpec          | No       | -       | LDAP config       |
| `jwt`        | JWTAuthSpec           | No       | -       | JWT config        |
| `proxy`      | ProxyAuthSpec         | No       | -       | Proxy (trusted front-proxy header) config - indexer/API only |
| `kerberos`   | KerberosAuthSpec      | No       | -       | Kerberos/SPNEGO config - indexer/API only |

#### BasicAuthSpec

Tunes the **always-present** internal basic auth domain. All fields are optional.

| Field              | Type | Required | Default | Description                                                        |
| ------------------ | ---- | -------- | ------- | ------------------------------------------------------------------ |
| `enabled`          | bool | No       | `true`  | Ignored - the domain is always kept (`false` triggers a warning)   |
| `order`            | int  | No       | `0`     | Evaluation order; when omitted alongside SSO, basic is placed after it |
| `challenge`        | bool | No       | `true`  | Keep `true` so local accounts stay reachable                       |
| `httpEnabled`      | bool | No       | `true`  | Forced on by the operator (no effect)                              |
| `transportEnabled` | bool | No       | `true`  | Forced on by the operator (no effect)                              |

#### JWTAuthSpec

JSON Web Token (bearer token) authentication. Exactly one verification source
is required: `signingKeyRef` **or** `jwksUrl`. Suitable for proxy-injected
tokens such as Teleport application access.

| Field                       | Type         | Required | Default         | Description                                                              |
| --------------------------- | ------------ | -------- | --------------- | ------------------------------------------------------------------------ |
| `enabled`                   | bool         | No       | `false`         | Enable JWT auth domain                                                   |
| `order`                     | int          | No       | `4`             | Evaluation order among auth domains                                      |
| `challenge`                 | bool         | No       | `false`         | Issue auth challenge (keep `false` for JWT)                              |
| `httpEnabled`               | bool         | No       | `true`          | Enable on HTTP layer                                                     |
| `transportEnabled`          | bool         | No       | `false`         | Enable on transport layer                                                |
| `signingKeyRef`             | SecretKeyRef | No\*     | -               | Secret with the signing key (see "Signing key format" below)             |
| `jwksUrl`                   | string       | No\*     | -               | JWKS endpoint to fetch public keys (e.g. Teleport proxy)                 |
| `jwtHeader`                 | string       | No       | `Authorization` | HTTP header carrying the token (a custom header is also forwarded by the dashboard to the indexer) |
| `jwtUrlParameter`           | string       | No       | -               | Read token from a URL query parameter instead of a header               |
| `subjectKey`                | string       | No       | (`sub`)         | JWT claim used as the username                                           |
| `rolesKey`                  | string       | No       | -               | JWT claim containing backend roles                                       |
| `requiredAudience`          | string       | No       | -               | Reject tokens whose `aud` claim does not match                          |
| `requiredIssuer`            | string       | No       | -               | Reject tokens whose `iss` claim does not match                          |
| `clockSkewToleranceSeconds` | int          | No       | -               | Leeway for `exp`/`nbf` validation                                        |

\* `signingKeyRef` and `jwksUrl` are mutually exclusive; one of the two is required.

**Version-aware routing (automatic).** The OpenSearch `jwt` authenticator only
accepts a `jwks_uri` from **OpenSearch 3.3+**. On older versions, JWKS validation
must go through the `openid` authenticator (where `jwks_uri` replaces
`openid_connect_url`). The operator picks the right form automatically from the
target cluster's version (`spec.version` → OpenSearch version):

| `signingKeyRef`/`jwksUrl` | OpenSearch < 3.3            | OpenSearch ≥ 3.3        |
| ------------------------- | -------------------------- | ----------------------- |
| `jwksUrl`                 | `type: openid` + jwks_uri  | `type: jwt` + jwks_uri  |
| `signingKeyRef`           | `type: jwt` + signing_key  | `type: jwt` + signing_key |

> All current Wazuh releases ship OpenSearch ≤ 2.19, so `jwksUrl` is emitted as an
> `openid` domain today. The native `jwt` + `jwks_uri` form activates automatically
> once a Wazuh version that ships OpenSearch 3.3+ is mapped in
> `pkg/versions.WazuhToOpenSearchVersion`.

**Signing key format (`signingKeyRef`).** The value is base64-decoded by the
security plugin (strict decoder - no embedded newlines):

- **HMAC**: the base64-encoded shared secret.
- **RSA/ECDSA**: the base64 of the DER public key on a **single line** (i.e. the PEM
  body with headers and line breaks stripped). A wrapped multi-line PEM fails with
  `Illegal base64 character`.

Produce it from a PEM or a Teleport JWKS:

```bash
# from a PEM public key
openssl rsa -pubin -in teleport-jwt.pem -outform DER | base64 -w0 > signing_key.b64
kubectl create secret generic teleport-jwt-key -n wazuh --from-file=signing_key=signing_key.b64
```

**Example - JWT (Teleport JWKS) + local basic auth:**

> **Order matters.** A domain with `challenge: true` answers 401 as soon as it finds no
> credentials, without trying the domains after it, so `basicAuth` (challenge on) must come
> after `jwt`, as below. The operator rejects the reverse.

> **Requires Wazuh 4.12+ (OpenSearch Dashboards 2.18+).** Combining `jwt` with another
> dashboard sign-in method (`basicAuth`, `oidc` or `saml`) renders a multiple-authentication
> `auth.type` list, and the dashboard security plugin accepts `jwt` in it only from 2.18. On
> Wazuh 4.9 to 4.11 the dashboard would fail to start with `Unsupported authentication type:
> jwt`, so the operator rejects the resource (`Failed`, "jwt cannot be combined...") and keeps
> the dashboard on basic auth. Enable `jwt` alone on those versions.

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchAuthConfig
metadata:
  name: teleport-jwt
  namespace: wazuh
spec:
  clusterRefs:
    - name: production
      namespace: wazuh
  # Local users stay available; required when multiple methods are enabled.
  basicAuth:
    enabled: true
    order: 1
    challenge: true
  jwt:
    enabled: true
    order: 0
    # Routed to the openid authenticator on OpenSearch < 3.3, native jwt on >= 3.3.
    jwksUrl: "https://teleport.example.com/.well-known/jwks.json"
    jwtHeader: "Authorization"
    subjectKey: "sub"
    rolesKey: "roles"
    clockSkewToleranceSeconds: 30
```

Static-key variant (works on every version, `type: jwt`):

```yaml
  jwt:
    enabled: true
    order: 0
    signingKeyRef:
      name: teleport-jwt-key
      key: signing_key   # single-line base64 (see "Signing key format")
    jwtHeader: "Authorization"
    subjectKey: "sub"
    rolesKey: "roles"
```

Map the `roles` claim to OpenSearch roles with an `OpenSearchRoleMapping` (backend roles).

#### OIDCAuthSpec

OpenID Connect authentication. Drives both the indexer `authc` domain and the
dashboard `opensearch_security.auth.type: openid`. `connectURL` and `clientId` are
required.

| Field             | Type              | Required | Default                  | Description                                                             |
| ----------------- | ----------------- | -------- | ------------------------ | ----------------------------------------------------------------------- |
| `enabled`         | bool              | No       | `false`                  | Enable OIDC auth domain                                                  |
| `order`           | int               | No       | `1`                      | Evaluation order among auth domains                                      |
| `challenge`       | bool              | No       | `false`                  | Issue auth challenge (keep `false` alongside basic)                     |
| `httpEnabled`     | bool              | No       | `true`                   | Enable on HTTP layer                                                     |
| `connectURL`      | string            | **Yes**  | -                        | OIDC discovery endpoint (`.well-known/openid-configuration`)            |
| `clientId`        | string            | **Yes**  | -                        | OAuth 2.0 client ID                                                      |
| `clientSecretRef` | SecretKeyRef      | No       | -                        | Secret with the OAuth 2.0 client secret                                 |
| `subjectKey`      | string            | No       | `preferred_username`     | JWT claim used as the username                                          |
| `rolesKey`        | string            | No       | `roles`                  | JWT claim containing user roles                                         |
| `scope`           | string            | No       | `openid profile email`   | OAuth 2.0 scope to request                                              |
| `logoutUrl`       | string            | No       | -                        | URL to redirect to after logout                                        |
| `idpTLS`          | IdpTLSSpec        | No       | -                        | TLS trust for the plugin→IdP discovery connection (private CA)         |
| `dashboard`       | OIDCDashboardSpec | No       | -                        | OIDC-specific dashboard settings (see below)                           |

#### OIDCDashboardSpec

| Field               | Type         | Required | Default | Description                                                                       |
| ------------------- | ------------ | -------- | ------- | --------------------------------------------------------------------------------- |
| `rootUrl`           | string       | No\*     | -       | Dashboard public base URL (scheme + host, no path); emitted as `opensearch_security.openid.base_redirect_url` |
| `cookiePasswordRef` | SecretKeyRef | No       | (auto)  | Secret with the session-cookie signing password (auto-generated if unset)         |
| `additionalCookies` | []string     | No       | -       | Extra split cookies for large OIDC sessions (`openid.extra_storage.additional_cookies`) |

\* `rootUrl` is **required behind a reverse proxy or Ingress**: without it the
security plugin builds the OIDC `redirect_uri` from `server.host`, so the login flow
starts at the in-pod address (`https://0.0.0.0:5601/auth/openid/login`) and the IdP
rejects the callback.

#### SAMLAuthSpec

SAML 2.0 authentication. Drives both the indexer `authc` domain and the dashboard
`opensearch_security.auth.type: saml`. Supply IdP metadata via `idpMetadataUrl`
**or** `idpMetadataFile`. `idpEntityId`, `spEntityId` and `kibanaUrl` are required.

> **Domain layout (automatic).** The dashboard starts a SAML login by reading the indexer's
> SAML challenge, so the SAML domain always challenges and is evaluated **after** basic
> auth, which then does not challenge. Requests carrying Basic credentials (the dashboard
> service account, the operator) are handled by basic; requests without credentials get the
> SAML challenge. An explicit `basicAuth` placed after SAML is rejected, since every Basic
> request would receive the SAML challenge. Verified end to end against Keycloak (login,
> roles, dashboard saved objects imported by the operator).

| Field             | Type              | Required | Default  | Description                                                             |
| ----------------- | ----------------- | -------- | -------- | ----------------------------------------------------------------------- |
| `enabled`         | bool              | No       | `false`  | Enable SAML auth domain                                                  |
| `order`           | int               | No       | `2`      | Evaluation order among auth domains                                      |
| `challenge`       | bool              | No       | -        | Ignored: the SAML domain always challenges (see the note below)         |
| `httpEnabled`     | bool              | No       | `true`   | Enable on HTTP layer                                                     |
| `idpMetadataUrl`  | string            | No\*     | -        | URL to fetch IdP metadata from                                         |
| `idpMetadataFile` | string            | No\*     | -        | Path to an IdP metadata XML file                                       |
| `idpEntityId`     | string            | **Yes**  | -        | Entity ID of the Identity Provider                                     |
| `spEntityId`      | string            | **Yes**  | -        | Entity ID of this Service Provider (usually the dashboard URL)         |
| `kibanaUrl`       | string            | **Yes**  | -        | Base URL of OpenSearch Dashboard (assertion consumer service URL)      |
| `subjectKey`      | string            | No       | -        | Assertion attribute used as the username; empty or `NameID` uses the NameID |
| `rolesKey`        | string            | No       | -        | SAML attribute containing user roles                                   |
| `exchangeKeyRef`  | SecretKeyRef      | No       | -        | Secret with the HMAC256 exchange key (signs/encrypts SAML messages)    |
| `idpTLS`          | IdpTLSSpec        | No       | -        | TLS trust for the plugin→IdP metadata-URL connection (private CA)      |
| `dashboard`       | SAMLDashboardSpec | No       | -        | SAML-specific dashboard settings (see below)                           |

\* Provide exactly one of `idpMetadataUrl` or `idpMetadataFile`.

#### SAMLDashboardSpec

| Field           | Type     | Required | Default | Description                                                        |
| --------------- | -------- | -------- | ------- | ------------------------------------------------------------------ |
| `xsrfAllowlist` | []string | No       | -       | URLs to exclude from XSRF protection (typically the SAML ACS endpoint) |

#### IdpTLSSpec

Shared by `oidc.idpTLS` and `saml.idpTLS`. Configures TLS trust for the **security
plugin's** connection to the external IdP (the OIDC discovery endpoint / SAML metadata
URL) when the IdP presents a certificate signed by a private or otherwise untrusted CA.
The CA bundle is **inlined** into the security config (emitted as
`openid_connect_idp.*` / `idp.*` `pemtrustedcas_content`) - nothing is mounted into the
indexer. A publicly-trusted IdP certificate needs none of this (the JDK/system trust
store is used).

| Field                 | Type         | Required | Default | Description                                                                 |
| --------------------- | ------------ | -------- | ------- | --------------------------------------------------------------------------- |
| `enableSsl`           | bool         | No       | `false` | Turn on the custom TLS settings below (required for `trustedCAsSecretRef`)   |
| `verifyHostnames`     | \*bool       | No       | `true`  | Verify the IdP certificate hostname                                         |
| `trustedCAsSecretRef` | SecretKeyRef | No       | -       | Secret holding the PEM CA bundle, emitted inline as `pemtrustedcas_content`; requires `enableSsl: true` |

#### LDAPAuthSpec

LDAP/Active Directory authentication. Indexer/API-only - the dashboard keeps basic
auth. `hosts` and `authentication` are required.

| Field              | Type                   | Required | Default | Description                                            |
| ------------------ | ---------------------- | -------- | ------- | ------------------------------------------------------ |
| `enabled`          | bool                   | No       | `false` | Enable LDAP auth domain                                |
| `order`            | int                    | No       | `3`     | Evaluation order among auth domains                    |
| `challenge`        | bool                   | No       | `false` | Issue auth challenge (keep `false` alongside basic)   |
| `httpEnabled`      | bool                   | No       | `true`  | Enable on HTTP layer                                   |
| `transportEnabled` | bool                   | No       | `false` | Enable on transport layer                             |
| `hosts`            | []string               | **Yes**  | -       | LDAP server hostnames or IPs (min 1)                  |
| `authentication`   | LDAPAuthenticationSpec | **Yes**  | -       | LDAP authentication settings (see below)              |
| `authorization`    | LDAPAuthorizationSpec  | No       | -       | LDAP authorization / role mapping (see below)         |
| `tls`              | LDAPTLSSpec            | No       | -       | LDAP TLS/SSL settings (see below)                     |

**LDAPAuthenticationSpec**

| Field               | Type         | Required | Default    | Description                                          |
| ------------------- | ------------ | -------- | ---------- | ---------------------------------------------------- |
| `bindDn`            | string       | No       | -          | DN to bind for LDAP searches (e.g. `cn=admin,dc=example,dc=com`) |
| `bindPasswordRef`   | SecretKeyRef | No       | -          | Secret with the bind password                        |
| `userBase`          | string       | **Yes**  | -          | Base DN for user searches                            |
| `userSearch`        | string       | No       | `(uid={0})`| LDAP filter for finding users (`(sAMAccountName={0})` for AD) |
| `usernameAttribute` | string       | No       | `uid`      | Attribute containing the username                    |

**LDAPAuthorizationSpec**

| Field                | Type   | Required | Default       | Description                                     |
| -------------------- | ------ | -------- | ------------- | ----------------------------------------------- |
| `enabled`            | bool   | No       | `true`        | Enable LDAP authorization                       |
| `roleBase`           | string | **Yes**  | -             | Base DN for role searches                       |
| `roleSearch`         | string | No       | `(member={0})`| LDAP filter for finding roles                   |
| `userRoleName`       | string | No       | -             | User attribute for role membership (`memberOf` for AD) |
| `roleName`           | string | No       | `cn`          | Attribute containing the role name              |
| `resolveNestedRoles` | bool   | No       | `false`       | Enable nested group resolution                  |
| `skipUsers`          | bool   | No       | `false`       | Disable user authorization (role-only mode)     |

**LDAPTLSSpec**

`trustedCAsSecretRef` provides the same private-CA trust as the IdP backends: the PEM
bundle is **inlined** into the security config as `ldap` `pemtrustedcas_content` (no file
mount), and is mutually exclusive with `pemTrustedCasFilepath` per OpenSearch.

| Field                   | Type         | Required | Default | Description                                                         |
| ----------------------- | ------------ | -------- | ------- | ------------------------------------------------------------------- |
| `enableSsl`             | bool         | No       | `false` | Enable LDAPS (port 636)                                             |
| `enableStartTls`        | bool         | No       | `false` | Enable STARTTLS on the standard port                               |
| `verifyHostnames`       | bool         | No       | `true`  | Enable hostname verification                                       |
| `trustAllCertificates`  | bool         | No       | `false` | Disable certificate verification (insecure)                        |
| `pemTrustedCasFilepath` | string       | No       | -       | Path to trusted CA certificates (mutually exclusive with `trustedCAsSecretRef`) |
| `trustedCAsSecretRef`   | SecretKeyRef | No       | -       | Secret holding the PEM CA bundle, emitted inline as `pemtrustedcas_content` |

#### ProxyAuthSpec

Proxy-based authentication: the **indexer** trusts identity headers injected by a
trusted front proxy (e.g. an authenticating reverse proxy). This is an
**indexer/API-layer backend only** - it has no verified `opensearch_dashboards.yml`
`auth.type`, so the dashboard sign-in is unaffected and keeps basic auth (like LDAP).

A companion `xff` (proxy-detection) block is emitted automatically under
`config.dynamic.http`; without it the security plugin ignores the identity headers,
so `xff.internalProxies` is **required** when proxy is enabled.

| Field              | Type         | Required | Default        | Description                                                     |
| ------------------ | ------------ | -------- | -------------- | --------------------------------------------------------------- |
| `enabled`          | bool         | No       | `false`        | Enable proxy auth domain                                        |
| `order`            | int          | No       | `5`            | Evaluation order among auth domains                             |
| `httpEnabled`      | bool         | No       | `true`         | Enable on HTTP layer                                            |
| `transportEnabled` | bool         | No       | `false`        | Keep `false` - proxy headers only arrive over HTTP             |
| `userHeader`       | string       | No       | `x-proxy-user` | Header carrying the authenticated username                     |
| `rolesHeader`      | string       | No       | `x-proxy-roles`| Header carrying the comma-separated backend roles              |
| `rolesSeparator`   | string       | No       | `,`            | Separator for roles in `rolesHeader`                           |
| `extended`         | bool         | No       | `false`        | Use `extended-proxy` (forwards user attributes for DLS)        |
| `attrHeaderPrefix` | string       | No       | `x-proxy-ext-` | Header prefix for extended-proxy user attributes               |
| `xff`              | ProxyXFFSpec | **Yes**  | -              | Proxy detection settings (see below)                           |

**ProxyXFFSpec**

| Field             | Type   | Required | Default           | Description                                                |
| ----------------- | ------ | -------- | ----------------- | ---------------------------------------------------------- |
| `internalProxies` | string | **Yes**  | -                 | Regex matching the IPs of all trusted proxies (`.*` = all) |
| `remoteIpHeader`  | string | No       | `x-forwarded-for` | Header carrying the client IP chain                        |

**Example - proxy auth (front proxy sets identity headers) + local basic auth:**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchAuthConfig
metadata:
  name: proxy-auth
  namespace: wazuh
spec:
  clusterRefs:
    - name: production
      namespace: wazuh
  # Local users stay available (dashboard keeps basic auth).
  basicAuth:
    enabled: true
    order: 0
    challenge: true
  proxy:
    enabled: true
    order: 5
    userHeader: "x-proxy-user"
    rolesHeader: "x-proxy-roles"
    rolesSeparator: ","
    xff:
      internalProxies: '192\.168\.0\.\d+|10\.0\.0\.1'
      remoteIpHeader: "x-forwarded-for"
```

Map the roles carried in `rolesHeader` to OpenSearch roles with an
`OpenSearchRoleMapping` (backend roles).

#### KerberosAuthSpec

Kerberos/SPNEGO authentication: the **indexer** validates the SPNEGO token in the
`Authorization: Negotiate` header against a service keytab. This is an
**indexer/API-layer backend only** - the dashboard sign-in is unaffected and keeps
basic auth (like LDAP/proxy).

It needs three parts, all wired by the operator: (1) the `kerberos_auth_domain` in
`config.yml`; (2) three static settings in `opensearch.yml`
(`plugins.security.kerberos.krb5_filepath`, `acceptor_keytab_filepath`,
`acceptor_principal`); (3) the `krb5.conf` and keytab, mounted from
`credentialsSecret` as a directory into `<config>/kerberos/` (the `*_filepath`
settings are stored **relative** to the config dir, per OpenSearch's rule that these
files must live under the config directory).

| Field                     | Type   | Required | Default            | Description                                                                 |
| ------------------------- | ------ | -------- | ------------------ | --------------------------------------------------------------------------- |
| `enabled`                 | bool   | No       | `false`            | Enable Kerberos auth domain                                                 |
| `order`                   | int    | No       | `6`                | Evaluation order among auth domains                                         |
| `challenge`               | bool   | No       | `false`            | Send the SPNEGO `WWW-Authenticate: Negotiate` challenge (keep `false`)      |
| `krbDebug`                | bool   | No       | `false`            | Log Kerberos debug output to stdout                                         |
| `stripRealmFromPrincipal` | bool   | No       | `true`             | Strip the realm from the authenticated username                            |
| `acceptorPrincipal`       | string | **Yes**  | -                  | Service principal in the keytab, e.g. `HTTP/opensearch.example.com`         |
| `credentialsSecret`       | string | **Yes**  | -                  | Secret (same namespace) holding the `krb5.conf` and keytab                  |
| `krb5ConfKey`             | string | No       | `krb5.conf`        | Secret key holding the `krb5.conf`                                          |
| `keytabKey`               | string | No       | `opensearch.keytab`| Secret key holding the keytab                                               |

Only one auth domain may issue the challenge; the always-present basic domain
challenges by default, so keep `challenge: false` unless you set
`basicAuth.challenge: false` and want interactive Kerberos.

**Example - Kerberos/SPNEGO + local basic auth:**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchAuthConfig
metadata:
  name: kerberos-auth
  namespace: wazuh
spec:
  clusterRefs:
    - name: production
      namespace: wazuh
  # Local users stay available (dashboard keeps basic auth).
  basicAuth:
    enabled: true
    order: 0
    challenge: true
  kerberos:
    enabled: true
    order: 6
    acceptorPrincipal: "HTTP/opensearch.example.com"
    credentialsSecret: kerberos-creds
    krb5ConfKey: krb5.conf
    keytabKey: opensearch.keytab
```

Create the Secret from the krb5.conf and the service keytab:

```bash
kubectl create secret generic kerberos-creds -n wazuh \
  --from-file=krb5.conf=/etc/krb5.conf \
  --from-file=opensearch.keytab=/etc/opensearch.keytab
```

Map the Kerberos principal (or its realm-stripped username) to OpenSearch roles with
an `OpenSearchRoleMapping`.

See sample files for detailed authentication configurations.

---

## OpenSearch Index Management CRDs

### OpenSearchIndex

Manages OpenSearch indices.

**Short Name:** `osidx`

| Field        | Type                   | Required | Default | Description       |
| ------------ | ---------------------- | -------- | ------- | ----------------- |
| `clusterRefs` | []WazuhClusterReference  | **Yes**  | -       | Cluster reference |
| `settings`   | IndexSettings          | No       | -       | Index settings    |
| `mappings`   | IndexMappings          | No       | -       | Field mappings    |
| `aliases`    | []OpenSearchIndexAlias | No       | -       | Index aliases     |

### OpenSearchIndexTemplate

Manages index templates.

**Short Name:** `osidxt`

| Field           | Type                  | Required | Default | Description         |
| --------------- | --------------------- | -------- | ------- | ------------------- |
| `clusterRefs`    | []WazuhClusterReference | **Yes**  | -       | Cluster reference   |
| `indexPatterns` | []string              | **Yes**  | -       | Index patterns      |
| `template`      | IndexTemplate         | No       | -       | Template definition |
| `composedOf`    | []string              | No       | -       | Component templates |
| `priority`      | int32                 | No       | -       | Priority            |
| `version`       | int64                 | No       | -       | Version             |
| `dataStream`    | DataStreamConfig      | No       | -       | Data stream config  |

### OpenSearchComponentTemplate

Manages reusable template components.

**Short Name:** `osctpl`

| Field        | Type                  | Required | Default | Description         |
| ------------ | --------------------- | -------- | ------- | ------------------- |
| `clusterRefs` | []WazuhClusterReference | **Yes**  | -       | Cluster reference   |
| `template`   | ComponentTemplate     | **Yes**  | -       | Template definition |
| `version`    | int64                 | No       | -       | Version             |

### OpenSearchISMPolicy

Manages Index State Management policies.

**Short Name:** `osism`

| Field          | Type                  | Required | Default | Description       |
| -------------- | --------------------- | -------- | ------- | ----------------- |
| `clusterRefs`   | []WazuhClusterReference | **Yes**  | -       | Cluster reference |
| `description`  | string                | No       | -       | Description       |
| `defaultState` | string                | **Yes**  | -       | Default state     |
| `states`       | []ISMState            | **Yes**  | -       | Policy states     |
| `ismTemplate`  | []ISMTemplateConfig   | No       | -       | Auto-assignment   |

### OpenSearchSnapshotPolicy

Manages snapshot/backup policies.

**Short Name:** `ossnap`

| Field            | Type                  | Required | Default | Description       |
| ---------------- | --------------------- | -------- | ------- | ----------------- |
| `clusterRefs`     | []WazuhClusterReference | **Yes**  | -       | Cluster reference |
| `description`    | string                | No       | -       | Description       |
| `repository`     | SnapshotRepository    | **Yes**  | -       | Repository config |
| `snapshotConfig` | SnapshotConfig        | No       | -       | What to snapshot  |
| `creation`       | SnapshotCreation      | **Yes**  | -       | Creation schedule |
| `deletion`       | SnapshotDeletion      | No       | -       | Retention policy  |
| `notification`   | SnapshotNotification  | No       | -       | Notifications     |

---

## OpenSearch Alerting CRDs

Channels and monitors work on Wazuh 4 and Wazuh 5 clusters (`kind: WazuhClusterV5` in
`clusterRefs`). On Wazuh 5 they replace the manager integrations and active responses of 4.x.

### OpenSearchNotificationChannel

A channel of the Notifications plugin. **Short Name:** `oschannel`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `clusterRefs` | []ClusterTargetRef | required | Clusters that get the channel |
| `channelID` | string | resource name | Channel id, the `destination_id` of monitor actions; immutable |
| `displayName` | string | resource name | Name shown in the dashboard |
| `description` | string | | |
| `enabled` | bool | `true` | |
| `type` | string | required | `slack`, `chime`, `microsoft_teams`, `mattermost`, `webhook`, `email`, `sns`, `smtp_account`, `ses_account`, `email_group` or, on Wazuh 5, `active_response` |
| `config` | object | | The object of the type, as the Notifications API takes it |
| `urlSecretRef` | SecretKeySelector | | Sets `config.url` from a Secret, for webhook URLs that carry a token |

The indexer checks the configuration: a Slack URL outside `hooks.slack.com/services/`, for
example, leaves the channel `Failed` with the indexer's message. Deleting the resource deletes
the channel.

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchNotificationChannel
metadata:
  name: block-ip
spec:
  clusterRefs: [{name: lab, namespace: wazuh, kind: WazuhClusterV5}]
  type: active_response
  config: {type: stateless, executable: firewall-drop, location: local}
```

### OpenSearchMonitor

A monitor of the Alerting plugin. **Short Name:** `osmonitor`

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `clusterRefs` | []ClusterTargetRef | required | Clusters that get the monitor |
| `monitorName` | string | resource name | Monitor name on the cluster; immutable. The operator owns the monitors of that name |
| `monitor` | object | required | The monitor as `POST _plugins/_alerting/monitors` takes it; `name` is set to `monitorName` and `type` defaults to `monitor` |

The Alerting plugin gives monitors their ids, so the operator finds a monitor by its name and
updates it in place; another monitor of the same name is deleted. On Wazuh 5, an Active Response
monitor has `monitor_type: active_response_monitor`, reads `wazuh-findings-v5-*`, runs at most
every minute with an interval schedule, uses a document-level trigger and `per_alert` actions
whose `destination_id` is an `active_response` channel:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchMonitor
metadata:
  name: web-attack-ar
spec:
  clusterRefs: [{name: lab, namespace: wazuh, kind: WazuhClusterV5}]
  monitor:
    monitor_type: active_response_monitor
    enabled: true
    schedule: {period: {interval: 1, unit: MINUTES}}
    inputs:
    - doc_level_input:
        indices: [wazuh-findings-v5-applications]
        queries:
        - {id: xss, name: xss, query: "wazuh.rule.title:*scripting*", tags: []}
    triggers:
    - document_level_trigger:
        name: xss
        severity: "1"
        condition: {script: {source: "query[name=xss]", lang: painless}}
        actions:
        - name: block
          destination_id: block-ip
          message_template: {source: "{{ctx.monitor.name}}"}
          action_execution_policy: {action_execution_scope: {per_alert: {actionable_alerts: [DEDUPED, NEW]}}}
```

---

## OpenSearch Backup CRDs

### OpenSearchSnapshotRepository

Manages OpenSearch snapshot repositories for storing backups.

**Short Name:** `osrepo`

| Field        | Type                       | Required | Default | Description                                       |
| ------------ | -------------------------- | -------- | ------- | ------------------------------------------------- |
| `clusterRefs` | []WazuhClusterReference      | **Yes**  | -       | Cluster reference                                 |
| `type`       | string                     | **Yes**  | -       | Repository type: `s3`, `azure`, `fs`, `gcs`, `hdfs` |
| `settings`   | SnapshotRepositorySettings | **Yes**  | -       | Repository settings                               |
| `verify`     | bool                       | No       | `true`  | Verify repository after creation                  |

#### SnapshotRepositorySettings

| Field                  | Type                       | Required | Default     | Description                                                  |
| ---------------------- | -------------------------- | -------- | ----------- | ------------------------------------------------------------ |
| `bucket`               | string                     | No       | -           | Bucket name (S3, GCS, Azure)                                 |
| `basePath`             | string                     | No       | -           | Path prefix within bucket                                    |
| `region`               | string                     | No       | -           | AWS region (S3)                                              |
| `endpoint`             | string                     | No       | -           | Custom endpoint (MinIO)                                      |
| `pathStyleAccess`      | bool                       | No       | `false`     | Use path-style access (MinIO)                                |
| `compress`             | bool                       | No       | `true`      | Compress snapshot files                                      |
| `serverSideEncryption` | bool                       | No       | `false`     | Enable S3 server-side encryption                             |
| `storageClass`         | string                     | No       | -           | S3 storage class                                             |
| `credentialsSecret`    | CredentialsSecretReference | No       | -           | Secret containing credentials (legacy inline mode)           |
| `client`               | string                     | No       | `default`   | Named client for keystore-based credentials                  |
| `useKeystore`          | bool                       | No       | `false`     | Use keystore credentials instead of inline                   |
| `applicationName`      | string                     | No       | -           | GCS application name                                         |
| `endpointSuffix`       | string                     | No       | -           | Azure endpoint suffix for sovereign clouds                   |
| `uri`                  | string                     | No       | -           | HDFS namenode URI (e.g., `hdfs://namenode:8020`)             |
| `path`                 | string                     | No       | -           | HDFS directory path                                          |
| `securityPrincipal`    | string                     | No       | -           | HDFS Kerberos principal                                      |
| `hadoopConf`           | map[string]string          | No       | -           | Extra HDFS Hadoop configuration (prefixed with `conf.`)      |
| `container`            | string                     | No       | -           | Azure container name                                         |
| `readonly`             | bool                       | No       | `false`     | Read-only repository                                         |

### OpenSearchSnapshot

Triggers manual snapshots on-demand.

**Short Name:** `ossnapshot`

| Field                | Type                  | Required | Default | Description                  |
| -------------------- | --------------------- | -------- | ------- | ---------------------------- |
| `clusterRefs`         | []WazuhClusterReference | **Yes**  | -       | Cluster reference            |
| `repository`         | string                | **Yes**  | -       | Repository name              |
| `indices`            | []string              | No       | all     | Index patterns to snapshot   |
| `ignoreUnavailable`  | bool                  | No       | `true`  | Skip missing indices         |
| `includeGlobalState` | bool                  | No       | `false` | Include cluster state        |
| `partial`            | bool                  | No       | `false` | Allow partial snapshots      |
| `waitForCompletion`  | bool                  | No       | `true`  | Wait for snapshot completion |

**Status Fields:**

| Field          | Type   | Description                                        |
| -------------- | ------ | -------------------------------------------------- |
| `snapshotName` | string | Generated snapshot name (e.g., `name-timestamp`)   |
| `state`        | string | Snapshot state: `IN_PROGRESS`, `SUCCESS`, `FAILED` |

### OpenSearchRestore

Restores indices from a snapshot.

**Short Name:** `osrestore`

| Field                | Type                  | Required | Default | Description                        |
| -------------------- | --------------------- | -------- | ------- | ---------------------------------- |
| `clusterRefs`         | []WazuhClusterReference | **Yes**  | -       | Cluster reference                  |
| `repository`         | string                | **Yes**  | -       | Repository name                    |
| `snapshot`           | string                | **Yes**  | -       | Snapshot name to restore           |
| `indices`            | []string              | No       | all     | Index patterns to restore          |
| `ignoreUnavailable`  | bool                  | No       | `true`  | Skip missing indices               |
| `includeGlobalState` | bool                  | No       | `false` | Include cluster state              |
| `renamePattern`      | string                | No       | -       | Regex pattern for renaming indices |
| `renameReplacement`  | string                | No       | -       | Replacement string for rename      |
| `indexSettings`      | map[string]string     | No       | -       | Override settings during restore   |
| `waitForCompletion`  | bool                  | No       | `true`  | Wait for restore completion        |

**Example: Rename during restore:**

```yaml
renamePattern: "(.+)"
renameReplacement: "restored-$1"
# wazuh-alerts-2025.01 → restored-wazuh-alerts-2025.01
```

---

## OpenSearch Dashboards CRDs

### OpenSearchDashboardObject

Manages OpenSearch Dashboards saved objects - dashboards, visualizations, index patterns,
saved searches - from an NDJSON saved objects export kept in Git. See
[Dashboards as code](features/dashboards-as-code.md) for the workflow.

**Short Name:** `osdashobj`

| Field                     | Type                    | Required | Default         | Description |
| ------------------------- | ----------------------- | -------- | --------------- | ----------- |
| `clusterRefs`             | []WazuhClusterReference | **Yes**  | -               | Target clusters (each must have a dashboard) |
| `tenant`                  | string                  | No       | `global`        | Tenant to import into: `global`, `private` (the operator admin's private tenant) or a custom tenant name |
| `source.ndjson`           | string                  | One of   | -               | Inline NDJSON export |
| `source.configMapRef.name`| string                  | One of   | -               | ConfigMap holding the export, in the same namespace; changes are picked up immediately |
| `source.configMapRef.key` | string                  | No       | `export.ndjson` | Key of the export in the ConfigMap |
| `resyncInterval`          | duration                | No       | `10m`           | Forced re-import period, even when the source did not change |
| `prune`                   | bool                    | No       | `true`          | Delete previously imported objects that were removed from the source |

Exactly one of `source.ndjson` and `source.configMapRef` must be set.

> **Git is the source of truth.** Every sync re-imports the export with `overwrite=true`, so a
> change made in the Dashboards UI to a managed object is lost at the next sync. Objects that
> were never in the export are never touched. Deleting the resource deletes its objects.

#### Status Fields

| Field                | Type                      | Description |
| -------------------- | ------------------------- | ----------- |
| `phase`              | string                    | `Pending`, `Ready` or `Failed` |
| `message`            | string                    | Additional information |
| `tenant`             | string                    | Tenant the objects were imported into |
| `objectCount`        | int                       | Number of managed saved objects |
| `objects`            | []{type, id}              | Managed saved objects (used for pruning and cleanup) |
| `lastSyncTime`       | time                      | Last successful import on every target cluster |
| `lastAppliedHash`    | string                    | Hash of the last imported export and tenant |
| `clusterStatuses`    | []OpenSearchClusterStatus | Per-cluster state |

---

## Wazuh Configuration CRDs

### WazuhRule

Manages custom Wazuh detection rules.

Before a new or changed rule reaches the managers, the operator validates it against the running cluster: it writes the file on the master through the Wazuh API and runs `GET /manager/configuration/validation` on the master (rules, decoders and lists are the same on every node), the check `wazuh-analysisd` runs at startup (unknown parent decoder, invalid regex, unknown `if_sid`...). A file Wazuh rejects is removed from the master again, the rule goes `Failed` with the Wazuh message and a `RuleRejected` event, and the version installed before, if any, stays in place: a manager never starts on a rule it cannot load. While the API is unavailable the rule stays `Pending`. A cluster created together with its rules has no manager to validate against yet: they are loaded at its first start.

An init container copies each rule from its ConfigMap into `etc/rules` as a regular file. Adding or removing a rule rolls the manager pods; a content change is loaded in place, like a CDB list content change (`PUT /cluster/analysisd/reload` on Wazuh 4.13+, no outage; `PUT /cluster/restart` before). Deleting a rule drops it from the manager pods first; its ConfigMap is removed once they have rolled out.

**Short Name:** `wrule`

| Field         | Type                  | Required | Default | Description                 |
| ------------- | --------------------- | -------- | ------- | --------------------------- |
| `clusterRefs`  | []WazuhClusterReference | **Yes**  | -       | Cluster reference           |
| `ruleName`    | string                | **Yes**  | -       | Rule name                   |
| `rules`       | string                | **Yes**  | -       | Rule XML content            |
| `description` | string                | No       | -       | Description                 |
| `targetNodes` | string                | No       | `all`   | Target (master/workers/all) |
| `ruleID`      | int32                 | No       | -       | Starting rule ID            |
| `level`       | int32                 | No       | -       | Rule level (0-15)           |
| `groups`      | []string              | No       | -       | Rule groups                 |
| `overwrite`   | bool                  | No       | `false` | Overwrite existing          |
| `priority`    | int32                 | No       | `500`   | Application priority        |
| `ifSID`       | []int32               | No       | -       | Parent rule IDs             |
| `ifGroup`     | []string              | No       | -       | Parent rule groups          |

### WazuhAgentGroup

Manages Wazuh agent groups declaratively. Agent groups define shared configuration that is pushed to agents belonging to that group.

**Short Name:** `wagentgroup`

| Field         | Type                  | Required | Default           | Description                                                  |
| ------------- | --------------------- | -------- | ----------------- | ------------------------------------------------------------ |
| `clusterRefs`  | []WazuhClusterReference | **Yes**  | -                 | Cluster reference                                            |
| `groupName`   | string                | No       | `metadata.name`   | Agent group name (pattern: `^[a-zA-Z0-9._-]+$`)             |
| `description` | string                | No       | -                 | Group description                                            |
| `agentConf`   | string                | No       | -                 | XML agent configuration content (`<agent_config>` block)     |
| `files`       | map[string]string     | No       | -                 | Extra files to place in `/var/ossec/etc/shared/<groupName>/` (mounted via ConfigMap) |

#### Status Fields

| Field                | Type        | Description                                 |
| -------------------- | ----------- | ------------------------------------------- |
| `phase`              | string      | Current phase (Pending/Ready/Failed)        |
| `conditions`         | []Condition | Standard conditions                         |
| `lastSyncTime`       | Time        | Last sync timestamp                         |
| `observedGeneration` | int64       | Last observed generation                    |
| `lastAppliedHash`    | string      | Spec hash for drift detection               |
| `message`            | string      | Additional information                      |
| `agentCount`         | int32       | Number of agents in this group              |

#### Example

```yaml
# docs/usage/examples/wazuh-cluster/wazuhagentgroup-basic.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhAgentGroup
metadata:
  name: linux-servers
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  groupName: linux
  description: "Linux servers group"
  agentConf: |
    <agent_config>
      <syscheck>
        <frequency>600</frequency>
        <directories>/etc,/usr/bin,/usr/sbin</directories>
      </syscheck>
    </agent_config>
  files:
    ar.conf: |
      restart-wazuh0 - ar.conf - 0
      host-deny0 - ar.conf - 600
    rootcheck.txt: |
      # Custom rootcheck policy
```

> **Note:** The `files` field lets you place arbitrary files in the group's shared directory (`/var/ossec/etc/shared/<groupName>/`). The Wazuh API only supports writing `agent.conf`, so additional files like `ar.conf` or custom rootcheck policies are mounted via a ConfigMap with SubPath mounts. Changing `files` triggers a rolling restart of the manager pods.

---

### WazuhAgentGroupAssignment

Assigns Wazuh agents to groups declaratively by matching agent **names**, via the Manager API. Unlike `WazuhAgentGroup` (which defines a group's shared configuration), this CRD controls **which agents belong to which groups**. Membership is authoritative and cluster-global (see **Behavior** below).

**Short Name:** `waga`

| Field                      | Type            | Required | Default | Description                                                                                      |
| -------------------------- | --------------- | -------- | ------- | ------------------------------------------------------------------------------------------------ |
| `clusterRefs`              | []WazuhClusterRef | **Yes**  | -       | Target clusters (MinItems=1); each entry requires both `name` and `namespace`                    |
| `groups`                   | []string        | **Yes**  | -       | The set of groups every matched agent must belong to (MinItems=1). Contributes to the union      |
| `selector`                 | AgentSelector   | **Yes**  | -       | How agents are matched; at least one of its four lists must be non-empty                         |
| `reconcileIntervalSeconds` | int             | No       | `60`    | How often agents are re-scanned so dynamically-registered agents are picked up (Minimum `15`)    |

**AgentSelector** - by default an agent matches if **any** entry in **any** list matches (at least one list must be non-empty). `requireOsPlatform` and `exclude` refine this:

| Field               | Type                 | Required | Default | Description                                                                                       |
| ------------------- | -------------------- | -------- | ------- | ------------------------------------------------------------------------------------------------ |
| `agentNames`        | []string             | No       | -       | Exact agent names                                                                                |
| `namePatterns`      | []string             | No       | -       | Shell glob patterns (Go `path.Match` semantics), e.g. `web-*`                                    |
| `nameRegex`         | []string             | No       | -       | RE2 regular expressions, e.g. `^web-\d+$`                                                        |
| `osPlatforms`       | []string             | No       | -       | Match the agent's reported `os.platform` short value (`ubuntu`, `debian`, `centos`, `redhat`, `amzn`, `windows`, `darwin`, …). Case-insensitive. macOS reports as `darwin`; the aliases `macos`/`osx` are accepted and normalized to `darwin`. Agents with an empty `os.platform` (e.g. never-connected) are skipped for this check but can still match by name. |
| `requireOsPlatform` | bool                 | No       | `false` | Make `osPlatforms` a **restrictive** filter (AND) instead of additive (OR). When `true`, an agent must match `osPlatforms` **and**, if any name list is set, a name entry too (e.g. `web-*` **only on** linux). Requires `osPlatforms` to be non-empty. |
| `exclude`           | AgentSelectorExclude | No       | -       | Remove agents from the match. An agent matching **any** exclude entry is never assigned, even if it matched the lists above. |

**AgentSelectorExclude** - an agent matching **any** entry in **any** list is excluded (OR semantics; there is no `requireOsPlatform` here):

| Field          | Type     | Required | Default | Description                                        |
| -------------- | -------- | -------- | ------- | -------------------------------------------------- |
| `agentNames`   | []string | No       | -       | Exclude by exact agent name                        |
| `namePatterns` | []string | No       | -       | Exclude by shell glob (Go `path.Match`)            |
| `nameRegex`    | []string | No       | -       | Exclude by RE2 regular expression                  |
| `osPlatforms`  | []string | No       | -       | Exclude by reported `os.platform` (same values/aliases as above) |

> **Note:** `os.version` is intentionally **not** a selector. It is a freeform string (e.g. `16.04.6 LTS (Xenial Xerus)`) and cannot be matched reliably; use `osPlatforms` for OS targeting.
>
> **Note:** RE2 (Go regexp) has **no negative lookahead**, so `nameRegex` cannot express exclusion. Use `exclude` to drop agents by name or `os.platform`.

#### Status Fields

| Field                | Type                                  | Description                                                                 |
| -------------------- | ------------------------------------- | --------------------------------------------------------------------------- |
| `phase`              | string                                | Aggregate phase (Pending/Ready/Failed)                                      |
| `conditions`         | []Condition                           | Standard conditions                                                         |
| `observedGeneration` | int64                                 | Last observed generation                                                    |
| `message`            | string                                | Additional information                                                      |
| `clusterStatuses`    | []AgentGroupAssignmentClusterStatus   | Per-cluster state incl. `matchedAgentCount`, `managedAgentIds`, `lastAppliedHash` |

#### Behavior

- **Cluster-global authoritative union.** Each agent's group membership equals the **union** of `groups` across **all** `WazuhAgentGroupAssignment` CRs whose selector matches that agent on the same cluster. Two CRs matching the same agent do not fight - their groups are combined.
- **Exact reconciliation.** A matched agent is reconciled to **exactly** that union: any group not in the union - including groups set manually or from the dashboard UI, and the `default` group - is **removed**. Additions are applied before removals (PUT before DELETE) so the agent always keeps at least one group.
- **Unmatched agents are untouched.** An agent matched by no CR is left completely as-is (no groups added or removed).
- **The manager agent `000` is never touched.**
- **Delete is union-aware.** Deleting a CR removes its matched agents only from the groups in that CR's `groups` that **no other** matching CR still provides. Groups still requested by another CR are kept.
- **Dynamic re-scan.** Agents register dynamically, so membership is re-evaluated every `reconcileIntervalSeconds` (default `60`, minimum `15`); `lastAppliedHash` is informational only and never short-circuits a re-scan.

> **Warning:** This CRD is authoritative and destructive for matched agents. Groups assigned manually (CLI or dashboard) on a matched agent will be stripped on the next reconcile unless a CR also lists them. If an agent stops being matched (e.g. its name no longer matches after a pattern change), it keeps its last-applied groups - there is no historical revert; only deleting the CR actively removes this CR's contributions.

#### Example

```yaml
# docs/usage/examples/wazuh-content/wazuhagentgroupassignment-basic.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhAgentGroupAssignment
metadata:
  name: web-prod-agents
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  # Every matched agent is pinned to exactly these groups (unioned with any
  # other CR that also matches it). Groups not listed here are removed.
  groups:
    - web
    - prod
  selector:
    agentNames:
      - web-gateway-01        # exact name
    namePatterns:
      - "web-*"               # glob (path.Match)
    nameRegex:
      - "^web-[0-9]+$"        # RE2 regex
    osPlatforms:
      - windows               # match all Windows agents (case-insensitive; macos/osx -> darwin)
  reconcileIntervalSeconds: 60
```

Restrictive `osPlatforms` (AND) with an exclusion - "all `web-*`, but only on Linux, minus the canary and any Windows host":

```yaml
spec:
  groups: [web, linux]
  selector:
    namePatterns:
      - "web-*"
    osPlatforms:
      - ubuntu
      - debian
    requireOsPlatform: true    # AND: name matches AND os.platform is ubuntu/debian
    exclude:
      agentNames:
        - web-canary           # never assign this host
      osPlatforms:
        - windows              # belt-and-suspenders; excluded even if it slipped in
```

---

### WazuhDecoder

Manages custom log decoders.

Before a new or changed decoder reaches the managers, the operator validates it against the running cluster: it writes the file on the master through the Wazuh API and runs `GET /manager/configuration/validation` on the master (rules, decoders and lists are the same on every node), the check `wazuh-analysisd` runs at startup (unknown parent decoder, invalid regex, unknown `if_sid`...). A file Wazuh rejects is removed from the master again, the decoder goes `Failed` with the Wazuh message and a `DecoderRejected` event, and the version installed before, if any, stays in place: a manager never starts on a decoder it cannot load. While the API is unavailable the decoder stays `Pending`. A cluster created together with its decoders has no manager to validate against yet: they are loaded at its first start.

An init container copies each decoder from its ConfigMap into `etc/decoders` as a regular file. Adding or removing a decoder rolls the manager pods; a content change is loaded in place, like a CDB list content change (`PUT /cluster/analysisd/reload` on Wazuh 4.13+, no outage; `PUT /cluster/restart` before). Deleting a decoder drops it from the manager pods first; its ConfigMap is removed once they have rolled out.

**Short Name:** `wdecoder`

| Field           | Type                  | Required | Default | Description                 |
| --------------- | --------------------- | -------- | ------- | --------------------------- |
| `clusterRefs`    | []WazuhClusterReference | **Yes**  | -       | Cluster reference           |
| `decoderName`   | string                | **Yes**  | -       | Decoder name                |
| `decoders`      | string                | **Yes**  | -       | Decoder XML content         |
| `description`   | string                | No       | -       | Description                 |
| `targetNodes`   | string                | No       | `all`   | Target (master/workers/all) |
| `priority`      | int32                 | No       | `500`   | Application priority        |
| `overwrite`     | bool                  | No       | `false` | Overwrite existing          |
| `parentDecoder` | string                | No       | -       | Parent decoder name         |

### WazuhIntegration

Provisions a Wazuh [custom integration](https://documentation.wazuh.com/current/user-manual/manager/manual-integration.html): it installs an executable script in `/var/ossec/integrations/` **and** injects the matching `<integration>` block into `ossec.conf` so `wazuh-integratord` forwards alerts to the script.

**Short Name:** `wintegration`

| Field              | Type                | Required | Default | Description                                                                                          |
| ------------------ | ------------------- | -------- | ------- | ---------------------------------------------------------------------------------------------------- |
| `clusterRefs`      | []WazuhClusterRef   | **Yes**  | -       | Target clusters (cross-namespace)                                                                    |
| `name`             | string              | **Yes**  | -       | Logical name **without** the `custom-` prefix (pattern `^[a-zA-Z0-9_-]+$`); the operator adds it     |
| `script`           | string              | **Yes**  | -       | Integration script content; first line must be a shebang                                             |
| `scriptExtension`  | string              | No       | -       | Optional file extension (no dot), e.g. `py`/`sh` → file becomes `custom-<name>.<ext>`                |
| `hookURL`          | string              | No       | -       | Endpoint passed to the script (`argv[3]`), rendered as `<hook_url>`                                   |
| `hookURLSecretRef` | SecretKeySelector   | No       | -       | Read the hook URL from a Secret in the target cluster namespace (overrides `hookURL`)                |
| `apiKeySecretRef`  | SecretKeySelector   | No       | -       | Read the API key from a Secret in the target cluster namespace; rendered as `<api_key>` (`argv[2]`)  |
| `level`            | int32               | No       | -       | Minimum alert level filter (`<level>`, 0-16)                                                         |
| `ruleID`           | []int32             | No       | -       | Rule ID filter (`<rule_id>`, comma-joined)                                                            |
| `group`            | string              | No       | -       | Rule group filter (`<group>`)                                                                         |
| `eventLocation`    | string              | No       | -       | Alert source filter (`<location>`)                                                                   |
| `alertFormat`      | string              | No       | `json`  | Alert payload format (`json`/`full_log`)                                                              |
| `options`          | string              | No       | -       | Raw JSON forwarded inside `<options>`                                                                 |
| `targetNodes`      | string              | No       | `all`   | Target manager nodes (master/workers/all)                                                            |

The generated script filename and the `<integration>` `<name>` tag are both `custom-<name>[.<scriptExtension>]` (kept in sync because `wazuh-integratord` executes the file named exactly like `<name>`). The script is mounted read-only into `/var/ossec/integrations/` as `root:wazuh` with mode `0750` (the ownership Wazuh requires) - the executable bit comes from the ConfigMap DefaultMode and the wazuh group from the pod's fsGroup. Adding, changing, or removing an integration triggers a rolling restart of the targeted manager pods.

#### Example

```yaml
# docs/usage/examples/wazuh-cluster/wazuhintegration-basic.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhIntegration
metadata:
  name: slack-high-severity
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  name: slack            # operator forces the prefix -> custom-slack
  scriptExtension: py    # -> file & <name> become custom-slack.py
  targetNodes: master
  level: 10
  alertFormat: json
  hookURL: "https://hooks.slack.com/services"
  apiKeySecretRef:       # Secret must live in the target cluster's namespace
    name: slack-integration-credentials
    key: api-key
  script: |
    #!/usr/bin/env python3
    import sys, json
    alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
    with open(alert_file) as f:
        alert = json.load(f)
    # ... forward the alert to the external API ...
    sys.exit(0)
```

### WazuhCDBList

Manages [CDB lists](https://documentation.wazuh.com/current/user-manual/ruleset/cdb-list.html): key/value text files stored under `/var/ossec/etc/lists/` and used by rules (`<list>` lookups) for allow/block lists, user lists, etc. The operator resolves the list content, mounts it into the targeted manager pods, **and** automatically injects the matching `<list>etc/lists/<listName></list>` entry into each manager's `ossec.conf` - no manual ruleset edit is required. Adding or removing a list triggers a rolling restart of the manager pods; an init container copies each list from its ConfigMap into `etc/lists`. A content change (an edit, or a URL source refreshed every `refreshInterval`) of a list directly under `etc/lists` does not recreate the pods: the operator uploads the new content to the master (`PUT /lists/files`), waits until the Wazuh cluster reports every node's ruleset in sync, and loads it with one API call so `wazuh-analysisd` recompiles the list: on Wazuh 4.13+ a ruleset reload (`PUT /cluster/analysisd/reload`, no outage), on older versions an in-place restart of the Wazuh daemons (`PUT /cluster/restart`, a few seconds). If the reload is rejected, analysisd keeps the previous lists, the operator emits a `RulesetReloadFailed` warning event and retries. If the nodes still miss the new content after 5 minutes, the operator reloads or restarts them anyway and emits a `RulesetReloadTimeout` warning event. A content change of a list in a subdirectory (e.g. `listName: ioc/malicious-ip`), which the API cannot write, still triggers a rolling restart. Lists over the ConfigMap size limit, fetched by an init container at pod startup (see below), are updated in place the same way: on each content change of the source, the operator fetches it again, converts it like the init container and uploads it to the master, so they never wait for a pod restart. The operator reuses the content it fetched for the status rather than fetching the source again. The upload goes through the Wazuh API, so such a list must stay under its `max_upload_size` (10 MiB by default) and its source under the operator's 10 MiB fetch limit: a larger list, or one in a subdirectory, is refreshed at the next pod start only, never uploaded truncated.

**Short Name:** `wcdb`

The content can come from one of three mutually exclusive sources:

- `entries` - a static, inline list of key/value pairs.
- `content` - raw inline text (CDB-formatted, or a plain IP list converted by the operator).
- `source` - a URL the operator fetches (the Wazuh manager cannot fetch URLs itself; the operator performs the GET and bakes the result into the mounted ConfigMap).

The `format` field selects the converter applied to raw `content`/`source` text. Converters run **after** `skipLines` strips any header:

| `format`  | Converter                                                                                             | Use for                                            |
| --------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------- |
| `cdb`     | Passthrough - normalizes whitespace, drops blank lines. Content is already `key:value` / `key:` lines. | Hand-written CDB lists                             |
| `iplist`  | IP/CIDR list → key-only entries, keeping the network prefix for `/8`, `/16`, `/24`, `/32` masks. Other masks expand to the covering prefixes (`10.0.0.0/23` → `10.0.0.`, `10.0.1.`; at most 128 per line) instead of being dropped as Wazuh's `iplist-to-cdblist.py` does. | Firewall / threat-intel IP lists                   |
| `keylist` | One key per line → key-only entry (`key:`). Lines already containing `:` are kept as-is. | Hash lists (VirusShare MD5 dumps), domain lists, user lists, any newline-separated key set |

`skipLines` drops the first N lines before conversion - e.g. VirusShare hash dumps start with a commented header (their own script skips the first 6 lines).

| Field         | Type              | Required | Default | Description                                                          |
| ------------- | ----------------- | -------- | ------- | -------------------------------------------------------------------- |
| `clusterRefs` | []WazuhClusterRef | **Yes**  | -       | Target clusters (cross-namespace)                                    |
| `listName`    | string            | **Yes**  | -       | List path (no extension) under `/var/ossec/etc/lists/`. A single name (`blocked-ips`) or a subdirectory path (`threat-intel/blocked-ips`, not the reserved stock `malicious-ioc/*` lists); segments are `[a-zA-Z0-9_-]+` joined by single `/` (no leading/trailing/double slash or `..`) |
| `description` | string            | No       | -       | Description                                                          |
| `targetNodes` | string            | No       | `all`   | Target manager nodes (master/workers/all)                           |
| `entries`     | []CDBListEntry    | No\*     | -       | Static inline key/value pairs                                       |
| `content`     | string            | No\*     | -       | Raw inline list content (interpreted via `format`)                  |
| `source`      | CDBListSource     | No\*     | -       | Fetch list content from a URL (interpreted via `format`)           |
| `format`      | string            | No       | `cdb`   | Raw content converter: `cdb`, `iplist`, or `keylist` (ignored for `entries`) |
| `skipLines`   | int32             | No       | `0`     | Drop the first N lines of raw content before conversion (ignored for `entries`) |

\* Exactly one of `entries`, `content`, or `source` must be set.

#### CDBListEntry

| Field   | Type   | Required | Default | Description                                   |
| ------- | ------ | -------- | ------- | --------------------------------------------- |
| `key`   | string | **Yes**  | -       | Lookup key (left of `key:value`)              |
| `value` | string | No       | -       | Value (right of `key:value`); empty → `key:`  |

#### CDBListSource

| Field                | Type            | Required | Default | Description                                                                 |
| -------------------- | --------------- | -------- | ------- | --------------------------------------------------------------------------- |
| `url`                | string          | **Yes**  | -       | http/https URL to fetch; may contain `${KEY}` placeholders resolved from `urlSecretRef` |
| `refreshInterval`    | Duration        | No       | `1h`    | Re-fetch cadence (e.g. `30m`, `6h`); `0` = fetch once, re-fetch on spec change |
| `timeout`            | Duration        | No       | `30s`   | Bound of each GET by the operator (e.g. `2m` for a source slow to export a large list); at most `10m`. The pod start fetch keeps its own 10m bound. Changing it restarts no pod |
| `insecureSkipVerify` | bool            | No       | `false` | Skip TLS verification for https URLs                                        |
| `headersSecretRef`   | SecretReference | No       | -       | Secret whose key/value pairs are sent as HTTP request headers (e.g. `Authorization`) |
| `urlSecretRef`       | SecretReference | No       | -       | Secret whose keys replace the `${KEY}` placeholders of `url` (e.g. a credential the feed expects in the path); with `key`, only that key |

A list over the ConfigMap size limit is fetched at pod startup: the `cdb-download` init container (manager image) downloads it with `curl`, which verifies TLS certificates unless `insecureSkipVerify` is set and sends the `headersSecretRef` headers, then the `cdb-fetch` init container converts it. The resolved URL and headers are stored in the `<cluster>-cdb-fetch` Secret, never in the pod spec, the CR status or the logs. A failed download keeps the list file from the previous start. Between pod starts, a content change of the source is uploaded through the Wazuh API and loaded with a ruleset reload (see above); an unreachable source, or one slower than `timeout`, leaves the list as it is and is retried.

```yaml
# A feed that takes its API key in the URL path (as the abuse.ch exports do): keep the
# key in a Secret, out of the CR
apiVersion: v1
kind: Secret
metadata:
  name: feed-credentials
  namespace: wazuh
stringData:
  API_KEY: <your API key>
---
apiVersion: resources.wazuh.com/v1
kind: WazuhCDBList
metadata:
  name: blocked-ips
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  listName: blocked-ips
  format: iplist
  source:
    url: https://feeds.example.com/v1/${API_KEY}/ip-blocklist.txt
    urlSecretRef:
      name: feed-credentials
    refreshInterval: 1h
```

#### Status

`status.phase` aggregates per-cluster state (`Pending`/`Applied`/`Failed`/`Updating`); `status.clusterStatuses[]` reports each target. `status.entryCount` and `status.contentHash` reflect the resolved list; `status.lastFetchTime` records the last successful URL fetch. `status.converterVersion` records the operator format converter a URL source was converted with: after an operator upgrade that changes a converter, the source is fetched and converted again right away instead of at the next `refreshInterval`.

#### Examples

```yaml
# Static key/value list
apiVersion: resources.wazuh.com/v1
kind: WazuhCDBList
metadata:
  name: malicious-domains
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  listName: malicious-domains
  targetNodes: all
  entries:
    - key: bad-domain.com
      value: "known C2"
    - key: phishing.example
---
# Block list fetched from a URL and converted from a plain IP list
apiVersion: resources.wazuh.com/v1
kind: WazuhCDBList
metadata:
  name: threat-intel-ips
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  listName: threat-intel-ips
  format: iplist            # convert the fetched IP/CIDR list to CDB format
  source:
    url: https://example.com/blocklist.txt
    refreshInterval: 6h
---
# VirusShare MD5 malware-hash dump: skip the 6-line header, key-only entries
apiVersion: resources.wazuh.com/v1
kind: WazuhCDBList
metadata:
  name: malware-hashes
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  listName: malware-hashes
  format: keylist           # each hash line -> "<hash>:"
  skipLines: 6              # strip the VirusShare header
  source:
    url: https://virusshare.com/hashfiles/VirusShare_00000.md5
    refreshInterval: 24h
```

Reference the list from a rule with `<list field="...">etc/lists/<listName></list>`. Subdirectory list names (e.g. `threat-intel/blocked-ips`) let you manage grouped IOC lists as CRs instead of baking them into the image and hand-declaring them in `manager.config.ruleset.lists` - see [`examples/wazuh-content/wazuhcdblist-ioc-subdir.yaml`](examples/wazuh-content/wazuhcdblist-ioc-subdir.yaml) for a full IOC feed example (IPs, domains, and `sha256:family` hashes under one subdirectory). The stock list paths `malicious-ioc/malicious-ip`, `malicious-ioc/malicious-domains` and `malicious-ioc/malware-hashes` are rejected: the Wazuh 4.14+ image copies its own version over them on every manager start, after the operator installed the list.

### WazuhActiveResponse

Provisions a Wazuh [custom active response](https://documentation.wazuh.com/current/user-manual/capabilities/active-response/custom-active-response-scripts.html): it ships an executable script to `/var/ossec/active-response/bin/<script>` on the target manager nodes **and** injects the paired `<command>` and `<active-response>` blocks into `ossec.conf` so `wazuh-execd` runs the script when the trigger matches. Adding, changing, or removing an active response triggers a rolling restart of the targeted manager pods.

Each CR is self-contained: one script + one `<command>` + one `<active-response>` trigger. The `<command> <name>` is `spec.name` and the `<executable>` is the script filename (`name[.scriptExtension]`). The script is mounted read-only as `root:wazuh` mode `0750` (what Wazuh requires) - executable bit from the ConfigMap DefaultMode, wazuh group from the pod fsGroup.

**Short Name:** `war`

| Field               | Type              | Required | Default | Description                                                                            |
| ------------------- | ----------------- | -------- | ------- | -------------------------------------------------------------------------------------- |
| `clusterRefs`       | []WazuhClusterRef | **Yes**  | -       | Target clusters (cross-namespace)                                                       |
| `name`              | string            | **Yes**  | -       | Command name (`<command><name>`, `<active-response><command>`); `^[a-zA-Z0-9_-]+$`      |
| `scriptExtension`   | string            | No       | -       | Optional filename extension (no dot), e.g. `sh`/`py` → `<name>.<ext>` = `<executable>`  |
| `script`            | string            | **Yes**  | -       | Script content; first line must be a shebang                                            |
| `timeoutAllowed`    | bool              | No       | `false` | `<timeout_allowed>` - enable the stateful add/delete timeout mechanism                  |
| `extraArgs`         | string            | No       | -       | Static arguments passed to the script (`<extra_args>`)                                  |
| `disabled`          | bool              | No       | `false` | `<disabled>yes</disabled>` - keep the command defined but inactive                      |
| `location`          | string            | No       | `local` | Where it runs: `local`, `server`, `defined-agent`, `all` (`<location>`)                 |
| `agentID`           | string            | No\*     | -       | Target agent id (`<agent_id>`); required when `location: defined-agent`                 |
| `level`             | int32             | No\*\*   | -       | Trigger on alerts of at least this severity (`<level>`, 0-16)                           |
| `rulesID`           | []int32           | No\*\*   | -       | Trigger on these rule IDs (`<rules_id>`, comma-joined)                                  |
| `rulesGroup`        | string            | No\*\*   | -       | Trigger on this rule group (`<rules_group>`)                                            |
| `timeout`           | int32             | No       | -       | Seconds before a stateful response reverts (`<timeout>`); requires `timeoutAllowed`     |
| `repeatedOffenders` | []int32           | No       | -       | Escalating timeout schedule in minutes (`<repeated_offenders>`, e.g. `30,60,120`)       |
| `targetNodes`       | string            | No       | `all`   | Target manager nodes (master/workers/all)                                              |

\* `agentID` is required when (and only valid when) `location: defined-agent`.
\*\* At least one trigger is required: set `level`, `rulesID`, or `rulesGroup`.

#### Example

```yaml
# docs/usage/examples/wazuh-content/wazuhactiveresponse-firewall-drop.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhActiveResponse
metadata:
  name: firewall-drop
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  name: firewall-drop
  scriptExtension: sh          # -> /var/ossec/active-response/bin/firewall-drop.sh
  timeoutAllowed: true
  location: local
  rulesID: [100100, 100101]    # trigger on these custom rule IDs
  timeout: 600                 # ban for 600s, then revert (stateful)
  repeatedOffenders: [30, 60, 120]
  targetNodes: all
  script: |
    #!/bin/sh
    # argv: <add|delete> <user> <ip> <alertid> <rulesid>
    ACTION=$1
    IP=$3
    case "$ACTION" in
      add)    iptables -I INPUT -s "$IP" -j DROP ;;
      delete) iptables -D INPUT -s "$IP" -j DROP ;;
    esac
    exit 0
```

This renders into the manager `ossec.conf`:

```xml
<command>
  <name>firewall-drop</name>
  <executable>firewall-drop.sh</executable>
  <timeout_allowed>yes</timeout_allowed>
</command>
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100100,100101</rules_id>
  <timeout>600</timeout>
  <repeated_offenders>30,60,120</repeated_offenders>
</active-response>
```

### WazuhCertificate

Manages TLS certificates for Wazuh cluster components.

**Short Name:** `wzcert`

| Field               | Type                    | Required | Default | Description                                                     |
| ------------------- | ----------------------- | -------- | ------- | --------------------------------------------------------------- |
| `clusterRef`        | WazuhClusterReference   | **Yes**  | -       | Cluster reference (object with `name` field)                    |
| `type`              | string                  | **Yes**  | -       | Certificate type: ca, node, admin, filebeat, indexer, dashboard |
| `distinguishedName` | DistinguishedNameConfig | No       | -       | X.509 DN configuration                                          |
| `validity`          | string                  | No       | `365d`  | Certificate validity duration (e.g., "365d", "24h", "30m")      |
| `autoRenewal`       | AutoRenewalConfig       | No       | -       | Auto-renewal configuration                                      |
| `sans`              | []string                | No       | -       | Subject Alternative Names                                       |
| `autoGenerateSANs`  | AutoGenerateSANsConfig  | No       | -       | Auto-generate SANs from cluster topology                        |
| `secretName`        | string                  | **Yes**  | -       | Secret name to store the certificate                            |
| `hotReload`         | bool                    | No       | `false` | Enable hot-reload for OpenSearch (2.13+)                        |
| `keyConfig`         | KeyConfig               | No       | -       | Key algorithm and size configuration                            |

#### DistinguishedNameConfig

| Field                | Type   | Required | Default  | Description        |
| -------------------- | ------ | -------- | -------- | ------------------ |
| `country`            | string | No       | `FR`     | X.509 Country      |
| `state`              | string | No       | `Alsace` | X.509 State        |
| `locality`           | string | No       | `S`      | X.509 Locality     |
| `organization`       | string | No       | `Wazuh`  | X.509 Organization |
| `organizationalUnit` | string | No       | `Wazuh`  | X.509 OU           |
| `commonName`         | string | No       | -        | X.509 CN           |

#### AutoRenewalConfig

| Field                        | Type    | Required | Default     | Description                         |
| ---------------------------- | ------- | -------- | ----------- | ----------------------------------- |
| `enabled`                    | bool    | No       | `true`      | Enable auto-renewal                 |
| `thresholdDays`              | int     | No       | `30`        | Days before expiry to renew (1-365) |
| `schedule`                   | string  | No       | `0 2 * * *` | Cron schedule for renewal checks    |
| `successfulJobsHistoryLimit` | \*int32 | No       | `3`         | Successful job history to keep      |
| `failedJobsHistoryLimit`     | \*int32 | No       | `1`         | Failed job history to keep          |

---

### WazuhFilebeat

Manages Filebeat configuration for shipping Wazuh alerts and archives to OpenSearch.

**Short Name:** `wfb`

| Field        | Type                   | Required | Default | Description                     |
| ------------ | ---------------------- | -------- | ------- | ------------------------------- |
| `clusterRefs` | []WazuhClusterReference  | **Yes**  | -       | Cluster reference               |
| `alerts`     | FilebeatAlertsConfig   | No       | -       | Alerts module configuration     |
| `archives`   | FilebeatArchivesConfig | No       | -       | Archives module configuration   |
| `template`   | FilebeatTemplateConfig | No       | -       | Index template configuration    |
| `pipeline`   | FilebeatPipelineConfig | No       | -       | Ingest pipeline configuration   |
| `logging`    | FilebeatLoggingConfig  | No       | -       | Filebeat logging settings       |
| `ssl`        | FilebeatSSLConfig      | No       | -       | SSL/TLS settings                |
| `output`     | FilebeatOutputConfig   | No       | -       | OpenSearch output configuration |

#### FilebeatAlertsConfig

| Field     | Type | Default | Description                    |
| --------- | ---- | ------- | ------------------------------ |
| `enabled` | bool | `true`  | Enable/disable alerts shipping |

#### FilebeatArchivesConfig

| Field     | Type | Default | Description                      |
| --------- | ---- | ------- | -------------------------------- |
| `enabled` | bool | `false` | Enable/disable archives shipping |

#### FilebeatTemplateConfig

| Field                | Type                 | Default | Description                               |
| -------------------- | -------------------- | ------- | ----------------------------------------- |
| `shards`             | int32                | `3`     | Number of primary shards (1-100)          |
| `replicas`           | int32                | `0`     | Number of replica shards (0-10)           |
| `refreshInterval`    | string               | `5s`    | Index refresh interval                    |
| `fieldLimit`         | int32                | `10000` | Maximum fields per document (1000-100000) |
| `customTemplateRef`  | ConfigMapKeySelector | -       | Custom template from ConfigMap            |
| `additionalMappings` | object               | -       | Custom field mappings (raw JSON)          |

#### FilebeatPipelineConfig

| Field                    | Type                 | Default            | Description                        |
| ------------------------ | -------------------- | ------------------ | ---------------------------------- |
| `geoipEnabled`           | bool                 | `true`             | Enable GeoIP enrichment processors |
| `indexPrefix`            | string               | `wazuh-alerts-4.x` | Index name prefix                  |
| `additionalRemoveFields` | []string             | -                  | Additional fields to remove        |
| `timestampFormat`        | string               | `ISO8601`          | Timestamp parsing format           |
| `customPipelineRef`      | ConfigMapKeySelector | -                  | Custom pipeline from ConfigMap     |

#### FilebeatLoggingConfig

| Field       | Type   | Default | Description                                    |
| ----------- | ------ | ------- | ---------------------------------------------- |
| `level`     | string | `info`  | Log level: `debug`, `info`, `warning`, `error` |
| `toFiles`   | bool   | `true`  | Enable logging to files                        |
| `keepFiles` | int32  | `7`     | Number of log files to retain (1-100)          |

#### FilebeatSSLConfig

| Field                 | Type         | Default | Description                      |
| --------------------- | ------------ | ------- | -------------------------------- |
| `verificationMode`    | string       | `full`  | `full`, `certificate`, or `none` |
| `caCertSecretRef`     | SecretKeyRef | -       | CA certificate secret reference  |
| `clientCertSecretRef` | SecretKeyRef | -       | Client certificate secret        |
| `clientKeySecretRef`  | SecretKeyRef | -       | Client key secret                |

#### FilebeatOutputConfig

| Field                  | Type                 | Default | Description                  |
| ---------------------- | -------------------- | ------- | ---------------------------- |
| `hosts`                | []string             | -       | OpenSearch host list         |
| `credentialsSecretRef` | CredentialsSecretRef | -       | Credentials secret reference |
| `protocol`             | string               | `https` | `http` or `https`            |
| `port`                 | int32                | `9200`  | OpenSearch port (1-65535)    |

See [Filebeat Configuration Guide](./features/filebeat-configuration.md) for detailed usage and examples.

---

## Wazuh API RBAC CRDs

Manage Wazuh **Manager API** RBAC (port 55000) - distinct from the OpenSearch
indexer RBAC above. The operator pushes roles, inline policies, auth-context
rules and API users to the Manager API and reconciles them per target cluster.
Used with the dashboard `run_as` flow to restrict the API-backed menus
(Management, Rules, Decoders, Server management, Dev Tools…) per user. See
[Wazuh Manager API RBAC](features/wazuh-api-rbac.md) for the end-to-end guide.

> Wazuh API resources are **typed per action** (`rules:read`→`rule:file:*`,
> `security:read`→`user:id:*`/`role:id:*`, `agent:read`→`agent:id:*`/`agent:group:*`).
> A generic `"*:*:*"` resource is rejected by the dashboard's per-section
> permission checks - use the typed resource for each action. Reserved Wazuh
> objects (ID < 100) are immutable: the operator never mutates/deletes them and
> reports a name collision as `Failed`.

### WazuhRole

A Wazuh API role with inline policies and auth-context rules, created and linked
on the Manager API.

**Short Name:** `wrole`

| Field         | Type                | Required | Default         | Description                                              |
| ------------- | ------------------- | -------- | --------------- | -------------------------------------------------------- |
| `clusterRefs` | []WazuhClusterRef   | **Yes**  | -               | Target clusters (MinItems=1)                             |
| `roleName`    | string              | No       | `metadata.name` | Wazuh API role name (pattern `^[a-zA-Z0-9._-]+$`)        |
| `policies`    | []WazuhRolePolicy   | No       | -               | Inline policies created and linked to the role           |
| `rules`       | []WazuhRoleRule     | No       | -               | Inline auth-context rules (run_as mapping) linked to role |

**WazuhRolePolicy:** `name` (req), `actions` []string (req), `resources` []string (req), `effect` (`allow`\|`deny`, default `allow`).
**WazuhRoleRule:** `name` (req), `body` (req, raw JSON auth-context matcher, e.g. `{"FIND":{"user_name":"jdoe"}}`).

#### Status Fields

| Field                | Type                       | Description                                                       |
| -------------------- | -------------------------- | ----------------------------------------------------------------- |
| `roleName`           | string                     | Effective role name (`spec.roleName` or `metadata.name`)          |
| `phase`              | string                     | Aggregate phase (Pending/Ready/Failed)                            |
| `conditions`         | []Condition                | Standard conditions                                               |
| `observedGeneration` | int64                      | Last observed generation                                          |
| `message`            | string                     | Additional information                                            |
| `clusterStatuses`    | []WazuhRBACClusterStatus   | Per-cluster state incl. resolved `roleId`/`policyIds`/`ruleIds`   |

#### Example

```yaml
# docs/usage/examples/wazuh-rbac/wazuhrole-viewer.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRole
metadata:
  name: wazuh-api-viewer
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  policies:
    - name: wazuh-api-viewer-rules
      effect: allow
      actions: [rules:read]
      resources: ["rule:file:*"]
  rules:
    - name: map-viewers
      body:
        FIND:
          user_name: test-viewer
```

### WazuhUser

An internal Wazuh Manager API user (username + password from a Secret) linked to
one or more Wazuh API roles. For direct API access (scripts/integrations); the
dashboard run_as flow uses `WazuhRole` rules instead.

**Short Name:** `wuser`

| Field            | Type                 | Required | Default         | Description                                                  |
| ---------------- | -------------------- | -------- | --------------- | ------------------------------------------------------------ |
| `clusterRefs`    | []WazuhClusterRef    | **Yes**  | -               | Target clusters (MinItems=1)                                 |
| `username`       | string               | No       | `metadata.name` | Wazuh API username (pattern `^[a-zA-Z0-9._-]+$`)             |
| `passwordSecret` | CredentialsSecretRef | **Yes**  | -               | Secret holding the password (key `passwordKey`, def `password`) |
| `roles`          | []string             | No       | -               | Wazuh API role names to assign (WazuhRole `roleName` or built-in) |
| `allowRunAs`     | bool                 | No       | `false`         | Permit this user to be impersonated via run_as               |

#### Status Fields

Same shape as WazuhRole, with `username` (effective username: `spec.username` or
`metadata.name`) in place of `roleName`; per-cluster `clusterStatuses[]` carries the
resolved `userId` and `assignedRoleIds`.

#### Example

```yaml
# docs/usage/examples/wazuh-rbac/wazuhuser-basic.yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhUser
metadata:
  name: api-automation
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  passwordSecret:
    secretName: api-automation-credentials
  roles:
    - wazuh-api-viewer
  allowRunAs: false
```

---

## Wazuh Backup CRDs

### WazuhBackup

Manages scheduled or one-shot backups of Wazuh Manager data to S3, GCS, Azure, or HDFS.

**Short Name:** `wbak`

| Field           | Type                  | Required | Default | Description                              |
| --------------- | --------------------- | -------- | ------- | ---------------------------------------- |
| `clusterRef`    | WazuhClusterReference | **Yes**  | -       | Cluster reference                        |
| `components`    | BackupComponents      | **Yes**  | -       | Components to backup                     |
| `schedule`      | string                | No       | -       | Cron schedule (omit for one-shot backup) |
| `retention`     | RetentionPolicy       | No       | -       | Backup retention policy                  |
| `storage`       | BackupStorage         | **Yes**  | -       | S3/MinIO storage configuration           |
| `suspend`       | bool                  | No       | `false` | Suspend scheduled backups                |
| `backupTimeout` | string                | No       | `30m`   | Maximum backup duration                  |
| `image`         | ImageSpec             | No       | -       | Custom backup image                      |
| `resources`     | ResourceRequirements  | No       | -       | Container resources                      |
| `serviceAccount` | [ServiceAccountConfig](#serviceaccountconfig) | No | - | ServiceAccount configuration for backup jobs |

#### BackupComponents

| Field           | Type     | Default | Description                         |
| --------------- | -------- | ------- | ----------------------------------- |
| `agentKeys`     | bool     | `true`  | Agent registration keys (critical)  |
| `fimDatabase`   | bool     | `true`  | File Integrity Monitoring database  |
| `agentDatabase` | bool     | `true`  | Agent state databases               |
| `integrations`  | bool     | `false` | Integration scripts                 |
| `alertLogs`     | bool     | `false` | Alert log files (can be large)      |
| `customPaths`   | []string | -       | Additional paths within /var/ossec/ |

#### RetentionPolicy

| Field        | Type   | Description                             |
| ------------ | ------ | --------------------------------------- |
| `maxBackups` | int32  | Maximum number of backups to keep       |
| `maxAge`     | string | Delete backups older than (e.g., "30d") |

#### BackupStorage

| Field               | Type                                      | Required | Default | Description                                      |
| ------------------- | ----------------------------------------- | -------- | ------- | ------------------------------------------------ |
| `type`              | string                                    | **Yes**  | -       | Storage type: `s3`, `gcs`, `azure`, `hdfs`       |
| `bucket`            | string                                    | No       | -       | Bucket/container name (S3, GCS, Azure)           |
| `prefix`            | string                                    | No       | -       | Path prefix (supports templates)                 |
| `region`            | string                                    | No       | -       | AWS region (S3)                                  |
| `endpoint`          | string                                    | No       | -       | Custom endpoint (MinIO)                          |
| `forcePathStyle`    | bool                                      | No       | `false` | Use path-style access (MinIO)                    |
| `credentialsSecret` | CredentialsSecretReference                | No       | -       | Secret containing credentials (optional for GCS WI, HDFS) |
| `gcs`               | [GCSBackupConfig](#gcsbackupconfig)       | No       | -       | GCS-specific configuration                       |
| `azure`             | [AzureBackupConfig](#azurebackupconfig)   | No       | -       | Azure-specific configuration                     |
| `hdfs`              | [HDFSBackupConfig](#hdfsbackupconfig)     | No       | -       | HDFS-specific configuration                      |

#### GCSBackupConfig

| Field     | Type   | Required | Default | Description    |
| --------- | ------ | -------- | ------- | -------------- |
| `project` | string | No       | -       | GCP project ID |

#### AzureBackupConfig

| Field            | Type   | Required | Default | Description                          |
| ---------------- | ------ | -------- | ------- | ------------------------------------ |
| `container`      | string | No       | -       | Azure Blob Storage container name    |
| `accountName`    | string | No       | -       | Azure Storage account name           |
| `endpointSuffix` | string | No       | -       | Azure endpoint suffix (Gov/China)    |

#### HDFSBackupConfig

| Field  | Type   | Required | Default | Description                    |
| ------ | ------ | -------- | ------- | ------------------------------ |
| `uri`  | string | **Yes**  | -       | HDFS namenode WebHDFS URI      |
| `path` | string | **Yes**  | -       | HDFS directory path            |

**Status Fields:**

| Field           | Type   | Description                         |
| --------------- | ------ | ----------------------------------- |
| `lastBackup`          | \*Time | Timestamp of last successful backup    |
| `nextScheduledBackup` | \*Time | Timestamp of next scheduled run        |
| `backupCount`         | int32  | Total number of backups                |
| `totalSize`           | string | Cumulative size of stored backups      |
| `jobName`             | string | Name of current/last Job               |
| `cronJobName`         | string | Name of the CronJob (scheduled backups)|
| `backupHistory`       | []object | Recent backup entries (name, key, size, time) |

### WazuhRestore

Restores Wazuh Manager data from a backup archive (S3, GCS, Azure, or HDFS).

**Short Name:** `wrest`

| Field                 | Type                  | Required | Default | Description                   |
| --------------------- | --------------------- | -------- | ------- | ----------------------------- |
| `clusterRef`          | WazuhClusterReference | **Yes**  | -       | Cluster reference             |
| `source`              | RestoreSource         | **Yes**  | -       | Source configuration          |
| `components`          | RestoreComponents     | No       | all     | Components to restore         |
| `preRestoreBackup`    | bool                  | No       | `true`  | Create backup before restore  |
| `stopManager`         | bool                  | No       | `true`  | Stop manager during restore   |
| `restartAfterRestore` | bool                  | No       | `true`  | Restart manager after restore |
| `restoreTimeout`      | string                | No       | `30m`   | Maximum restore duration      |
| `resources`           | ResourceRequirements  | No       | -       | Container resources           |
| `serviceAccount` | [ServiceAccountConfig](#serviceaccountconfig) | No | - | ServiceAccount configuration for restore jobs |

#### RestoreSource

Exactly one source must be specified:

| Field            | Type                                              | Description                         |
| ---------------- | ------------------------------------------------- | ----------------------------------- |
| `s3`             | [S3RestoreSource](#s3restoresource)               | Restore from S3/MinIO               |
| `gcs`            | [GCSRestoreSource](#gcsrestoresource)             | Restore from GCS                    |
| `azure`          | [AzureRestoreSource](#azurerestoresource)         | Restore from Azure Blob Storage     |
| `hdfs`           | [HDFSRestoreSource](#hdfsrestoresource)           | Restore from HDFS                   |
| `wazuhBackupRef` | [WazuhBackupRef](#wazuhbackupref)                 | Reference to a WazuhBackup resource |

#### S3RestoreSource

| Field               | Type                       | Required | Description                   |
| ------------------- | -------------------------- | -------- | ----------------------------- |
| `bucket`            | string                     | **Yes**  | S3/MinIO bucket name          |
| `key`               | string                     | **Yes**  | Full path to backup archive   |
| `region`            | string                     | No       | AWS region                    |
| `endpoint`          | string                     | No       | Custom endpoint (for MinIO)   |
| `forcePathStyle`    | bool                       | No       | Use path-style access (MinIO) |
| `credentialsSecret` | CredentialsSecretReference | **Yes**  | Secret containing credentials |

#### GCSRestoreSource

| Field               | Type                       | Required | Description                             |
| ------------------- | -------------------------- | -------- | --------------------------------------- |
| `bucket`            | string                     | **Yes**  | GCS bucket name                         |
| `key`               | string                     | **Yes**  | Object key to backup archive            |
| `project`           | string                     | No       | GCP project ID                          |
| `credentialsSecret` | CredentialsSecretReference | No       | Credentials (optional for Workload Identity) |

#### AzureRestoreSource

| Field               | Type                       | Required | Description                           |
| ------------------- | -------------------------- | -------- | ------------------------------------- |
| `container`         | string                     | **Yes**  | Azure Blob Storage container name     |
| `key`               | string                     | **Yes**  | Blob key to backup archive            |
| `accountName`       | string                     | No       | Azure Storage account name            |
| `endpointSuffix`    | string                     | No       | Azure endpoint suffix (Gov/China)     |
| `credentialsSecret` | CredentialsSecretReference | No       | Secret containing credentials         |

#### HDFSRestoreSource

| Field  | Type   | Required | Description                |
| ------ | ------ | -------- | -------------------------- |
| `uri`  | string | **Yes**  | HDFS namenode WebHDFS URI  |
| `path` | string | **Yes**  | HDFS directory path        |
| `key`  | string | **Yes**  | Archive filename           |

#### WazuhBackupRef

| Field             | Type   | Required | Description                  |
| ----------------- | ------ | -------- | ---------------------------- |
| `name`            | string | **Yes**  | Name of WazuhBackup resource |
| `backupTimestamp` | string | No       | Specific backup timestamp    |

**Status Fields:**

| Field          | Type              | Description                     |
| -------------- | ----------------- | ------------------------------- |
| `startTime`    | \*Time            | When restore started            |
| `endTime`      | \*Time            | When restore completed          |
| `duration`     | string            | Total restore duration          |
| `sourceBackup` | RestoreSourceInfo | Information about source backup |
| `jobName`      | string            | Name of restore Job             |

See [Backup & Restore Guide](./features/backup-restore.md) for detailed usage and examples.

---

## Common Status Fields

All CRDs include these status fields:

| Field                | Type        | Description                          |
| -------------------- | ----------- | ------------------------------------ |
| `phase`              | string      | Current phase (Pending/Ready/Failed) |
| `message`            | string      | Additional information               |
| `conditions`         | []Condition | Standard conditions                  |
| `lastSyncTime`       | Time        | Last sync timestamp                  |
| `observedGeneration` | int64       | Last observed generation             |
| `lastAppliedHash`    | string      | Spec hash for drift detection        |
| `driftDetected`      | bool        | The last reconcile applied a changed spec (not a check of OpenSearch) |
| `lastDriftTime`      | Time        | When that changed spec was applied   |
| `conflictsWith`      | string      | Conflicting CRD name                 |
| `ownershipClaimed`   | bool        | CRD owns the resource                |

### WazuhCluster Additional Status Fields

The WazuhCluster CRD includes additional status fields for volume expansion and indexer topology migration tracking:

| Field              | Type                                              | Description                                     |
| ------------------ | ------------------------------------------------- | ----------------------------------------------- |
| `volumeExpansion`  | [VolumeExpansionStatus](#volumeexpansionstatus)   | Storage expansion progress tracker              |
| `indexerMigration` | [IndexerMigrationStatus](#indexermigrationstatus) | Live simple mode <-> nodePools migration state |

#### IndexerMigrationStatus

Set when `spec.indexer` switches between `replicas` and `nodePools` (see [Advanced Indexer Topology](features/advanced-indexer-topology.md#migrating-between-simple-and-advanced-mode)):

| Field                | Type     | Description                                                                                          |
| -------------------- | -------- | ---------------------------------------------------------------------------------------------------- |
| `from`               | string   | Topology being replaced: `simple` or `nodePools`                                                     |
| `to`                 | string   | Topology declared by `spec.indexer`                                                                  |
| `phase`              | string   | `Blocked`, `Joining`, `TransferringClusterManager`, `Draining`, `Removing`, `Completed`              |
| `message`            | string   | Failed preflight checks while `Blocked`, progress otherwise                                          |
| `sourceNodes`        | []string | Indexer pods (OpenSearch nodes) being replaced                                                       |
| `startTime`          | Time     | When the migration started                                                                           |
| `lastTransitionTime` | Time     | When the phase last changed                                                                          |

#### VolumeExpansionStatus

Tracks storage expansion progress for all cluster components:

| Field                     | Type                                                  | Description                      |
| ------------------------- | ----------------------------------------------------- | -------------------------------- |
| `indexerExpansion`        | [ComponentExpansionStatus](#componentexpansionstatus) | Indexer PVC expansion status     |
| `managerMasterExpansion`  | [ComponentExpansionStatus](#componentexpansionstatus) | Manager master expansion status  |
| `managerWorkersExpansion` | [ComponentExpansionStatus](#componentexpansionstatus) | Manager workers expansion status |

#### ComponentExpansionStatus

Tracks expansion status for a specific component:

| Field                | Type     | Description                                             |
| -------------------- | -------- | ------------------------------------------------------- |
| `phase`              | string   | Expansion phase: Pending, InProgress, Completed, Failed |
| `requestedSize`      | string   | Target storage size (e.g., "100Gi")                     |
| `currentSize`        | string   | Current storage size                                    |
| `message`            | string   | Human-readable status message                           |
| `lastTransitionTime` | Time     | When the phase last changed                             |
| `pvcsExpanded`       | []string | List of PVCs that have completed expansion              |
| `pvcsPending`        | []string | List of PVCs still pending expansion                    |

**Example status:**

```yaml
status:
  volumeExpansion:
    indexerExpansion:
      phase: InProgress
      requestedSize: "100Gi"
      currentSize: "50Gi"
      message: "Expanding PVCs: 2 completed, 1 pending"
      pvcsExpanded:
        - data-wazuh-indexer-0
        - data-wazuh-indexer-1
      pvcsPending:
        - data-wazuh-indexer-2
      lastTransitionTime: "2025-01-15T10:30:00Z"
    managerMasterExpansion:
      phase: Completed
      requestedSize: "40Gi"
      currentSize: "40Gi"
      message: "All 1 PVC(s) expanded successfully to 40Gi"
      pvcsExpanded:
        - data-wazuh-manager-master-0
      lastTransitionTime: "2025-01-15T10:28:00Z"
```

See [Volume Expansion Guide](./features/volume-expansion.md) for detailed usage instructions.

---

## Sample Files

Ready-to-use manifests for every CRD live under [`docs/usage/examples/`](examples/README.md):

| Topic | Directory |
| ----- | --------- |
| Minimal cluster | [examples/quick-start/](examples/quick-start/) |
| Production cluster | [examples/production/](examples/production/) |
| Cluster feature variations (TLS, drain, monitoring, Gateway API) | [examples/wazuh-cluster/](examples/wazuh-cluster/) |
| Wazuh content (rules, decoders, integrations, agent groups) | [examples/wazuh-content/](examples/wazuh-content/) |
| Wazuh certificates | [examples/wazuh-certificate/](examples/wazuh-certificate/) |
| Filebeat log forwarding | [examples/filebeat/](examples/filebeat/) |
| Wazuh API RBAC (users, roles, external IdP) | [examples/wazuh-rbac/](examples/wazuh-rbac/) |
| Wazuh Manager backup & restore | [examples/wazuh-backup/](examples/wazuh-backup/) |
| OpenSearch security | [examples/opensearch-security/](examples/opensearch-security/) |
| OpenSearch index management | [examples/opensearch-index/](examples/opensearch-index/) |
| OpenSearch backup & restore | [examples/opensearch-backup/](examples/opensearch-backup/) |
| OpenSearch Dashboards saved objects (dashboards as code) | [examples/opensearch-dashboards/](examples/opensearch-dashboards/) |
| GitOps (ArgoCD, Flux) | [examples/gitops/](examples/gitops/) |
