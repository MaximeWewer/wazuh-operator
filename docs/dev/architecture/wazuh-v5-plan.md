# Wazuh 5 Support Plan

Status: **in progress**. Boxes are ticked by the commit that delivers the item.

Wazuh 5.0 is not an in-place upgrade from 4.x: it is a new deployment that runs next to the
4.14 one while agents are moved over. The operator therefore has to manage both at once.

## Workflow

- `feat/wazuh-v5` is the integration branch. It is merged into `main` once, after the operator is validated on Wazuh 5.
- Each phase is a pull request into `feat/wazuh-v5`.

## Decisions

| Topic | Decision |
| --- | --- |
| Wazuh 4 | Kept. Maintenance only: bug fixes and new 4.14.x versions, no new features |
| Existing CRDs | Not renamed, no breaking change. `WazuhCluster` accepts 4.x only |
| Wazuh 5 CRDs | Same API group, dedicated kinds: `resources.wazuh.com/v1alpha1`, `WazuhClusterV5` |
| Naming | `V5` suffix only when a Wazuh 4 kind already uses the name |
| 4.x to 5.x on the same object | Refused by the CRD schema (webhooks are disabled by default) |
| Same name and namespace for a v4 and a v5 cluster | Refused by the operator: generated resources would collide |
| Code | One operator, two separate manager engines, shared base. No `if version >= 5` spread around |

### CRD mapping

| Wazuh 4 | Wazuh 5 |
| --- | --- |
| `WazuhCluster` | `WazuhClusterV5` |
| `WazuhRule` | `WazuhRuleV5` (Sigma-like) |
| `WazuhDecoder` | `WazuhDecoderV5` (YAML) |
| `WazuhCDBList` | `WazuhKVDB` |
| `WazuhBackup`, `WazuhRestore` | `WazuhBackupV5`, `WazuhRestoreV5` |
| `WazuhFilebeat` | None, Filebeat is removed |
| `WazuhIntegration`, `WazuhActiveResponse` | None for now, see V6; `WazuhIntegrationV5` is the Content Manager container |
| `WazuhCertificate` | Not needed: the cluster generates and renews its certificates, a pre-created `<name>-ca` Secret brings your own CA (V8) |
| `OpenSearch*`, `WazuhUser`, `WazuhRole`, `WazuhAgentGroup`, `WazuhAgentGroupAssignment` | Shared |

Shared CRDs select their target with an optional `kind` in `clusterRefs`, defaulting to `WazuhCluster`.

## To validate

Checked against real 5.0.0 images before the code that depends on them is written
(minikube, `wazuh-kubernetes` v5.0.0 manifests).

- [x] **V1** Indexer: security config in `config/wazuh-indexer-security`, plugin in
  `plugins/wazuh-indexer-security`, `securityadmin.sh` under its `tools/` works with the admin pair
  (root only, the pair is `0600 root`). The node initializes its security index itself from
  `internal_users.yml` and the credentials file; `nodes_dn` and `admin_dn` are read from the mounted certificates
- [x] **V2** Indexer and dashboard entrypoints must start as root: they resolve the credentials, then
  `setpriv` to the service user. The 4.x `runAsNonRoot` and fixed UIDs cannot be reused
- [x] **V3** The manager always uses the `wazuh-manager` indexer user; `INDEXER_USERNAME` is ignored
- [x] **V4** Content Manager API (`/_plugins/_content_manager`, admin): ids are server UUIDs, no GET,
  documents read from the `wazuh-threatintel-*` aliases (`space.name`, `hash.sha256`). A second
  create of a name returns 409. An identical PUT still counts as a change, so the operator compares
  hashes first. Promotion moves a whole space; an empty one succeeds. The draft policy needs a root
  decoder (UUID, omitted to unset) as soon as it holds decoders or KVDBs. A preview can go stale
  right after deletes (400 "does not match the content of the spaces"): fetch it again. The manager
  syncs the custom space about a minute after the promotion
- [x] **V5** Server API: `security/*`, `groups`, `agents` and `cluster/{nodes,status}` unchanged; API user `wazuh`.
  Gone: `manager/*`, `rules`, `decoders`, `lists`, `active-response`, `cluster/ruleset/synchronization`,
  `cluster/analysisd/reload`, `cluster/{node}/stats`. New: `cluster/reload`, `cluster/configuration/validation`,
  `cluster/{node}/daemons/stats`, `agents/enrollment-tokens`
- [x] **V6** Custom integrations and active responses are gone from the manager: the 5.0 migration
  guide lists them as things to set up again, as indexer Notifications channels and Alerting
  monitors (the manager reads requests from the `wazuh-active-responses` data stream). Confirmed absent: the
  `wazuh-manager.conf` schema only has `auth`, `cluster`, `global`, `indexer`, `logging`, `remote`,
  `task-manager`, `vulnerability-detection`, `wdb`
- [x] **V7** A 4.14.1 agent enrolls on 1515 with the authd password, connects on 1514 and shows as
  `active`; analysisd processes its events, but none reach the indexer and it sends no inventory.
  Port 1514 is only useful while agents are upgraded. A 5.0 agent enrolls only with an enrollment
  token from `POST /agents/enrollment-tokens` (the token carries the address and the CA pin), and
  then sends events and inventory on 1517
- [x] **V8** `remoted.pem` and `apid.pem` are `serverAuth` pairs whose SANs cover the agent and API
  Service names plus `localhost`, `127.0.0.1`, `::1`; the manager refuses to start without `apid`.
  `remoted` loads its certificate at start only: a rotation needs a restart. Files must be
  `root:wazuh-manager 0640` regular files, not secret symlinks
- [x] **V9** Worker scale-down and drain: `/cluster/{node}/stats` is gone; the drain reads `/cluster/{node}/daemons/stats` (remoted and analysisd queues)
- [x] **V10** `prometheus-exporter` 3.6.0.0 loads and serves metrics. Installing it needs a config
  directory without the empty `admin_dn` of the shipped `opensearch.yml`, and `OPENSEARCH_PATH_CONF` set

Also seen: the dashboard verifies the indexer hostname (`verificationMode: full`) and reaches the
Server API as `wazuh-internal-client` with `run_as`, trusting the manager CA. Credentials for all
three images come from a `KEY=value` file at `/run/secrets/wazuh-credentials`, which must be a
regular root-readable file.

## Phases

### 0. Guardrails (#70)

`version-sync` already proposes a `5.0.0` row, and the release workflow uses the highest row as
the chart default: an unpinned `helm upgrade` would move a 4.x cluster to 5.0.0. Until this
reaches `main`, do not merge a `version-sync` pull request that adds a 5.x row.

- [x] `version-sync` and the chart default limited to 4.x
- [x] `WazuhCluster.spec.version` limited to 4.x in the CRD schema, with an error naming `WazuhClusterV5`
- [x] Same check in the reconciler, for objects stored before the schema change
- [x] `wc4` short name, `wazuh4` category, "Wazuh 4.x only" descriptions

### 1. Isolate Wazuh 4 (#71, no behaviour change)

- [x] Golden tests on the generated 4.x objects (`controllers/testdata/golden`)
- [x] Remove the unused blocking path (`ReconcileManager`, `ReconcileManagerWithCertHashes` and their helpers)
- [x] Shared CRDs resolve their cluster with `internal/shared/clustertarget` instead of reading a `*WazuhCluster`

Not needed any more: an engine interface inside the `WazuhCluster` controller. With a separate kind,
`WazuhClusterV5` gets its own controller and the current one stays the Wazuh 4 engine as it is.
Reusing the indexer, dashboard, certificate, networking and monitoring builders is decided in phase 2,
once V1, V2 and V8 are validated on 5.0 images.

**Done when** upgrading the operator restarts no pod on an existing 4.x cluster: golden files unchanged.

### 2. `WazuhClusterV5`: indexer and dashboard

- [x] `api/v1alpha1` types, `wc5` short name, `wazuh5` category, 5.x only
- [x] 5.x version matrix (5.0.0, OpenSearch 3.6.0, exporter 3.6.0.0), kept apart from the 4.x table
- [x] Indexer: paths, credentials at startup, certificates, exporter, `setup.yml` through `spec.indexer.setup`
- [x] Dashboard: 5.0 settings, `wazuh-internal-client` API user, CA and hostname verification
- [x] Optional `kind` in `clusterRefs`, dispatched by `clustertarget.Resolve`: `OpenSearch*` CRDs working on both versions;
  `OpenSearchAuthConfig` pushes `config.yml` with the 5.0 `securityadmin.sh` and admin pair
- [x] Own indexer and dashboard builders (root start, paths, credentials file, per V1 and V2); shared
  certificate generation with the `remoted` and `apid` profiles (V8), Services and monitoring
- [x] Name collision check (on the `WazuhClusterV5` side)

### 3. Manager

- [x] `wazuh-manager.conf` builder (strict schema, mandatory `cluster` and `indexer` sections)
- [x] Master and worker StatefulSets: `/var/wazuh-manager`, `/etc/wazuh-manager`, volumes, probes
- [x] Certificates, credentials, cluster key and enrollment password in place before startup
- [x] Direct indexer connection, no Filebeat
- [x] Services and network policies (chart, ingress only): 1517, 1516, 55000, optional 1514/1515 for 4.x agents
- [x] `wazuh-cluster` chart support

**Done when** a 5.0 agent enrols and its events reach the indexer. First alpha release.

### 4. Server API and operations

- [x] `WazuhUser`, `WazuhRole`, `WazuhAgentGroup`, `WazuhAgentGroupAssignment` on 5.x (Server API verified against the CA; group files stay 4.x only)
- [x] Enrollment tokens for 5.x agents: `WazuhEnrollmentToken`, plus `manager.agentAddresses` for the certificate
- [x] Indexer scale-down one node at a time (allocation filter, voting exclusion, no last copy on the
  node) and a readiness probe on cluster health
- [x] Worker drain on scale-down (V9)
- [x] Agent purge (CronJob, API verified against the CA), metrics (replicas, agents, API)
- [x] Log rotation: built into 5.0 (`modulesd`), no CronJob
- [x] Worker autoscaling: HPA on the `scale` subresource of `WazuhClusterV5`, so scale-downs go through the drain
- [x] `WazuhBackupV5`, `WazuhRestoreV5`: Jobs on the master volume (the 5.0 manager image has no `tar`), online `sqlite3` copy of `global.db`, master stopped during a restore

### 5. Detection content

- [x] Content Manager API client
- [x] `WazuhIntegrationV5`, `WazuhRuleV5`, `WazuhDecoderV5`, `WazuhKVDB`, with promotion and drift handling
- [x] Notifications channels and Alerting monitors (replacement of integrations and active responses):
  `OpenSearchNotificationChannel` (`active_response` type included) and `OpenSearchMonitor` (`active_response_monitor`)

### 6. Migration from 4.14

- [x] Assisted migration of agents, groups and optionally API users, based on `wazuh-migrate-identity.py` (`WazuhMigration`)
- [x] Guide for what is not migrated: configuration, rules, decoders, lists, indexer users, dashboards
- [x] Guide to copy 4.14 alerts (reindex from remote)

## Testing

- [x] Unit and golden tests for both engines (`controllers/testdata/golden`, `v5-*.yaml` for Wazuh 5)
- [x] e2e 4.14: fresh install, and operator upgrade without pod restart
- [x] Credential rotation: desired passwords in `<name>-credentials`, the ones in use in
  `<name>-credentials-applied`; indexer users by REST with the admin certificate, manager keystores,
  Server API users with `rbac_control`; the indexer probes with the admin certificate
- [x] e2e 5.0: fresh install, scaling, certificate renewal, credential rotation
- [x] e2e v4 and v5 side by side under the same operator
- [x] e2e migration: 4.14 agent moved to 5.0 without enrolling again

The e2e scenarios are in `test/e2e/wazuh5`, see [e2e-wazuh5.md](../e2e-wazuh5.md).

## References

- [5.0.0 release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)
- [Docker and Kubernetes migration guide](https://documentation.wazuh.com/current/migration-guide/docker-kubernetes-deployments.html)
- [wazuh-kubernetes v5.0.0](https://github.com/wazuh/wazuh-kubernetes/tree/v5.0.0)
