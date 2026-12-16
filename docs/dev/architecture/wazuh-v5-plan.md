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
| `WazuhIntegration`, `WazuhActiveResponse` | To be decided, see V6 |
| `WazuhCertificate` | To be decided, see V8 |
| `OpenSearch*`, `WazuhUser`, `WazuhRole`, `WazuhAgentGroup`, `WazuhAgentGroupAssignment` | Shared |

Shared CRDs select their target with an optional `kind` in `clusterRefs`, defaulting to `WazuhCluster`.

## To validate

Checked against real 5.0.0 images before the code that depends on them is written.

- [ ] **V1** Indexer: security config directory and plugin path (`wazuh-indexer-security` or `opensearch-security`), `securityadmin.sh` behaviour
- [ ] **V2** Indexer: container has to start as root; impact on the current pod security context
- [ ] **V3** Manager to indexer user: the release notes say `wazuh-server`, the 5.0.0 image says `wazuh-manager`
- [ ] **V4** Content Manager API: create, update, delete and promote (draft, test, custom) are idempotent enough for a reconcile loop
- [ ] **V5** Server API: users, roles, groups and cluster endpoints the operator calls still exist with the same shape
- [ ] **V6** Replacement for custom integrations and active responses, both absent from `wazuh-manager.conf`
- [ ] **V7** 4.14 agents on a 5.0 manager: what works and what does not on ports 1514/1515
- [ ] **V8** Certificates: `remoted` and `apid` pairs and their SANs, hot reload or restart
- [ ] **V9** Worker scale-down and drain still behave as in 4.x
- [ ] **V10** `prometheus-exporter` 3.6.0.0 loads in the 5.0.0 indexer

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

- [ ] `api/v1alpha1` types, `wc5` short name, `wazuh5` category, 5.x only
- [ ] 5.x version matrix (5.0.0, OpenSearch 3.6.0, exporter 3.6.0.0)
- [ ] Indexer: paths, credentials at startup, removed plugins, `setup.yml`
- [ ] Dashboard: 5.0 settings, `wazuh-internal-client` API user, CA and hostname verification
- [ ] Optional `kind` in `clusterRefs`, dispatched by `clustertarget.Resolve`: `OpenSearch*` CRDs working on both versions
- [ ] Reuse or fork the indexer, dashboard, certificate, networking and monitoring builders, per V1, V2 and V8
- [ ] Name collision check

### 3. Manager

- [ ] `wazuh-manager.conf` builder (strict schema, mandatory `cluster` and `indexer` sections)
- [ ] Master and worker StatefulSets: `/var/wazuh-manager`, `/etc/wazuh-manager`, volumes, probes
- [ ] Certificates and credentials in place before startup
- [ ] Direct indexer connection, no Filebeat
- [ ] Services, ingress and network policies: 1517, 1516, 55000, optional 1514/1515 for 4.x agents
- [ ] `wazuh-cluster` chart support

**Done when** a 5.0 agent enrols and its events reach the indexer. First alpha release.

### 4. Server API and operations

- [ ] `WazuhUser`, `WazuhRole`, `WazuhAgentGroup`, `WazuhAgentGroupAssignment` on 5.x
- [ ] Drain, autoscaling, log rotation, agent purge, metrics
- [ ] `WazuhBackupV5`, `WazuhRestoreV5`

### 5. Detection content

- [ ] Content Manager API client
- [ ] `WazuhRuleV5`, `WazuhDecoderV5`, `WazuhKVDB`, with promotion and drift handling
- [ ] Integrations and active responses, according to V6

### 6. Migration from 4.14

- [ ] Assisted migration of agents, groups and optionally API users, based on `wazuh-migrate-identity.py`
- [ ] Guide for what is not migrated: configuration, rules, decoders, lists, indexer users, dashboards
- [ ] Guide to copy 4.14 alerts (reindex from remote)

## Testing

- [ ] Unit and golden tests for both engines
- [ ] e2e 4.14: fresh install, and operator upgrade without pod restart
- [ ] e2e 5.0: fresh install, scaling, certificate renewal, credential rotation
- [ ] e2e v4 and v5 side by side under the same operator
- [ ] e2e migration: 4.14 agent moved to 5.0 without enrolling again

## References

- [5.0.0 release notes](https://documentation.wazuh.com/current/release-notes/release-5-0-0.html)
- [Docker and Kubernetes migration guide](https://documentation.wazuh.com/current/migration-guide/docker-kubernetes-deployments.html)
- [wazuh-kubernetes v5.0.0](https://github.com/wazuh/wazuh-kubernetes/tree/v5.0.0)
