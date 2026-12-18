# Wazuh Kubernetes Operator

Run Wazuh on Kubernetes from manifests. The operator deploys the indexer, the manager and the dashboard, then keeps them configured: detection rules, users and roles, index policies, certificates, backups. You describe the state in custom resources, and the operator applies it and puts it back when someone changes it by hand.

[![One manifest, a whole SIEM](docs/assets/videos/01-one-manifest.webp)](docs/assets/videos/01-one-manifest.mp4)

*One `WazuhCluster` manifest deploys the indexer, managers and dashboard (20 s). Click for the full-resolution MP4 with sound.*

More short videos (detection as code, access as code, day-2 operations) are in the [documentation](docs/index.md#videos).

## Supported Wazuh versions

| Wazuh | Kind | API version | Status |
| --- | --- | --- | --- |
| 5.0.0 | `WazuhClusterV5` | `resources.wazuh.com/v1alpha1` | **Alpha**: fields may change between releases |
| 4.12.x to 4.14.x (OpenSearch 2.19) | `WazuhCluster` | `resources.wazuh.com/v1` | Stable. Certificates reload on file change |
| 4.10.x to 4.11.x (OpenSearch 2.16) | `WazuhCluster` | `resources.wazuh.com/v1` | Stable |
| 4.9.x (OpenSearch 2.13) | `WazuhCluster` | `resources.wazuh.com/v1` | Stable. Certificates reload through an API call |
| < 4.9.0 | | | Not supported |

Wazuh 5 is a new product upstream, not an upgrade of 4.x, so it has its own kind. Both run side by side under one operator. To move from 4.14 to 5.0, deploy a `WazuhClusterV5` next to your 4.14 cluster and move the agents with a `WazuhMigration`: they keep their IDs and keys and do not enroll again. See [Getting started with Wazuh 5](docs/usage/getting-started/wazuh5.md).

## What the operator manages

**Deployment and day-2 operations**

- Indexer, manager (master and workers) and dashboard from one manifest, with generated passwords and TLS certificates.
- Certificate renewal and password rotation without manual steps.
- Scaling: indexer node pools, manager workers with an autoscaler, worker drain before a scale-down, online volume expansion.
- Pod disruption budgets, log rotation, Prometheus metrics and OpenTelemetry traces.
- Exposure through Services, Ingress or the Gateway API.

**Configuration as code**

- Detection content: rules, decoders, CDB lists, active response scripts and integrations (Wazuh 4); integrations, decoders, rules and key-value databases (Wazuh 5).
- Agents: agent groups, assignment by name pattern, purge of stale agents, enrollment tokens (Wazuh 5).
- Access: indexer users, roles, role mappings and tenants; Server API users and roles, with dashboard menus limited per user.
- Indexer: index templates, ISM policies, snapshot policies, alerting channels and monitors, dashboards and visualizations from a Git export.

**Data protection**

- Indexer snapshots to S3, GCS, Azure or HDFS.
- Manager backups and restores to object storage, on demand or on a schedule, with retention.

## Architecture

The operator watches the `resources.wazuh.com` custom resources. It deploys the Wazuh components, then pushes the configuration you declared to their APIs.

```mermaid
graph LR
    crs["Custom Resources<br/>WazuhCluster / WazuhClusterV5, Wazuh*, OpenSearch*"]
    operator["Wazuh Operator<br/>(controllers)"]
    crs -->|watch / reconcile| operator

    agents["Wazuh agents"]

    subgraph cluster["Wazuh cluster (managed)"]
        manager["Manager<br/>Master + Workers"]
        indexer["Indexer<br/>(OpenSearch based)"]
        dashboard["Dashboard<br/>(OpenSearch Dashboards based)"]
    end

    operator -->|deploy + configure| manager
    operator -->|deploy + configure| indexer
    operator -->|deploy + configure| dashboard

    agents -->|events| manager
    manager -->|alerts| indexer
    dashboard -->|query / search| indexer
    dashboard -->|Server API :55000| manager
```

## Quick start

You need Kubernetes 1.25 or later, `kubectl`, `helm`, and about 16 GB of RAM for a small cluster.

### 1. Install the operator

The CRDs are too large for `helm install` and for a client-side apply, so render the chart and apply it server-side:

```bash
helm template wazuh-operator oci://ghcr.io/maximewewer/charts/wazuh-operator \
  --namespace wazuh-operator --create-namespace | kubectl apply --server-side -f -
```

### 2. Deploy Wazuh

Wazuh 4.14:

```bash
helm template wazuh-cluster oci://ghcr.io/maximewewer/charts/wazuh-cluster \
  --namespace wazuh | kubectl apply -f -

kubectl get wazuhcluster -n wazuh
```

Wazuh 5.0 (alpha):

```bash
helm template wazuh-cluster oci://ghcr.io/maximewewer/charts/wazuh-cluster \
  --namespace wazuh --set cluster.enabled=false --set clusterV5.enabled=true | kubectl apply -f -

kubectl get wazuhclusterv5 -n wazuh
```

The cluster is ready when its phase is `Ready`. The first start takes a few minutes.

### 3. Open the dashboard

```bash
# Wazuh 4.14
kubectl port-forward svc/wazuh-cluster-dashboard -n wazuh 5601:5601
kubectl get secret wazuh-cluster-indexer-credentials -n wazuh \
  -o jsonpath='{.data.admin-password}' | base64 -d

# Wazuh 5.0
kubectl port-forward svc/wazuh5-dashboard -n wazuh 5601:443
kubectl get secret wazuh5-credentials -n wazuh \
  -o jsonpath='{.data.WAZUH_INDEXER_ADMIN_PASSWORD}' | base64 -d
```

Open <https://localhost:5601> and log in as `admin` with the password printed above.

Next steps: the [Quick Start Guide](docs/usage/getting-started/quick-start.md) for Wazuh 4, and [Getting started with Wazuh 5](docs/usage/getting-started/wazuh5.md) to enroll 5.0 agents.

## Custom resources

Every kind is documented in the [CRD Reference](docs/usage/CRD-REFERENCE.md).

**Wazuh 4 and shared kinds** (`resources.wazuh.com/v1`)

| Category | Kinds | Short names |
| --- | --- | --- |
| Cluster | WazuhCluster | wc, wc4 |
| Detection and agents | WazuhRule, WazuhDecoder, WazuhIntegration, WazuhCDBList, WazuhActiveResponse, WazuhAgentGroup, WazuhAgentGroupAssignment | wrule, wdecoder, wintegration, wcdb, war, wagentgroup, waga |
| Manager configuration | WazuhCertificate, WazuhFilebeat | wzcert, wfb |
| Server API access | WazuhRole, WazuhUser | wrole, wuser |
| Manager backup | WazuhBackup, WazuhRestore | wbak, wrest |
| Indexer security | OpenSearchUser, OpenSearchRole, OpenSearchRoleMapping, OpenSearchActionGroup, OpenSearchTenant, OpenSearchAuthConfig | osuser, osrole, osrmap, osag, ostenant, osauth |
| Indexer data | OpenSearchIndex, OpenSearchIndexTemplate, OpenSearchComponentTemplate, OpenSearchISMPolicy, OpenSearchSnapshotPolicy | osidx, osidxt, osctpl, osism, ossnap |
| Indexer backup | OpenSearchSnapshotRepository, OpenSearchSnapshot, OpenSearchRestore | osrepo, ossnapshot, osrestore |
| Alerting | OpenSearchNotificationChannel, OpenSearchMonitor | oschannel, osmonitor |
| Dashboards | OpenSearchDashboardObject | osdashobj |

**Wazuh 5 kinds** (`resources.wazuh.com/v1alpha1`, alpha)

| Category | Kinds | Short names |
| --- | --- | --- |
| Cluster | WazuhClusterV5 | wc5 |
| Agents | WazuhEnrollmentToken | wet |
| Detection content | WazuhIntegrationV5, WazuhDecoderV5, WazuhRuleV5, WazuhKVDB | wint5, wdec5, wrule5, wkvdb |
| Manager backup | WazuhBackupV5, WazuhRestoreV5 | wbk5, wrs5 |
| Migration from 4.14 | WazuhMigration | wmig |

The shared kinds (`OpenSearch*`, `WazuhUser`, `WazuhRole`, `WazuhAgentGroup`, `WazuhAgentGroupAssignment`) target a Wazuh 5 cluster with `kind: WazuhClusterV5` in their `clusterRefs`.

## Documentation

| Topic | What you will find |
| --- | --- |
| [Installation](docs/usage/getting-started/installation.md) | Install and configure the operator |
| [Quick Start](docs/usage/getting-started/quick-start.md) | Deploy a first Wazuh 4 cluster |
| [Getting started with Wazuh 5](docs/usage/getting-started/wazuh5.md) | Deploy Wazuh 5.0, enroll agents, migrate from 4.14 |
| [Credentials](docs/usage/features/credentials.md) | Generated passwords and where to find them |
| [TLS](docs/usage/features/tls.md) | Certificates, renewal and hot reload |
| [Detection Content](docs/usage/features/detection-content.md) | Rules, decoders, CDB lists, active response, integrations, agent groups |
| [Wazuh API RBAC](docs/usage/features/wazuh-api-rbac.md) | Server API roles and users, dashboard menus per user |
| [OpenSearch Security](docs/usage/features/opensearch-security.md) | Indexer users, roles and tenants |
| [Index Management](docs/usage/features/opensearch-indices.md) | Index templates and ISM policies |
| [Dashboards as Code](docs/usage/features/dashboards-as-code.md) | Dashboards and visualizations from Git |
| [Backup & Restore](docs/usage/features/backup-restore.md) | Indexer snapshots and manager backups |
| [Monitoring](docs/usage/features/monitoring.md) | Prometheus metrics and ServiceMonitor |
| [Gateway API & Ingress](docs/usage/features/gateway-api.md) | Expose the dashboard and the manager |
| [Drain Strategy](docs/usage/features/drain-strategy.md) | Safe scale-down, retry and rollback |
| [Sizing](docs/usage/features/sizing.md) | Resources for each cluster size |
| [Production Deployment](docs/usage/operations/production-deployment.md) | High availability, security, health checks |
| [Upgrade Guide](docs/usage/operations/upgrade-guide.md) | Upgrade the operator and Wazuh |
| [Examples](docs/usage/examples/) | Ready-to-apply manifests |
| [Troubleshooting](docs/usage/troubleshooting/) | Common issues and debugging |

The [documentation index](docs/index.md) lists every page, including the developer guide.

## Development

```bash
make manifests generate   # Regenerate CRDs and code
make build test           # Build and run the unit tests
make lint                 # golangci-lint
make docker-build IMG=myregistry/wazuh-operator:dev
make install run          # Install the CRDs and run the operator locally
```

The [Testing Guide](docs/dev/testing/testing-guide.md) covers unit, envtest and end-to-end tests.

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](docs/dev/contributing/CONTRIBUTING.md) before you open a pull request.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## Support

- [GitHub Issues](https://github.com/MaximeWewer/wazuh-operator/issues)
- [Wazuh documentation](https://documentation.wazuh.com/)

## Acknowledgments

- Built with [Kubebuilder](https://book.kubebuilder.io/)
- Inspired by [opensearch-k8s-operator](https://github.com/opensearch-project/opensearch-k8s-operator)
- Based on the [Wazuh](https://wazuh.com/) security platform
