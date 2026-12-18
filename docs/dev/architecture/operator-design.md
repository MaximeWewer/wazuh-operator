# Operator Design

This page describes the architecture and design decisions of the Wazuh Operator.

## Overview

The Wazuh Operator is a Kubernetes operator built with Kubebuilder v4. It manages Wazuh deployments declaratively, following the operator pattern.

It runs 36 controllers over 40 CRDs. Wazuh 4.x clusters use `WazuhCluster` and the `v1` kinds. Wazuh 5.0 clusters use `WazuhClusterV5` and the `v1alpha1` kinds; this support is alpha.

## Architecture

```mermaid
flowchart TD
    A[Kubernetes API Server]

    subgraph Operator[Wazuh Operator]
        B1[WazuhCluster Controller]
        B2[OpenSearch CRD Controllers]
        B3[Wazuh Config Controllers]
        B4["Reconciliation Engine<br/>Certificate Management · Resource Building · Status Updates"]
        B1 --> B4
        B2 --> B4
        B3 --> B4
    end

    subgraph Resources[Managed Resources]
        C1["StatefulSet (Indexer)"]
        C2["Deployment (Dashboard)"]
        C3[Service]
        C4["Secret"]
        C5["StatefulSet (Manager)"]
        C6[ConfigMap]
        C7[PVC]
        C8["CronJob (LogRot)"]
    end

    A --> Operator --> Resources
```

## Controllers

### WazuhCluster Controller

The main controller orchestrates every component of a Wazuh 4.x cluster:

- **Location**: `controllers/wazuhcluster_controller.go`
- **Delegates to**: `internal/wazuh/reconciler/`, `internal/opensearch/reconciler/`, `internal/certificates/reconciler/`, `internal/networking/reconciler/`
- **Responsibilities**:
  - Reconcile the certificate secrets (`CertificateReconciler`)
  - Deploy the indexer (OpenSearch) StatefulSet (`IndexerReconciler`)
  - Deploy the manager master and worker StatefulSets (`ClusterReconciler`)
  - Deploy the dashboard Deployment (`DashboardReconciler`)
  - Create Services, ConfigMaps and PVCs
  - Manage Gateway API routes and Ingress resources (`GatewayReconciler`, `IngressReconciler`)
  - Manage the log rotation CronJob
  - Manage the monitoring resources (`MonitoringReconciler`)

### WazuhClusterV5 Controller (alpha)

- **Location**: `controllers/wazuhclusterv5_controller.go`
- **Delegates to**: `internal/wazuh5/`
- **Companion controllers**: `WazuhEnrollmentToken`, `WazuhBackupV5`, `WazuhRestoreV5`, `WazuhMigration`, and the content kinds (`WazuhIntegrationV5`, `WazuhDecoderV5`, `WazuhRuleV5`, `WazuhKVDB`) in `controllers/wazuhcontentv5_controller.go`

### OpenSearch CRD Controllers

These controllers manage OpenSearch security, index management, snapshots and alerting:

- **Location**: `controllers/opensearch*_controller.go` → delegates to `internal/opensearch/reconciler/`
- **CRDs Managed**:
  - OpenSearchUser, OpenSearchRole, OpenSearchRoleMapping
  - OpenSearchTenant, OpenSearchActionGroup
  - OpenSearchAuthConfig
  - OpenSearchIndexTemplate, OpenSearchComponentTemplate
  - OpenSearchISMPolicy, OpenSearchIndex
  - OpenSearchSnapshotRepository, OpenSearchSnapshotPolicy, OpenSearchSnapshot, OpenSearchRestore
  - OpenSearchMonitor, OpenSearchNotificationChannel
  - OpenSearchDashboardObject

### Wazuh Config Controllers

These controllers manage Wazuh 4.x content, API access and backups:

- **Location**: `controllers/wazuh*_controller.go` → delegates to `internal/wazuh/reconciler/`
- **CRDs Managed**:
  - WazuhRule: custom detection rules
  - WazuhDecoder: custom log decoders
  - WazuhCDBList: CDB lists
  - WazuhIntegration: custom integrations (script + ossec.conf `<integration>` block)
  - WazuhActiveResponse: active response commands
  - WazuhAgentGroup, WazuhAgentGroupAssignment: agent groups
  - WazuhRole, WazuhUser: Wazuh API RBAC
  - WazuhBackup, WazuhRestore, WazuhCertificate, WazuhFilebeat

## Design Patterns

### Config vs Builder Separation

The codebase keeps domain logic apart from infrastructure:

```text
internal/{wazuh,opensearch}/
├── config/                    # Domain logic: generates config file CONTENT
│   ├── ossec_conf.go          # → string (ossec.conf content)
│   ├── filebeat_config.go     # → string (filebeat.yml content)
│   └── opensearch_yml.go      # → string (opensearch.yml content)
│
└── builder/                   # Infrastructure: builds K8s resources
    ├── configmaps/            # ConfigMapBuilder.Build() → *corev1.ConfigMap
    ├── deployments/           # DeploymentBuilder.Build() → *appsv1.Deployment
    └── services/              # ServiceBuilder.Build() → *corev1.Service
```

### Resource Building

Builders create the Kubernetes resources:

```go
// Example: Building a ConfigMap
ossecContent := config.DefaultOSSECConfig(name, namespace).Build()  // → string
configMap := configmaps.NewManagerConfigMapBuilder(name, namespace).
    WithOSSECConfig(ossecContent).
    Build()  // → *corev1.ConfigMap
```

### Status Management

Status updates use conditions to report detailed state:

```go
// Set condition
conditions.SetCondition(&cluster.Status.Conditions, metav1.Condition{
    Type:    "Ready",
    Status:  metav1.ConditionTrue,
    Reason:  "AllComponentsReady",
    Message: "All cluster components are running",
})
```

## API Groups

All CRDs share the `resources.wazuh.com` group, in two versions:

- `resources.wazuh.com/v1`: Wazuh 4.x and shared kinds
- `resources.wazuh.com/v1alpha1`: Wazuh 5 kinds (`WazuhClusterV5`, `WazuhEnrollmentToken`, `WazuhBackupV5`, `WazuhRestoreV5`, `WazuhIntegrationV5`, `WazuhDecoderV5`, `WazuhRuleV5`, `WazuhKVDB`, `WazuhMigration`)

## Labels and Annotations

### Standard Labels

```yaml
app.kubernetes.io/name: wazuh-manager
app.kubernetes.io/instance: my-cluster
app.kubernetes.io/component: manager # or indexer, dashboard
app.kubernetes.io/part-of: wazuh
app.kubernetes.io/managed-by: wazuh-operator
```

### Custom Annotations

```yaml
wazuh.com/cert-hash: "sha256:..." # Certificate hash for rollout triggers
wazuh.com/config-hash: "sha256:..." # ConfigMap hash for rollout triggers
```

## Error Handling

1. **Transient errors**: requeue with exponential backoff.
2. **Permanent errors**: set an error condition in the status.
3. **Conflict errors**: retry with a fresh resource version.

## Metrics

The operator exposes Prometheus metrics, among them:

- `wazuh_operator_reconciler_reconciliations_total`: total reconciliations
- `wazuh_operator_reconciler_errors_total`: reconciliation errors
- `wazuh_operator_reconciler_reconciliation_duration_seconds`: reconciliation duration

See `internal/metrics/` for the full list.

## Domain Separation

The codebase keeps the domains apart:

- `internal/wazuh/` and `internal/opensearch/` do not import each other. One exception remains: `internal/wazuh/drain/` imports `internal/opensearch/topology`.
- `internal/wazuh5/` holds the Wazuh 5 code. It reuses a few Wazuh 4.x builders (HPA, jobs).
- Cross-cutting concerns live in shared packages:
  - `internal/certificates/`: TLS certificate management (reconciler + generation)
  - `internal/networking/`: Gateway API and Ingress reconciliation + builders
  - `internal/shared/`: affinity, PDB, drain state machine, config, storage, patch
  - `internal/validation/`: CRD validation logic
- `pkg/` contains only stable public APIs (constants, config, dns, logging, version, versions)
- `pkg/` **NEVER** imports from `internal/`

## Future Improvements

1. **More webhooks**: only `WazuhCluster`, `OpenSearchAuthConfig` and `WazuhAgentGroupAssignment` have a validation webhook today.
2. **Multi-cluster**: federation support.
3. **OLM**: OperatorHub integration.
