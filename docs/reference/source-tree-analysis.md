# Source Tree Analysis

## Project Structure

```text
wazuh-operator/
├── api/v1/                                        # CRD Type Definitions - Wazuh 4.x and shared kinds (v1 storage version)
│   ├── wazuhcluster_types.go                      # Main orchestrating CRD
│   ├── wazuhrule_types.go                         # Rule management CRD
│   ├── wazuhdecoder_types.go                      # Decoder management CRD
│   ├── wazuhcertificate_types.go                  # Certificate management CRD
│   ├── wazuhfilebeat_types.go                     # Filebeat config CRD
│   ├── wazuhbackup_types.go                       # Wazuh backup CRD
│   ├── wazuhrestore_types.go                      # Wazuh restore CRD
│   ├── wazuhcdblist_types.go                      # CDB list CRD
│   ├── wazuhactiveresponse_types.go               # Active response CRD
│   ├── wazuhintegration_types.go                  # Integration CRD
│   ├── wazuhagentgroup_types.go                   # Agent group CRD
│   ├── wazuhagentgroupassignment_types.go         # Agent group assignment CRD
│   ├── wazuhrole_types.go                         # Wazuh API role CRD
│   ├── wazuhuser_types.go                         # Wazuh API user CRD
│   ├── opensearchuser_types.go                    # OpenSearch user CRD
│   ├── opensearchrole_types.go                    # OpenSearch role CRD
│   ├── opensearchrolemapping_types.go             # Role mapping CRD
│   ├── opensearchactiongroup_types.go             # Action group CRD
│   ├── opensearchtenant_types.go                  # Tenant CRD
│   ├── opensearchindex_types.go                   # Index CRD
│   ├── opensearchindextemplate_types.go           # Index template CRD
│   ├── opensearchcomponenttemplate_types.go       # Component template CRD
│   ├── opensearchpolicy_types.go                  # ISM policy CRD
│   ├── opensearchsnapshotpolicy_types.go          # Snapshot policy CRD
│   ├── opensearchsnapshotrepository_types.go      # Snapshot repo CRD
│   ├── opensearchsnapshot_types.go                # Manual snapshot CRD
│   ├── opensearchrestore_types.go                 # OpenSearch restore CRD
│   ├── opensearchauthconfig_types.go              # Auth config CRD
│   ├── opensearchalerting_types.go                # Monitor and notification channel CRDs
│   ├── opensearchdashboardobject_types.go         # Dashboards saved object CRD
│   ├── nodepool_types.go                          # NodePool for advanced indexer topology
│   ├── opensearch_shared_types.go                 # Shared OpenSearch types (ClusterSettings, WazuhPluginConfig)
│   ├── common_types.go                            # Common shared types
│   ├── shared_types.go                            # Shared specifications
│   ├── groupversion_info.go                       # API group registration
│   ├── *_webhook.go                               # Webhooks (WazuhCluster, OpenSearchAuthConfig, WazuhAgentGroupAssignment)
│   └── zz_generated.deepcopy.go                   # Generated DeepCopy methods
│
├── api/v1alpha1/                                  # CRD Type Definitions - Wazuh 5 kinds (alpha)
│   ├── wazuhclusterv5_types.go                    # WazuhClusterV5
│   ├── wazuhenrollmenttoken_types.go              # WazuhEnrollmentToken
│   ├── wazuhbackupv5_types.go                     # WazuhBackupV5, WazuhRestoreV5
│   ├── wazuhcontentv5_types.go                    # WazuhIntegrationV5, WazuhDecoderV5, WazuhRuleV5, WazuhKVDB
│   ├── wazuhmigration_types.go                    # WazuhMigration (4.14 to 5.0)
│   └── groupversion_info.go                       # API group registration
│
├── internal/                                      # Internal Implementation
│   ├── wazuh/                                     # Wazuh-specific logic
│   │   ├── reconciler/                            # Wazuh reconcilers
│   │   │   ├── cluster_reconciler.go              # Manager master+worker orchestration (main WazuhCluster path)
│   │   │   ├── manager_reconciler.go              # Manager struct (used by cluster reconciler)
│   │   │   ├── worker_reconciler.go               # Worker drain operations
│   │   │   ├── rule_reconciler.go                 # Rule deployment
│   │   │   ├── cdblist_reconciler.go              # CDB list deployment and reload
│   │   │   ├── decoder_reconciler.go              # Decoder deployment
│   │   │   ├── filebeat_reconciler.go             # Filebeat config
│   │   │   ├── backup_reconciler.go               # Backup job management
│   │   │   └── restore_reconciler.go              # Restore job management
│   │   ├── config/                                # Wazuh configuration generation
│   │   │   ├── ossec_conf.go                      # ossec.conf generation
│   │   │   └── filebeat_config.go                 # filebeat.yml generation
│   │   ├── builder/                               # Wazuh resource builders
│   │   │   ├── deployments/                       # StatefulSet builders (manager master, workers)
│   │   │   ├── services/                          # Service builders
│   │   │   ├── configmaps/                        # ConfigMap builders
│   │   │   ├── cronjobs/                          # CronJob builders (log rotation, agent purge)
│   │   │   ├── jobs/                              # Job builders (backup/restore)
│   │   │   ├── hpa/                               # HorizontalPodAutoscaler builders
│   │   │   ├── secrets/                           # Secret builders
│   │   │   └── pvc/                               # PVC builders
│   │   ├── cdblist/                               # CDB list fetch and conversion
│   │   ├── drain/                                 # Drain strategy for safe scale-down
│   │   │   ├── manager_drain.go                   # ManagerDrainer coordinator
│   │   │   ├── rollback.go                        # Rollback manager
│   │   │   └── retry.go                           # Retry manager
│   │   ├── health/                                # Wazuh health checks
│   │   └── validation/                            # Wazuh-specific validation
│   │
│   ├── opensearch/                                # OpenSearch-specific logic
│   │   ├── reconciler/                            # OpenSearch reconcilers
│   │   │   ├── indexer_reconciler.go              # Indexer StatefulSet management
│   │   │   ├── dashboard_reconciler.go            # Dashboard Deployment management
│   │   │   ├── user_reconciler.go                 # User API reconciler
│   │   │   ├── role_reconciler.go                 # Role API reconciler
│   │   │   ├── role_mapping_reconciler.go         # RoleMapping API reconciler
│   │   │   ├── action_group_reconciler.go         # ActionGroup API reconciler
│   │   │   ├── tenant_reconciler.go               # Tenant API reconciler
│   │   │   ├── authconfig_reconciler.go           # Auth config reconciler
│   │   │   ├── index_reconciler.go                # Index API reconciler
│   │   │   ├── template_reconciler.go             # IndexTemplate API reconciler
│   │   │   ├── component_template_reconciler.go   # ComponentTemplate API reconciler
│   │   │   ├── policy_reconciler.go               # ISM policy API reconciler
│   │   │   ├── snapshot_policy_reconciler.go      # Snapshot policy reconciler
│   │   │   ├── snapshot_repository_reconciler.go  # Repo API reconciler
│   │   │   ├── manual_snapshot_reconciler.go      # Manual snapshot trigger
│   │   │   └── restore_reconciler.go              # Restore API reconciler
│   │   ├── api/                                   # OpenSearch REST API clients
│   │   │   ├── security_api.go                    # Security plugin API client
│   │   │   ├── users_api.go                       # Users API wrapper
│   │   │   ├── roles_api.go                       # Roles API wrapper
│   │   │   ├── index_api.go                       # Index API wrapper
│   │   │   ├── templates_api.go                   # Templates API wrapper
│   │   │   ├── ism_api.go                         # ISM API wrapper
│   │   │   └── snapshot_api.go                    # Snapshot API wrapper
│   │   ├── config/                                # OpenSearch configuration generation
│   │   │   ├── security_config.go                 # Security plugin config
│   │   │   ├── auth_ldap.go                       # LDAP auth config
│   │   │   ├── auth_oidc.go                       # OIDC auth config
│   │   │   ├── auth_saml.go                       # SAML auth config
│   │   │   └── auth_config.go                     # Auth domain config
│   │   ├── securityconfig/                        # Security config structures
│   │   │   ├── users.go                           # Internal users struct
│   │   │   ├── roles.go                           # Roles struct
│   │   │   ├── role_mappings.go                   # Role mappings struct
│   │   │   ├── action_groups.go                   # Action groups struct
│   │   │   ├── tenants.go                         # Tenants struct
│   │   │   └── reconciler_bindings.go             # Security config reconciler
│   │   ├── security/                              # Security synchronization
│   │   │   ├── synchronizer.go                    # Sync security config to cluster
│   │   │   └── securityadmin.go                   # securityadmin.sh execution
│   │   ├── topology/                              # NodePool topology
│   │   ├── drain/                                 # Indexer drain (shard relocation)
│   │   ├── hotreload/                             # Certificate hot reload API
│   │   ├── plugins/                               # Repository plugins
│   │   ├── dashboards/                            # Dashboards saved objects client
│   │   ├── builder/                               # OpenSearch resource builders
│   │   │   ├── deployments/                       # Indexer StatefulSet and dashboard Deployment builders
│   │   │   ├── services/                          # Service builders
│   │   │   ├── configmaps/                        # ConfigMap builders
│   │   │   ├── jobs/                              # Init job builders
│   │   │   └── pvc/                               # PVC builders
│   │   └── validation/                            # OpenSearch-specific validation
│   │       └── ...                                # Validation logic
│   │
│   ├── certificates/                              # TLS Certificate Management (cross-cutting)
│   │   ├── reconciler/                            # Certificate reconciliation
│   │   │   ├── certificate_reconciler.go          # CertificateReconciler (TLS lifecycle management)
│   │   │   └── certificate_hotreload.go           # Cert reload without restart (Wazuh 4.9+)
│   │   ├── common/                                # Shared certificate utilities
│   │   ├── opensearch/                            # OpenSearch-specific cert generation
│   │   ├── wazuh/                                 # Wazuh-specific cert generation
│   │   └── sans/                                  # SAN (Subject Alternative Name) management
│   │
│   ├── networking/                                # Networking (cross-cutting, shared by opensearch+wazuh)
│   │   ├── reconciler/                            # Networking reconcilers
│   │   │   ├── gateway_reconciler.go              # GatewayReconciler (HTTPRoute, TCPRoute, UDPRoute)
│   │   │   └── ingress_reconciler.go              # IngressReconciler (networkingv1.Ingress)
│   │   └── builder/                               # Networking resource builders
│   │       ├── networkpolicies/                   # NetworkPolicy builders
│   │       ├── routes/                            # Gateway API route builders
│   │       │   ├── httproute_builder.go           # HTTPRoute builder
│   │       │   ├── tcproute_builder.go            # TCPRoute builder
│   │       │   └── udproute_builder.go            # UDPRoute builder
│   │       └── ingresses/                         # Ingress builders
│   │           └── ingress_builder.go             # Ingress builder (4 concrete builders)
│   │
│   ├── metrics/                                   # Prometheus Metrics
│   │   └── metrics.go                             # Custom operator metrics
│   │
│   ├── monitoring/                                # Monitoring Integration
│   │   └── servicemonitor.go                      # ServiceMonitor/PodMonitor reconciler
│   │
│   ├── shared/                                    # Shared Cross-Cutting Concerns
│   │   ├── affinity/                              # Anti-affinity builders (manager, indexer, dashboard)
│   │   ├── pdb/                                   # PodDisruptionBudget builders (manager, indexer, dashboard)
│   │   ├── drain/                                 # Drain state machine and detection (used by wazuh & opensearch)
│   │   ├── config/                                # Shared configuration utilities
│   │   ├── storage/                               # Storage utilities
│   │   └── patch/                                 # Change detection utilities
│   │       ├── hash.go                            # Spec hash computation (per-component SpecInput structs)
│   │       ├── detector.go                        # Detect resource changes
│   │       ├── types.go                           # Patch types
│   │       └── errors.go                          # Patch errors
│   │
│   ├── validation/                                # CRD Validation (moved from pkg/validation/)
│   │   ├── cluster_validation.go                  # WazuhCluster validation
│   │   ├── opensearch_validation.go               # OpenSearch CRD validation
│   │   ├── wazuh_validation.go                    # Wazuh CRD validation
│   │   └── password_validation.go                 # Password policy validation
│   │
│   ├── adapters/                                  # External system adapters (K8s, OpenSearch HTTP, Wazuh API, secrets)
│   │   └── ...                                    # Adapter implementations
│   │
│   ├── wazuh5/                                    # Wazuh 5 (alpha): WazuhClusterV5 and companion kinds
│   │   ├── manager.go, indexer.go, dashboard.go   # Workload builders
│   │   ├── certs.go, credentials*.go              # TLS and credential rotation
│   │   ├── backup.go, migration.go                # Backups and 4.14 to 5.0 migration
│   │   └── content/                               # Content Manager API client (integrations, decoders, rules, KVDBs)
│   │
│   ├── telemetry/                                 # OpenTelemetry Tracing
│   │   ├── provider.go                            # TracerProvider initialization
│   │   ├── config.go                              # OTEL environment configuration
│   │   ├── http_transport.go                      # HTTP RoundTripper instrumentation
│   │   └── provider_test.go                       # Unit tests
│   │
│   └── utils/                                     # Internal Utilities
│       ├── k8s_objects.go                         # Kubernetes object helpers
│       ├── status_conditions.go                   # Status condition utilities
│       ├── merge.go                               # Deep merge utilities
│       └── hash.go                                # Hash computation
│
├── controllers/                                   # Kubernetes Controllers (36 *_controller.go files)
│   ├── wazuhcluster_controller.go                 # Main orchestrating controller (Wazuh 4.x)
│   ├── wazuhclusterv5_controller.go               # Main orchestrating controller (Wazuh 5)
│   ├── wazuhenrollmenttoken_controller.go         # Enrollment token controller (Wazuh 5)
│   ├── wazuhbackupv5_controller.go                # Backup controller (Wazuh 5)
│   ├── wazuhrestorev5_controller.go               # Restore controller (Wazuh 5)
│   ├── wazuhcontentv5_controller.go               # Content controllers (Wazuh 5)
│   ├── wazuhmigration_controller.go               # Migration controller (4.14 to 5.0)
│   ├── wazuhcdblist_controller.go                 # CDB list controller
│   ├── wazuhactiveresponse_controller.go          # Active response controller
│   ├── wazuhintegration_controller.go             # Integration controller
│   ├── wazuhagentgroup_controller.go              # Agent group controller
│   ├── wazuhagentgroupassignment_controller.go    # Agent group assignment controller
│   ├── wazuhrole_controller.go                    # Wazuh API role controller
│   ├── wazuhuser_controller.go                    # Wazuh API user controller
│   ├── wazuhrule_controller.go                    # Rule controller
│   ├── wazuhdecoder_controller.go                 # Decoder controller
│   ├── wazuhcertificate_controller.go             # Certificate controller
│   ├── wazuhfilebeat_controller.go                # Filebeat controller
│   ├── wazuhbackup_controller.go                  # Backup controller
│   ├── wazuhrestore_controller.go                 # Restore controller
│   ├── opensearchuser_controller.go               # User controller
│   ├── opensearchrole_controller.go               # Role controller
│   ├── opensearchrolemapping_controller.go        # RoleMapping controller
│   ├── opensearchactiongroup_controller.go        # ActionGroup controller
│   ├── opensearchtenant_controller.go             # Tenant controller
│   ├── opensearchindex_controller.go              # Index controller
│   ├── opensearchindextemplate_controller.go      # IndexTemplate controller
│   ├── opensearchcomponenttemplate_controller.go  # ComponentTemplate controller
│   ├── opensearchpolicy_controller.go             # ISM policy controller
│   ├── opensearchsnapshotpolicy_controller.go     # Snapshot policy controller
│   ├── opensearchsnapshotrepository_controller.go # Snapshot repo controller
│   ├── opensearchsnapshot_controller.go           # Manual snapshot controller
│   ├── opensearchrestore_controller.go            # Restore controller
│   ├── opensearchalerting_controller.go           # Monitor and notification channel controllers
│   ├── opensearchdashboardobject_controller.go    # Dashboards saved object controller
│   └── opensearchauthconfig_controller.go         # Auth config controller
│
├── pkg/                                           # Public Packages (stable API, importable externally)
│   ├── config/                                    # Operator configuration
│   │   ├── runtime.go                             # Runtime configuration
│   │   └── gateway.go                             # Gateway API configuration
│   │
│   ├── constants/                                 # Constants
│   │   ├── ports.go                               # Port definitions
│   │   ├── defaults.go                            # Default values (versions, images)
│   │   └── backup.go                              # Backup constants
│   │
│   ├── dns/                                       # DNS utilities
│   │   └── domain.go                              # Cluster domain resolution
│   │
│   ├── logging/                                   # Logging configuration
│   │   └── structured.go                          # Structured logging setup
│   │
│   ├── version/                                   # Version Information
│   │   ├── version.go                             # Operator version
│   │   └── buildinfo.go                           # Build metadata
│   │
│   └── versions/                                  # Wazuh↔OpenSearch Version Mapping
│       ├── versions.go                            # Wazuh 4.x mapping (4.9.0 to 4.14.11), hot reload support detection
│       └── wazuh5.go                              # Wazuh 5 mapping (5.0.0)
│
├── cmd/                                           # Application Entry Point
│   └── wazuh-operator/
│       └── main.go                                # Operator entry point (manager setup, controller registration)
│
├── config/                                        # Kubernetes Manifests
│   ├── crd/bases/                                 # Generated CRD YAML
│   │   └── *.yaml                                 # 40 CRD manifests (generated by controller-gen)
│   ├── rbac/                                      # RBAC Configuration
│   │   └── role.yaml                              # ClusterRole (generated)
│   └── webhook/
│       └── manifests.yaml                         # Webhook configurations (generated)
│
├── charts/                                        # Helm Charts
│   ├── wazuh-operator/                            # Operator Helm Chart
│   │   ├── Chart.yaml                             # Chart metadata
│   │   ├── values.yaml                            # Default values
│   │   └── templates/                             # K8s templates (Deployment, ServiceAccount, etc.)
│   └── wazuh-cluster/                             # WazuhCluster Helm Chart
│       ├── Chart.yaml                             # Chart metadata
│       ├── values.yaml                            # Default cluster config
│       └── templates/                             # WazuhCluster CR template
│
├── docs/                                          # Documentation
│   ├── usage/                                     # User Documentation
│   │   ├── getting-started/                       # Installation, quick start, Wazuh 5
│   │   ├── features/                              # Feature guides (TLS, monitoring, backup, etc.)
│   │   ├── examples/                              # Example configurations
│   │   ├── operations/                            # Production deployment, upgrades
│   │   ├── troubleshooting/                       # Common issues, debugging
│   │   └── CRD-REFERENCE.md                       # Complete API reference
│   └── dev/                                       # Developer Documentation
│       ├── architecture/                          # Operator design, reconciliation flow, certificates
│       ├── testing/                               # Testing guide, certificate scenarios
│       ├── contributing/                          # Contributing guide, code style
│       └── e2e-wazuh5.md                          # Wazuh 5 end-to-end suite
│
├── test/                                          # Tests
│   ├── e2e/                                       # End-to-End Tests
│   │   ├── e2e_suite_test.go                      # E2E suite setup (Ginkgo)
│   │   ├── e2e_test.go                            # E2E test cases (Wazuh 4.x)
│   │   ├── scripts/                               # Deployment, configuration and scaling scripts
│   │   └── wazuh5/                                # Wazuh 5 suite (run.sh, cluster/backup/migration scenarios)
│   └── utils/                                     # Test Utilities
│       └── utils.go                               # Helper functions
│
├── hack/                                          # Build Scripts
│   ├── boilerplate.go.txt                         # Copyright header template
│   └── version-sync/                              # Version matrix sync tool
│
├── bin/                                           # Compiled Binaries
│   ├── manager                                    # Operator binary (generated by make build)
│   └── controller-gen                             # Code generator (downloaded by make)
│
├── build/
│   ├── operator/
│   │   └── Dockerfile                             # Operator container image build
│   └── backup-tools/
│       └── Dockerfile                             # Backup-tools container image build
│
├── Makefile                                       # Build Automation
├── go.mod                                         # Go Module Definition
├── go.sum                                         # Go dependency checksums
└── README.md                                      # Project README
```

## Key Directories

### Critical Paths

- **`api/v1/`, `api/v1alpha1/`**: CRD type definitions. **Read these first** to understand the data model.
- **`cmd/wazuh-operator/main.go`**: application entry point, shows operator initialization
- **`controllers/`**: Kubernetes controllers, main reconciliation logic
- **`internal/wazuh/`**: Wazuh 4.x implementation (reconcilers, config, builders, drain)
- **`internal/wazuh5/`**: Wazuh 5 implementation (alpha)
- **`internal/opensearch/`**: OpenSearch-specific implementation (reconcilers, API clients, config)
- **`internal/certificates/`**: TLS certificate management (reconciler, generation, SANs)
- **`internal/networking/`**: Networking reconcilers and builders (Gateway API, Ingress)
- **`internal/shared/`**: Cross-cutting concerns (affinity, PDB, drain state machine, config, storage, patch)
- **`internal/validation/`**: CRD validation logic (cluster, opensearch, wazuh, password)
- **`internal/telemetry/`**: OpenTelemetry tracing (TracerProvider, HTTP transport wrapper)
- **`pkg/versions/`**: Wazuh↔OpenSearch version mapping (public stable API)

### Entry Points

1. **Operator Startup**: `cmd/wazuh-operator/main.go:main()`

   - Initializes controller-runtime manager
   - Registers all 36 controllers
   - Starts metrics server
   - Runs controller loops

2. **Main Reconciliation**: `controllers/wazuhcluster_controller.go:Reconcile()`

   - Entry point for WazuhCluster reconciliation
   - Delegates to helper reconcilers
   - The Wazuh 5 counterpart is `controllers/wazuhclusterv5_controller.go:Reconcile()`

3. **CRD Definitions**: `api/v1/*_types.go` (v1 storage version) and `api/v1alpha1/*_types.go` (Wazuh 5)
   - Define all Custom Resource structures
   - Carry the Kubebuilder validation markers

### Integration Points

**Kubernetes API Server**:

- Controllers watch CRs via informers
- Apply resources (StatefulSets, Services, ConfigMaps, Secrets)
- Update CR status conditions

**OpenSearch REST API**:

- `internal/opensearch/api/`: Direct HTTP calls to OpenSearch
- Security plugin API (`/_plugins/_security/api/`)
- Index management API
- Snapshot API

**Wazuh API**:

- REST calls to the Wazuh Manager API (through `internal/adapters/`)
- Rule/decoder reload commands
- Agent management

**Wazuh 5 Content Manager**:

- `internal/wazuh5/content/`: integrations, decoders, rules and KVDBs stored in the indexer

**S3/MinIO**:

- Backup/restore via Jobs with S3 SDK
- Snapshot repository storage

## Shared Code Patterns

### Common Utilities (`internal/utils/`)

- `k8s_objects.go`: Object creation helpers, owner references
- `status_conditions.go`: Status condition management (Ready, Progressing, Degraded)
- `merge.go`: Deep merge for strategic updates
- `hash.go`: Spec/ConfigMap/Secret hash computation for change detection

### Version Mapping (`pkg/versions/`)

- `versions.go`: Wazuh 4.x ↔ OpenSearch version mapping, hot reload support detection, Prometheus exporter version mapping
- `wazuh5.go`: Wazuh 5 releases a `WazuhClusterV5` can deploy (no fallback to a neighboring release)

### Configuration Builders

- `internal/wazuh/config/`: Generate `ossec.conf` from CRD specs
- `internal/opensearch/config/`: Generate `opensearch.yml`, security config

### Resource Builders

- `internal/wazuh/builder/`: StatefulSets, Services, ConfigMaps, CronJobs for Wazuh 4.x
- `internal/opensearch/builder/`: StatefulSets, Deployments, Services for OpenSearch
- `internal/wazuh5/`: workloads of a `WazuhClusterV5`

## Asset Locations

- **Container Images**: built from `build/operator/Dockerfile` and `build/backup-tools/Dockerfile`, pushed to the registry
- **Helm Charts**: Published to GHCR (`ghcr.io/maximewewer/charts/`)
- **CRD Manifests**: `config/crd/bases/` (generated; `make manifests` also wraps them into the operator chart)
- **RBAC Manifests**: `config/rbac/role.yaml` (generated ClusterRole; the chart holds the bindings and ServiceAccount)
