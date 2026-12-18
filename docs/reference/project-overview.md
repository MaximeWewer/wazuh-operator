# Project Overview

## Executive Summary

**Wazuh Operator** is a Kubernetes operator for Wazuh deployments. You declare Wazuh clusters through Custom Resource Definitions (CRDs). The operator then deploys, configures and manages the lifecycle of each Wazuh component.

It supports Wazuh 4.9.0 to 4.14.11 (`WazuhCluster`) and, in alpha, Wazuh 5.0.0 (`WazuhClusterV5`). The supported versions live in `pkg/versions/versions.go` and `pkg/versions/wazuh5.go`.

## Project Information

- **Name**: wazuh-operator
- **Purpose**: Kubernetes operator for Wazuh security platform
- **License**: Apache License 2.0
- **Repository**: <https://github.com/MaximeWewer/wazuh-operator>
- **Language**: Go 1.27
- **Framework**: Kubebuilder v4 with controller-runtime
- **Target**: Kubernetes 1.25+

## Technology Stack

For detailed technology decisions and justifications, see [Technology Stack](technology-stack.md).

**Key Technologies**: Go 1.27, Kubebuilder v4, controller-runtime, Ginkgo/Gomega, Prometheus, OpenTelemetry

## Architecture Type

**Kubernetes Operator Pattern (Reconciliation-Based)**

The operator follows the standard Kubernetes operator pattern with:

- 40 Custom Resource Definitions (CRDs): 31 in `resources.wazuh.com/v1`, 9 in `resources.wazuh.com/v1alpha1` (Wazuh 5)
- 36 reconciliation controllers
- Declarative resource management
- Continuous reconciliation loops
- Event-driven architecture

## Repository Structure

**Type**: Monolith (single cohesive codebase)

**Organization**: Layered architecture

- **API Layer** (`api/v1/`, `api/v1alpha1/`): CRD type definitions. `v1` holds the Wazuh 4.x and shared kinds; `v1alpha1` holds the Wazuh 5 kinds.
- **Controller Layer** (`controllers/`): reconciliation controllers
- **Business Logic Layer** (`internal/wazuh/`, `internal/opensearch/`, `internal/wazuh5/`): domain-specific implementations
- **Cross-Cutting Layer** (`internal/certificates/`, `internal/networking/`, `internal/shared/`): shared concerns
- **Validation Layer** (`internal/validation/`): CRD validation logic
- **Telemetry Layer** (`internal/telemetry/`): OpenTelemetry tracing
- **Public API Layer** (`pkg/`): stable public packages (constants, config, dns, logging, version, versions)
- **Resource Builders** (`internal/*/builder/`): Kubernetes resource generation
- **Entry Point** (`cmd/wazuh-operator/`): application startup

## Key Features

### Core Functionality

- **Declarative Cluster Management**: define a whole Wazuh cluster in YAML
- **Automated Deployment**: the operator provisions the manager, indexer and dashboard
- **Component Management**: 40 CRDs cover clusters, content, security, backups and indices
- **Wazuh 5 (alpha)**: `WazuhClusterV5`, enrollment tokens, backups, content in the indexer's Content Manager, and migration from 4.14 (`WazuhMigration`)

### Wazuh Management

- **Rule & Decoder Management**: declarative Wazuh detection rules, log decoders and CDB lists
- **Filebeat Configuration**: automated log forwarding configuration
- **Certificate Management**: auto-generated TLS certificates with hot reload (Wazuh 4.9+)
- **Log Rotation**: automated log cleanup through a CronJob

### OpenSearch Integration

- **Security Management**: users, roles, role mappings, tenants, action groups
- **Index Management**: index templates, component templates, ISM policies
- **Backup & Restore**: snapshot repositories, scheduled and manual snapshots, point-in-time restore
- **Advanced Topology**: NodePools with dedicated roles (master, data, ingest, ml, coordinating)

### Operational Features

- **High Availability**: multi-node deployments with pod disruption budgets
- **Monitoring**: Prometheus exporters and ServiceMonitor integration
- **Drain Strategy**: safe scale-down with drain coordination
- **Volume Expansion**: dynamic PVC size increases
- **Upgrade Management**: zero-downtime rolling updates

### Deployment Options

- **Helm Charts**: operator chart and cluster chart
- **kubectl**: direct manifest deployment
- **Inline Mode**: define components directly in the WazuhCluster CR

## Project Statistics

- **CRDs**: 40 Custom Resource Definitions
- **Controllers**: 36 Kubernetes controllers
- **Go Packages**: 70+ internal packages, 6 public packages
- **Lines of Code**: ~110,000 lines of Go, plus ~44,000 lines of tests
- **Documentation Files**: 64 markdown files under `docs/`
- **Test Files**: unit tests (Go `testing`), integration tests (envtest, Ginkgo/Gomega), and E2E tests for Wazuh 4.x and Wazuh 5

## Managed Resources

The operator creates and manages:

- **StatefulSets**: Wazuh Manager (master/workers), OpenSearch Indexer
- **Deployments**: OpenSearch Dashboard
- **Services**: ClusterIP for inter-component communication
- **ConfigMaps**: Configuration files (ossec.conf, opensearch.yml, etc.)
- **Secrets**: TLS certificates, credentials, tokens
- **PersistentVolumeClaims**: Data storage for stateful components
- **Jobs/CronJobs**: Backups, restores, init tasks
- **ServiceMonitors/PodMonitors**: Prometheus monitoring
- **PodDisruptionBudgets**: High availability

## Target Environment

- **Kubernetes**: 1.25+
- **Resources**: 16GB+ RAM recommended
- **Storage**: Dynamic PersistentVolume provisioning required
- **Networking**: ClusterIP services, optional Ingress
- **Monitoring**: Optional Prometheus Operator integration

## Development Status

**API versions**: `v1` (storage version, Wazuh 4.x and shared kinds) and `v1alpha1` (Wazuh 5 kinds, alpha)

**Completed Features**:

- Core operator functionality
- All 40 CRDs implemented
- TLS with auto-generation and hot reload
- Prometheus monitoring integration
- Advanced indexer topology (NodePools)
- Drain strategy for safe scale-down
- Volume expansion (PVC resizing)
- Comprehensive backup & restore (OpenSearch + Wazuh Manager)
- Helm charts (operator + cluster)
- OpenTelemetry distributed tracing
- API v1 migration (stable storage version)
- Gateway API support (HTTPRoute, TCPRoute, UDPRoute)
- Ingress support (networkingv1.Ingress)
- NetworkPolicies
- Admission webhooks (validation + mutation)
- Custom certificates (BYO certs)
- Multiple WazuhCluster support (across namespaces or within the same namespace)
- Wazuh 5.0 support (alpha): `WazuhClusterV5` and its companion kinds

## Getting Started

### Quick Installation

```bash
# Install operator
helm template wazuh-operator oci://ghcr.io/maximewewer/charts/wazuh-operator \
  --namespace wazuh-operator | kubectl apply --server-side -f -

# Deploy Wazuh cluster
helm template wazuh-cluster oci://ghcr.io/maximewewer/charts/wazuh-cluster \
  --namespace wazuh | kubectl apply -f -
```

### Development

```bash
# Clone repository
git clone https://github.com/MaximeWewer/wazuh-operator.git

# Build operator
cd wazuh-operator
make build

# Run locally
make install run
```

## Documentation Structure

- **User Documentation** (`docs/usage/`):

  - Getting started guides
  - Feature documentation
  - Examples and troubleshooting
  - Complete CRD reference

- **Developer Documentation** (`docs/dev/`):
  - Architecture design
  - Testing guides
  - Contributing guidelines
  - Code style conventions

## Support & Resources

- **GitHub Repository**: <https://github.com/MaximeWewer/wazuh-operator>
- **Issues**: <https://github.com/MaximeWewer/wazuh-operator/issues>
- **Wazuh Documentation**: <https://documentation.wazuh.com/>
- **Wazuh Community**: <https://groups.google.com/g/wazuh>

## Comparison with Alternatives

| Feature                | Operator           | Helm Chart | Manual |
| ---------------------- | ------------------ | ---------- | ------ |
| Declarative Management | Full               | Limited    | None   |
| Dynamic Configuration  | Yes                | No         | No     |
| Self-Healing           | Yes                | Limited    | No     |
| Status Reporting       | Rich               | No         | No     |
| Validation             | Webhooks           | No         | No     |
| Lifecycle Management   | Automated          | Manual     | Manual |

## Contributors

Built with [Kubebuilder](https://book.kubebuilder.io/) and inspired by the [opensearch-k8s-operator](https://github.com/opensearch-project/opensearch-k8s-operator).

## AI-Assisted Development

The reference documents also give AI agents the context to:

- Understand the existing architecture
- Plan new features that fit it
- Write code that follows the project conventions
- Make changes with the full codebase in mind
