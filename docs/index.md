# Wazuh Operator Documentation

Every page of the Wazuh Operator documentation, grouped by what you want to do.

## Quick start

```bash
# Install the operator
helm template wazuh-operator oci://ghcr.io/maximewewer/charts/wazuh-operator \
  --namespace wazuh-operator --create-namespace | kubectl apply --server-side -f -

# Deploy Wazuh 4.14
helm template wazuh-cluster oci://ghcr.io/maximewewer/charts/wazuh-cluster \
  --namespace wazuh | kubectl apply -f -
kubectl get wazuhcluster -n wazuh
```

For Wazuh 5.0 (alpha), follow [Getting started with Wazuh 5](usage/getting-started/wazuh5.md).

## Videos

Short (about 20 s) videos recorded on a minikube lab with Wazuh 4. Every terminal line is real `kubectl` output. Previews play inline; click one for the full-resolution MP4 with sound.

| | |
| --- | --- |
| [![One manifest. A whole SIEM.](assets/videos/01-one-manifest.webp)](assets/videos/01-one-manifest.mp4) | [![Detection rules live in Git now.](assets/videos/02-detection-as-code.webp)](assets/videos/02-detection-as-code.mp4) |
| **One manifest, a whole SIEM** - a `WazuhCluster` deploys indexer, managers and dashboard; everything else is a CRD too | **Detection as code** - `WazuhRule`, `WazuhCDBList` fed from a threat-intel URL, `WazuhActiveResponse` |
| [![Who sees what, declared.](assets/videos/03-access-as-code.webp)](assets/videos/03-access-as-code.mp4) | [![Day 2, handled.](assets/videos/04-day-two.webp)](assets/videos/04-day-two.mp4) |
| **Access as code** - `OpenSearchUser` / `OpenSearchRoleMapping` for the indexer, `WazuhRole` / `WazuhUser` for the Manager API | **Day 2, handled** - scaling workers, generated TLS certificates, backups and index lifecycle |

## Project Overview

| Property        | Value                                       |
| --------------- | ------------------------------------------- |
| **Type**        | Kubernetes Operator                         |
| **Language**    | Go 1.27                                     |
| **Framework**   | Kubebuilder v4 + controller-runtime         |
| **CRDs**        | 40 custom resource definitions              |
| **Controllers** | 36 controllers                              |
| **API groups**  | `resources.wazuh.com/v1` (Wazuh 4.x and shared kinds), `resources.wazuh.com/v1alpha1` (Wazuh 5.0, alpha) |
| **Target**      | Kubernetes 1.25+                            |

## Documentation

### Getting Started

- [Prerequisites](usage/getting-started/prerequisites.md) - Required tools and cluster requirements
- [Installation](usage/getting-started/installation.md) - Install the operator
- [Quick Start](usage/getting-started/quick-start.md) - Deploy a first Wazuh 4 cluster
- [Getting started with Wazuh 5](usage/getting-started/wazuh5.md) - Deploy Wazuh 5.0, enroll agents, migrate from 4.14

### User Guide

- [User Documentation](usage/README.md) - Complete user guide index
- [CRD Reference](usage/CRD-REFERENCE.md) - Fields and defaults of the 40 custom resources
- [Examples](usage/examples/README.md) - Ready-to-use configurations

### Key Features

| Feature          | Documentation                                                                                                                              |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Deployment Mode  | [Inline Mode](usage/features/inline-mode.md)                                                                                                |
| Detection Content | [Detection Content](usage/features/detection-content.md) - rules, decoders, CDB lists, active response, integrations, agent groups        |
| Security         | [Credentials](usage/features/credentials.md), [TLS](usage/features/tls.md)                                                                 |
| Observability    | [Monitoring](usage/features/monitoring.md), [OpenTelemetry](usage/features/opentelemetry.md)                                               |
| OpenSearch       | [Security CRDs](usage/features/opensearch-security.md), [Index Management](usage/features/opensearch-indices.md), [Dashboards as code](usage/features/dashboards-as-code.md) |
| Operations       | [Backup/Restore](usage/features/backup-restore.md), [Sizing](usage/features/sizing.md), [Drain Strategy](usage/features/drain-strategy.md) |

### Operations

- [Production Deployment](usage/operations/production-deployment.md) - HA, scaling, security, finalizers, health checks
- [Upgrade Guide](usage/operations/upgrade-guide.md) - Upgrade the operator and Wazuh, move from 4.x to 5.0

### Developer Guide

- [Developer Documentation](dev/README.md) - Contributing and architecture
- [Operator Design](dev/architecture/operator-design.md) - Architecture overview
- [Testing Guide](dev/testing/testing-guide.md) - How to test
- [Wazuh 5 end-to-end tests](dev/e2e-wazuh5.md) - Run the Wazuh 5 scenarios on kind or minikube
- [Wazuh 5 plan](dev/architecture/wazuh-v5-plan.md) - Design decisions behind the Wazuh 5 support

### Technical Reference

- [Project Overview](reference/project-overview.md) - Executive summary
- [Architecture](reference/architecture.md) - System design and patterns
- [Technology Stack](reference/technology-stack.md) - Technology decisions
- [Data Models](reference/data-models.md) - CRD schemas and relationships
- [API Contracts](reference/api-contracts.md) - Controller patterns
- [Source Tree](reference/source-tree-analysis.md) - Directory structure

### Troubleshooting

- [Common Issues](usage/troubleshooting/common-issues.md) - Frequent problems and solutions
- [Debugging Guide](usage/troubleshooting/debugging.md) - Debug techniques

## Key Directories

| Path                      | Description                                                          |
| ------------------------- | -------------------------------------------------------------------- |
| `api/v1/`                 | CRD types of Wazuh 4.x and the shared kinds                          |
| `api/v1alpha1/`           | CRD types of Wazuh 5.0 (alpha)                                       |
| `controllers/`            | 36 Kubernetes controllers                                            |
| `internal/wazuh/`         | Wazuh 4.x reconcilers, config, builders, drain                       |
| `internal/wazuh5/`        | Wazuh 5.0 builders, API clients, backup, migration                   |
| `internal/opensearch/`    | OpenSearch reconcilers, API clients, config, builders                |
| `internal/certificates/`  | TLS certificate reconciler and generation                            |
| `internal/networking/`    | Gateway API and Ingress reconcilers + builders                       |
| `internal/shared/`        | Cross-cutting: affinity, PDB, drain state machine, config, patch     |
| `internal/validation/`    | CRD validation (cluster, opensearch, wazuh, password)                |
| `pkg/`                    | Public stable APIs (constants, config, dns, logging, version, versions) |
| `config/`                 | CRDs, RBAC, webhook                                                  |
| `charts/`                 | Helm charts (operator, cluster)                                      |

## Build Commands

```bash
make generate manifests                     # Generate code and CRDs
make build                                  # Build operator
make test                                   # Run tests
make run                                    # Run locally
make docker-build IMG=wazuh-operator:dev    # Build image
make deploy IMG=wazuh-operator:dev          # Deploy to cluster
```

## Support

- **GitHub**: <https://github.com/MaximeWewer/wazuh-operator>
- **Issues**: <https://github.com/MaximeWewer/wazuh-operator/issues>
- **Wazuh Docs**: <https://documentation.wazuh.com/>
