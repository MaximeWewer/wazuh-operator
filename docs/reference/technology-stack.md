# Technology Stack

## Overview

The Wazuh Operator is a Kubernetes operator written in Go with Kubebuilder. It follows the operator pattern to manage Wazuh deployments on Kubernetes. Versions below come from `go.mod`, `Makefile` and `build/operator/Dockerfile`.

## Technology Decision Table

| Category                     | Technology                       | Version                  | Justification                                                       |
| ---------------------------- | -------------------------------- | ------------------------ | ------------------------------------------------------------------- |
| **Core Language**            | Go                               | 1.27                     | Main language of Kubernetes operators, with native concurrency      |
| **Operator Framework**       | Kubebuilder                      | controller-tools v0.23.0 | Standard operator framework, with code generation and scaffolding   |
| **Controller Runtime**       | controller-runtime               | v0.25.3                  | Controllers, reconciliation loops and caching                       |
| **Kubernetes Client**        | client-go                        | v0.37.4                  | Official Kubernetes Go client                                       |
| **Kubernetes API**           | k8s.io/api                       | v0.37.4                  | Kubernetes API types                                                |
| **Kubernetes Machinery**     | k8s.io/apimachinery              | v0.37.4                  | Generic building blocks for Kubernetes APIs (schema, runtime, etc.) |
| **gRPC**                     | google.golang.org/grpc           | v1.86.0                  | Transport of the OpenTelemetry OTLP gRPC exporter                   |
| **Gateway API**              | sigs.k8s.io/gateway-api          | v1.7.0                   | HTTPRoute, TCPRoute and UDPRoute types                              |
| **Testing Framework**        | Ginkgo                           | v2.37.0                  | BDD-style testing framework for Go                                  |
| **Testing Assertions**       | Gomega                           | v1.45.0                  | Matcher library for test assertions                                 |
| **Monitoring Integration**   | Prometheus Operator APIs         | v0.95.2                  | ServiceMonitor and PodMonitor types                                 |
| **Metrics Client**           | prometheus/client_golang         | v1.25.0                  | Prometheus metrics collection and exposition                        |
| **Cryptography**             | golang.org/x/crypto              | v0.61.0                  | TLS certificate generation and cryptographic operations             |
| **Logging**                  | zap (via controller-runtime)     | v1.28.0                  | Structured logging                                                  |
| **Tracing**                  | OpenTelemetry                    | v1.48.0                  | Distributed tracing with OTLP gRPC or HTTP exporters                |
| **HTTP Instrumentation**     | otelhttp                         | v0.73.0                  | Automatic HTTP client tracing                                       |
| **Build Tool**               | Make                             | N/A                      | Build automation and developer workflow                             |
| **Container Base (Builder)** | golang:1.27.5-alpine             | 1.27.5                   | Alpine Linux with Go, for the build stage                           |
| **Container Base (Runtime)** | gcr.io/distroless/static:nonroot | Latest                   | Minimal image with no shell or package manager                      |

## Architecture Pattern

**Kubernetes Operator Pattern (Reconciliation-Based)**

The operator follows the standard Kubernetes operator pattern with:

- **Custom Resource Definitions (CRDs)**: 40 CRDs for declarative resource management

  - Wazuh Core: WazuhCluster
  - Wazuh Config: WazuhRule, WazuhDecoder, WazuhCDBList, WazuhActiveResponse, WazuhIntegration, WazuhCertificate, WazuhFilebeat, WazuhAgentGroup, WazuhAgentGroupAssignment
  - Wazuh API RBAC: WazuhRole, WazuhUser
  - Wazuh Backup: WazuhBackup, WazuhRestore
  - OpenSearch Security: OpenSearchUser, OpenSearchRole, OpenSearchRoleMapping, OpenSearchActionGroup, OpenSearchTenant, OpenSearchAuthConfig
  - OpenSearch Index: OpenSearchIndex, OpenSearchIndexTemplate, OpenSearchComponentTemplate, OpenSearchISMPolicy
  - OpenSearch Backup: OpenSearchSnapshotRepository, OpenSearchSnapshot, OpenSearchSnapshotPolicy, OpenSearchRestore
  - OpenSearch Alerting and Dashboards: OpenSearchMonitor, OpenSearchNotificationChannel, OpenSearchDashboardObject
  - Wazuh 5 (`v1alpha1`, alpha): WazuhClusterV5, WazuhEnrollmentToken, WazuhBackupV5, WazuhRestoreV5, WazuhIntegrationV5, WazuhDecoderV5, WazuhRuleV5, WazuhKVDB, WazuhMigration

- **Controllers**: 36 reconciliation controllers watch the CRDs and manage Kubernetes resources

  - Main reconcilers: the WazuhCluster controller (Wazuh 4.x) and the WazuhClusterV5 controller (Wazuh 5) orchestrate the components
  - Specialized controllers for each CRD type
  - Certificate controller for TLS management
  - OpenSearch security config synchronization

- **Reconciliation Loops**:

  - Observe desired state (CRD specs)
  - Compare with actual state (running resources)
  - Take actions to converge to desired state
  - Requeue for continuous reconciliation

- **Resource Builders**: generate Kubernetes resources (StatefulSets, Services, ConfigMaps, Secrets, etc.)

- **Status Reporting**: detailed status conditions on CRs

## Key Dependencies

### Core Kubernetes

- `k8s.io/api`: Core Kubernetes API types
- `k8s.io/apimachinery`: API machinery and generic types
- `k8s.io/client-go`: Kubernetes API client with informers and caching
- `sigs.k8s.io/controller-runtime`: Controller framework with manager, reconciler, caching
- `sigs.k8s.io/gateway-api`: Kubernetes Gateway API types (HTTPRoute, TCPRoute, UDPRoute)

### Monitoring & Observability

- `prometheus-operator/prometheus-operator/pkg/apis/monitoring`: ServiceMonitor/PodMonitor CRDs
- `prometheus/client_golang`: Prometheus metrics exposition
- `go.uber.org/zap`: Structured logging
- `go.opentelemetry.io/otel`: OpenTelemetry SDK for distributed tracing
- `go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc`, `.../otlptracehttp`: OTLP gRPC and HTTP exporters
- `go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp`: HTTP transport instrumentation

### Security & Crypto

- `golang.org/x/crypto`: TLS certificate generation (RSA, ECDSA keys)
- X.509 certificate management for inter-component communication

### Testing

- `github.com/onsi/ginkgo/v2`: BDD testing framework (controllers and E2E)
- `github.com/onsi/gomega`: assertion matchers
- Go `testing`: unit tests in `internal/` and `pkg/`
- Kubernetes envtest for integration testing

## Build & Deployment

### Build Process

```makefile
make manifests  # Generate CRDs and RBAC
make generate   # Generate DeepCopy methods
make build      # Build operator binary
make test       # Run unit tests
```

### Container Build

- **Multi-stage Docker build**:
  - Stage 1: golang:1.27.5-alpine builds the binary (with go mod caching)
  - Stage 2: distroless/static:nonroot runs it, which keeps the attack surface small
- **Binary optimizations**: CGO disabled, stripped symbols (-ldflags="-s -w"), trimmed paths
- **Dockerfiles**: `build/operator/Dockerfile` (operator) and `build/backup-tools/Dockerfile` (backup jobs)

### Deployment

- **kubectl**: Direct manifest deployment
- **Helm**: Operator chart + Cluster chart
  - Operator chart: deploys the operator and, by default, the CRDs
  - Cluster chart: deploys WazuhCluster CRs
- **OCI Registry**: Charts published to ghcr.io

## Development Tools

- **controller-gen**: code and manifest generation (v0.23.0)
- **golangci-lint**: Linting and static analysis (.golangci.yml)
- **Make**: Build automation with targets for development, testing, deployment
- **Docker**: Container image building and local testing

## API Group

- **Group**: `resources.wazuh.com`
- **Versions**: `v1` (storage version, Wazuh 4.x and shared kinds) and `v1alpha1` (Wazuh 5 kinds, alpha)
- **Short Names**: defined for all CRDs (e.g., `wc`, `wc5`, `osuser`, `osrole`)

## Target Environment

- **Kubernetes Version**: 1.25+
- **Minimum Resources**: 16GB+ RAM recommended
- **Storage**: Dynamic PersistentVolume provisioning required
- **Networking**: ClusterIP services, optional Ingress support

## Architecture Style

**Layered Kubernetes Operator Architecture**:

1. **API Layer** (`api/v1/`, `api/v1alpha1/`): CRD type definitions
2. **Controller Layer** (`controllers/`): reconciliation logic (36 controllers)
3. **Business Logic Layer** (`internal/`):
   - `wazuh/`: Wazuh 4.x reconcilers, config, builders, drain (no import from `opensearch/`, except `wazuh/drain` → `opensearch/topology`)
   - `opensearch/`: OpenSearch reconcilers, API clients, config, builders (no import from `wazuh/`)
   - `wazuh5/`: Wazuh 5 cluster, credentials, backups, migration; `wazuh5/content/` talks to the Content Manager API
   - `adapters/`: Kubernetes, OpenSearch HTTP, Wazuh API and secrets adapters
   - `certificates/`: TLS certificate management (reconciler, generation, SANs)
   - `networking/`: Networking reconcilers and builders (Gateway API, Ingress)
   - `shared/`: Cross-cutting concerns (affinity, PDB, drain state machine, config, storage, patch)
   - `validation/`: CRD validation logic (cluster, opensearch, wazuh, password)
   - `metrics/`: Custom metrics collection
   - `monitoring/`: ServiceMonitor reconciliation
   - `telemetry/`: OpenTelemetry tracing
4. **Public API Layer** (`pkg/`): Stable public packages (constants, config, dns, logging, version, versions)
   - `pkg/versions/`: Wazuh↔OpenSearch version mapping (`versions.go` for 4.9.0 to 4.14.11, `wazuh5.go` for 5.0.0), hot reload support detection

## Configuration Management

- **Environment Variables**: passed through the Deployment spec
- **ConfigMaps**: Wazuh and OpenSearch configuration files
- **Secrets**: credentials (generated by the operator)
- **CRDs**: declarative configuration through Custom Resources

## OpenTelemetry Configuration

The operator supports optional OpenTelemetry tracing. Standard environment variables configure it. The main ones are below; [OpenTelemetry](../usage/features/opentelemetry.md) lists them all.

| Variable                      | Default          | Description                                                                    |
| ----------------------------- | ---------------- | ------------------------------------------------------------------------------ |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | (disabled)       | OTLP endpoint (e.g., `localhost:4317`). Tracing is disabled when not set.      |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc`           | Transport: `grpc` or `http`                                                    |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false`          | Use insecure connection (no TLS)                                               |
| `OTEL_SERVICE_NAME`           | `wazuh-operator` | Service name in traces                                                         |
| `OTEL_SERVICE_VERSION`        | `0.1.0`          | Service version in traces                                                      |

### Instrumented Components

- **Wazuh API calls**: HTTP requests to the Wazuh Manager API
- **OpenSearch API calls**: HTTP requests to the OpenSearch REST API
- **OpenSearch HTTP adapter**: HTTP requests through the OpenSearch adapter

Every HTTP client propagates the trace context and records a span for each external API call.
