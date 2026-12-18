# OpenTelemetry Distributed Tracing

## Overview

The Wazuh Operator can send OpenTelemetry traces of its reconciliation loops and API calls. Use them to monitor and debug the operator.

## Features

- **HTTP tracing**: the operator traces every HTTP call to the OpenSearch and Wazuh APIs.
- **Reconciliation spans**: each controller reconciliation creates a root span with cluster information.
- **Helper reconciler spans**: helper reconcilers (indexer, dashboard, manager, certificates, monitoring, networking and others) create child spans and record their errors.
- **Trace-log correlation**: logs inside a traced reconciliation carry `trace_id` and `span_id`, so you can find the matching trace in your backend.
- **Error recording**: the operator attaches reconciliation errors to their spans with `RecordError`.
- **Configurable sampling**: set a sampling ratio or any standard `OTEL_TRACES_SAMPLER` mode.
- **OTLP export**: the operator exports traces over gRPC or HTTP to any OTLP-compatible collector. You can add headers (for authentication) and a custom CA bundle for TLS.
- **Kubernetes resource attributes**: spans carry `k8s.pod.name`, `k8s.namespace.name` and `k8s.node.name` (from the downward API), plus any extra attributes you configure.
- **Conditional activation**: tracing runs only when you configure an endpoint.

## Configuration

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | (disabled) | OTLP endpoint. Accepts `host:port` or a full URL with scheme (e.g. `otel-collector:4317`, `https://otlp.example.com:4317`, `http://otel:4318`) |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `grpc` | Transport: `grpc` or `http` (`http/protobuf`) |
| `OTEL_EXPORTER_OTLP_INSECURE` | `false` | Use insecure connection (no TLS) |
| `OTEL_EXPORTER_OTLP_HEADERS` | (none) | Extra headers as `k1=v1,k2=v2` (e.g. auth tokens for SaaS backends) |
| `OTEL_EXPORTER_OTLP_CERTIFICATE` | (system roots) | Path to a PEM CA bundle to verify the collector cert when not insecure |
| `OTEL_SERVICE_NAME` | `wazuh-operator` | Service name in traces |
| `OTEL_SERVICE_VERSION` | `0.1.0` | Service version in traces |
| `OTEL_TRACES_SAMPLER` | (parent-based ratio) | Standard sampler mode: `always_on`, `always_off`, `traceidratio`, `parentbased_traceidratio`, … |
| `OTEL_TRACES_SAMPLER_ARG` | `1.0` | Sampling ratio (0.0-1.0) used by ratio samplers |
| `OTEL_RESOURCE_ATTRIBUTES` | (k8s.* auto) | Extra resource attributes as `k1=v1,k2=v2` (merged with auto k8s.pod/namespace/node) |

The traces-specific variants (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, `..._PROTOCOL`,
`..._HEADERS`, `..._CERTIFICATE`) take precedence over the generic ones.

### Helm Configuration

```yaml
# values.yaml
telemetry:
  # Enable OpenTelemetry tracing
  enabled: true

  # OTLP endpoint ("host:port" or a full URL with scheme)
  endpoint: "otel-collector.observability:4317"

  # Transport protocol: "grpc" (default) or "http"
  protocol: "grpc"

  # Use insecure connection (no TLS)
  insecure: true

  # Custom CA bundle (mounted from a Secret) to verify the collector cert
  # when insecure=false. Leave secretName empty to use system roots.
  caCert:
    secretName: ""
    key: "ca.crt"

  # Extra OTLP headers (e.g. auth). Prefer headersSecret for credentials.
  headers: ""               # "api-key=secret,x-tenant=acme"
  headersSecret:
    name: ""                # Secret holding the headers string
    key: "headers"

  # Service name / version reported in traces
  serviceName: "wazuh-operator"
  serviceVersion: ""        # Defaults to chart appVersion

  # Sampler: empty = parent-based ratio driven by samplingRatio.
  # Or a standard mode, e.g. "parentbased_traceidratio", "always_on".
  sampler: ""
  samplingRatio: "1.0"      # 1.0 = all, 0.5 = 50%, 0.0 = none

  # Extra resource attributes appended to the auto k8s.* attributes
  resourceAttributes: ""    # "deployment.environment=prod"
```

> For authenticated SaaS backends such as Grafana Cloud or Honeycomb, set
> `protocol: http` and pass the API key through `headersSecret`.

## Deployment Examples

### With Jaeger

Deploy Jaeger in your cluster:

```bash
# Install Jaeger operator
kubectl create namespace observability
kubectl apply -f https://github.com/jaegertracing/jaeger-operator/releases/download/v1.65.0/jaeger-operator.yaml -n observability

# Create Jaeger instance
kubectl apply -f - <<EOF
apiVersion: jaegertracing.io/v1
kind: Jaeger
metadata:
  name: jaeger
  namespace: observability
spec:
  strategy: allInOne
  allInOne:
    image: jaegertracing/all-in-one:latest
EOF
```

Configure the operator:

```yaml
# values.yaml
telemetry:
  enabled: true
  endpoint: "jaeger-collector.observability:4317"
  insecure: true
  samplingRatio: "1.0"  # Sample all traces (default)
```

Access Jaeger UI:

```bash
kubectl port-forward -n observability svc/jaeger-query 16686:16686
# Open http://localhost:16686
```

### With Grafana Tempo

```yaml
# values.yaml
telemetry:
  enabled: true
  endpoint: "tempo.monitoring:4317"
  insecure: true
```

### With OpenTelemetry Collector

```yaml
# values.yaml
telemetry:
  enabled: true
  endpoint: "otel-collector.monitoring:4317"
  insecure: true
```

## Trace Sampling

When `OTEL_TRACES_SAMPLER` is empty, `OTEL_TRACES_SAMPLER_ARG` (Helm `samplingRatio`) picks the sampler:

| Value | Sampler | Description |
|-------|---------|-------------|
| `1.0` (default) | `AlwaysSample` | Every reconciliation is traced |
| `0.5` | `ParentBased(TraceIDRatioBased(0.5))` | 50% of traces are sampled |
| `0.0` | `NeverSample` | Tracing disabled (no spans exported) |

In production, with many reconciliations, set a lower ratio to reduce trace volume:

```yaml
telemetry:
  enabled: true
  endpoint: "tempo.monitoring:4317"
  samplingRatio: "0.1"  # Sample 10% of traces
```

## Traced Operations

### Controller Spans (Root)

Each controller reconciliation creates a root span with:

- **Name**: `<Controller>.Reconcile` (e.g., `WazuhCluster.Reconcile`, `OpenSearchUser.Reconcile`)
- **Attributes**:
  - `namespace`: Cluster namespace
  - `name`: Cluster name
  - `cluster.version`: Wazuh version (WazuhCluster only)
  - `cluster.phase`: Current cluster phase (WazuhCluster only)
- **Error recording**: reconciliation errors are attached to the span

### Helper Reconciler Spans (Children)

Helper reconcilers create child spans nested under the controller span:

| Span Name | Source |
|-----------|--------|
| `IndexerReconciler.Reconcile` | Indexer StatefulSet reconciliation |
| `IndexerReconciler.ReconcileNonBlocking` | Indexer ISM policies, templates, etc. |
| `IndexerReconciler.OrchestrateRollingRestart` | Indexer rolling restart |
| `DashboardReconciler.Reconcile` | Dashboard Deployment reconciliation |
| `ClusterReconciler.ReconcileManager` | Manager master StatefulSet |
| `ClusterReconciler.ReconcileManagerNonBlocking` | Manager volume expansion, etc. |
| `ClusterReconciler.ReconcileCertificates` | Certificate reconciliation |
| `ClusterReconciler.ReconcileLogRotation` | Log rotation ConfigMaps |
| `WorkerReconciler.ReconcileStandalone` | Worker StatefulSet (standalone mode) |
| `UserReconciler.Reconcile` | OpenSearch internal user |
| `RoleReconciler.Reconcile` | OpenSearch role |
| `RoleMappingReconciler.Reconcile` | OpenSearch role mapping |
| `ActionGroupReconciler.Reconcile` | OpenSearch action group |
| `TenantReconciler.Reconcile` | OpenSearch tenant |
| `AuthConfigReconciler.Reconcile` | OpenSearch auth config |
| `PolicyReconciler.Reconcile` | ISM policy |
| `IndexReconciler.Reconcile` | OpenSearch index |
| `TemplateReconciler.Reconcile` | Index template |
| `ComponentTemplateReconciler.Reconcile` | Component template |
| `SnapshotPolicyReconciler.Reconcile` | Snapshot policy (SLM) |
| `SnapshotRepositoryReconciler.Reconcile` | Snapshot repository |
| `ManualSnapshotReconciler.Reconcile` | Manual snapshot |
| `RestoreReconciler.Reconcile` | Snapshot restore |
| `CertificateReconciler.ReconcileWithHashes` | Certificate generation |
| `GatewayReconciler.Reconcile` | Gateway API resources |
| `IngressReconciler.Reconcile` | Ingress resources |
| `NetworkPolicyReconciler.Reconcile` | NetworkPolicy resources |
| `MonitoringReconciler.Reconcile` | ServiceMonitor resources |

### Trace-Log Correlation

Every log line emitted during a traced reconciliation includes `trace_id` and `span_id`. Use them to jump from a log line to its trace in your backend.

Example log output:

```json
{"level":"info","ts":"...","msg":"Reconciling indexer","trace_id":"abc123...","span_id":"def456..."}
```

In Grafana, the Tempo and Loki integration links logs and traces.

### HTTP Client Spans

The operator traces every HTTP call:

| Client | Span Name Pattern |
|--------|-------------------|
| OpenSearch API | `opensearch-api GET /path` |
| Wazuh API | `wazuh-api POST /path` |
| OpenSearch HTTP | `opensearch-http GET /path` |

## Viewing Traces

### In Jaeger

1. Select service: `wazuh-operator`
2. Filter by operation: `WazuhCluster.Reconcile`
3. Open a trace to see its timeline with the nested HTTP calls

### In Grafana (with Tempo)

1. Go to **Explore > Tempo**
2. Search: `service.name="wazuh-operator"`
3. Open the trace details and the service graph

## Troubleshooting

For tracing issues, see [Common Issues](../troubleshooting/common-issues.md).

**Quick checks:**

```bash
# Check operator logs for OTEL
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager | grep -i otel

# Verify environment variables
kubectl get deploy wazuh-operator-controller-manager -n wazuh-operator -o yaml | grep -A5 OTEL
```

### High Trace Volume

Lower the sampling ratio:

```yaml
telemetry:
  samplingRatio: "0.1"  # Only sample 10% of traces
```

You can also configure sampling rules in your collector.

## Integration with Prometheus Metrics

Traces and Prometheus metrics answer different questions:

| Signal | Use case |
|-------------|----------|
| **Prometheus** | Aggregated counts, rates, latencies |
| **OpenTelemetry** | Individual request traces, debugging |

You can enable both at the same time.

## Security Considerations

- Use TLS in production (`insecure: false`).
- Make sure your network policies allow egress from the operator to the collector.
- Traces can contain sensitive resource names. Restrict access to your tracing backend.

## Related Documentation

- [Monitoring](./monitoring.md): Prometheus metrics
- [Debugging Guide](../troubleshooting/debugging.md): troubleshooting techniques
