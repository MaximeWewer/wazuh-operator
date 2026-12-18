# Prometheus Monitoring

The Wazuh Operator exposes Prometheus metrics through two exporters and creates ServiceMonitors for the Prometheus Operator.

## Overview

You can enable monitoring for the Wazuh manager and the OpenSearch indexer:

- **Wazuh Exporter**: Sidecar container that exposes Wazuh API metrics
- **Indexer Exporter**: OpenSearch Prometheus plugin for cluster metrics
- **ServiceMonitor**: Prometheus Operator integration for automatic scraping

## Configuration

Enable monitoring in the `WazuhCluster` spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.9.0"
  monitoring:
    enabled: true
    wazuhExporter:
      enabled: true
      image: "ghcr.io/maximewewer/wazuh-prometheus-exporter:2026.12.1"
      port: 9555
      apiProtocol: "https"
      apiVerifySSL: true
      logLevel: "info"
    indexerExporter:
      enabled: true
    serviceMonitor:
      enabled: true
      labels:
        release: prometheus
      interval: "30s"
      scrapeTimeout: "10s"
```

## Wazuh Exporter

The operator runs the Wazuh exporter as a sidecar container (`prometheus-exporter`) on the manager master pod. It queries the Wazuh API and exposes the results in Prometheus format.

### Configuration Options

| Field                     | Type                 | Default                                     | Description                        |
| ------------------------- | -------------------- | ------------------------------------------- | ---------------------------------- |
| `enabled`                 | bool                 | `false`                                                | Enable Wazuh exporter sidecar                 |
| `image`                   | string               | `ghcr.io/maximewewer/wazuh-prometheus-exporter:2026.12.1` | Exporter image                                |
| `port`                    | int32                | `9555`                                                 | Metrics port                                  |
| `apiProtocol`             | string               | `https`                                                | Wazuh API protocol (builds the API URL)       |
| `apiVerifySSL`            | bool                 | `true`                                                 | Verify Wazuh API TLS cert (false skips verify)|
| `apiCASecretRef`          | SecretKeyRef         | cluster common CA                                      | CA to verify the API cert (apiVerifySSL=true) |
| `logLevel`                | string               | `info`                                                 | Log level (trace/debug/info/warn/error)       |
| `cacheTTL`                | string               | 2 × ServiceMonitor interval                            | Metrics cache TTL (WAZUH_CACHE_TTL, 5s–5m)    |
| `cacheMaxStale`           | string               | exporter's 2m                                          | Stale-while-revalidate window (WAZUH_CACHE_MAX_STALE) |
| `backgroundFetchTimeout`  | string               | exporter's 30s                                         | Background refresh budget (WAZUH_BACKGROUND_FETCH_TIMEOUT) |
| `scrapeTimeout`           | string               | exporter's 10s                                         | Per-scrape Wazuh API budget, below the ServiceMonitor scrapeTimeout (WAZUH_SCRAPE_TIMEOUT) |
| `startupGrace`            | string               | `60s`                                                   | Quiet-startup window (warn vs error), 0–10m   |
| `resources`               | ResourceRequirements | -                                                      | Container resources                           |

#### TLS to the Wazuh API

The exporter sidecar talks to the Wazuh API over HTTPS (`apiProtocol: https`).

- `apiVerifySSL: true` (default) verifies the API certificate. The operator issues the Wazuh API certificate from the cluster's **common CA**: the `ca.crt` in the manager certs, which also signs the OpenSearch and Filebeat certificates. The operator mounts that CA in the sidecar as `WAZUH_API_CA_FILE`. To use another CA, set `apiCASecretRef`.
- `apiVerifySSL: false` skips certificate verification (`WAZUH_API_TLS_SKIP_VERIFY=true`).

### Available Metrics

The Wazuh exporter provides metrics such as:

- Agent status (active, disconnected, pending, never connected)
- Agent count by OS and version
- Cluster node status
- API request statistics
- Alert statistics

Example metrics:

```text
wazuh_agents_active_total 150
wazuh_agents_disconnected_total 5
wazuh_cluster_nodes_total 3
wazuh_api_requests_total{method="GET"} 1234
```

## Indexer Exporter

The OpenSearch Prometheus plugin exposes cluster health, node stats, and index metrics.

### Configuration Options

| Field     | Type   | Default       | Description                         |
| --------- | ------ | ------------- | ----------------------------------- |
| `enabled` | bool   | `false`       | Enable OpenSearch Prometheus plugin |
| `version` | string | Auto-detected | Plugin version                      |

### Available Metrics

The indexer exporter provides metrics such as:

- Cluster health and status
- Node statistics (JVM, filesystem, network)
- Index statistics (document count, size, operations)
- Thread pool statistics
- Circuit breaker status

Example metrics:

```text
opensearch_cluster_health_status{cluster="wazuh"} 1
opensearch_indices_docs_total{index="wazuh-alerts-*"} 1000000
opensearch_jvm_memory_used_bytes{node="indexer-0"} 536870912
```

## ServiceMonitor

When you enable it, the operator creates ServiceMonitor resources so Prometheus scrapes the exporters automatically.

### Configuration Options

| Field           | Type              | Default | Description                     |
| --------------- | ----------------- | ------- | ------------------------------- |
| `enabled`       | bool              | `false` | Create ServiceMonitor resources |
| `labels`        | map[string]string | -       | Labels for service discovery    |
| `interval`      | string            | `30s`   | Scrape interval                 |
| `scrapeTimeout` | string            | `10s`   | Scrape timeout                  |

### Prometheus Operator Integration

ServiceMonitors require the Prometheus Operator. Set the labels to match your Prometheus selector:

```yaml
serviceMonitor:
  enabled: true
  labels:
    release: prometheus # Match your Prometheus selector
```

## Grafana Dashboards

The Helm chart ships one Grafana dashboard, `charts/wazuh-operator/dashboards/certificates.json`. It tracks the certificate lifecycle, hot reloads and rolling restarts.

## Verifying Monitoring

### Check Exporter Pods

```bash
# Check Wazuh exporter sidecar
kubectl get pods -n wazuh -l app.kubernetes.io/component=manager-master -o yaml | grep prometheus-exporter

# Check indexer pods
kubectl get pods -n wazuh -l app.kubernetes.io/component=indexer
```

### Check ServiceMonitors

```bash
kubectl get servicemonitors -n wazuh
```

### Test Metrics Endpoint

```bash
# Port-forward to exporter
kubectl port-forward -n wazuh svc/wazuh-manager-master 9555:9555

# Query metrics
curl http://localhost:9555/metrics
```

### Check Prometheus Targets

In the Prometheus UI, open **Status > Targets** and check that Prometheus scrapes the Wazuh targets.

## Troubleshooting

For monitoring issues, see [Common Issues](../troubleshooting/common-issues.md).

**Quick checks:**

```bash
# Check exporter logs
kubectl logs -n wazuh <manager-pod> -c prometheus-exporter

# Verify ServiceMonitor
kubectl get servicemonitor -n wazuh

# Test metrics endpoint
kubectl exec -n wazuh <manager-pod> -c prometheus-exporter -- wget -qO- http://localhost:9555/metrics
```

## Operator Health Probes

The operator exposes health endpoints on port `8081`. Kubernetes uses them for the liveness and readiness probes.

| Endpoint | Probe | Description |
|----------|-------|-------------|
| `/healthz` | Liveness | Returns OK if the process is running (`ping` check) |
| `/readyz` | Readiness | Returns OK when all checks pass (see below) |

### Readiness Checks

| Check | Description |
|-------|-------------|
| `ping` | Always passes |
| `informer-sync` | The Kubernetes informer cache has fully synced |
| `reconcile-watchdog` | The reconcile loop ran within the last 5 minutes |

### Verifying Health

```bash
kubectl port-forward -n wazuh-operator deploy/wazuh-operator-controller-manager 8081:8081
curl http://localhost:8081/readyz?verbose
```

Expected output:

```text
[+]informer-sync ok
[+]ping ok
[+]reconcile-watchdog ok
healthz check passed
```

### Helm Configuration

Set the health probe timing in `values.yaml`:

```yaml
operator:
  healthProbe:
    port: 8081
    livenessProbe:
      initialDelaySeconds: 15
      periodSeconds: 20
    readinessProbe:
      initialDelaySeconds: 30
      periodSeconds: 10
```

## Operator Metrics

The operator exposes its own Prometheus metrics, such as reconciliation counts and queue depth, on a configurable port.

### Configuration

```yaml
operator:
  metrics:
    enabled: true
    port: 8080
    secure: false  # Serve metrics over HTTPS (default: false)
  serviceMonitor:
    enabled: true
    interval: "30s"
    scrapeTimeout: "10s"
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `metrics.enabled` | bool | `true` | Enable operator metrics endpoint |
| `metrics.port` | int | `8080` | Metrics port |
| `metrics.secure` | bool | `false` | Serve metrics over HTTPS instead of HTTP |
| `serviceMonitor.enabled` | bool | `false` | Create a ServiceMonitor for the operator |

> **Note:** When `metrics.secure` is `true`, the chart sets `scheme: https` and
> `insecureSkipVerify: true` on the ServiceMonitor. When it is `false` (default), Prometheus
> scrapes over plain HTTP.
>
> The operator log error `http: TLS handshake error ... client sent an HTTP request to an HTTPS server`
> means Prometheus scrapes over HTTP while the operator serves HTTPS. Set `metrics.secure: false`
> to fix it.

## Related Documentation

- [OpenTelemetry](./opentelemetry.md): distributed tracing to debug reconciliation loops and API calls
