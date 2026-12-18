# Wazuh Operator - Production Deployment Guide

This guide covers how to run the Wazuh Operator and its Wazuh clusters in production. The examples use `WazuhCluster` (Wazuh 4.x).

[![Day 2, handled](../../assets/videos/04-day-two.webp)](../../assets/videos/04-day-two.mp4)

*Scaling, TLS, backups and index lifecycle handled by the operator (22s). Click for the full-resolution MP4 with sound.*

## Table of Contents

- [High Availability](#high-availability)
- [Observability](#observability)
- [Security](#security)
- [Scaling](#scaling)
- [Backup and Restore](#backup-and-restore)
- [External Secrets Integration](#external-secrets-integration)
- [Multi-Cluster Support](#multi-cluster-support)
- [Webhook Validation](#webhook-validation)
- [Finalizers](#finalizers)
- [Health Checks](#health-checks)
- [Troubleshooting](#troubleshooting)

---

## High Availability

### Leader Election

Run several operator replicas with leader election: one replica reconciles, the others wait to take over.

```yaml
# deployment.yaml
spec:
  replicas: 3
  template:
    spec:
      containers:
      - name: manager
        args:
        - --leader-elect=true
        - --leader-election-id=wazuh-operator-leader
```

**Flags:**

- `--leader-elect`: enable leader election. The binary default is `false`. The Helm chart enables it with `leaderElection.enabled: true`. Keep it on even with a single replica: during a rolling update, the old and new pods then never reconcile at the same time.
- `--leader-election-id`: name of the leader election lock (default: `wazuh-operator-leader`).

### Pod Disruption Budget

The operator creates a PodDisruptionBudget for each managed component. Configure it in the `WazuhCluster`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
spec:
  indexer:
    replicas: 3
    podDisruptionBudget:
      minAvailable: 2  # Or use maxUnavailable: 1
```

### Anti-Affinity

Spread pods across nodes or zones:

```yaml
spec:
  indexer:
    antiAffinity:
      enabled: true
      type: preferred  # or required
      topologyKey: topology.kubernetes.io/zone  # Spread across zones
```

---

## Observability

### Prometheus Metrics

The Helm chart serves the operator metrics on `:8080/metrics` (`operator.metrics.port`). All metric names start with `wazuh_operator_`. Key metrics:

**Reconciliation Metrics:**

- `wazuh_operator_reconciler_reconciliations_total`: total reconciliations by CRD, namespace and result
- `wazuh_operator_reconciler_reconciliation_duration_seconds`: duration histogram
- `wazuh_operator_reconciler_errors_total`: error counts by type

**Cluster Health Metrics:**

- `wazuh_operator_cluster_health`: overall cluster status (0=unknown, 1=red, 2=yellow, 3=green)
- `wazuh_operator_cluster_component_health`: health of each component
- `wazuh_operator_cluster_ready_replicas`: ready replicas per component

**Certificate Metrics:**

- `wazuh_operator_certificate_expiry_seconds`: seconds until certificate expiry
- `wazuh_operator_certificate_renewals_total`: certificate renewal count

**ServiceMonitor Example:**

The chart can create this ServiceMonitor for you (`operator.serviceMonitor.enabled: true`). To write your own:

```yaml
apiVersion: monitoring.coreos.com/v1
kind: ServiceMonitor
metadata:
  name: wazuh-operator
spec:
  selector:
    matchLabels:
      app.kubernetes.io/name: wazuh-operator
      app.kubernetes.io/component: metrics
  endpoints:
  - port: metrics
    interval: 30s
```

### OpenTelemetry Tracing

Tracing turns on when `OTEL_EXPORTER_OTLP_ENDPOINT` is set; the operator always exports with OTLP.

```yaml
env:
- name: OTEL_EXPORTER_OTLP_ENDPOINT
  value: "http://jaeger-collector:4317"
- name: OTEL_SERVICE_NAME
  value: "wazuh-operator"
```

[OpenTelemetry](../features/opentelemetry.md) lists every variable the operator reads.

### Structured Logging

The operator logs in JSON by default, with trace correlation. The chart sets these variables from `operator.logging.format` and `operator.logging.level`:

```yaml
env:
- name: LOG_FORMAT
  value: "json"  # or "console"
- name: LOG_LEVEL
  value: "info"  # debug, info, warn, error
```

**Log Fields:**

- `timestamp`, `level`, `logger`, `caller`, `message`
- `trace_id`, `span_id`, `trace_sampled` (when tracing enabled)
- `cluster`, `namespace`, `component` (context fields)

### Grafana Dashboard

Recommended dashboard panels:

1. **Reconciliation Rate**: `rate(wazuh_operator_reconciler_reconciliations_total[5m])`
2. **Error Rate**: `rate(wazuh_operator_reconciler_errors_total[5m])`
3. **Cluster Health**: `wazuh_operator_cluster_health`
4. **Certificate Expiry**: `wazuh_operator_certificate_expiry_seconds / 86400` (days)
5. **Component Readiness**: `wazuh_operator_cluster_ready_replicas / wazuh_operator_cluster_desired_replicas`

### Alerting Rules

The chart ships its own rules (`prometheusrules.yaml`). Example rules on the operator metrics:

```yaml
groups:
- name: wazuh-operator
  rules:
  - alert: WazuhClusterUnhealthy
    expr: wazuh_operator_cluster_health < 3
    for: 5m
    labels:
      severity: warning
    annotations:
      summary: "Wazuh cluster {{ $labels.cluster }} is unhealthy"

  - alert: WazuhCertificateExpiringSoon
    expr: wazuh_operator_certificate_expiry_seconds < 604800  # 7 days
    labels:
      severity: warning
    annotations:
      summary: "Certificate {{ $labels.component }} expires in less than 7 days"

  - alert: WazuhReconcileErrors
    expr: rate(wazuh_operator_reconciler_errors_total[5m]) > 0.1
    for: 10m
    labels:
      severity: warning
    annotations:
      summary: "Wazuh operator experiencing reconciliation errors"
```

---

## Security

### RBAC

kubebuilder generates the operator permissions. An excerpt:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: wazuh-operator-manager-role
rules:
- apiGroups: ["resources.wazuh.com"]
  resources: ["*"]
  verbs: ["*"]
- apiGroups: ["apps"]
  resources: ["statefulsets", "deployments"]
  verbs: ["*"]
- apiGroups: ["autoscaling"]
  resources: ["horizontalpodautoscalers"]
  verbs: ["*"]
# ... see config/rbac/role.yaml for complete list
```

### Network Policies

#### Wazuh cluster policies

Set `networkPolicy.enabled: true` on `spec.indexer`, `spec.manager` and `spec.dashboard` of
the `WazuhCluster`. The operator then creates one `NetworkPolicy` per component. They only
take effect with a CNI that enforces policies (Calico, Cilium...). They allow:

| Component | Ingress | Egress |
| --------- | ------- | ------ |
| Indexer | 9200/9300/9600 from the indexer, manager and dashboard pods; 9200 from the operator namespace | DNS; indexer peers; TCP 80/443 to any destination (`allowInternetEgress`) |
| Manager | 55000/1516 from manager and dashboard pods; 55000 from the operator namespace; 1514/1515 (agents) from anywhere | DNS; indexer 9200; manager peers 1516/55000; TCP 80/443 to any destination (`allowInternetEgress`) |
| Dashboard | 5601 from anywhere | not restricted |

The operator namespace is read from the `POD_NAMESPACE` variable set by the Helm chart.

`allowInternetEgress` (default `true`) opens outbound HTTP/HTTPS for what the components
fetch from outside:

- on the manager: URL-fed CDB lists, vulnerability detection feeds and integrations (Slack, VirusTotal, PagerDuty...);
- on the indexer: snapshot repositories (S3, GCS, Azure) and the Prometheus exporter plugin download.

Set it to `false` to keep only the in-cluster flows. Then list the destinations you need under `egress`:

```yaml
spec:
  manager:
    networkPolicy:
      enabled: true
      allowInternetEgress: false
      egress:
        - to:
            - ipBlock:
                cidr: 203.0.113.0/24   # your proxy or feed mirror
          ports:
            - protocol: TCP
              port: 443
```

Other outbound ports, such as SMTP for email alerts or syslog forwarding, also go under `egress`.

#### Operator policy

The chart can create a policy for the operator (`networkPolicy.enabled: true`). An example to write your own:

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: wazuh-operator
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: wazuh-operator
  policyTypes:
  - Ingress
  - Egress
  ingress:
  - from:
    - namespaceSelector:
        matchLabels:
          name: monitoring
    ports:
    - port: 8080  # metrics
  egress:
  - to:
    - namespaceSelector: {}  # Allow to all namespaces (for API access)
```

### Pod Security Standards

The operator pod is compatible with the `restricted` Pod Security Standard:

```yaml
securityContext:
  runAsNonRoot: true
  seccompProfile:
    type: RuntimeDefault
containers:
- securityContext:
    allowPrivilegeEscalation: false
    capabilities:
      drop: ["ALL"]
    readOnlyRootFilesystem: true
```

---

## Scaling

### Horizontal Pod Autoscaler

You can enable an HPA on the dashboard, the manager workers and the indexer.

**Dashboard HPA:**

```yaml
spec:
  dashboard:
    replicas: 2
    hpa:
      enabled: true
      minReplicas: 2
      maxReplicas: 10
      targetCPUUtilizationPercentage: 80
      targetMemoryUtilizationPercentage: 80
```

**Wazuh Manager Workers HPA:**

```yaml
spec:
  manager:
    workers:
      replicas: 2
      hpa:
        enabled: true
        minReplicas: 2
        maxReplicas: 10
        targetCPUUtilizationPercentage: 80
        targetMemoryUtilizationPercentage: 70
```

> **Note:** The manager master is a single instance and does not scale. Only workers support HPA.

**Indexer HPA (Use with Caution):**

```yaml
spec:
  indexer:
    replicas: 3
    hpa:
      enabled: true
      minReplicas: 3
      maxReplicas: 9
      targetCPUUtilizationPercentage: 70
      behavior:
        scaleDown:
          stabilizationWindowSeconds: 300  # 5 minutes
        scaleUp:
          stabilizationWindowSeconds: 120  # 2 minutes
```

> **Warning:** OpenSearch rebalances shards after each indexer scale event. Plan your shard allocation strategy before you enable an indexer HPA.

**HPA Spec Options:**

| Field                                           | Description                         | Default |
| ----------------------------------------------- | ----------------------------------- | ------- |
| `enabled`                                       | Enable HPA                          | `false` |
| `minReplicas`                                   | Minimum replicas                    | `1`     |
| `maxReplicas`                                   | Maximum replicas                    | `10`    |
| `targetCPUUtilizationPercentage`                | Target CPU %                        | `80`    |
| `targetMemoryUtilizationPercentage`             | Target memory %                     | -       |
| `behavior.scaleDown.stabilizationWindowSeconds` | Stabilization window for scale down | -       |
| `behavior.scaleUp.stabilizationWindowSeconds`   | Stabilization window for scale up   | -       |

### Rate Limiting

The chart sets reconciliation rate limiting from `operator.rateLimiting` (enabled by default) through these variables:

```yaml
env:
- name: RATE_LIMIT_ENABLED
  value: "true"
- name: RATE_LIMIT_MAX_CONCURRENT
  value: "3"
- name: RATE_LIMIT_QPS
  value: "10.0"
- name: RATE_LIMIT_BURST
  value: "100"
- name: RATE_LIMIT_BASE_DELAY
  value: "5ms"
- name: RATE_LIMIT_MAX_DELAY
  value: "1000s"
```

### Resource Recommendations

**Operator:**

```yaml
resources:
  requests:
    cpu: 100m
    memory: 128Mi
  limits:
    cpu: 500m
    memory: 512Mi
```

**Indexer Nodes (per pod):**

```yaml
resources:
  requests:
    cpu: 1000m
    memory: 2Gi
  limits:
    cpu: 2000m
    memory: 4Gi
```

---

## Backup and Restore

`WazuhBackup` saves manager data (agent keys, FIM and agent databases) to object storage. See the [Backup and Restore guide](../features/backup-restore.md) for GCS, Azure and HDFS storage.

### Scheduled Backups

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: daily-backup
  namespace: wazuh
spec:
  clusterRef:
    name: my-wazuh-cluster
    namespace: wazuh
  schedule: "0 2 * * *"  # Daily at 2 AM
  components:
    agentKeys: true
    fimDatabase: true
    alertLogs: true
  retention:
    maxBackups: 7
    maxAge: "30d"
  storage:
    type: s3
    bucket: wazuh-backups
    credentialsSecret:
      name: backup-credentials
```

### One-Shot Backup

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: pre-upgrade-backup
  namespace: wazuh
spec:
  clusterRef:
    name: my-wazuh-cluster
    namespace: wazuh
  # No schedule = one-shot Job
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true
  storage:
    type: s3
    bucket: wazuh-backups
    credentialsSecret:
      name: backup-credentials
```

### Restore

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-backup
  namespace: wazuh
spec:
  clusterRef:
    name: my-wazuh-cluster
    namespace: wazuh
  source:
    wazuhBackupRef:
      name: daily-backup
  components:
    agentKeys: true
    fimDatabase: true
```

---

## External Secrets Integration

The operator can read credentials through the External Secrets Operator (ESO). ESO fetches them from Vault, AWS Secrets Manager, Azure Key Vault or GCP Secret Manager.

### Setup ESO

1. Install External Secrets Operator:

```bash
helm repo add external-secrets https://charts.external-secrets.io
helm install external-secrets external-secrets/external-secrets
```

2. Create a SecretStore (example for Vault):

```yaml
apiVersion: external-secrets.io/v1beta1
kind: SecretStore
metadata:
  name: vault-backend
spec:
  provider:
    vault:
      server: "https://vault.example.com"
      path: "secret"
      auth:
        kubernetes:
          mountPath: "kubernetes"
          role: "wazuh-operator"
```

### Use External Secrets in WazuhCluster

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
spec:
  indexer:
    credentials:
      externalSecretRef:
        name: wazuh-indexer-credentials
        secretStoreRef:
          name: vault-backend
          kind: SecretStore
        remoteRef:
          key: "secret/data/wazuh/indexer"
        refreshInterval: "1h"
      usernameKey: "username"
      passwordKey: "password"
```

The operator reads the credentials from the Kubernetes Secret that ESO creates.

---

## Multi-Cluster Support

### Namespace-Scoped Watching

By default, the operator watches all namespaces. To watch only some of them, set `operator.watchNamespaces` in the chart. It sets this variable:

```yaml
env:
- name: WATCH_NAMESPACES
  value: "wazuh-prod,wazuh-staging"
```

### Multiple Clusters in Same Namespace

Several `WazuhCluster` resources can share a namespace. Labels keep each cluster's resources apart:

- `wazuh.com/cluster: <cluster-name>`: set on all managed resources
- `app.kubernetes.io/instance: <cluster-name>`: standard Kubernetes label

**Best Practices:**

1. Use unique cluster names within each namespace
2. Configure anti-affinity to spread across nodes
3. Use ResourceQuotas to limit resource consumption per cluster

### Cross-Namespace References

OpenSearch security CRDs and the other configuration CRDs can target a `WazuhCluster` in another namespace through `clusterRefs`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata:
  namespace: wazuh-config
spec:
  clusterRefs:
    - name: my-cluster
      namespace: wazuh
```

> **Note:** The operator needs RBAC permissions in the referenced namespaces.

---

## Webhook Validation

The operator ships admission webhooks that validate `WazuhCluster` resources. The chart disables them by default (`webhook.enabled: false`).

### Validation Rules

The webhook validates:

- **Version format:** must be semver (e.g., `4.9.2`)
- **Component specifications:** manager, indexer and dashboard settings
- **TLS configuration:** custom and auto-generated certificates
- **Topology changes:** rejects invalid indexer topology mode transitions

### Example Validation Errors

```bash
# Invalid version
Error: spec.version: must be in semver format (e.g., 4.9.2)
```

### Webhook Configuration

Webhooks need a CA bundle for TLS. Set it in the Helm values:

```yaml
webhook:
  enabled: true
  failurePolicy: Fail
  caBundle: "<base64-encoded-CA-bundle>"
```

---

## Finalizers

The operator uses finalizers to clean up what it created before a resource goes away.

### Managed Finalizers

Most CRDs carry a finalizer. Some examples (the full list is in `pkg/constants/finalizers.go` and the controllers):

| Resource         | Finalizer                                       |
| ---------------- | ----------------------------------------------- |
| WazuhCluster     | `resources.wazuh.com/finalizer`                 |
| WazuhCertificate | `wazuhcertificate.resources.wazuh.com/finalizer` |
| WazuhMigration   | `resources.wazuh.com/migration`                 |

### Cleanup Behavior

When a resource is deleted:

1. The finalizer blocks immediate deletion.
2. The operator cleans up (PVCs, secrets, etc.).
3. The operator removes the finalizer.
4. Kubernetes deletes the resource.

### Force Deletion

If cleanup is stuck, remove the finalizer by hand:

```bash
kubectl patch wazuhcluster my-cluster -p '{"metadata":{"finalizers":[]}}' --type=merge
```

> **Warning:** This skips cleanup and may leave orphaned resources.

---

## Health Checks

The operator checks the health of the OpenSearch components.

### Indexer Health

The operator reads cluster health from the OpenSearch API:

```bash
# Check cluster health
curl -k -u admin:password https://indexer:9200/_cluster/health
```

Health states:

- **Green:** all primary and replica shards are allocated
- **Yellow:** all primary shards are allocated, some replicas are missing
- **Red:** some primary shards are not allocated

### Dashboard Health

The operator checks the dashboard through its status endpoint:

```bash
curl -k https://dashboard:5601/api/status
```

### Health Check Configuration

Health checks run during each reconciliation. The operator:

1. waits for a green or yellow status before it applies settings;
2. reports health in metrics (`wazuh_operator_cluster_health`);
3. updates the status conditions from it.

---

## Troubleshooting

### Common Issues

1. **Cluster stuck in Provisioning:**
   - Check operator logs: `kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager`
   - Verify PVCs are bound: `kubectl get pvc`
   - Check events: `kubectl get events --sort-by='.lastTimestamp'`

2. **Certificate errors:**
   - Verify TLS secrets exist: `kubectl get secrets -l app.kubernetes.io/managed-by=wazuh-operator`
   - Check certificate expiry in operator logs
   - Verify certificate files in pods: `kubectl exec <pod> -- ls /etc/ssl/certs/`

3. **Indexer cluster health red:**
   - Check shard allocation: `curl -k https://indexer:9200/_cluster/allocation/explain`
   - Verify all nodes are up: `kubectl get pods -l app.kubernetes.io/component=indexer`

### Debug Mode

Enable debug logging (or set `operator.logging.level: debug` in the chart):

```yaml
env:
- name: LOG_LEVEL
  value: "debug"
```

### Metrics Endpoint

Check the operator metrics:

```bash
kubectl port-forward -n wazuh-operator svc/wazuh-operator-metrics 8080:8080
curl localhost:8080/metrics | grep wazuh_
```

---

## Support

- GitHub Issues: <https://github.com/MaximeWewer/wazuh-operator/issues>
- Documentation: <https://github.com/MaximeWewer/wazuh-operator/tree/main/docs>
