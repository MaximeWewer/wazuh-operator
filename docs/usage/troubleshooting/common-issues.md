# Common Issues and Solutions

This guide lists frequent issues and how to fix them.

The commands assume a `WazuhCluster` named `wazuh` in the `wazuh` namespace, so pods are named
`wazuh-indexer-0`, `wazuh-manager-master-0`, and so on. Replace the prefix with your cluster name.

## Cluster Deployment Issues

### Pods Stuck in Pending

**Symptoms**: Pods stay in `Pending` state.

**Causes**:

1. Insufficient cluster resources
2. No PersistentVolume available
3. Node selector doesn't match any nodes

**Solutions**:

```bash
# Check pod events
kubectl describe pod -n wazuh <pod-name>

# Check resource availability
kubectl describe nodes | grep -A 5 "Allocated resources"

# Check PVC status
kubectl get pvc -n wazuh
```

### Indexer CrashLoopBackOff

**Symptoms**: Indexer pods restart repeatedly.

**Causes**:

1. Insufficient memory for JVM
2. Permission issues on data directory
3. Certificate problems

**Solutions**:

```bash
# Check logs
kubectl logs -n wazuh wazuh-indexer-0
```

Set the JVM heap (`javaOpts`) to about 50% of the container memory limit:

```yaml
spec:
  indexer:
    javaOpts: "-Xms1g -Xmx1g"  # For 2Gi memory limit
    resources:
      limits:
        memory: "2Gi"
```

### Dashboard Can't Connect to Indexer

**Symptoms**: the dashboard shows a "Wazuh API is not reachable" error.

**Causes**:

1. Indexer not ready
2. Certificate mismatch
3. Credentials incorrect

**Solutions**:

```bash
# Verify indexer is running
kubectl get pods -n wazuh -l app.kubernetes.io/component=indexer

# Check indexer health
kubectl exec -n wazuh wazuh-indexer-0 -- \
  curl -sk https://localhost:9200/_cluster/health

# Check dashboard logs
kubectl logs -n wazuh -l app.kubernetes.io/component=dashboard
```

## Certificate Issues

### Certificate Expired

**Symptoms**: connections are refused or fail with SSL errors.

**Solutions**:

```bash
# Check certificate expiry
kubectl get secret -n wazuh wazuh-indexer-certs \
  -o jsonpath='{.data.tls\.crt}' | base64 -d | \
  openssl x509 -noout -dates

# Force certificate renewal by deleting secret
kubectl delete secret -n wazuh wazuh-indexer-certs
```

The operator then regenerates the certificates.

### Certificate Verification Failed

**Symptoms**: `x509: certificate signed by unknown authority`

**Solutions**:

```bash
# Verify CA is consistent across components
kubectl get secret -n wazuh wazuh-ca -o yaml

# Restart affected pods to pick up new certs
kubectl rollout restart statefulset/wazuh-indexer -n wazuh
```

### Certificate Domain Mismatch

**Symptoms**: TLS handshake errors like:

- `x509: certificate is valid for *.svc.cluster.local, not *.svc.custom.domain`
- Components cannot communicate after changing cluster DNS domain
- Dashboard shows connection errors to indexer or manager

**Causes**:

1. The Kubernetes cluster uses a custom DNS domain (not `cluster.local`).
2. The operator was deployed without a matching `operator.clusterDomain` setting.
3. The domain changed after the initial deployment.

**Solutions**:

```bash
# 1. Check your cluster's DNS domain
kubectl get cm coredns -n kube-system -o yaml | grep -A5 "kubernetes"

# 2. Verify operator configuration
kubectl get deploy -n wazuh-operator wazuh-operator-controller-manager -o yaml | grep KUBERNETES_CLUSTER_DOMAIN

# 3. If mismatch, upgrade operator with correct domain
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set operator.clusterDomain=your.custom.domain \
  | kubectl apply --server-side -f -

# 4. Force certificate regeneration
kubectl delete secret -n wazuh -l app.kubernetes.io/component=certificates
```

The operator then regenerates the certificates with the correct SANs.

**Verification**:

```bash
# Check certificate SANs match the configured domain
kubectl get secret wazuh-indexer-certs -n wazuh -o jsonpath='{.data.tls\.crt}' | \
  base64 -d | openssl x509 -text -noout | grep DNS
```

### Indexer Using Demo Certificates Instead of Operator Certificates

**Symptoms**: the indexer starts with the demo certificates instead of the ones the operator generated. TLS connections show unexpected certificate subjects or issuers.

**Causes**:

1. The certificate files are mounted with `subPath`, so the kubelet never updates them.
2. `opensearch.yml` uses relative certificate paths. Depending on the Wazuh version, they resolve to the wrong directory.
3. The configuration files are mounted at the wrong path for the Wazuh version in use.

**Solutions**:

```bash
# Verify operator-generated certificates are mounted correctly
kubectl exec -n wazuh wazuh-indexer-0 -- \
  ls -la /usr/share/wazuh-indexer/config/certs/

# Verify opensearch.yml references absolute paths
kubectl exec -n wazuh wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch.yml | grep "certs/"

# Expected: paths like /usr/share/wazuh-indexer/config/certs/tls.crt (absolute)
# Problem: paths like certs/tls.crt (relative - may resolve incorrectly)

# Check which certificate the indexer is actually serving
kubectl exec -n wazuh wazuh-indexer-0 -- \
  openssl s_client -connect localhost:9200 </dev/null 2>/dev/null | \
  openssl x509 -noout -subject -issuer
```

If you just upgraded the operator, delete the indexer pods so they pick up the corrected mounts:

```bash
kubectl delete pods -n wazuh -l app.kubernetes.io/component=indexer
```

### Filebeat YAML Errors / Filebeat Not Shipping Logs

**Symptoms**: Filebeat fails to start or cannot connect to the indexer. Its logs show YAML parsing errors or a wrong SSL configuration.

**Causes**:

The Wazuh image includes an s6 init script, `1-config-filebeat`. It edits `filebeat.yml` with `sed` when some environment variables are set: `INDEXER_URL`, `INDEXER_USERNAME`, `INDEXER_PASSWORD`, `FILEBEAT_SSL_VERIFICATION_MODE`, `SSL_CERTIFICATE_AUTHORITIES`, `SSL_CERTIFICATE`, `SSL_KEY`. The `sed` patterns expect the inline YAML arrays of the default image. They corrupt the operator-generated YAML, which uses multi-line lists.

**Solutions**:

```bash
# Check if filebeat env vars are set (they should NOT be)
kubectl get statefulset -n wazuh wazuh-manager-master -o yaml | \
  grep -E "INDEXER_URL|INDEXER_USERNAME|INDEXER_PASSWORD|FILEBEAT_SSL|SSL_CERT"

# If env vars are set, the operator version may be outdated. Update the operator.

# Verify filebeat.yml content inside the pod
kubectl exec -n wazuh wazuh-manager-master-0 -- cat /etc/filebeat/filebeat.yml

# Check filebeat logs
kubectl exec -n wazuh wazuh-manager-master-0 -- cat /var/log/filebeat/filebeat
```

Expected behavior: the operator generates a complete `filebeat.yml` in a ConfigMap, and an init container copies it to `/etc/filebeat/`. The env vars are absent, so the s6 init script leaves the file alone.

### ossec.conf Not Applied / Manager Configuration Ignored

**Symptoms**: custom `ossec.conf` settings from the WazuhCluster spec do not show up in the running manager.

**Solutions**:

```bash
# Verify the ConfigMap contains expected ossec.conf
kubectl get configmap -n wazuh wazuh-manager-master-config -o yaml

# Check the actual ossec.conf inside the pod
kubectl exec -n wazuh wazuh-manager-master-0 -- cat /var/ossec/etc/ossec.conf

# Check if init containers completed successfully
kubectl describe pod -n wazuh wazuh-manager-master-0 | grep -A 10 "Init Containers"
```

### Hot Reload Not Working

**Symptoms**: a certificate renewal restarts the indexer instead of hot reloading, or the certificates do not update.

**Causes**:

1. Hot reload is not enabled in the WazuhCluster spec.
2. Certificates are mounted with `subPath`, which blocks kubelet updates.
3. The OpenSearch hot reload setting does not match the Wazuh version.
4. The operator lacks the `pods/exec` permission needed for API-based reload (Wazuh 4.9-4.11).

**Solutions**:

```bash
# Verify hot reload is enabled
kubectl get wazuhcluster -n wazuh -o yaml | grep -A 5 "hotReload"

# For Wazuh 4.9-4.11: check operator has pods/exec permission
kubectl auth can-i create pods/exec --as=system:serviceaccount:wazuh-operator:wazuh-operator-controller-manager

# For Wazuh 4.9-4.11: check opensearch.yml has the correct setting
kubectl exec -n wazuh wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch.yml | grep ssl_cert_reload_enabled

# For Wazuh 4.12+: check opensearch.yml has the correct setting
kubectl exec -n wazuh wazuh-indexer-0 -- \
  cat /usr/share/wazuh-indexer/config/opensearch.yml | grep certificates_hot_reload

# Verify certs are NOT mounted with subPath (should be directory mount)
kubectl get statefulset -n wazuh wazuh-indexer -o yaml | grep -A 5 "certs"
```

## Detection Content Issues

The [Detection Content guide](../features/detection-content.md) explains how the operator
handles rules, decoders, CDB lists, active response and integrations.

### CDB List Rule Logs "List could not be loaded"

`wazuh-analysisd` logs `List 'etc/lists/<name>' could not be loaded. Rule 'X' will
be ignored.` when `ossec.conf` declares a `<list>` whose source file is missing or
empty. That file never compiled to a `.cdb`.

```bash
# A loaded list shows BOTH the source file and a compiled <name>.cdb (owned wazuh:wazuh)
kubectl exec -n wazuh wazuh-manager-master-0 -c wazuh-manager -- \
  ls -l /var/ossec/etc/lists/
```

- For a `WazuhCDBList`: check that the CR is `Applied` (`kubectl get wazuhcdblist -A`)
  and that `entries`, `content` or `source` did not resolve empty (`status.entryCount`).
- No CRD manages sub-directory lists (`etc/lists/<dir>/<name>`) shipped outside the
  operator, such as bundled rulesets or manual files. Fix the source file or remove
  the rule that references it.

### Active Response / Integration Script Doesn't Execute

Wazuh refuses to run a script that is not `root:wazuh` mode `0750`:

```bash
kubectl exec -n wazuh wazuh-manager-master-0 -c wazuh-manager -- \
  ls -l /var/ossec/active-response/bin/<script>   # expect: -rwxr-x--- root wazuh
```

If the file is missing, the CR is not `Applied` or does not target this node.
Check `spec.targetNodes` and `status.clusterStatuses`.

### Content Edited but Manager Didn't Reload

`subPath` ConfigMap mounts do not hot-update, and Wazuh loads content at start. The
operator therefore rolls the manager through a content-hash annotation when content
changes. If nothing rolled, the hash did not change, usually because the CR never
reached `Applied`.

```bash
# Content-hash annotations that drive the rollout
kubectl get sts wazuh-manager-master -n wazuh \
  -o jsonpath='{.spec.template.metadata.annotations}' | tr ',' '\n' | grep wazuh.com
```

Inspect the CR status: `kubectl get wazuhcdblist,wazuhactiveresponse,wazuhrule,wazuhdecoder -A`.

## Storage Issues

### PVC Not Bound

**Symptoms**: the PVC stays in `Pending` state.

**Causes**:

1. No StorageClass is available.
2. No PV matches the claim.
3. The StorageClass does not support dynamic provisioning.

**Solutions**:

```bash
# Check StorageClasses
kubectl get storageclass
```

Set the StorageClass in the cluster spec:

```yaml
spec:
  storageClassName: "standard"  # or your storage class
```

### Disk Full

**Symptoms**: the indexer stops accepting data and logs errors.

**Solutions**:

1. Enable log rotation:

```yaml
spec:
  manager:
    logRotation:
      enabled: true
      retentionDays: 7
```

2. Increase storage:

```bash
# If StorageClass supports expansion
kubectl patch pvc indexer-data-wazuh-indexer-0 -n wazuh \
  -p '{"spec":{"resources":{"requests":{"storage":"100Gi"}}}}'
```

## Performance Issues

### High Memory Usage

**Solutions**:

1. Adjust JVM heap:

```yaml
spec:
  indexer:
    javaOpts: "-Xms2g -Xmx2g" # Reduce if needed
```

2. Enable an ISM policy for index cleanup:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchISMPolicy
metadata:
  name: cleanup-policy
spec:
  defaultState: hot
  states:
    - name: hot
      transitions:
        - stateName: delete
          conditions:
            minIndexAge: 30d
    - name: delete
      actions:
        - config:
            delete: {}
```

### Slow Queries

**Solutions**:

1. Check index size:

```bash
kubectl exec -n wazuh wazuh-indexer-0 -- \
  curl -sk -u admin:$PASSWORD \
  "https://localhost:9200/_cat/indices?v&s=store.size:desc"
```

2. Add more indexer replicas:

```yaml
spec:
  indexer:
    replicas: 3
```

## Operator Issues

### Operator Not Reconciling

**Symptoms**: the operator does not apply changes to the WazuhCluster.

**Solutions**:

```bash
# Check operator logs
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager

# Restart operator
kubectl rollout restart deployment/wazuh-operator-controller-manager -n wazuh-operator
```

### "object has been modified" Errors

**Symptoms**: Reconciliation errors in operator logs.

**Cause**: two writers modified the same resource at the same time.

**Solution**: none needed in most cases. The error is transient and the operator retries.

## Networking Issues

### Services Not Accessible

**Solutions**:

```bash
# Verify services exist
kubectl get svc -n wazuh

# Check endpoints
kubectl get endpoints -n wazuh

# Test internal connectivity
kubectl run test --rm -it --image=busybox -- \
  wget -qO- http://wazuh-dashboard.wazuh:5601
```

### Agents Can't Connect

**Solutions**:

1. Expose manager service:

```yaml
spec:
  manager:
    master:
      service:
        type: LoadBalancer # or NodePort
```

2. Check that firewalls allow ports 1514 and 1515.

## Credential Issues

### Password Not Working

**Note:** passwords cannot contain a backslash (`\`). Wazuh's JSON configuration does not accept it, which causes authentication failures or parsing errors. Check any custom password you provide.

```bash
# Verify secret exists and get password
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-password}' | base64 -d && echo

# Check if password contains a backslash (should NOT)
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-password}' | base64 -d | grep '\\'
```

### Credential Mismatch After CR Recreation (PVC Reuse)

**Symptoms**: after you delete and recreate a WazuhCluster, the indexer starts but authentication fails. The operator logs show `Authentication finally failed for admin`, or the REST API returns 401/403 during credential sync.

**Causes**:

1. The PVCs survived the CR deletion. StatefulSet PVCs are kept by default, whatever the reclaim policy (`Retain` or `Delete`).
2. The operator generated new random passwords for the new CR.
3. The OpenSearch security index on the PVC still holds the old password hashes.
4. OpenSearch only reads `internal_users.yml` on first init, when the security index does not exist.

**Solutions**:

The operator recovers on its own with `securityadmin.sh`, which authenticates with the TLS admin certificates. Check the operator logs:

```bash
# Look for automatic recovery
kubectl logs -n <operator-namespace> deploy/wazuh-operator-controller-manager | grep -E "securityadmin|credential"

# Expected sequence:
# "REST API returned auth error during credential sync, attempting recovery via securityadmin.sh"
# "Credentials pushed via securityadmin.sh"
# "Dashboard restart triggered after credential recovery"
```

If the automatic recovery fails, follow the manual steps in [Credentials Management](../features/credentials.md#manual-recovery).

### Secret Not Being Created

```bash
# Check operator logs
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager

# Check WazuhCluster status
kubectl describe wazuhcluster wazuh -n wazuh
```

### Dashboard Can't Connect to API

```bash
# Verify API credentials
kubectl get secret -n wazuh wazuh-api-credentials \
  -o jsonpath='{.data.password}' | base64 -d
```

## Monitoring Issues

### Exporter Not Starting

```bash
# Check exporter logs
kubectl logs -n wazuh <manager-pod> -c prometheus-exporter
```

### ServiceMonitor Not Discovered

```bash
# Verify labels match Prometheus selector
kubectl get prometheus -o yaml | grep serviceMonitorSelector

# Check ServiceMonitor exists
kubectl get servicemonitor -n wazuh
```

## OpenTelemetry Issues

### Traces Not Appearing

```bash
# Check endpoint connectivity
kubectl exec -it deploy/wazuh-operator-controller-manager -n wazuh-operator -- \
  nc -zv jaeger-collector.observability 4317

# Check operator logs
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager | grep -i otel

# Verify environment variables
kubectl get deploy wazuh-operator-controller-manager -n wazuh-operator -o yaml | grep -A5 OTEL
```

## Getting Help

If these solutions do not help:

1. Check the operator logs for detailed errors.
2. Read the [Debugging Guide](debugging.md).
3. Search the existing [GitHub Issues](https://github.com/MaximeWewer/wazuh-operator/issues)
4. Open a new issue with:
   - Operator version
   - Kubernetes version
   - WazuhCluster spec
   - Relevant logs
