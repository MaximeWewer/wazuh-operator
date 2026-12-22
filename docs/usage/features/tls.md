# TLS Configuration

The Wazuh Operator encrypts the traffic between all components with TLS, and creates and renews the certificates for you.

This page covers `WazuhCluster` (Wazuh 4.x). For Wazuh 5 certificates, see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

TLS is enabled by default and supports two modes:

1. **Auto-generated certificates** (default): the operator generates and manages the certificates.
2. **Custom certificates**: you bring your own certificates.

## Configuration

Configure TLS in the `tls` section of the WazuhCluster spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.9.0"
  tls:
    enabled: true
    certConfig:
      # Duration string format (recommended)
      indexerValidity: "365d"          # Indexer node certificate validity
      indexerRenewalThreshold: "30d"   # Renew when expires within this duration
      caValidity: "3650d"        # CA certificate validity (10 years)
      caRenewalThreshold: "60d"  # CA renewal threshold
    hotReload:
      enabled: true
```

### Duration Format

Certificate validity and renewal thresholds are duration strings:

| Unit | Example | Description          |
|------|---------|----------------------|
| `d`  | `365d`  | Days (24 hours each) |
| `h`  | `24h`   | Hours                |
| `m`  | `30m`   | Minutes              |

**Examples:**

- `365d` - 1 year
- `730d` - 2 years
- `24h` - 1 day
- `30m` - 30 minutes (useful for testing)

> **Note:** Minutes and hours help you test certificate renewal. In production, use days.

## Auto-Generated Certificates

By default, the operator generates a self-signed CA and the certificates signed by it.

### Certificate Configuration

| Field                       | Type   | Default         | Description                                             |
| --------------------------- | ------ | --------------- | ------------------------------------------------------- |
| `country`                   | string | `US`            | X.509 Country                                           |
| `state`                     | string | `California`    | X.509 State                                             |
| `locality`                  | string | `San Francisco` | X.509 Locality                                          |
| `organization`              | string | `Wazuh`         | X.509 Organization                                      |
| `organizationalUnit`        | string | `Security`      | X.509 OU                                                |
| `indexerValidity`           | string | `365d`          | Indexer node certificate validity                       |
| `indexerRenewalThreshold`   | string | `30d`           | Renew the indexer certificates within this duration of expiry |
| `adminValidity`             | string | `365d`          | Admin certificate validity                              |
| `adminRenewalThreshold`     | string | `30d`           | Admin certificate renewal threshold                     |
| `dashboardValidity`         | string | `365d`          | Dashboard certificate validity                          |
| `dashboardRenewalThreshold` | string | `30d`           | Dashboard certificate renewal threshold                 |
| `filebeatValidity`          | string | `365d`          | Filebeat certificate validity                           |
| `filebeatRenewalThreshold`  | string | `30d`           | Filebeat certificate renewal threshold                  |
| `caValidity`                | string | `3650d`         | CA certificate validity                                 |
| `caRenewalThreshold`        | string | `60d`           | CA renewal threshold                                    |
| `keyAlgorithm`              | string | `RSA`           | Key algorithm: `RSA` or `ECDSA`                         |
| `ecdsaCurve`                | string | `P256`          | ECDSA curve: `P256`, `P384`, or `P521` (only for ECDSA) |

You cannot set the Common Name. The operator derives it from the certificate type: `<cluster>-ca`, `<cluster>-indexer`, `admin` (required by the OpenSearch security plugin), `<cluster>-dashboard` and `<cluster>-filebeat`.

### Key Algorithm

The operator supports two key algorithms:

- **RSA** (default): 2048-bit keys, supported everywhere
- **ECDSA**: elliptic curve keys, smaller for the same security level
  - **P-256**: ~128 bits security, best performance (default)
  - **P-384**: ~192 bits security, larger keys
  - **P-521**: ~256 bits security, highest level

Example with ECDSA P-521 (maximum security):

```yaml
tls:
  certConfig:
    keyAlgorithm: ECDSA
    ecdsaCurve: P521  # or P256/P384
```

### Generated Certificates

The operator creates the following certificates:

- **Root CA**: self-signed CA that signs all the other certificates
- **Admin certificate**: authenticates `securityadmin.sh` against the OpenSearch security plugin
- **Indexer certificates**: node certificates for the indexer cluster
- **Manager certificates**: one for the master, one for the workers
- **Dashboard certificate**: serves the dashboard over HTTPS
- **Filebeat certificate**: authenticates log shipping to the indexer

### Certificate Secrets

The operator stores the certificates in Kubernetes Secrets, with the keys `tls.crt`, `tls.key` and `ca.crt`:

| Secret Name                      | Contents                            |
| -------------------------------- | ----------------------------------- |
| `<cluster>-ca`                   | CA certificate and private key      |
| `<cluster>-admin-certs`          | Admin certificate for securityadmin |
| `<cluster>-indexer-certs`        | Indexer node certificates           |
| `<cluster>-manager-master-certs` | Manager master certificate          |
| `<cluster>-manager-worker-certs` | Manager worker certificate          |
| `<cluster>-dashboard-certs`      | Dashboard certificate               |
| `<cluster>-filebeat-certs`       | Filebeat certificate                |

## Hot Reload

Hot reload swaps the indexer certificates without restarting the pods.

### Configuration

```yaml
tls:
  hotReload:
    enabled: true # Enable hot reload
    forceAPIReload: false # Force the reload API; ignored on Wazuh >= 4.12 (automatic reload, no API)
```

> **RBAC Note:** API-based hot reload (Wazuh 4.9.x-4.11.x) needs the `pods/exec` permission on the operator ClusterRole. The default operator RBAC (`config/rbac/role.yaml`) includes it.

### Version Behavior

| Wazuh Version | OpenSearch   | Hot Reload Method                          | OpenSearch Setting                                        |
| ------------- | ------------ | ------------------------------------------ | --------------------------------------------------------- |
| 4.9.x-4.11.x | 2.13-2.18    | API-based (`ssl_cert_reload_enabled`)      | `plugins.security.ssl_cert_reload_enabled: true`          |
| 4.12+         | 2.19+        | Automatic inotify file-based detection     | `plugins.security.ssl.certificates_hot_reload.enabled: true` |

Both methods were validated to renew certificates with **zero indexer restarts**.

### How It Works

1. The operator detects that a certificate needs renewal.
2. It generates the new certificates and stores them in the Kubernetes Secrets.
3. The certificate files (`tls.crt`, `tls.key`, `ca.crt`) are mounted as a directory, without `subPath`, so the kubelet updates them in place.
4. On Wazuh 4.9.x-4.11.x, once the kubelet has synced the new files, the operator execs into each indexer pod and calls the OpenSearch SSL reload API. This needs the `pods/exec` permission.
5. On Wazuh 4.12+, OpenSearch detects the file changes through inotify and reloads the certificates by itself.
6. The indexer reloads its certificates **without a pod restart**.
7. The operator restarts the manager, worker and dashboard pods by changing their cert-hash annotation.

### Verification and Fallback

Hot reload can fail silently. The operator therefore checks what each indexer pod serves on port 9200 and compares it with `tls.crt` in `<cluster>-indexer-certs`. A pod it cannot reach is judged by its start time: started before the certificate was issued means it runs the old one.

Five minutes after the certificate was issued, every indexer StatefulSet whose pods still serve the old certificate is rolled through its cert-hash annotation, with an `IndexerCertificateRollout` event. In nodePool mode, the pools roll one at a time. Healthy pods are never restarted, and a pod started before the current CA is rolled at once.

The check also runs on StatefulSets that missed an earlier renewal. After an operator upgrade, an indexer still serving an old certificate is rolled on the first reconciliation.

## Cross-Version Compatibility

The operator supports Wazuh 4.9.x through 4.14.x and adapts the configuration to each version.

### Indexer Configuration Paths

The operator writes absolute certificate paths in `opensearch.yml` (for example `/usr/share/wazuh-indexer/config/certs/tls.crt`). They work on every Wazuh version, wherever `opensearch.path.conf` points.

### Version-Based Configuration Paths

Wazuh versions read their configuration from different base directories. The operator picks the mount path with `UsesIndexerConfigDir()`, whose threshold is Wazuh 4.14.0 (OpenSearch 2.19):

| Version               | Config Base Directory                              |
| --------------------- | -------------------------------------------------- |
| Wazuh >= 4.14.0       | `/usr/share/wazuh-indexer/config/`                 |
| Wazuh < 4.14.0        | `/usr/share/wazuh-indexer/`                        |

The operator mounts the configuration files at the right location for the cluster version. You have nothing to change when you upgrade Wazuh.

### Filebeat Configuration Strategy

The operator generates a complete `filebeat.yml` in a ConfigMap, with the indexer URL, credentials and SSL certificate paths embedded. It deliberately **does not set** these Filebeat environment variables on the manager and worker containers:

- `INDEXER_URL`
- `INDEXER_USERNAME`
- `INDEXER_PASSWORD`
- `FILEBEAT_SSL_VERIFICATION_MODE`
- `SSL_CERTIFICATE_AUTHORITIES`
- `SSL_CERTIFICATE`
- `SSL_KEY`

**Reason:** the Wazuh image runs an s6 init script, `1-config-filebeat`, that edits `filebeat.yml` with `sed` when these variables are set. Its patterns expect the image's default format (inline YAML arrays), so they corrupt the operator's multi-line lists. With the variables unset, the script leaves the file alone.

An init container copies the generated `filebeat.yml` from the ConfigMap to an emptyDir volume mounted at `/etc/filebeat/`. The `1-config-filebeat` script finds the file there and leaves it unchanged.

## Custom Certificates

To bring your own certificates, reference their Secrets:

```yaml
tls:
  customCerts:
    caSecretRef:
      name: my-ca-secret
      key: ca.crt
    nodeSecretRef:
      name: my-node-secret
      key: tls.crt
    adminSecretRef:
      name: my-admin-secret
      key: tls.crt
    filebeatSecretRef:
      name: my-filebeat-secret
      key: tls.crt
```

### Secret Format

Each custom certificate Secret must contain:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: my-node-secret
type: kubernetes.io/tls
data:
  tls.crt: <base64-encoded-certificate>
  tls.key: <base64-encoded-private-key>
  ca.crt: <base64-encoded-ca-certificate>
```

## Certificate Renewal

### Automatic Renewal

The operator renews certificates before they expire, based on the thresholds:

- Indexer, admin, dashboard and Filebeat certificates: renewed when their `*RenewalThreshold` remains before expiry
- CA certificate: renewed when `caRenewalThreshold` remains before expiry

A threshold must be shorter than its validity. A longer one is lowered to a third of the validity, with a `CertRenewalThresholdClamped` warning event, because the certificate would otherwise be issued again on every reconciliation. No certificate outlives the CA that signs it: its expiry is capped at the CA expiry.

### Manual Renewal

To force a renewal, delete the certificate Secret:

```bash
kubectl delete secret -n wazuh <cluster>-indexer-certs
```

The operator regenerates the certificates on the next reconciliation.

### CA Renewal Impact

A CA renewal happens in two steps, so that no component meets a certificate it does not trust:

1. The new CA replaces the old one in `<cluster>-ca`, which keeps the old CA under `ca-previous.crt`. Every certificate Secret gets both CAs in `ca.crt`, and the pods restart to load that bundle: all indexer pods are rolled, one nodePool at a time, and the dashboard and manager pods are updated. The certificates themselves do not change yet.
2. Once every pod has restarted with the bundle, the operator re-signs all certificates with the new CA, and the pods restart again to load them. If a pod has not restarted after 24 hours, or 7 days before the old CA expires, the operator re-signs anyway.

The old CA stays in the bundle until it expires. It is then removed, inside a maintenance window when some are set.

To control when these restarts happen, set `tls.caMaintenance`: `autoRestart` (default `true`), `maintenanceWindows` (cron `schedule`, `duration`, `timezone`) and `maxWaitDuration` (default `7d`).

## Verifying TLS

### Check Certificate Status

```bash
# View certificate expiry
kubectl get secret -n wazuh <cluster>-indexer-certs -o jsonpath='{.data.tls\.crt}' | \
  base64 -d | openssl x509 -noout -dates
```

### Verify Certificate Chain

```bash
# From inside a pod
kubectl exec -n wazuh <indexer-pod> -- \
  openssl s_client -connect localhost:9200 \
  -CAfile /usr/share/wazuh-indexer/config/certs/ca.crt
```

### Check Hot Reload Status

```bash
# Check if certificates were reloaded
kubectl logs -n wazuh <indexer-pod> | grep -i "certificate"
```

## Troubleshooting

For certificate-related issues, see [Common Issues](../troubleshooting/common-issues.md#certificate-issues).

**Quick checks:**

```bash
# List certificate secrets
kubectl get secrets -n wazuh | grep cert

# Check certificate expiry
kubectl get secret -n wazuh wazuh-indexer-certs \
  -o jsonpath='{.data.tls\.crt}' | base64 -d | \
  openssl x509 -noout -dates
```
