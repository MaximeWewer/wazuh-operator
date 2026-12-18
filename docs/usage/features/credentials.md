# Credentials Management

This guide explains how the Wazuh Operator manages the credentials of the indexer (OpenSearch) and the Wazuh API.

It applies to `WazuhCluster` (Wazuh 4.x). `WazuhClusterV5` handles its passwords differently: see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

The operator is secure by default:

- **Generated passwords**: the operator ships no default password. It generates each one at deployment time.
- **Cryptographically secure**: generation uses `crypto/rand`.
- **Kubernetes Secrets**: every credential is stored in a Kubernetes Secret.
- **User override**: you can supply your own credentials through Helm values or existing Secrets.

## Auto-Generated Credentials

### OpenSearch Admin Password

When you deploy a WazuhCluster, the operator generates a **24-character random password** for the OpenSearch `admin` user.

**Secret location:**

```bash
kubectl get secret -n <namespace> <cluster-name>-indexer-credentials -o yaml
```

**Retrieve password:**

```bash
# Get admin password
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-password}' | base64 -d

# Get admin username (always "admin")
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-username}' | base64 -d
```

### Wazuh API Password

The operator generates a **20-character random password** for the Wazuh API user. The manager reads it at startup, and the Wazuh exporter sidecar uses it when monitoring is enabled.

The generated password contains at least one lowercase letter, one uppercase letter, one digit and one special character from `. * + ? - @ # $ %`.

**Secret location:**

```bash
kubectl get secret -n <namespace> <cluster-name>-api-credentials -o yaml
```

**Retrieve password:**

```bash
# Get API password
kubectl get secret -n wazuh wazuh-api-credentials \
  -o jsonpath='{.data.api-password}' | base64 -d

# Get API username (always "wazuh")
kubectl get secret -n wazuh wazuh-api-credentials \
  -o jsonpath='{.data.api-username}' | base64 -d
```

### Wazuh Cluster Key

The operator generates a **32-character hex key** (equivalent to `openssl rand -hex 16`). The manager nodes use it to talk to each other.

**Secret location:**

```bash
kubectl get secret -n <namespace> <cluster-name>-cluster-key -o yaml
```

**Retrieve key:**

```bash
kubectl get secret -n wazuh wazuh-cluster-key \
  -o jsonpath='{.data.cluster-key}' | base64 -d
```

## Password Validation

The operator validates the passwords you supply. Generated passwords always pass.

| Password | Rules |
|----------|-------|
| Wazuh API | At least 8 characters, with one lowercase letter, one uppercase letter, one digit and one special character (for example `. * + ? - _ @ # $ % &`). No backslash (`\`): it breaks the JSON configuration Wazuh stores the password in. |
| Indexer admin | No `&`, backslash (`\`), double quote (`"`), newline or carriage return. The manager image writes this password into `filebeat.yml` with `sed`, and these characters would corrupt it without any error. |

The rules live in `internal/validation/password_validation.go`. When a password fails, reconciliation stops with an error that lists the failed rules.

## Custom Credentials

### Via Helm Chart Values

You can set custom credentials when you install the `wazuh-cluster` Helm chart:

```yaml
# values.yaml
secrets:
  # OpenSearch admin credentials
  indexerAdmin:
    username: admin
    password: MySecureOpenSearchPassword123!

  # Wazuh API credentials
  wazuhApi:
    username: wazuh
    password: MySecureWazuhPassword.2025
```

```bash
helm template wazuh-cluster oci://ghcr.io/maximewewer/charts/wazuh-cluster \
  --namespace wazuh \
  -f values.yaml | kubectl apply -f -
```

### Via External Secrets

To use Secrets that already exist, reference them in the spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  indexer:
    credentials:
      secretName: my-opensearch-credentials
      usernameKey: username
      passwordKey: password

  dashboard:
    wazuhPlugin:
      defaultApiEndpoint:
        credentialsSecret:
          secretName: my-wazuh-api-credentials
          usernameKey: username
          passwordKey: password
```

## Credential Secrets Reference

| Secret Name | Keys | Description |
|------------|------|-------------|
| `<cluster>-indexer-credentials` | `admin-username`, `admin-password` | OpenSearch admin credentials |
| `<cluster>-api-credentials` | `api-username`, `api-password` | Wazuh API credentials |
| `<cluster>-cluster-key` | `cluster-key` | Wazuh cluster communication key |

The TLS certificates are stored in their own Secrets (`tls.crt`, `tls.key`, `ca.crt`). See [Certificate Secrets](tls.md#certificate-secrets).

## Credential Recovery (PVC Reuse)

When you delete and recreate a WazuhCluster CR, its PersistentVolumeClaims (PVCs) can survive, depending on your `reclaimPolicy`. Then:

1. The operator generates **new random passwords** for the recreated cluster.
2. The OpenSearch security index on the old PVC still holds the **old password hashes**.
3. OpenSearch reads `internal_users.yml` from disk only on first initialization, when the security index doesn't exist yet.

The new passwords no longer match the hashes in the security index.

### Automatic Recovery

The operator pushes credentials with `securityadmin.sh`, which authenticates with the **TLS admin certificate** instead of a password. A stale password in the security index therefore cannot block it:

1. The operator hashes the credentials Secret and `internal_users.yml`, and compares them with the hash stored in the cluster status.
2. When either changed, it pushes `internal_users.yml` into the security index with `securityadmin.sh`.
3. When the credentials changed, it restarts the indexer, the manager master and workers, and the dashboard. They read the credentials from environment variables at startup.

You can follow this in the operator logs:

```
Applying internal_users via securityadmin.sh
Security credentials synced successfully
```

The operator also emits a `SecurityCredentialsSynced` event on the WazuhCluster resource.

### Manual Recovery

If automatic recovery fails:

```bash
# 1. Check the operator logs for errors
kubectl logs -n <operator-namespace> deploy/wazuh-operator-controller-manager | grep securityadmin

# 2. Verify the indexer pod is running
kubectl get pods -n <namespace> -l app.kubernetes.io/component=indexer

# 3. Manually run securityadmin.sh if needed
kubectl exec -n <namespace> <cluster-name>-indexer-0 -- bash -c \
  "OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk \
   /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
   -f /usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml \
   -t internalusers -icl -nhnv \
   -cacert /usr/share/wazuh-indexer/config/certs/ca.crt \
   -cert /usr/share/wazuh-indexer/config/certs/admin/tls.crt \
   -key /usr/share/wazuh-indexer/config/certs/admin/tls.key"

# 4. Restart the dashboard to pick up the new credentials
kubectl rollout restart deployment/<cluster-name>-dashboard -n <namespace>
```

## Security Best Practices

### 1. Never Commit Credentials

```bash
# Add to .gitignore
secrets/
*-credentials.yaml
```

### 2. Use External Secret Managers

In production, store credentials in an external secret manager:

- **HashiCorp Vault** with External Secrets Operator
- **AWS Secrets Manager**
- **Azure Key Vault**
- **GCP Secret Manager**

Example with External Secrets Operator:

```yaml
apiVersion: external-secrets.io/v1beta1
kind: ExternalSecret
metadata:
  name: wazuh-opensearch-credentials
  namespace: wazuh
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: vault-backend
    kind: ClusterSecretStore
  target:
    name: wazuh-indexer-credentials
  data:
    - secretKey: admin-username
      remoteRef:
        key: wazuh/opensearch
        property: username
    - secretKey: admin-password
      remoteRef:
        key: wazuh/opensearch
        property: password
```

### 3. Rotate Credentials Regularly

Delete the Secret. The operator owns it, so the deletion triggers a reconciliation that generates a new password and pushes it as described in [Automatic Recovery](#automatic-recovery):

```bash
kubectl delete secret -n wazuh wazuh-indexer-credentials
```

### 4. Restrict Secret Access

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: wazuh-secrets-reader
  namespace: wazuh
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames:
      - "wazuh-indexer-credentials"
      - "wazuh-api-credentials"
    verbs: ["get"]
```

## Troubleshooting

For credential-related issues, see [Common Issues](../troubleshooting/common-issues.md).

**Quick checks:**

```bash
# Verify secret exists
kubectl get secret -n wazuh wazuh-indexer-credentials

# Get password
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-password}' | base64 -d && echo
```

## See Also

- [OpenSearch Security CRDs](opensearch-security.md)
- [Wazuh API Hosts Configuration](wazuh-api-hosts.md)
- [TLS Configuration](tls.md)
