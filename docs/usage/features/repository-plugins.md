# Repository Plugins and Keystore

The Wazuh Operator can install OpenSearch repository plugins (S3, GCS, Azure, HDFS) and load their credentials into the OpenSearch keystore. You no longer need `allow_insecure_settings` or manual plugin installs.

## How It Works

When you set `spec.indexer.repositoryPlugins` in your `WazuhCluster`, the operator adds two init containers to every indexer pod:

1. **install-repository-plugins** installs the listed plugins from the OpenSearch plugin registry and stores them on the data PVC.
2. **setup-keystore** creates a fresh OpenSearch keystore at every pod start, filled from the referenced Kubernetes Secrets.

As a result:

- Plugins survive pod restarts, because they live on the PVC.
- Each restart picks up the current Secret values, because the keystore is rebuilt.
- OpenSearch settings hold no plaintext credentials.
- The plugins coexist with the Prometheus monitoring plugin.

## Supported Plugins

| Plugin | Description | Keystore settings |
|--------|-------------|---------------|
| `repository-s3` | Amazon S3 / MinIO | `access_key`, `secret_key` |
| `repository-gcs` | Google Cloud Storage | `credentials_file` (JSON) |
| `repository-azure` | Azure Blob Storage | `account`, `key` |
| `repository-hdfs` | Hadoop HDFS | None (no keystore needed) |

## Configuration

### Basic Example (S3/MinIO)

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.9.2"
  indexer:
    replicas: 3
    repositoryPlugins:
      - name: repository-s3
        clientName: default
        credentialsSecret:
          name: s3-credentials
          # Default keys: access-key, secret-key
```

Create the credentials Secret:

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: s3-credentials
type: Opaque
stringData:
  access-key: "AKIAIOSFODNN7EXAMPLE"
  secret-key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
```

### GCS with Service Account

```yaml
repositoryPlugins:
  - name: repository-gcs
    clientName: default
    credentialsSecret:
      name: gcs-credentials
```

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: gcs-credentials
type: Opaque
data:
  credentials-file: <base64-encoded-service-account-json>
```

### GCS with Workload Identity

For GCS Workload Identity, omit `credentialsSecret`. The GCS SDK finds the credentials through the pod's ServiceAccount:

```yaml
repositoryPlugins:
  - name: repository-gcs
    clientName: default
    # No credentialsSecret - uses Workload Identity
```

### Azure Blob Storage

```yaml
repositoryPlugins:
  - name: repository-azure
    clientName: default
    credentialsSecret:
      name: azure-credentials
```

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: azure-credentials
type: Opaque
stringData:
  account: "mystorageaccount"
  key: "base64storageaccountkey=="
```

### Multiple Backends

You can install several plugins at once:

```yaml
repositoryPlugins:
  - name: repository-s3
    clientName: minio
    credentialsSecret:
      name: minio-credentials
  - name: repository-gcs
    clientName: prod-gcs
    credentialsSecret:
      name: gcs-credentials
```

### Custom Key Names

To read credentials from other Secret keys, map the default key names to yours:

```yaml
repositoryPlugins:
  - name: repository-s3
    credentialsSecret:
      name: my-secret
      keys:
        access-key: "aws_access_key_id"
        secret-key: "aws_secret_access_key"
```

## Using with Snapshot Repositories

Once the plugins are installed, create an `OpenSearchSnapshotRepository` with `useKeystore: true`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: my-s3-repo
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  type: s3
  settings:
    bucket: my-snapshots
    basePath: wazuh
    useKeystore: true
    client: default  # Matches clientName in repositoryPlugins
```

The operator then:

1. Creates the repository in OpenSearch, pointing to the keystore client.
2. Calls `/_nodes/reload_secure_settings` to load the credentials.
3. Verifies that the repository is reachable (unless `verify: false`).

## Credential Rotation

The keystore is rebuilt from the Secrets at every pod start. A Secret change therefore takes effect at the next pod restart. To apply it now:

1. Update the Kubernetes Secret.
2. Run a rolling restart of the indexer StatefulSet.

The operator does **not** restart pods when Secrets change. This is deliberate, to avoid disruption.
