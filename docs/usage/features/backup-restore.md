# Backup and Restore

The Wazuh Operator backs up and restores two kinds of data: OpenSearch indices and Wazuh manager files.

## Overview

| Component         | Backup Method           | CRDs                                                                                          | Storage                             |
| ----------------- | ----------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------- |
| **OpenSearch**    | Native Snapshot API     | OpenSearchSnapshotRepository, OpenSearchSnapshot, OpenSearchSnapshotPolicy, OpenSearchRestore | S3, MinIO, GCS, Azure, HDFS, NFS    |
| **Wazuh Manager** | File-based tar archives | WazuhBackup, WazuhRestore                                                                     | S3, MinIO, GCS, Azure, HDFS         |

### Wazuh 5

`WazuhBackup` and `WazuhRestore` work with `WazuhCluster` (Wazuh 4.x) only. For a `WazuhClusterV5`, back up and restore the manager with `WazuhBackupV5` and `WazuhRestoreV5`; see [WazuhBackupV5 and WazuhRestoreV5](../CRD-REFERENCE.md#wazuhbackupv5-and-wazuhrestorev5). Indexer data still uses OpenSearch snapshots: the OpenSearch snapshot CRDs accept `kind: WazuhClusterV5` in `clusterRefs` (see [Cluster references](../CRD-REFERENCE.md#cluster-references)).

## OpenSearch Backups

OpenSearch backups use the native [Snapshot API](https://opensearch.org/docs/latest/tuning-your-cluster/availability-and-recovery/snapshots/index/), which takes consistent point-in-time copies of indices.

### Prerequisites

#### 1. Install repository plugins

The operator can install the OpenSearch repository plugins and configure the keystore. Add `repositoryPlugins` to your `WazuhCluster` spec:

```yaml
spec:
  indexer:
    repositoryPlugins:
      - name: repository-s3
        clientName: default
        credentialsSecret:
          name: s3-credentials
```

The operator then adds two init containers to every indexer pod: one installs the plugin on the data PVC, the other builds the keystore from the referenced Secret. You need neither `allow_insecure_settings` nor your own init containers. See [Repository Plugins and Keystore](repository-plugins.md) for details.

**Supported plugins:** `repository-s3`, `repository-gcs`, `repository-azure`, `repository-hdfs`

#### 2. Configure credentials

Create a Secret with your storage credentials. The manager backups (`WazuhBackup`, `WazuhRestore`) use the same Secret formats.

**S3/MinIO:**

```bash
kubectl create secret generic s3-credentials \
  --namespace wazuh \
  --from-literal=access-key=YOURACCESSKEY \
  --from-literal=secret-key=YOURSECRETKEY
```

**GCS (service account):**

```bash
kubectl create secret generic gcs-credentials \
  --namespace wazuh \
  --from-file=credentials-file=service-account.json
```

**Azure:**

```bash
kubectl create secret generic azure-credentials \
  --namespace wazuh \
  --from-literal=account=mystorageaccount \
  --from-literal=key=base64storageaccountkey==
```

**GCS Workload Identity / HDFS:** no credentials Secret required.

In production, prefer workload identities to static keys:

- **AWS:** use IRSA (IAM Roles for Service Accounts).
- **GCS:** use Workload Identity. Omit `credentialsSecret` and the GCS SDK finds the credentials.
- **Azure:** use Azure AD Workload Identity where available.

#### 3. MinIO-specific configuration

With MinIO instead of AWS S3, set these fields in the `OpenSearchSnapshotRepository`:

- `pathStyleAccess: true`: MinIO uses path-style URLs, not virtual-hosted-style ones.
- `endpoint: http://minio.namespace.svc.cluster.local:9000`: your MinIO service endpoint.
- `region: us-east-1`: the repository-s3 plugin needs a region, even for MinIO, because the AWS SDK requires one.

### Step 1: Create a Snapshot Repository

A repository defines where snapshots are stored. Create it before you take any snapshot.

**MinIO Example:**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: minio-backups
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  type: s3
  settings:
    bucket: wazuh-backups
    basePath: opensearch/snapshots
    endpoint: http://minio.minio.svc.cluster.local:9000
    pathStyleAccess: true
    compress: true
    credentialsSecret:
      name: minio-credentials
      accessKeyKey: access-key
      secretKeyKey: secret-key
  verify: true # Verify repository after creation
```

**AWS S3 Example (keystore, recommended):**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: aws-backups
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  type: s3
  settings:
    bucket: my-wazuh-backups
    basePath: production/opensearch
    region: eu-west-1
    compress: true
    serverSideEncryption: true
    storageClass: standard
    useKeystore: true
    client: default # Matches clientName in repositoryPlugins
  verify: true
```

**AWS S3 Example (inline credentials):**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: aws-backups-legacy
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  type: s3
  settings:
    bucket: my-wazuh-backups
    basePath: production/opensearch
    region: eu-west-1
    compress: true
    credentialsSecret:
      name: aws-credentials
      accessKeyKey: aws-access-key-id
      secretKeyKey: aws-secret-access-key
  verify: true
```

**GCS Example:**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: gcs-backups
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  type: gcs
  settings:
    bucket: my-wazuh-snapshots
    basePath: opensearch/snapshots
    compress: true
    useKeystore: true
    client: default
  verify: true
```

**HDFS Example:**

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotRepository
metadata:
  name: hdfs-backups
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  type: hdfs
  settings:
    uri: "hdfs://namenode:8020"
    path: "/opensearch/snapshots"
    compress: true
  verify: true
```

### Step 2: Create Snapshots

#### Manual Snapshots (OpenSearchSnapshot)

Take a snapshot on demand, for example before maintenance or an upgrade:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshot
metadata:
  name: pre-upgrade
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  repository: minio-backups
  indices:
    - "wazuh-alerts-*"
    - "wazuh-archives-*"
    - "wazuh-monitoring-*"
  ignoreUnavailable: true
  includeGlobalState: false
  waitForCompletion: true
```

The operator appends a timestamp to the snapshot name, for example `pre-upgrade-20250105-143022`.

Check snapshot status:

```bash
kubectl get opensearchsnapshot pre-upgrade -o yaml
# status:
#   phase: Completed
#   snapshotName: pre-upgrade-20250105-143022
#   message: Snapshot completed successfully
```

#### Scheduled Snapshots (OpenSearchSnapshotPolicy)

For automated backups, create an `OpenSearchSnapshotPolicy` with cron schedules:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchSnapshotPolicy
metadata:
  name: daily-snapshots
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  repository:
    name: minio-backups
    type: s3
  description: "Daily automated snapshots"
  snapshotConfig:
    indices:
      - "wazuh-alerts-*"
      - "wazuh-archives-*"
  creation:
    schedule:
      expression: "0 2 * * *" # Daily at 2 AM
      timezone: "UTC"
    timeLimit: "1h"
  deletion:
    schedule:
      expression: "0 3 * * *" # Cleanup at 3 AM
    condition:
      maxAge: "30d" # Delete snapshots older than 30 days
      maxCount: 30 # Keep maximum 30 snapshots
      minCount: 7 # Always keep at least 7
```

### Step 3: Restore from Snapshots

To restore indices from a snapshot, create an `OpenSearchRestore`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRestore
metadata:
  name: restore-alerts
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh-cluster
      namespace: wazuh
  repository: minio-backups
  snapshot: pre-upgrade-20250105-143022
  indices:
    - "wazuh-alerts-*"
  ignoreUnavailable: true
  includeGlobalState: false
  # Rename indices to avoid conflicts with existing data
  renamePattern: "(.+)"
  renameReplacement: "restored-$1"
  # Optimize restore speed
  indexSettings:
    index.number_of_replicas: "0"
  waitForCompletion: true
```

**Important Notes:**

- You cannot restore into an index that already exists. Either prefix the restored indices with `renamePattern`/`renameReplacement`, or delete the existing indices first.
- After the restore, raise the replica count again: `PUT /restored-wazuh-alerts-*/_settings {"index.number_of_replicas": 1}`

## Wazuh Manager Backups

Wazuh manager backups are tar archives of the manager's critical files, such as agent keys and the FIM and agent databases.

### What Gets Backed Up

| Component       | Default | Path                         | Description                        |
| --------------- | ------- | ---------------------------- | ---------------------------------- |
| `agentKeys`     | `true`  | `/var/ossec/etc/client.keys` | Agent registration keys (critical) |
| `fimDatabase`   | `true`  | `/var/ossec/queue/fim/db/`   | File Integrity Monitoring database |
| `agentDatabase` | `true`  | `/var/ossec/queue/db/`       | Agent state databases              |
| `integrations`  | `false` | `/var/ossec/integrations/`   | Integration scripts                |
| `alertLogs`     | `false` | `/var/ossec/logs/alerts/`    | Alert log files                    |
| `customPaths`   | -       | User-defined                 | Additional paths                   |

### Scheduled Backups (WazuhBackup)

With a `schedule`, the operator creates a CronJob that backs up the manager data:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: daily-backup
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh

  # Components to backup
  components:
    agentKeys: true # CRITICAL - required for agent reconnection
    fimDatabase: true # FIM baseline data
    agentDatabase: true # Agent state information
    integrations: false # Usually static
    alertLogs: false # Can be large - use OpenSearch snapshots instead

  # Cron schedule
  schedule: "0 2 * * *" # Daily at 2 AM UTC

  # Retention policy
  retention:
    maxBackups: 14 # Keep last 14 backups
    maxAge: "30d" # Delete backups older than 30 days

  # S3/MinIO storage
  storage:
    type: s3
    bucket: wazuh-backups
    prefix: "{{ .ClusterName }}/{{ .Namespace }}"
    endpoint: http://minio.minio.svc.cluster.local:9000
    forcePathStyle: true
    credentialsSecret:
      name: minio-backup-credentials
      accessKeyKey: access-key
      secretKeyKey: secret-key

  # Backup timeout
  backupTimeout: "30m"
```

### One-Shot Backups

For a one-time backup, omit `schedule`. The operator runs a single Job:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: pre-migration-backup
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true
  # No schedule = one-shot Job
  storage:
    type: s3
    bucket: wazuh-backups
    prefix: migration
    endpoint: http://minio.minio.svc.cluster.local:9000
    forcePathStyle: true
    credentialsSecret:
      name: minio-backup-credentials
```

### GCS Backups

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: daily-backup-gcs
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true
  schedule: "0 2 * * *"
  storage:
    type: gcs
    bucket: my-wazuh-backups
    prefix: "{{ .ClusterName }}/{{ .Namespace }}"
    gcs:
      project: my-gcp-project
    credentialsSecret:
      name: gcs-backup-credentials
      accessKeyKey: credentials-file
```

For GCS Workload Identity, omit `credentialsSecret`. The GCS SDK finds the credentials through the pod's ServiceAccount.

### Azure Backups

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: daily-backup-azure
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true
  schedule: "0 2 * * *"
  storage:
    type: azure
    bucket: wazuh-backups
    azure:
      container: wazuh-backups
      accountName: mystorageaccount
    credentialsSecret:
      name: azure-backup-credentials
      accessKeyKey: account
      secretKeyKey: key
```

### HDFS Backups

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhBackup
metadata:
  name: daily-backup-hdfs
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true
  schedule: "0 2 * * *"
  storage:
    type: hdfs
    hdfs:
      uri: "http://namenode:9870/webhdfs/v1"
      path: /backups/wazuh
```

### Restore Wazuh Manager Data (WazuhRestore)

To restore from an archive in S3:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-backup
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh

  # Source: S3/MinIO location
  source:
    s3:
      bucket: wazuh-backups
      key: "wazuh-cluster/wazuh/daily-backup-20250105-020000.tar.gz"
      endpoint: http://minio.minio.svc.cluster.local:9000
      forcePathStyle: true
      credentialsSecret:
        name: minio-backup-credentials

  # Components to restore
  components:
    agentKeys: true
    fimDatabase: true
    agentDatabase: true

  # Safety options
  preRestoreBackup: true # Create backup before restore
  stopManager: true # Stop manager during restore
  restartAfterRestore: true # Restart after completion

  restoreTimeout: "30m"
```

Or reference an existing `WazuhBackup`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-wazuhbackup
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  source:
    wazuhBackupRef:
      name: daily-backup
      # Optional: specify a specific backup timestamp
      # backupTimestamp: "20250105-020000"
  preRestoreBackup: true
  stopManager: true
  restartAfterRestore: true
```

### Restore from GCS

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-gcs
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  source:
    gcs:
      bucket: my-wazuh-backups
      key: "wazuh-cluster/wazuh/daily-backup-gcs-20260105-020000.tar.gz"
      project: my-gcp-project
      credentialsSecret:
        name: gcs-backup-credentials
        accessKeyKey: credentials-file
  preRestoreBackup: true
  stopManager: true
  restartAfterRestore: true
```

### Restore from Azure

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-azure
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  source:
    azure:
      container: wazuh-backups
      key: "wazuh-cluster/wazuh/daily-backup-azure-20260105-020000.tar.gz"
      accountName: mystorageaccount
      credentialsSecret:
        name: azure-backup-credentials
        accessKeyKey: account
        secretKeyKey: key
  preRestoreBackup: true
  stopManager: true
  restartAfterRestore: true
```

### Restore from HDFS

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhRestore
metadata:
  name: restore-from-hdfs
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh-cluster
    namespace: wazuh
  source:
    hdfs:
      uri: "http://namenode:9870/webhdfs/v1"
      path: /backups/wazuh
      key: "daily-backup-hdfs-20260105-020000.tar.gz"
  preRestoreBackup: true
  stopManager: true
  restartAfterRestore: true
```

## Monitoring Backup Status

### OpenSearch Snapshots

```bash
# Check repository status
kubectl get opensearchsnapshotrepository -n wazuh
# NAME            TYPE   BUCKET          PHASE   VERIFIED   SNAPSHOTS   AGE
# minio-backups   s3     wazuh-backups   Ready   true       12          5d

# Check snapshot status
kubectl get opensearchsnapshot -n wazuh
# NAME          REPOSITORY      PHASE       STATE     SIZE    DURATION   AGE
# pre-upgrade   minio-backups   Completed   SUCCESS   1.2gb   45s        1h

# Check policy status
kubectl get opensearchsnapshotpolicy -n wazuh
# NAME              REPOSITORY      PHASE   SNAPSHOTS   AGE
# daily-snapshots   minio-backups   Ready   12          5d
```

### Wazuh Backups

```bash
# Check backup status
kubectl get wazuhbackup -n wazuh
# NAME           CLUSTER         SCHEDULE    PHASE    LAST BACKUP   AGE
# daily-backup   wazuh-cluster   0 2 * * *   Active   8h            5d

# Check restore status
kubectl get wazuhrestore -n wazuh
# NAME                  CLUSTER         PHASE       DURATION   AGE
# restore-from-backup   wazuh-cluster   Completed   2m15s      1h

# View backup Job logs
kubectl logs -n wazuh job/daily-backup-20250105-020000
```

## Best Practices

### Backup Strategy

1. **OpenSearch indices:**

   - Take daily snapshots with a snapshot policy.
   - Take a manual snapshot before each upgrade.
   - Keep 30 days of snapshots, and at least 7.

2. **Wazuh manager:**

   - Always back up `agentKeys`. Without them, agents cannot reconnect.
   - Run scheduled backups.
   - Take a one-shot backup before each migration.

3. **Storage:**

   - Use separate buckets or prefixes per environment.
   - Enable server-side encryption for sensitive data.
   - Set bucket lifecycle policies to control cost (S3, GCS, Azure).
   - Manage credentials with `repositoryPlugins` and `useKeystore: true`.
   - Use GCS Workload Identity or Azure AD Workload Identity to avoid static credentials.

### Restore Testing

1. Test restores regularly to check that your backups are usable.
2. Restore into test indices with `renamePattern`, so production stays untouched.
3. Document the restore procedure and rehearse it.

### Disaster Recovery

1. Store snapshots in a different region or zone than production.
2. Keep a copy of the credentials in a secure location.
3. Keep your backup configurations documented.

## Troubleshooting

### Repository Not Ready

```bash
kubectl describe opensearchsnapshotrepository minio-backups -n wazuh
```

Common causes:

- The plugin is not installed (check the init container logs).
- The credentials are wrong.
- The indexer cannot reach S3/MinIO.
- The bucket does not exist, or the credentials lack permissions on it.

### Snapshot Failed

```bash
# Check OpenSearch snapshot status
kubectl exec -n wazuh wazuh-cluster-indexer-0 -- \
  curl -k https://localhost:9200/_snapshot/minio-backups/_all
```

### Backup Job Failed

```bash
# Check Job status
kubectl describe job -n wazuh daily-backup-xxxxx

# Check pod logs
kubectl logs -n wazuh -l job-name=daily-backup-xxxxx
```

### Restore Issues

- **Index already exists:** use `renamePattern`, or delete the existing indices first.
- **Shard allocation failed:** check the cluster health and disk space.
- **Permission denied:** check the ServiceAccount RBAC permissions.

## Related Documentation

- [Repository Plugins and Keystore](repository-plugins.md): plugin installation and keystore credentials
- [Advanced Indexer Topology](advanced-indexer-topology.md): NodePools and dedicated roles
- [Drain Strategy](drain-strategy.md): safe scale-down
- [Volume Expansion](volume-expansion.md): storage management
