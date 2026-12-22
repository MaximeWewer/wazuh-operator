# PVC Volume Expansion

This guide explains how to expand the storage volumes of a `WazuhCluster` (Wazuh 4.x). For Wazuh 5, see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

The Wazuh Operator expands PersistentVolumeClaims (PVCs) online for:

- **Indexer**: OpenSearch data nodes
- **Manager Master**: Wazuh Manager master node
- **Manager Workers**: Wazuh Manager worker nodes

If your StorageClass supports it, you can grow storage without downtime.

## Prerequisites

### StorageClass Requirements

Your StorageClass must set `allowVolumeExpansion: true`:

```yaml
apiVersion: storage.k8s.io/v1
kind: StorageClass
metadata:
  name: expandable-storage
provisioner: kubernetes.io/aws-ebs # or your CSI driver
allowVolumeExpansion: true # Required for volume expansion
parameters:
  type: gp3
```

To check whether your StorageClasses support expansion:

```bash
kubectl get storageclass -o custom-columns=NAME:.metadata.name,ALLOW_EXPANSION:.allowVolumeExpansion
```

### Kubernetes Version

Volume expansion is beta since Kubernetes 1.11 and stable since 1.24.

## Expanding Storage

### Method 1: Update WazuhCluster Spec

Increase the `storageSize` fields in your WazuhCluster spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  indexer:
    storageSize: 100Gi # Increased from 50Gi
  manager:
    master:
      storageSize: 40Gi # Increased from 20Gi
    workers:
      replicas: 2
      storageSize: 40Gi # Increased from 20Gi
```

With indexer `nodePools`, set `storageSize` on each pool instead: every pool's PVCs grow to that pool's size, and `spec.indexer.storageSize` is ignored.

Apply the changes:

```bash
kubectl apply -f wazuhcluster.yaml
```

### Method 2: Helm Upgrade

If you deploy with Helm, set the new sizes in your values:

```bash
helm template wazuh-cluster ./charts/wazuh-cluster \
  --set cluster.spec.indexer.storageSize=100Gi \
  --set cluster.spec.manager.master.storageSize=40Gi \
  --set cluster.spec.manager.workers.storageSize=40Gi \
  --namespace wazuh \
  | kubectl apply --server-side -f -
```

## Monitoring Expansion Progress

### Check WazuhCluster Status

The operator reports progress in `status.volumeExpansion`, with one entry per component (`indexerExpansion`, `managerMasterExpansion`, `managerWorkersExpansion`). With indexer `nodePools`, `indexerExpansion` covers the PVCs of all pools, and `requestedSize` lists the distinct pool sizes:

```bash
kubectl get wazuhcluster wazuh -o jsonpath='{.status.volumeExpansion}' | jq
```

Example output during expansion:

```json
{
  "indexerExpansion": {
    "phase": "InProgress",
    "requestedSize": "100Gi",
    "currentSize": "50Gi",
    "message": "Expanding PVCs: 2 completed, 1 pending",
    "pvcsExpanded": ["indexer-data-wazuh-indexer-0", "indexer-data-wazuh-indexer-1"],
    "pvcsPending": ["indexer-data-wazuh-indexer-2"],
    "lastTransitionTime": "2025-01-15T10:30:00Z"
  },
  "managerMasterExpansion": {
    "phase": "Completed",
    "requestedSize": "40Gi",
    "currentSize": "40Gi",
    "message": "All 1 PVC(s) expanded successfully to 40Gi",
    "pvcsExpanded": ["wazuh-data-wazuh-manager-master-0"],
    "lastTransitionTime": "2025-01-15T10:28:00Z"
  }
}
```

### Expansion Phases

| Phase        | Description                                  |
| ------------ | -------------------------------------------- |
| `Pending`    | Expansion request received, waiting to start |
| `InProgress` | Expansion in progress for one or more PVCs   |
| `Completed`  | All PVCs have been expanded successfully     |
| `Failed`     | Expansion failed for one or more PVCs        |

### Check PVC Status

Follow each PVC:

```bash
kubectl get pvc -l app.kubernetes.io/instance=wazuh -o wide
```

Check PVC conditions:

```bash
kubectl describe pvc indexer-data-wazuh-indexer-0
```

Look for these conditions:

- `Resizing`: the storage provider is resizing the volume
- `FileSystemResizePending`: the volume is resized and the filesystem resize waits for a pod restart

### View Events

List the expansion events:

```bash
kubectl get events --field-selector involvedObject.kind=WazuhCluster,involvedObject.name=wazuh --sort-by='.lastTimestamp'
```

Event types:

| Event                         | Description                            |
| ----------------------------- | -------------------------------------- |
| `VolumeExpansionStarted`      | Expansion initiated for a PVC          |
| `VolumeExpansionCompleted`    | All PVCs expanded successfully         |
| `VolumeExpansionFailed`       | Expansion failed for a PVC             |
| `StorageClassNotExpandable`   | StorageClass doesn't support expansion |
| `StorageSizeDecreaseRejected` | Shrinking is not supported             |

## Limitations

### No Volume Shrinking

Kubernetes cannot shrink a PVC. If you decrease `storageSize`, the operator rejects the change, emits a `StorageSizeDecreaseRejected` warning event and keeps the current size.

To reduce storage:

1. Create a new cluster with smaller volumes.
2. Migrate the data to the new cluster.
3. Delete the old cluster.

### StatefulSet VolumeClaimTemplates

StatefulSet VolumeClaimTemplates are immutable. The operator therefore patches the existing PVCs directly and leaves the VolumeClaimTemplate unchanged.

New pods created after the expansion still get the old template size until the StatefulSet is recreated.

### Filesystem Resize

Some storage providers need a pod restart to resize the filesystem. The operator tracks this through the `FileSystemResizePending` condition. You may have to restart the pods yourself, or with a rolling restart:

```bash
# Force pod restart for filesystem resize
kubectl rollout restart statefulset wazuh-indexer -n wazuh
```

## Troubleshooting

### Expansion Not Starting

1. **Check StorageClass**:

   ```bash
   kubectl get storageclass $(kubectl get pvc indexer-data-wazuh-indexer-0 -o jsonpath='{.spec.storageClassName}') -o yaml
   ```

   Ensure `allowVolumeExpansion: true` is set.

2. **Check operator RBAC**:
   The operator needs permission to patch PVCs and read StorageClasses.

3. **Check operator logs**:

   ```bash
   kubectl logs -l app.kubernetes.io/name=wazuh-operator -n wazuh-operator
   ```

### Expansion Stuck

1. **Check PVC conditions**:

   ```bash
   kubectl describe pvc indexer-data-wazuh-indexer-0
   ```

2. **Check CSI driver logs**:

   ```bash
   kubectl logs -l app=csi-controller -n kube-system
   ```

3. **Restart pods for filesystem resize**:

   ```bash
   kubectl delete pod wazuh-indexer-0 -n wazuh
   ```

### Expansion Failed

1. **Check events**:

   ```bash
   kubectl get events -n wazuh --sort-by='.lastTimestamp' | grep -i expansion
   ```

2. **Check storage provider quotas**:
   Check that you have not hit your cloud provider's storage limits.

3. **Verify available storage**:
   Some providers need free capacity in the storage pool.

## Example: Production Expansion

### Initial Deployment

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh-prod
spec:
  version: "4.9.0"
  indexer:
    replicas: 3
    storageSize: 100Gi
  manager:
    master:
      storageSize: 50Gi
    workers:
      replicas: 2
      storageSize: 50Gi
```

### Expansion After 6 Months

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh-prod
spec:
  version: "4.9.0"
  indexer:
    replicas: 3
    storageSize: 200Gi # Doubled
  manager:
    master:
      storageSize: 100Gi # Doubled
    workers:
      replicas: 2
      storageSize: 100Gi # Doubled
```

### Monitor Progress

```bash
# Watch expansion status
watch -n 5 'kubectl get wazuhcluster wazuh-prod -o jsonpath="{.status.volumeExpansion}" | jq'

# Check all PVC sizes
kubectl get pvc -l app.kubernetes.io/instance=wazuh-prod \
  -o custom-columns=NAME:.metadata.name,SIZE:.spec.resources.requests.storage,STATUS:.status.phase
```

## See Also

- [Cluster Sizing Profiles](./sizing.md)
- [CRD Reference](../CRD-REFERENCE.md)
- [Troubleshooting Guide](../troubleshooting/common-issues.md)
