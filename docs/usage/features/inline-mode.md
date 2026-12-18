# Inline Mode Configuration

## Overview

Inline mode is the **default and recommended** deployment pattern. You define all cluster components (manager, indexer, dashboard) in a single `WazuhCluster` custom resource.

This page shows `WazuhCluster` (Wazuh 4.x). `WazuhClusterV5` also holds its components in one resource, with its own fields: see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Example

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh-production
  namespace: wazuh
spec:
  version: "4.9.2"

  # All components defined INLINE within this CR
  manager:
    master:
      resources: { ... }
      storageSize: "50Gi"
    workers:
      replicas: 3
      resources: { ... }
      storageSize: "50Gi"

  indexer:
    replicas: 3
    resources: { ... }
    storageSize: "100Gi"

  dashboard:
    replicas: 2
    resources: { ... }
```

## Benefits

| Benefit | Description |
|---------|-------------|
| **Single Resource** | You manage the entire cluster as one unit |
| **Atomic Updates** | All changes are applied together |
| **Simple RBAC** | You only need `WazuhCluster` permissions |
| **GitOps-Friendly** | One manifest file per cluster |
| **Easy to Understand** | Clear component hierarchy |

## When to Use

Inline mode fits most deployments:

- Standard single-cluster deployments
- Development and testing environments
- GitOps workflows with single manifests
- Multi-tenant setups (one cluster per namespace)
- Production clusters with simple topology

## How It Works

1. **Reconciliation**: creating or updating the WazuhCluster CR triggers a reconciliation.
2. **Spec reading**: the reconciler reads `spec.manager`, `spec.indexer` and `spec.dashboard`.
3. **Resource creation**: the operator creates the StatefulSets, Services, ConfigMaps and Secrets from these specs.
4. **Owner references**: the WazuhCluster CR owns all these resources.
5. **Garbage collection**: deleting the cluster removes them.

## Sample Manifests

All examples use inline mode:

- [examples/quick-start/01-minimal-cluster.yaml](../examples/quick-start/01-minimal-cluster.yaml) - Minimal deployment
- [examples/production/wazuhcluster-production.yaml](../examples/production/wazuhcluster-production.yaml) - Full production example
- [examples/wazuh-cluster/](../examples/wazuh-cluster/) - Feature-specific variations (TLS, drain, monitoring…)

```bash
kubectl apply -f docs/usage/examples/quick-start/01-minimal-cluster.yaml
```

## Troubleshooting

### Components Not Created

**Symptom**: the WazuhCluster exists, but no StatefulSet or Deployment appears.

**Solution**: check that the inline specs are present:

```bash
kubectl get wazuhcluster -n wazuh -o yaml | grep -E "manager:|indexer:|dashboard:"
```

## See Also

- [Quick Start Guide](../getting-started/quick-start.md)
- [CRD Reference](../CRD-REFERENCE.md)
