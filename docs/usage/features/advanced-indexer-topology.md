# Advanced Indexer Topology

The Wazuh Operator can split the OpenSearch indexer into node pools with dedicated roles. Large production clusters use this to give each workload its own nodes.

Node pools are a `WazuhCluster` (Wazuh 4.x) feature. `WazuhClusterV5` only offers `indexer.replicas`: see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

The indexer runs in one of two modes:

| Mode         | Configuration            | Use Case                                                   |
| ------------ | ------------------------ | ---------------------------------------------------------- |
| **Simple**   | `spec.indexer.replicas`  | Small to medium deployments where all nodes have all roles |
| **Advanced** | `spec.indexer.nodePools` | Large deployments requiring dedicated node roles           |

## When to Use Advanced Mode

### Use Simple Mode When

- The cluster has 1 to 5 nodes
- The workload is fairly uniform
- You want simpler management
- Your resources don't call for specialized nodes

### Use Advanced Mode When

- The cluster has more than 5 nodes
- You need dedicated cluster_manager nodes for stability
- You need hot/warm/cold data tiers
- Each node type needs its own storage class
- You want to separate query coordination from data processing

## Node Roles

The operator accepts these OpenSearch 2.x node roles:

| Role                    | Description                                                                         |
| ----------------------- | ----------------------------------------------------------------------------------- |
| `cluster_manager`       | Manages cluster state, node membership, and shard allocation (minimum 3 for quorum) |
| `data`                  | Stores data and executes search/indexing operations                                 |
| `ingest`                | Pre-processes documents before indexing (parsing, enrichment)                       |
| `search`                | Dedicated search nodes that take load off the data nodes                            |
| `ml`                    | Machine learning workloads                                                          |
| `remote_cluster_client` | Cross-cluster search capabilities                                                   |
| `coordinating_only`     | Routes requests to data nodes, aggregates results (no data storage)                 |

## Configuration

### Simple Mode Example

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.14.1"
  indexer:
    replicas: 3 # All nodes have all roles
```

### Advanced Mode Example

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.14.1"
  indexer:
    nodePools:
      # Dedicated cluster_manager nodes (minimum 3 for quorum)
      - name: masters
        replicas: 3
        roles:
          - cluster_manager
        resources:
          requests:
            cpu: "500m"
            memory: "2Gi"
          limits:
            cpu: "1"
            memory: "4Gi"
        storageSize: "10Gi"
        storageClass: "standard"

      # Data nodes
      - name: data
        replicas: 5
        roles:
          - data
          - ingest
        resources:
          requests:
            cpu: "2"
            memory: "8Gi"
          limits:
            cpu: "4"
            memory: "16Gi"
        storageSize: "500Gi"
        storageClass: "fast-ssd"

      # Coordinating nodes for query routing
      - name: coord
        replicas: 2
        roles:
          - coordinating_only
        resources:
          requests:
            cpu: "1"
            memory: "4Gi"
          limits:
            cpu: "2"
            memory: "8Gi"
        storageSize: "10Gi"
```

## Shard Allocation Awareness

Use node attributes to drive shard allocation across hot/warm/cold data tiers or availability zones.

### Hot/Warm/Cold Tiers

```yaml
nodePools:
  - name: data-hot
    replicas: 3
    roles:
      - data
      - ingest
    attributes:
      temp: hot
    storageClass: "fast-nvme"
    storageSize: "500Gi"

  - name: data-warm
    replicas: 3
    roles:
      - data
    attributes:
      temp: warm
    storageClass: "standard-ssd"
    storageSize: "2Ti"

  - name: data-cold
    replicas: 2
    roles:
      - data
    attributes:
      temp: cold
    storageClass: "archive-hdd"
    storageSize: "10Ti"
```

The operator renders each attribute as `node.attr.<key>: <value>` in `opensearch.yml`. You can then use:

- Index State Management (ISM) policies
- Shard routing based on data temperature
- Zone-aware shard allocation

### Availability Zone Awareness

```yaml
nodePools:
  - name: data-az1
    replicas: 2
    roles:
      - data
    attributes:
      zone: us-east-1a
    nodeSelector:
      topology.kubernetes.io/zone: us-east-1a

  - name: data-az2
    replicas: 2
    roles:
      - data
    attributes:
      zone: us-east-1b
    nodeSelector:
      topology.kubernetes.io/zone: us-east-1b
```

## Per-NodePool Storage Configuration

Each nodePool has its own storage settings:

```yaml
nodePools:
  - name: masters
    replicas: 3
    roles: [cluster_manager]
    storageSize: "10Gi"
    storageClass: "standard" # Low IOPS, high durability

  - name: data
    replicas: 5
    roles: [data]
    storageSize: "1Ti"
    storageClass: "fast-ssd" # High IOPS for indexing
```

A larger `storageSize` expands the existing volumes in place (the StorageClass must allow volume expansion). A `storageClass` change cannot be applied to existing volumes: the operator leaves the StatefulSet as it is, raises a `NodePoolStorageClassImmutable` warning event and sets the pool's status message. To change the class, add a new nodePool with it and remove the old one.

## Settings Shared by Every NodePool

Every nodePool inherits these `spec.indexer` settings, applied as in simple mode. A change rolls out to the existing pools:

- `image` (repository, tag, pull policy), `env`, `envFrom`, `securityContext`, `containerSecurityContext`
- `updateStrategy`: with `OnDelete`, the operator replaces the pods one at a time across the pools, waiting for a healthy cluster between each
- `antiAffinity`: added to the pool's `affinity`. A pool that sets its own `affinity.podAntiAffinity` keeps only its own rules

### Per-NodePool PodDisruptionBudget

`spec.indexer.podDisruptionBudget` creates one PDB for all the indexer pods. A pool can have its own PDB instead, selecting only its pods:

```yaml
nodePools:
  - name: masters
    replicas: 3
    roles: [cluster_manager]
    podDisruptionBudget:
      enabled: true # required, or no PDB is created
      maxUnavailable: 1 # or minAvailable (default 2, at most replicas - 1); maxUnavailable wins if both are set
```

The PDB is named after the pool's StatefulSet and is created when the pool runs at least 2 replicas. The pods of such pools are left out of the cluster-wide PDB, as Kubernetes cannot evict a pod selected by two PDBs. The operator deletes the PDB when the pool drops `podDisruptionBudget` or is removed.

## Safe Scale-Down with Drain

When you scale down a data nodePool, the operator uses the [drain strategy](drain-strategy.md) to relocate the shards before it terminates the pods.

### Enable Drain for Scale-Down

```yaml
spec:
  drain:
    indexer:
      enabled: true
      timeout: 30m
      healthCheckInterval: 10s
```

### Scale-Down Behavior

1. **Data nodes**: the shards move to other nodes before the pods terminate.
2. **cluster_manager nodes**: the operator checks the quorum first and keeps at least 3 nodes.
3. **Coordinating nodes**: they store no shard, so no drain is needed.

### Example: Scaling Down Data Nodes

```bash
# Original configuration
nodePools:
  - name: data
    replicas: 5

# After update to replicas: 3
# 1. Operator detects scale-down (5 -> 3)
# 2. Allocations exclusion is set for data-3 and data-4
# 3. Shards relocate to remaining nodes
# 4. Once complete, StatefulSet is updated
# 5. Pods data-3 and data-4 are terminated
```

## Validation Rules

The operator validates the nodePool configuration:

| Rule                   | Description                                                |
| ---------------------- | ---------------------------------------------------------- |
| Mode Exclusivity       | Cannot set both `replicas` and `nodePools`                 |
| Cluster Manager Quorum | Minimum 3 cluster_manager nodes required                   |
| Data Node Minimum      | At least 1 data node required                              |
| Unique Names           | NodePool names must be unique                              |
| Valid Roles            | Only valid OpenSearch roles accepted                       |
| Name Format            | DNS-compatible names (lowercase alphanumeric with hyphens) |

## Sizing Guidelines

### Small Deployment (< 100 agents)

Use simple mode:

```yaml
indexer:
  replicas: 3
```

### Medium Deployment (100-500 agents)

```yaml
nodePools:
  - name: masters
    replicas: 3
    roles: [cluster_manager, data]
    storageSize: "100Gi"
```

### Large Deployment (500-2000 agents)

```yaml
nodePools:
  - name: masters
    replicas: 3
    roles: [cluster_manager]
    storageSize: "20Gi"
  - name: data
    replicas: 5
    roles: [data, ingest]
    storageSize: "500Gi"
```

### Enterprise Deployment (2000+ agents)

```yaml
nodePools:
  - name: masters
    replicas: 5
    roles: [cluster_manager]
    storageSize: "20Gi"
  - name: data-hot
    replicas: 5
    roles: [data, ingest]
    attributes: { temp: hot }
    storageSize: "1Ti"
    storageClass: "fast-nvme"
  - name: data-warm
    replicas: 3
    roles: [data]
    attributes: { temp: warm }
    storageSize: "5Ti"
    storageClass: "standard-ssd"
  - name: coord
    replicas: 3
    roles: [coordinating_only]
    storageSize: "10Gi"
```

## Monitoring NodePools

The cluster status reports each nodePool:

```yaml
status:
  indexer:
    topologyMode: advanced
    nodePoolStatuses:
      masters:
        phase: Running
        readyReplicas: 3
        replicas: 3
      data:
        phase: Running
        readyReplicas: 5
        replicas: 5
      coord:
        phase: Running
        readyReplicas: 2
        replicas: 2
```

## Removing a NodePool

When you remove a pool from `spec.indexer.nodePools`, the operator first moves its data to the remaining pools, then deletes its nodes.

1. **Preflight.** The cluster must be green. The remaining data nodes must hold all the data within 80% of their `storageSize`, and be numerous enough for every index's replicas. While a check fails, the pool keeps running and nothing moves. A `NodePoolRemovalBlocked` warning event says why.
2. **Drain.** The operator excludes the pool's nodes from shard allocation, and its cluster_manager nodes from voting (`NodePoolDraining` event). If shards remain and none is moving (disk watermarks, allocation filters), it raises a `NodePoolDrainStalled` warning.
3. **Scale-down.** Once the nodes hold no shard and the cluster is green, the operator scales the StatefulSet down (`NodePoolDrained`).
4. **Deletion.** Once the pods are gone, the operator deletes the StatefulSet, headless Service, ConfigMap and PodDisruptionBudget, and lifts the exclusions (`NodePoolDeleted`). It keeps the PVCs: delete them when you no longer need their data.

## Migrating Between Simple and Advanced Mode

Switching `spec.indexer` between `replicas` and `nodePools` migrates the running cluster in place, in either direction. It needs no downtime and no snapshot. The new nodes join the existing OpenSearch cluster, and OpenSearch moves the shards to them.

```yaml
# Before: simple mode
spec:
  indexer:
    replicas: 1
    storageSize: 50Gi

# After: replace replicas by nodePools
spec:
  indexer:
    nodePools:
      - name: hot
        replicas: 3
        roles: [cluster_manager, data, ingest]
        storageSize: 100Gi
```

The operator then runs these phases. It reports them in `status.indexerMigration` and as events on the WazuhCluster:

| Phase | What happens |
|-------|--------------|
| `Blocked` | Preflight checks run, and **nothing changes** while one fails. The failures appear in `status.indexerMigration.message` and an `IndexerMigrationBlocked` warning event. The checks run again every 30 seconds |
| `Joining` | The operator creates the new StatefulSets. Their nodes join the running cluster: they have no `cluster.initial_master_nodes` and use the cluster-wide headless Service as seed host |
| `TransferringClusterManager` | The operator excludes the old cluster_manager nodes from voting (`_cluster/voting_config_exclusions`). A new node is elected, and the quorum survives their removal |
| `Draining` | The operator excludes the old nodes from shard allocation (`cluster.routing.allocation.exclude._name`), and their shards move to the new nodes |
| `Removing` | Once the old nodes hold no shard and the cluster is green, the operator scales their StatefulSets down |
| `Completed` | The operator deletes the old StatefulSets (and old nodePool Services/ConfigMaps) and lifts the exclusions |

```bash
kubectl get wazuhcluster <name> -o jsonpath='{.status.indexerMigration}' | jq
kubectl get events --field-selector involvedObject.name=<name> | grep IndexerMigration
```

### Preflight checks

The migration starts only when all of these pass:

- The old StatefulSets have all their pods ready, and every running indexer pod belongs to the cluster the operator reaches. Nodes that bootstrapped a separate cluster are refused.
- The cluster is green, with no relocating, initializing or unassigned shard.
- The new topology declares at least one data node and one cluster_manager node.
- **Disk**: all the data, replicas included, fits within 80% of the new data nodes' `storageSize`, below OpenSearch's default 85% low disk watermark. The largest shard fits on one new data node.
- Every index's `number_of_replicas` (indices without `auto_expand_replicas`) can be placed: replicas + 1 ≤ new data nodes.
- No index has an `index.routing.allocation.require` or `include` filter. The new nodes may not match it, which would stop the drain.
- No voting configuration exclusion and no `cluster.routing.allocation.exclude._name` is set, and `cluster.routing.allocation.enable` allows allocation.

### Rolling back

Switch `spec.indexer` back during a migration to reverse it. The operator lifts the exclusions and starts a migration back to the declared topology, with its own preflight checks. It never removes data before moving it: until `Removing`, the old nodes still hold every shard they have not handed over.

### After the migration

- The operator keeps the volumes (PVCs) of the removed nodes. Delete them once you no longer need their data.
- Existing indices are spread over all the data nodes. To place them on `hot`/`warm` pools, set node attributes on the pools, and an ISM policy that sets `index.routing.allocation.require.<attribute>` (see [Shard Allocation Awareness](#shard-allocation-awareness)).
- The nodes created by the migration keep their "join" configuration (ConfigMap annotation `wazuh.com/indexer-join-existing-cluster`). The end of the migration therefore does not restart them.
- During the migration the indexer certificate covers the pods of both topologies.

## Troubleshooting

### Common Issues

**Issue**: NodePool stuck in Creating phase

- Check pod events: `kubectl describe pod <cluster>-indexer-<pool>-0`
- Verify storage class exists
- Check resource quotas

**Issue**: Cluster health yellow after scale-down

- Check that the index replica count fits the remaining data nodes
- Check that the drain completed
- Review the allocation exclusion settings

**Issue**: Validation error "replicas and nodePools are mutually exclusive"

- Remove either `spec.indexer.replicas` or `spec.indexer.nodePools`. You cannot set both.

### Debug Commands

```bash
# Check nodePool StatefulSets
kubectl get sts -l app.kubernetes.io/component=indexer

# View OpenSearch cluster health
kubectl exec <cluster>-indexer-<pool>-0 -- curl -k https://localhost:9200/_cluster/health

# Check shard allocation
kubectl exec <cluster>-indexer-<pool>-0 -- curl -k https://localhost:9200/_cat/shards

# View allocation settings
kubectl exec <cluster>-indexer-<pool>-0 -- curl -k https://localhost:9200/_cluster/settings
```

## Related Documentation

- [Drain Strategy](drain-strategy.md) - Safe scale-down operations
- [Volume Expansion](volume-expansion.md) - Storage management
- [Sizing Guide](sizing.md) - Resource recommendations
