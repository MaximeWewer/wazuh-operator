# Drain Strategy for Safe Scale-Down

When you scale down a StatefulSet, the Wazuh Operator drains the departing pods first, so you lose no data and keep the service up.

This page covers `WazuhCluster` (Wazuh 4.x). `WazuhClusterV5` drains its workers and indexer nodes its own way: see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

When you scale down a Wazuh cluster, the operator:

1. **Indexer scale-down**: relocates the OpenSearch shards off the nodes being removed.
2. **Manager scale-down**: waits for the event queues of the departing workers to empty.
3. **Dashboard protection**: keeps a PodDisruptionBudget so the dashboard never goes fully down.

## Configuration

### Basic Drain Configuration

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: my-cluster
spec:
  drain:
    # Enable dry-run mode to preview changes
    dryRun: false

    # Indexer drain settings
    indexer:
      timeout: 30m
      healthCheckInterval: 10s
      minGreenHealthTimeout: 5m

    # Manager drain settings
    manager:
      timeout: 15m
      queueCheckInterval: 5s
      gracePeriod: 30s

    # Retry settings for failed operations
    retry:
      maxAttempts: 3
      initialDelay: 5m
      backoffMultiplier: "2.0"
      maxDelay: 30m
```

### Indexer Drain Configuration

| Field                   | Default | Description                               |
| ----------------------- | ------- | ----------------------------------------- |
| `enabled`               | true    | Relocate shards before pod termination. On unless set to `false`, also without a `drain` block |
| `timeout`               | 30m     | Maximum time to wait for shard relocation |
| `healthCheckInterval`   | 10s     | Interval between shard status checks      |
| `minGreenHealthTimeout` | 5m      | Wait for green cluster health before the drain |

### Manager Drain Configuration

| Field                | Default | Description                          |
| -------------------- | ------- | ------------------------------------ |
| `enabled`            | true    | Drain the queues before pod termination |
| `timeout`            | 15m     | Maximum time to wait for queue drain |
| `queueCheckInterval` | 5s      | Interval between queue depth checks  |
| `gracePeriod`        | 30s     | Wait time after queue is empty       |

### Retry Configuration

| Field               | Default | Description                             |
| ------------------- | ------- | --------------------------------------- |
| `maxAttempts`       | 3       | Maximum retry attempts before giving up |
| `initialDelay`      | 5m      | Initial delay before first retry        |
| `backoffMultiplier` | `"2.0"` | Exponential backoff factor (a string)   |
| `maxDelay`          | 30m     | Maximum delay between retries           |

## Indexer Drain Process

When you reduce the indexer replicas, the operator:

1. **Detects the scale-down**: the requested replicas are below the current count.
2. **Checks the remaining nodes**: the cluster is green with no shard moving, the remaining data nodes can hold the replicas of every index (`number_of_replicas` + 1 nodes) and have the disk space for the data, and no other operation set an allocation exclusion.
3. **Sets the exclusions**: OpenSearch stops allocating shards to all the removed nodes at once, and the cluster-manager eligible ones leave the voting configuration.
4. **Monitors relocation**: it tracks the shards moving to the remaining nodes.
5. **Verifies completion**: no shard remains on the excluded nodes.
6. **Allows pod removal**: the StatefulSet scales down.
7. **Lifts the exclusions**: once the removed pods are gone, not before, so no shard moves back onto them.

Until the drain completes, the indexer StatefulSet keeps its current replicas; the rest of the cluster keeps reconciling. A failed pre-check, an unreachable OpenSearch, an unreadable shard count or a failed drain holds the scale-down, with a `IndexerScaleDownHeld` or `DrainFailed` warning event and a message in `status.drain.indexer`; a failed drain starts again on a later reconcile. Restoring the replicas during the drain cancels it and lifts its exclusions. In `nodePools` mode one pool drains at a time: a second pool scaling down waits for the first one's pods to be gone.

To scale down without moving the shards, set `spec.drain.indexer.enabled: false`.

### Example: Scale from 3 to 2 Indexers

```yaml
# Before
spec:
  indexer:
    replicas: 3

# After (triggers drain)
spec:
  indexer:
    replicas: 2
```

The operator then:

1. Excludes `<cluster>-indexer-2` from shard allocation and from the voting configuration.
2. Waits until all shards have left `<cluster>-indexer-2`.
3. Lets the StatefulSet terminate `<cluster>-indexer-2`.
4. Lifts the exclusions once the pod is gone.

From 3 to 1, `<cluster>-indexer-1` and `<cluster>-indexer-2` are drained together. This needs indices with no replica (or `auto_expand_replicas`), as one data node remains.

## Manager Drain Process

When you reduce the manager worker replicas, the operator:

1. **Detects the scale-down**: the requested worker replicas are below the current count.
2. **Records the queue depth**: Wazuh has no drain mode, so the worker keeps processing events.
3. **Monitors the queue**: it tracks the pending events through the Wazuh API.
4. **Verifies the queue is empty**: all events are processed.
5. **Applies the grace period**: it waits for in-flight processing to finish.
6. **Allows pod removal**: the StatefulSet can now remove the worker.

### Example: Scale from 2 to 1 Workers

```yaml
# Before
spec:
  manager:
    workers:
      replicas: 2

# After (triggers drain)
spec:
  manager:
    workers:
      replicas: 1
```

## Dashboard PDB Protection

The operator creates a PodDisruptionBudget for the dashboard pods. It keeps the dashboard up during voluntary disruptions such as node drains and upgrades.

### Configuration

```yaml
spec:
  dashboard:
    replicas: 2
    podDisruptionBudget:
      enabled: true
      minAvailable: 1
```

### Behavior

- **Default**: the operator creates the PDB when the dashboard is configured.
- **minAvailable**: at least this many dashboard pods stay available (default 1).
- **Disable**: set `enabled: false`. If you set `podDisruptionBudget`, also set `enabled: true`, or the PDB is not created.

## Dry-Run Mode

Check whether a scale-down can succeed before you run it:

```yaml
spec:
  drain:
    dryRun: true
```

### Dry-Run Results

The operator reports the latest result in the cluster status:

```yaml
status:
  drain:
    lastDryRun:
      feasible: true
      evaluatedAt: "2025-01-15T10:30:00Z"
      component: indexer
      blockers: []
      warnings: []
      estimatedDuration: "5m0s"
```

### Dry-Run Events

The operator also emits each result as an event:

```bash
kubectl get events -n wazuh --field-selector reason=DryRunResult
```

## Monitoring

### Prometheus Metrics

| Metric                                         | Type      | Description                      |
| ---------------------------------------------- | --------- | -------------------------------- |
| `wazuh_operator_drain_operations_total`        | Counter   | Total drain operations by result |
| `wazuh_operator_drain_duration_seconds`        | Histogram | Drain operation duration         |
| `wazuh_operator_drain_in_progress`             | Gauge     | Whether drain is active          |
| `wazuh_operator_drain_progress_percent`        | Gauge     | Current drain progress (0-100)   |
| `wazuh_operator_drain_phase`                   | Gauge     | Current drain phase (numeric)    |
| `wazuh_operator_drain_rollbacks_total`         | Counter   | Total rollback operations        |
| `wazuh_operator_drain_retries_total`           | Counter   | Total retry operations           |
| `wazuh_operator_drain_indexer_shard_count`     | Gauge     | Shards per indexer node          |
| `wazuh_operator_drain_manager_queue_depth`     | Gauge     | Queue depth per manager          |

### Kubernetes Events

The operator emits events at each stage:

| Event            | Description                  |
| ---------------- | ---------------------------- |
| `DrainStarted`   | Drain operation initiated    |
| `DrainProgress`  | Progress milestone reached   |
| `DrainCompleted` | Drain completed successfully |
| `DrainFailed`    | Drain operation failed       |
| `DrainRollback`  | Rollback initiated           |
| `DrainRetry`     | Retry scheduled              |
| `DrainTimeout`   | Drain timed out              |
| `DrainMaxRetries` | Retries exhausted, manual action needed |
| `DryRunResult`   | Dry-run evaluation completed |

## Automatic Rollback and Retry

### Rollback Behavior

If a drain fails, the operator:

1. **Rolls back**: restores the previous replica count.
2. **Clears exclusions**: removes the OpenSearch allocation exclusions.
3. **Emits an event**: reports the rollback as a Kubernetes event.
4. **Updates the status**: records the failure details in the cluster status.

### Retry Behavior

After a rollback, the operator schedules retries:

1. **Exponential backoff**: the delay grows with each attempt.
2. **Maximum attempts**: it stops after `maxAttempts`. You must then intervene.
3. **Status tracking**: the status shows the attempt number and the next retry time.

### Example Status During Retry

```yaml
status:
  drain:
    indexer:
      phase: Pending
      attemptCount: 2
      message: "timeout waiting for shard relocation"
      nextRetryTime: "2025-01-15T10:45:00Z"
```

## Troubleshooting

### Drain Stuck

If the drain takes too long:

1. Check OpenSearch cluster health: `GET _cluster/health`
2. Check shard allocation status: `GET _cat/shards?v`
3. Verify node exclusion settings: `GET _cluster/settings`
4. Check operator logs for errors

### Rollback Triggered

If rollbacks keep happening:

1. Check that the remaining nodes can hold all the shards
2. Verify network connectivity between nodes
3. Check for disk space issues
4. Review OpenSearch logs for errors

### PDB Blocking Operations

If the PDB blocks cluster operations:

1. Check PDB status: `kubectl get pdb -n wazuh`
2. Verify dashboard pod health
3. Temporarily disable PDB if needed for maintenance

## Best Practices

1. **Dry-run first**: run a dry-run before any production scale-down.
2. **Scale gradually**: on large clusters, remove one replica at a time.
3. **Watch the operation**: follow the metrics and events during the scale-down.
4. **Check capacity**: the remaining nodes must hold all the data.
5. **Tune retries**: adapt the retry settings to your environment.
