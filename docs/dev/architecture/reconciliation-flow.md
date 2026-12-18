# Reconciliation Flow

This page describes the `WazuhCluster` (Wazuh 4.x) reconciliation loop. The Wazuh 5 loop lives in `controllers/wazuhclusterv5_controller.go` and `internal/wazuh5/`.

## Overview

The reconciliation loop runs when:

- A WazuhCluster resource is created, updated, or deleted
- A watched child resource (StatefulSet, Service, etc.) changes
- A watched content resource (WazuhRule, WazuhDecoder, WazuhCDBList, etc.) changes
- A requeue timer fires (default: 30 seconds)

## Main Reconciliation Flow

```mermaid
flowchart TD
    A["Reconcile() Entry Point<br/>(wazuhcluster_controller.go)"]
    B["1. Fetch WazuhCluster<br/>Get from cache · Handle not found"]
    C["2. Handle Deletion<br/>Check DeletionTimestamp · Run finalizers · Clean up resources"]
    D["3. Indexer Topology Migration<br/>Simple mode ↔ nodePools"]
    E["4. Reconcile Certificates<br/>Check CA/node certs expiry · Return cert hashes"]
    F["5. Reconcile Indexer<br/>Dry-run and scale-down drain · ConfigMap, Secrets, Service, StatefulSet"]
    G["6. Security Initialization<br/>After the indexer is up"]
    H["7. Reconcile Manager Master and Workers<br/>Worker drain · ConfigMap, Secrets, Service, StatefulSets"]
    I["8. Reconcile CronJobs<br/>Log rotation · Agent purge"]
    J["9. Reconcile Dashboard<br/>ConfigMap, Service, Deployment"]
    K["10. Credential Rotation<br/>Wazuh API and authd passwords"]
    L["11. Monitoring and Networking<br/>ServiceMonitors · Gateway API routes · Ingress · NetworkPolicy"]
    M["12. Rolling Restarts<br/>Quorum-safe indexer and manager restarts"]
    N["13. Update Status<br/>Set phase · Update component statuses · Set conditions"]
    O["14. Return Result<br/>Requeue after 30s · 5s with pending rollouts · 10s during rolling restarts"]

    A --> B --> C --> D --> E --> F --> G --> H --> I --> J --> K --> L --> M --> N --> O
```

## Certificate Reconciliation Sub-flow

```mermaid
flowchart TD
    RWH[ReconcileWithHashes]
    CA["reconcileCA()<br/>Check if CA secret exists · Check CA expiry<br/>Generate new CA if needed · Update secret"]
    IC["reconcileIndexerCerts()<br/>Check if secret exists · Check cert expiry<br/>Generate new certs signed by CA · Update secret"]
    MMC["reconcileManagerMasterCerts()<br/>Same pattern as indexer"]
    MWC["reconcileManagerWorkerCerts()<br/>Same pattern as indexer"]
    DC["reconcileDashboardCerts()<br/>Same pattern as indexer"]
    FC["reconcileFilebeatCerts()<br/>Same pattern as indexer"]
    RES["Return CertHashResult<br/>IndexerCertHash · ManagerMasterCertHash<br/>ManagerWorkerCertHash · DashboardCertHash"]

    RWH --> CA --> IC --> MMC --> MWC --> DC --> FC --> RES
```

## Spec Hash Change Detection

Each component computes a **spec hash** to detect configuration changes and trigger rolling updates.
When a tracked field changes, the hash changes and the operator updates the pod template annotation
of the StatefulSet or Deployment. StatefulSets use the `RollingUpdate` strategy by default, so
Kubernetes restarts their pods one by one when the pod template changes. The dashboard Deployment
gets a standard rolling restart.

### Tracked Fields by Component

**Manager Master** (`ManagerMasterSpecInput`):

- Version, Resources, StorageSize, Image
- NodeSelector, Tolerations, Affinity
- Env, EnvFrom
- Annotations, PodAnnotations
- ExtraConfig, ExtraVolumes, ExtraVolumeMounts
- MonitoringEnabled

**Manager Workers** (`ManagerWorkersSpecInput`):

- All of the above plus Replicas (no MonitoringEnabled)

**Indexer** (`IndexerSpecInput`):

- Version, Resources, StorageSize, JavaOpts, Image
- NodeSelector, Tolerations, Affinity
- Env, EnvFrom
- Annotations, PodAnnotations
- MonitoringEnabled

**Dashboard** (`DashboardSpecInput`):

- Version, Resources, Image
- NodeSelector, Tolerations, Affinity
- Env, EnvFrom
- Annotations, PodAnnotations

### Additional Change Detection

Reconcilers also detect changes through:

- **Config hash**: computed from ConfigMap data (ossec.conf, filebeat.yml, etc.)
- **Cert hash**: computed from the TLS certificate secrets
- **Annotation comparison**: `utils.HashMap()` compares StatefulSet and pod template annotations

## Credential Recovery Flow

PVCs can survive the deletion of a CR. The operator then detects the credential mismatch and recovers:

```mermaid
flowchart TD
    A["reconcileSecurityInitJob()<br/>Credential sync step"]
    B["PutJSON: Update admin password<br/>via OpenSearch REST API"]
    C{"Response status?"}
    D["Success (200)<br/>Update credentialsHash in status"]
    E["Auth error (401/403)<br/>PVC credential mismatch detected"]
    F["securityadmin.sh<br/>Push internal_users.yml via TLS admin cert<br/>(bypasses password auth)"]
    G{"securityadmin.sh<br/>succeeded?"}
    H["Restart dashboard deployment<br/>(patch annotation to break CrashLoopBackOff)"]
    I["Emit SecurityCredentialsRecovered event"]
    J["Return nil<br/>Next reconciliation will retry REST API"]
    K["Log error<br/>Return nil (will retry on next reconciliation)"]

    A --> B --> C
    C -->|200| D
    C -->|401/403| E --> F --> G
    G -->|Yes| H --> I --> J
    G -->|No| K
```

Key points:

- `securityadmin.sh` authenticates with the **TLS admin certificates**, so it does not need the old passwords.
- An annotation patch restarts the dashboard to get it out of CrashLoopBackOff.
- On the next reconciliation, the REST API call succeeds with the new passwords.

## Resource Creation Pattern

Each component follows the same pattern:

```go
func (r *Reconciler) reconcileComponent(ctx context.Context, cluster *v1.WazuhCluster) error {
    // 1. Build desired state
    desired := builder.NewComponentBuilder(cluster).Build()

    // 2. Set owner reference
    if err := ctrl.SetControllerReference(cluster, desired, r.Scheme); err != nil {
        return err
    }

    // 3. Get current state
    current := &corev1.Resource{}
    err := r.Get(ctx, client.ObjectKeyFromObject(desired), current)

    if errors.IsNotFound(err) {
        // 4a. Create if not exists
        return r.Create(ctx, desired)
    } else if err != nil {
        return err
    }

    // 4b. Update if changed
    if !reflect.DeepEqual(current.Spec, desired.Spec) {
        current.Spec = desired.Spec
        return r.Update(ctx, current)
    }

    return nil
}
```

The sketch above simplifies the update step. StatefulSets and Deployments are not replaced as a whole: server-defaulted immutable fields would make the update fail. The reconcilers read the current object and merge the mutable fields into it with `patch.MergeStatefulSetUpdate` and `patch.MergeDeploymentUpdate` (`internal/shared/patch/merge.go`).

## Requeue Behavior

| Situation                  | Requeue Delay       |
| -------------------------- | ------------------- |
| Successful reconciliation  | 30 seconds          |
| Pending rollout            | 5 seconds           |
| Rolling restart or drain   | 10 seconds          |
| Component not ready        | 10 seconds          |
| Transient error            | Exponential backoff |
| Certificate renewal needed | Immediate           |

## Watched Resources

The controller watches:

- WazuhCluster (primary)
- StatefulSets, Deployments, Services, ConfigMaps, Secrets and Ingresses (owned)
- HTTPRoutes, TCPRoutes and UDPRoutes (owned, when the Gateway API CRDs are installed)
- Key indexer Secrets, even when another tool such as Helm owns them
- WazuhRule, WazuhDecoder, WazuhAgentGroup, WazuhIntegration, WazuhCDBList, WazuhActiveResponse and OpenSearchAuthConfig

A change to any watched resource triggers a reconciliation.

## Status Updates

The controller updates the status at the end of each reconciliation:

```go
cluster.Status.Phase = v1.ClusterPhaseRunning
cluster.Status.Manager = &v1.ComponentStatus{
    Phase:         "Running",
    ReadyReplicas: 3,
    Replicas:      3,
}
// ... other components

if err := r.Status().Update(ctx, cluster); err != nil {
    return ctrl.Result{}, err
}
```

## Error Handling

```go
// Transient error - requeue with backoff
if isTransient(err) {
    return ctrl.Result{RequeueAfter: 10 * time.Second}, nil
}

// Permanent error - update status and don't requeue
cluster.Status.Phase = v1.ClusterPhaseFailed
cluster.Status.Conditions = append(cluster.Status.Conditions, metav1.Condition{
    Type:    "Ready",
    Status:  metav1.ConditionFalse,
    Reason:  "ReconcileError",
    Message: err.Error(),
})
r.Status().Update(ctx, cluster)
return ctrl.Result{}, nil
```
