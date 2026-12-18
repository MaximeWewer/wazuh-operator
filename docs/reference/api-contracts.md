# API Contracts - Controllers & Reconcilers

## Overview

The Wazuh Operator implements **36 Kubernetes controllers** (`controllers/*_controller.go`). Each watches Custom Resources and reconciles them to their desired state. Together they manage **40 Custom Resource Definitions (CRDs)**: 31 in `resources.wazuh.com/v1` and 9 Wazuh 5 kinds in `resources.wazuh.com/v1alpha1` (alpha).

## Controller Architecture

### Main Controller

**controllers/wazuhcluster_controller.go** - `WazuhClusterReconciler`

The main controller of a Wazuh 4.x cluster. It manages the whole cluster lifecycle.

**Responsibilities**:

- Orchestrates manager, indexer, and dashboard components
- Manages TLS certificates with hot reload
- Handles monitoring integration (ServiceMonitors/PodMonitors)
- Implements drain strategy for safe scale-down operations
- Delegates to specialized helper reconcilers

**Reconciliation Flow**:

1. Fetch the WazuhCluster CR
2. Handle deletion with finalizers
3. Migrate the indexer topology if needed (simple mode ↔ nodePools)
4. Reconcile certificates (CertificateReconciler)
5. Check indexer scale-down drain, then reconcile the indexer (IndexerReconciler)
6. Initialize OpenSearch security
7. Check worker scale-down drain (WorkerReconciler), then reconcile manager master + workers (ClusterReconciler)
8. Reconcile the log rotation and agent purge CronJobs
9. Reconcile the dashboard (DashboardReconciler)
10. Rotate Wazuh API and authd credentials
11. Reconcile monitoring, Gateway API routes, Ingresses and NetworkPolicies
12. Orchestrate quorum-safe rolling restarts
13. Update status conditions
14. Requeue based on state (normal: 30s, pending rollout: 5s, rolling restart or drain: 10s)

**Helper Reconcilers**:

- `ClusterReconciler`: manager master + worker orchestration (ConfigMaps, Services, StatefulSets, spec hash change detection)
- `CertificateReconciler`: TLS certificate generation and renewal
- `IndexerReconciler`: OpenSearch indexer management
- `DashboardReconciler`: dashboard deployment
- `WorkerReconciler`: worker drain operations (CheckScaleDownDrain, EvaluateDrainFeasibility)
- `MonitoringReconciler`: Prometheus integration
- `GatewayReconciler`, `IngressReconciler`: exposure through Gateway API routes and Ingresses

> **Note**: ClusterReconciler handles all the manager and worker logic of a WazuhCluster.

**RBAC Permissions**:

- WazuhCluster CRs (full access)
- StatefulSets, Deployments (full access)
- Services, ConfigMaps, Secrets (full access)
- PVCs (read + patch for volume expansion)
- ServiceMonitors (Prometheus integration)
- PodDisruptionBudgets (HA)
- RBAC roles/rolebindings

---

## Wazuh Configuration Controllers (9)

### WazuhRule Controller

**controllers/wazuhrule_controller.go**

Manages Wazuh detection rules declaratively.

**Reconciliation**:

1. Validate rule XML
2. Fetch target WazuhCluster
3. Create/update ConfigMap with rules
4. Mount ConfigMap to manager pods at `/var/ossec/etc/rules/`
5. Trigger rule reload via API (no pod restart)

**Targeting**:

- `all`: All manager nodes
- `master`: Master only
- `workers`: Workers only

**Priority**: the operator applies higher-priority rules later (overlay pattern)

### WazuhDecoder Controller

**controllers/wazuhdecoder_controller.go**

Manages Wazuh log decoders declaratively.

**Reconciliation**:

1. Validate decoder XML
2. Fetch target WazuhCluster
3. Create/update ConfigMap with decoders
4. Mount ConfigMap to manager pods at `/var/ossec/etc/decoders/`
5. Trigger decoder reload via API

### WazuhIntegration Controller

**controllers/wazuhintegration_controller.go**

Provisions Wazuh custom integrations (external API forwarding) declaratively.

**Reconciliation**:

1. Validate name/script (shebang, `custom-` prefix forced)
2. Create/update ConfigMap holding the script (`custom-<name>[.<ext>]`)
3. Resolve `hookURL`/`apiKey` from Secrets in the target cluster namespace
4. Mount the script read-only into `/var/ossec/integrations/` (`root:wazuh` 0750 via DefaultMode + fsGroup)
5. Inject the `<integration>` block into ossec.conf and roll the targeted manager pods (integratord reads config at start)

**Targeting**: `all` / `master` / `workers`

### WazuhCDBList Controller

**controllers/wazuhcdblist_controller.go**

Manages Wazuh CDB lists (key/value lookup files) declaratively.

**Reconciliation**:

1. Validate list name and content source (exactly one of `entries` / `content` / `source`)
2. Resolve the content: render inline entries, or fetch the URL (with `refreshInterval`, `timeout`, auth headers, TLS options) and run the `format` converter (`cdb` / `iplist` / `keylist`) after `skipLines`
3. Create/update ConfigMap holding `/var/ossec/etc/lists/<listName>`
4. Mount it read-only into `/var/ossec/etc/lists/` and auto-inject `<list>etc/lists/<listName></list>` into ossec.conf
5. Adding or removing a list rolls the targeted manager pods. A content change of a list directly under `etc/lists` (ConfigMap or init-fetch delivery) does not restart the pods. The operator uploads it to the master through the Wazuh API and loads it with one ruleset reload (`PUT /cluster/analysisd/reload`, Wazuh 4.13+)

**Targeting**: `all` / `master` / `workers`

### WazuhActiveResponse Controller

**controllers/wazuhactiveresponse_controller.go**

Provisions custom active response scripts and their triggers declaratively.

**Reconciliation**:

1. Validate name/script (shebang), `location`/`agentID` coupling, trigger presence, and command-name uniqueness across overlapping clusters
2. Create/update ConfigMap holding the script (`<name>[.<ext>]`)
3. Mount it executable into `/var/ossec/active-response/bin/` (`root:wazuh` 0750 via DefaultMode + fsGroup)
4. Inject the `<command>` + `<active-response>` blocks into ossec.conf and roll the targeted manager pods

**Targeting**: `all` / `master` / `workers`

### WazuhCertificate Controller

**controllers/wazuhcertificate_controller.go**

Manages TLS certificates with auto-generation and renewal.

**Reconciliation**:

1. Check existing certificates
2. Generate CA if missing
3. Generate node certificates (indexer, manager, dashboard, filebeat)
4. Store in Secrets
5. Monitor expiry and renew automatically
6. Trigger hot reload (Wazuh 4.9+) or rolling restart

**Certificate Types**:

- Root CA
- Admin certificate (for security plugin)
- Node certificates (per component)
- Filebeat certificate

**Renewal**:

- Automatic renewal N days before expiry (default: 30 days)
- Configurable renewal threshold
- Non-blocking rollouts (production mode)

### WazuhFilebeat Controller

**controllers/wazuhfilebeat_controller.go**

Manages Filebeat configuration for log forwarding.

**Reconciles**:

- ConfigMap (filebeat.yml)
- Index templates (sent to OpenSearch)
- Ingest pipelines (sent to OpenSearch)

### WazuhAgentGroup Controller

**controllers/wazuhagentgroup_controller.go**

Manages Wazuh agent groups declaratively.

**Reconciles**:

- ConfigMap mounting shared group files under `/var/ossec/etc/shared/<groupName>/`
- `agent.conf` (XML agent configuration) and extra files (e.g. `ar.conf`, `rootcheck.txt`)
- Group lifecycle on the manager (create/update/delete)

### WazuhAgentGroupAssignment Controller

**controllers/wazuhagentgroupassignment_controller.go**

Assigns agents to groups by name or OS through the Wazuh API. An admission webhook validates the spec.

**Reconciles**:

- Agent-to-group assignments, re-checked every `reconcileIntervalSeconds`

---

## Wazuh Backup/Restore Controllers (2)

### WazuhBackup Controller

**controllers/wazuhbackup_controller.go**

Manages Wazuh Manager backups to S3/MinIO.

**Reconciles**:

- CronJob (for scheduled backups) or Job (for one-shot)
- Backups components: agent keys, FIM database, agent database, integrations, alert logs
- Stores as tar.gz in S3/MinIO bucket
- Applies retention policy

**Backup Process**:

1. Create backup Job/CronJob
2. Job mounts manager PVC
3. Tar selected components from `/var/ossec/`
4. Upload to S3/MinIO with configured prefix
5. Update backup status

### WazuhRestore Controller

**controllers/wazuhrestore_controller.go**

Restores Wazuh Manager data from S3/MinIO.

**Reconciles**:

- Restore Job
- Optional pre-restore backup (safety net)
- Stop manager during restore, restart after

**Restore Process**:

1. (Optional) Create pre-restore backup
2. Scale manager to 0 replicas
3. Download tar.gz from S3/MinIO
4. Extract to `/var/ossec/`
5. Scale manager back up
6. Update restore status

---

## Wazuh API RBAC Controllers (2)

These controllers interact with the Wazuh Manager API (`/security/...`) to manage API access control.

### WazuhRole Controller

**controllers/wazuhrole_controller.go**

Manages Wazuh API roles, RBAC policies and auth-context matcher rules.

**Reconciles**:

- Wazuh API role (`roleName`, defaults to `metadata.name`)
- Inline RBAC policies linked to the role
- Auth-context matcher rules (used with `run_as` to map a dashboard user onto the role)
- Targets one or more clusters via `clusterRefs` (cross-namespace)

### WazuhUser Controller

**controllers/wazuhuser_controller.go**

Manages internal Wazuh API users and their role assignments.

**Reconciles**:

- Wazuh API user (`username`, defaults to `metadata.name`)
- Password sourced from `passwordSecret`
- Role assignments (`roles`) and `allowRunAs` impersonation flag

---

## OpenSearch Security Controllers (6)

All OpenSearch security controllers interact with the OpenSearch Security Plugin API (`/_plugins/_security/api/`).

### OpenSearchUser Controller

**controllers/opensearchuser_controller.go**

**API Endpoint**: `PUT /_plugins/_security/api/internalusers/{username}`

**Reconciles**:

- Create/update user in OpenSearch
- Hash password from Secret
- Set backend roles and attributes

### OpenSearchRole Controller

**controllers/opensearchrole_controller.go**

**API Endpoint**: `PUT /_plugins/_security/api/roles/{role}`

**Reconciles**:

- Create/update role with cluster/index permissions
- Define allowed actions per index pattern
- Set tenant permissions

### OpenSearchRoleMapping Controller

**controllers/opensearchrolemapping_controller.go**

**API Endpoint**: `PUT /_plugins/_security/api/rolesmapping/{role}`

**Reconciles**:

- Map backend roles to OpenSearch roles
- Map users to roles
- Host-based mapping

### OpenSearchActionGroup Controller

**controllers/opensearchactiongroup_controller.go**

**API Endpoint**: `PUT /_plugins/_security/api/actiongroups/{group}`

**Reconciles**:

- Create reusable action groups
- Bundle permissions for easy role assignment

### OpenSearchTenant Controller

**controllers/opensearchtenant_controller.go**

**API Endpoint**: `PUT /_plugins/_security/api/tenants/{tenant}`

**Reconciles**:

- Create multi-tenancy tenants
- Isolate dashboards and visualizations

### OpenSearchAuthConfig Controller

**controllers/opensearchauthconfig_controller.go**

Manages OpenSearch authentication configuration (LDAP, OIDC, SAML).

**Reconciles**:

- Update `config.yml` in security plugin
- Configure authentication domains
- Reload security configuration

---

## OpenSearch Index Management Controllers (5)

### OpenSearchIndex Controller

**controllers/opensearchindex_controller.go**

**API Endpoint**: `PUT /{index}`

**Reconciles**:

- Create index with settings (shards, replicas, refresh interval)
- Define mappings
- Set aliases

### OpenSearchIndexTemplate Controller

**controllers/opensearchindextemplate_controller.go**

**API Endpoint**: `PUT /_index_template/{template}`

**Reconciles**:

- Create composable index templates
- Define index patterns and priority
- Include component templates

### OpenSearchComponentTemplate Controller

**controllers/opensearchcomponenttemplate_controller.go**

**API Endpoint**: `PUT /_component_template/{template}`

**Reconciles**:

- Create reusable template components
- Share settings/mappings across index templates

### OpenSearchISMPolicy Controller

**controllers/opensearchpolicy_controller.go**

**API Endpoint**: `PUT /_plugins/_ism/policies/{policy}`

**Reconciles**:

- Create Index State Management policies
- Define states, transitions, actions (rollover, delete, snapshot)
- Attach to indices

### OpenSearchSnapshotPolicy Controller

**controllers/opensearchsnapshotpolicy_controller.go**

**API Endpoint**: `PUT /_plugins/_sm/policies/{policy}`

**Reconciles**:

- Create automated snapshot policies
- Schedule snapshots with cron expressions
- Apply retention rules

---

## OpenSearch Backup/Restore Controllers (3)

### OpenSearchSnapshotRepository Controller

**controllers/opensearchsnapshotrepository_controller.go**

**API Endpoint**: `PUT /_snapshot/{repository}`

**Reconciles**:

- Register snapshot repositories (S3, MinIO, Azure, FS)
- Verify repository accessibility
- Configure bucket, endpoint, credentials

### OpenSearchSnapshot Controller

**controllers/opensearchsnapshot_controller.go**

**API Endpoint**: `PUT /_snapshot/{repository}/{snapshot}`

**Reconciles**:

- Trigger manual snapshots
- Auto-generate snapshot names with timestamps
- Monitor snapshot progress
- Update status with completion/failure

### OpenSearchRestore Controller

**controllers/opensearchrestore_controller.go**

**API Endpoint**: `POST /_snapshot/{repository}/{snapshot}/_restore`

**Reconciles**:

- Restore indices from snapshots
- Rename indices during restore (pattern + replacement)
- Close indices before restore if needed
- Monitor restore progress

---

## OpenSearch Alerting and Dashboards Controllers (3)

### OpenSearchMonitor and OpenSearchNotificationChannel Controllers

**controllers/opensearchalerting_controller.go**

**Reconciles**:

- Alerting monitors through the OpenSearch Alerting API
- Notification channels through the OpenSearch Notifications API

### OpenSearchDashboardObject Controller

**controllers/opensearchdashboardobject_controller.go**

**Reconciles**:

- Saved objects imported from an NDJSON export into a Dashboards tenant
- Periodic re-import (`resyncInterval`) and pruning of removed objects

---

## Wazuh 5 Controllers (6, alpha)

These controllers serve the `v1alpha1` kinds. Their logic lives in `internal/wazuh5/`.

### WazuhClusterV5 Controller

**controllers/wazuhclusterv5_controller.go**

Deploys Wazuh 5 clusters (indexer, manager, dashboard). It requeues every 20s while the cluster progresses and every 5 minutes once it is ready.

### WazuhEnrollmentToken Controller

**controllers/wazuhenrollmenttoken_controller.go**

Keeps a Wazuh 5 agent enrollment token in a Secret.

### WazuhBackupV5 and WazuhRestoreV5 Controllers

**controllers/wazuhbackupv5_controller.go**, **controllers/wazuhrestorev5_controller.go**

Back up Wazuh 5 managers with Jobs. A restore stops the master, runs the restore Job on the master volume, then starts the master again.

### WazuhContentV5 Controller

**controllers/wazuhcontentv5_controller.go**

Writes the `WazuhIntegrationV5`, `WazuhKVDB`, `WazuhDecoderV5` and `WazuhRuleV5` objects of a cluster to the Content Manager of its indexer. It handles one cluster per request, in dependency order, then promotes the content to the custom space.

### WazuhMigration Controller

**controllers/wazuhmigration_controller.go**

Moves the agent identities of a Wazuh 4.14 cluster to a Wazuh 5 cluster. It stops the 4.14 managers, exports from the 4.14 master volume, imports into the Wazuh 5 master, restarts it, then checks the result.

---

## Reconciliation Patterns

### Standard Reconciliation Loop

```go
func (r *Reconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
    // 1. Fetch the Custom Resource
    resource := &v1.MyResource{}
    if err := r.Get(ctx, req.NamespacedName, resource); err != nil {
        return ctrl.Result{}, client.IgnoreNotFound(err)
    }

    // 2. Handle deletion (finalizers)
    if resource.DeletionTimestamp != nil {
        return r.handleDeletion(ctx, resource)
    }

    // 3. Add finalizer if missing
    if !controllerutil.ContainsFinalizer(resource, finalizer) {
        controllerutil.AddFinalizer(resource, finalizer)
        return ctrl.Result{}, r.Update(ctx, resource)
    }

    // 4. Reconcile desired state
    if err := r.reconcileResources(ctx, resource); err != nil {
        r.updateStatusCondition(resource, "Ready", "False", err.Error())
        return ctrl.Result{RequeueAfter: 30*time.Second}, err
    }

    // 5. Update status
    r.updateStatusCondition(resource, "Ready", "True", "Reconciliation successful")

    // 6. Requeue
    return ctrl.Result{RequeueAfter: 30*time.Second}, nil
}
```

### Status Update Pattern

All controllers update their status conditions following Kubernetes conventions:

```go
condition := metav1.Condition{
    Type:               "Ready",
    Status:             metav1.ConditionTrue,  // or False/Unknown
    ObservedGeneration: resource.Generation,
    LastTransitionTime: metav1.Now(),
    Reason:             "ReconciliationSucceeded",
    Message:            "All resources reconciled successfully",
}
```

### Finalizer Pattern

Controllers use finalizers to clean up on deletion:

```go
if resource.DeletionTimestamp != nil {
    if controllerutil.ContainsFinalizer(resource, finalizer) {
        // Cleanup external resources
        if err := r.cleanupResources(ctx, resource); err != nil {
            return ctrl.Result{}, err
        }

        // Remove finalizer
        controllerutil.RemoveFinalizer(resource, finalizer)
        return ctrl.Result{}, r.Update(ctx, resource)
    }
    return ctrl.Result{}, nil
}
```

## Common Requeue Intervals

- **Normal reconciliation**: 30 seconds (WazuhCluster)
- **Rollout in progress**: 5 seconds
- **Drain or rolling restart in progress**: 10 seconds
- **WazuhClusterV5**: 20 seconds while progressing, 5 minutes once ready
- **Error/retry**: Exponential backoff (controller-runtime default)

## Metrics

Controllers export Prometheus metrics through `internal/metrics/`, among them:

- `wazuh_operator_reconciler_reconciliations_total`: total reconciliation count
- `wazuh_operator_reconciler_errors_total`: error count
- `wazuh_operator_reconciler_reconciliation_duration_seconds`: reconciliation duration

## RBAC Requirements

Controllers require RBAC permissions for:

- Custom Resources (full CRUD)
- Status subresources (update)
- Finalizers (update)
- Managed Kubernetes resources (StatefulSets, Services, ConfigMaps, Secrets, etc.)

The `+kubebuilder:rbac` comments in the controller files define the RBAC markers. `make manifests` generates `config/rbac/role.yaml` from them.
