# Wazuh Manager API RBAC (`WazuhRole` / `WazuhUser`)

[![Who sees what, declared](../../assets/videos/03-access-as-code.webp)](../../assets/videos/03-access-as-code.mp4)

*Indexer and Manager API access declared as CRDs (20s). Click for the full-resolution MP4 with sound.*

The Wazuh dashboard talks to two backends:

- the **OpenSearch indexer**, governed by `OpenSearchRole` and `OpenSearchUser`
  (index reads, dashboard tenants);
- the **Wazuh Manager API** (port 55000), which governs the management menus
  (Management, Rules, Decoders, Agents config, Server management, Dev Tools…).

By default the dashboard reaches the Manager API as a single shared admin API
user (`run_as: false`). **Every** logged-in dashboard user can then see and edit
the management menus, whatever their OpenSearch role. To restrict those menus
per user, map the authenticated identity onto a Wazuh **API** role.

The operator manages Wazuh API RBAC through two CRDs. Both push to the Manager
API and reconcile each target cluster:

| CRD | Purpose |
|-----|---------|
| `WazuhRole` (`wrole`) | A Wazuh API role with inline **policies** (actions/resources/effect) and inline auth-context **rules** (run_as mapping). |
| `WazuhUser` (`wuser`) | An internal Wazuh API user (username + password from a Secret) linked to one or more roles. |

### Wazuh 5

`WazuhRole` and `WazuhUser` also target Wazuh 5 clusters. Set `kind: WazuhClusterV5`
in the `clusterRefs` entry; the default is `WazuhCluster`. See
[Cluster references](../CRD-REFERENCE.md#cluster-references) and
[WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Enabling run_as (opt-in)

With `run_as`, the dashboard forwards the logged-in identity's authentication
context to the Manager API, where **rules** map it to a role. It is **off by
default**. You enable it per dashboard API endpoint in the `WazuhCluster` spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh-cluster
  namespace: wazuh
spec:
  dashboard:
    wazuhPlugin:
      defaultApiEndpoint:
        runAs: true          # <- enable run_as
```

This one field is enough. The operator then:

- sets the `RUN_AS` env var on the dashboard container, so the effective
  `wazuh.yml` renders `run_as: true`. The value is part of the deployment spec
  hash, so the dashboard rolls out;
- sets `allow_run_as: true` on the dashboard's Manager API user, which permits
  impersonation. This step is best-effort (`DashboardReconciler.ensureAPIUserRunAs`).

Setting `runAs` back to `false` reverts both. The `allowRunAs` field on a
`WazuhUser` is unrelated: it governs impersonation for that *direct* API user,
not for the dashboard's shared user.

## Read-only dashboard user (run_as flow)

1. Enable `runAs: true` (above).
2. Create a `WazuhRole` with read-only policies and an auth-context rule that
   matches your OpenSearch dashboard viewer. The full manifest is in
   [`examples/wazuh-rbac/wazuhrole-viewer.yaml`](../examples/wazuh-rbac/wazuhrole-viewer.yaml):

   ```yaml
   kind: WazuhRole
   spec:
     clusterRefs: [{name: wazuh-cluster, namespace: wazuh}]
     policies:
       - name: wazuh-api-viewer-rules
         effect: allow
         actions: [rules:read]
         resources: ["rule:file:*"]      # typed resource - see note below
       - name: wazuh-api-viewer-agents
         effect: allow
         actions: [agent:read]
         resources: ["agent:id:*", "agent:group:*"]
       # ... one policy per resource type (mirrors built-in "readonly")
     rules:
       - name: map-viewers
         body: { FIND: { user_name: test-viewer } }
   ```

The CR `metadata.name` (or `spec.roleName`) becomes the Wazuh API role name.
Reserved Wazuh roles, policies and rules (ID < 100) are immutable. The operator
never modifies or deletes them, and reports a name collision with a reserved
object as `Failed`. Use distinct names.

[`examples/wazuh-rbac/wazuhrole-admin.yaml`](../examples/wazuh-rbac/wazuhrole-admin.yaml)
shows the admin counterpart. The built-in `administrator` role is reserved and
cannot take custom rules, so run_as admins need a dedicated role that lists the
full typed action set.

### Resource typing (important)

Wazuh API resources are **typed per action**. The dashboard checks each
section's permission against the *specific* resource. The raw API accepts a
generic `"*:*:*"` resource for some actions, but it **fails the dashboard's
section checks**. For example, the dashboard checks `rules:read` against
`rule:file:*`, `security:read` against `user:id:*` and `role:id:*`, and
`agent:read` against `agent:id:*`/`agent:group:*`. Always use the typed resource
for each action. The viewer and admin examples mirror the action→resource pairs
of the built-in `readonly` and `administrator` roles. To list those pairs:

```bash
# readonly = role_ids=2, administrator = role_ids=1
GET /security/roles?role_ids=2   # then GET /security/policies?policy_ids=<its policies>
```

## Direct API user (no dashboard)

For scripts and integrations, create a `WazuhUser` with a password Secret and
the roles to assign (see
[`examples/wazuh-rbac/wazuhuser-basic.yaml`](../examples/wazuh-rbac/wazuhuser-basic.yaml)).
`roles` can reference a `WazuhRole` (by its resolved `roleName`) or a built-in
role such as `administrator` or `readonly`.

## Status and cleanup

Both CRDs report an aggregate `phase` (Pending/Ready/Failed) and a per-cluster
status with the resolved Wazuh API object IDs. Reconciliation is idempotent and
corrects drift. On deletion, a finalizer removes the role, policies, rules and
users the operator created on the Manager API; it leaves reserved objects
intact. If the API is unreachable during deletion, the operator still removes
the finalizer, and you may have to clean up those objects by hand.

## Verify

```bash
kubectl -n wazuh get wrole,wuser
kubectl -n wazuh describe wrole wazuh-api-viewer   # Phase=Ready, per-cluster RoleID >= 100
# On the Manager API:
#   GET /security/roles, /security/policies, /security/rules, /security/users
```
