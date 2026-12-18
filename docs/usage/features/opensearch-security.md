# OpenSearch Security CRDs

This guide covers the OpenSearch Security CRDs. Use them to manage users, roles and access control as Kubernetes resources.

[![Who sees what, declared](../../assets/videos/03-access-as-code.webp)](../../assets/videos/03-access-as-code.mp4)

*`OpenSearchUser` / `OpenSearchRoleMapping` and `WazuhRole` / `WazuhUser` in action (20s). Click for the full-resolution MP4 with sound.*

## Overview

The operator manages OpenSearch security through these Custom Resource Definitions (CRDs):

| CRD                     | Short Name | Purpose                         |
| ----------------------- | ---------- | ------------------------------- |
| `OpenSearchUser`        | `osuser`   | Internal users                  |
| `OpenSearchRole`        | `osrole`   | Security roles with permissions |
| `OpenSearchRoleMapping` | `osrmap`   | Map users/backends to roles     |
| `OpenSearchTenant`      | `ostenant` | Multi-tenancy isolation         |
| `OpenSearchActionGroup` | `osag`     | Reusable permission groups      |

Each CR targets one or more clusters through `spec.clusterRefs`, a list of `name` and `namespace` entries.

### Wazuh 5

These CRDs also work with Wazuh 5 clusters. Set `kind: WazuhClusterV5` in the `clusterRefs` entry; the default is `WazuhCluster`. See [Cluster references](../CRD-REFERENCE.md#cluster-references) and [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## The Admin User

### Default Behavior

When you deploy a `WazuhCluster`, the operator creates an `admin` user with full administrative privileges.

**Default admin credentials:**

- Username: `admin`
- Password: a **random 24-character password**, stored in the Secret `<cluster-name>-indexer-credentials`

> **Security Note:** The operator never uses hardcoded default passwords. It generates every password with `crypto/rand`.

```bash
# Get admin password
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-password}' | base64 -d

# Get admin username
kubectl get secret -n wazuh wazuh-indexer-credentials \
  -o jsonpath='{.data.admin-username}' | base64 -d
```

For more details on credential management, see the [Credentials Management Guide](credentials.md).

### Custom Admin User via CRD

To declare your own admin user, create an `OpenSearchUser` with `defaultAdmin: true`:

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata:
  name: admin
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  defaultAdmin: true # This user becomes the default admin
  passwordSecret:
    secretName: my-admin-credentials
    passwordKey: password
  backendRoles:
    - admin
  openSearchRoles:
    - all_access
  description: "Custom admin user managed by CRD"
```

### Admin User Behavior

| Scenario                                 | Behavior                                                  |
| ---------------------------------------- | --------------------------------------------------------- |
| No `defaultAdmin: true` CRD              | Operator creates the `admin` user with a random password  |
| One CRD with `defaultAdmin: true`        | That user becomes the admin                               |
| Multiple CRDs with `defaultAdmin: true`  | Oldest one wins; the others emit warnings                 |
| CRD named `admin` without `defaultAdmin` | Normal user, auto-admin still created                     |

**Important:** Internal components (Dashboard, Filebeat) authenticate to OpenSearch as the `admin` user. If you override it, update the credentials in the matching Secrets too.

### Cluster Status

Check which admin is active:

```bash
kubectl get wazuhcluster wazuh -n wazuh -o jsonpath='{.status.security}'
```

Output:

```json
{
  "initialized": true,
  "defaultAdminUser": "admin",
  "defaultAdminSource": "crd", // or "auto"
  "syncedUsers": 3
}
```

## OpenSearchUser

Manages OpenSearch internal users.

### Spec Reference

| Field             | Type     | Required | Description                         |
| ----------------- | -------- | -------- | ----------------------------------- |
| `clusterRefs`     | []object | Yes      | Target clusters (`name`, `namespace`, optional `kind`) |
| `defaultAdmin`    | bool     | No       | Mark as default admin               |
| `passwordSecret`  | object   | No       | Password from Secret                |
| `hash`            | string   | No       | Pre-computed BCrypt hash            |
| `backendRoles`    | []string | No       | Backend roles for LDAP/SAML mapping |
| `openSearchRoles` | []string | No       | OpenSearch roles to assign          |
| `attributes`      | map      | No       | Custom user attributes              |
| `description`     | string   | No       | User description                    |

### Examples

#### Basic User

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata:
  name: readonly-user
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  passwordSecret:
    secretName: readonly-user-secret
    passwordKey: password
  openSearchRoles:
    - readall
  description: "Read-only user for dashboards"
```

#### User with Backend Roles (for LDAP/SAML)

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata:
  name: ldap-mapped-user
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  passwordSecret:
    secretName: ldap-user-secret
    passwordKey: password
  backendRoles:
    - security-team
    - soc-analysts
  attributes:
    department: "Security"
    location: "US-East"
```

#### User with Pre-computed Hash

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchUser
metadata:
  name: hashed-user
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  # BCrypt hash of password
  hash: "$2y$12$abcdef..."
  openSearchRoles:
    - kibana_user
```

Generate hash:

```bash
# Using htpasswd
htpasswd -bnBC 12 "" 'MyPassword' | tr -d ':\n'

# Using Python
python3 -c "import bcrypt; print(bcrypt.hashpw(b'MyPassword', bcrypt.gensalt(12)).decode())"
```

## OpenSearchRole

Defines security roles with cluster, index and tenant permissions.

### Spec Reference

| Field                | Type     | Required | Description               |
| -------------------- | -------- | -------- | ------------------------- |
| `clusterRefs`     | []object | Yes      | Target clusters (`name`, `namespace`, optional `kind`) |
| `clusterPermissions` | []string | No       | Cluster-level permissions |
| `indexPermissions`   | []object | No       | Index-level permissions   |
| `tenantPermissions`  | []object | No       | Tenant-level permissions  |
| `description`        | string   | No       | Role description          |

### Index Permissions

| Field            | Type     | Required | Description                            |
| ---------------- | -------- | -------- | -------------------------------------- |
| `indexPatterns`  | []string | Yes      | Index patterns (e.g., `logs-*`)        |
| `allowedActions` | []string | Yes      | Permitted actions                      |
| `dls`            | string   | No       | Document-Level Security query          |
| `fls`            | []string | No       | Field-Level Security (include/exclude) |
| `maskedFields`   | []string | No       | Fields to mask                         |

### Examples

#### Read-Only Role for Wazuh Alerts

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata:
  name: wazuh-alerts-reader
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  clusterPermissions:
    - cluster_composite_ops_ro
  indexPermissions:
    - indexPatterns:
        - "wazuh-alerts-*"
      allowedActions:
        - read
        - search
  description: "Read-only access to Wazuh alerts"
```

#### Role with Document-Level Security

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata:
  name: team-a-alerts
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  indexPermissions:
    - indexPatterns:
        - "wazuh-alerts-*"
      allowedActions:
        - read
        - search
      # Only see alerts from specific agents
      dls: '{"bool":{"must":[{"match":{"agent.name":"team-a-*"}}]}}'
```

#### Role with Field-Level Security

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata:
  name: restricted-fields
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  indexPermissions:
    - indexPatterns:
        - "wazuh-alerts-*"
      allowedActions:
        - read
      # Include only these fields
      fls:
        - "timestamp"
        - "rule.description"
        - "agent.name"
        - "~data.srcip" # Exclude with ~
      # Mask sensitive fields
      maskedFields:
        - "data.srcuser"
        - "data.dstuser"
```

#### Admin Role for Specific Indices

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata:
  name: logs-admin
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  clusterPermissions:
    - cluster_monitor
    - indices:admin/template/get
  indexPermissions:
    - indexPatterns:
        - "logs-*"
        - "application-*"
      allowedActions:
        - crud
        - create_index
        - manage
  description: "Full admin for log indices"
```

### Common Actions

**Cluster-level:**

- `cluster_all`: all cluster operations
- `cluster_monitor`: monitor cluster health
- `cluster_composite_ops_ro`: read-only composite operations
- `manage_snapshots`: manage snapshots

**Index-level:**

- `read`: read documents
- `search`: search documents
- `write`: write documents
- `delete`: delete documents
- `crud`: create, read, update, delete
- `create_index`: create indices
- `manage`: manage index settings

## OpenSearchRoleMapping

Maps users, backend roles or hosts to an OpenSearch role.

### Spec Reference

| Field             | Type     | Required | Description                     |
| ----------------- | -------- | -------- | ------------------------------- |
| `clusterRefs`     | []object | Yes      | Target clusters (`name`, `namespace`, optional `kind`) |
| `users`           | []string | No       | Internal users to map           |
| `backendRoles`    | []string | No       | Backend roles to map (OR logic) |
| `andBackendRoles` | []string | No       | Backend roles (AND logic)       |
| `hosts`           | []string | No       | Host patterns to map            |
| `description`     | string   | No       | Mapping description             |

**Note:** The CR name is the name of the OpenSearch role it maps.

### Examples

#### Map Users to Role

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRoleMapping
metadata:
  name: wazuh-alerts-reader # Role name
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  users:
    - readonly-user
    - analyst-user
  description: "Map users to alerts reader role"
```

#### Map Backend Roles (LDAP/SAML Groups)

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRoleMapping
metadata:
  name: all_access
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  backendRoles:
    - cn=admins,ou=groups,dc=example,dc=com
    - security-admins
```

#### Map with AND Logic

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRoleMapping
metadata:
  name: sensitive-data-access
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  # User must have BOTH backend roles
  andBackendRoles:
    - security-cleared
    - data-access-approved
```

#### Map by Host

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRoleMapping
metadata:
  name: internal-full-access
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  hosts:
    - "192.168.1.*"
    - "10.0.0.*"
```

## OpenSearchTenant

Creates isolated tenants in OpenSearch Dashboards.

### Spec Reference

| Field             | Type   | Required | Description        |
| ----------------- | ------ | -------- | ------------------ |
| `clusterRefs`     | []object | Yes      | Target clusters (`name`, `namespace`, optional `kind`) |
| `description`     | string | No       | Tenant description |

### Example

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchTenant
metadata:
  name: team-security
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  description: "Security team private space"
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchTenant
metadata:
  name: team-devops
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  description: "DevOps team private space"
```

### Grant Tenant Access

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchRole
metadata:
  name: security-team-role
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  tenantPermissions:
    - tenantPatterns:
        - "team-security"
      allowedActions:
        - kibana_all_write # Full access
    - tenantPatterns:
        - "team-devops"
      allowedActions:
        - kibana_all_read # Read-only
```

## OpenSearchActionGroup

Creates reusable permission groups.

### Spec Reference

| Field             | Type     | Required | Description                  |
| ----------------- | -------- | -------- | ---------------------------- |
| `clusterRefs`     | []object | Yes      | Target clusters (`name`, `namespace`, optional `kind`) |
| `allowedActions`  | []string | Yes      | Actions or action groups     |
| `type`            | string   | No       | `cluster`, `index`, or `all` |
| `description`     | string   | No       | Group description            |

### Examples

```yaml
apiVersion: resources.wazuh.com/v1
kind: OpenSearchActionGroup
metadata:
  name: wazuh-read
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  type: index
  allowedActions:
    - read
    - search
    - get
  description: "Read operations for Wazuh indices"
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchActionGroup
metadata:
  name: wazuh-write
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  type: index
  allowedActions:
    - write
    - index
    - bulk
  description: "Write operations for Wazuh indices"
---
apiVersion: resources.wazuh.com/v1
kind: OpenSearchActionGroup
metadata:
  name: wazuh-full
  namespace: wazuh
spec:
  clusterRefs:
    - name: wazuh
      namespace: wazuh
  type: index
  allowedActions:
    - wazuh-read # Reference other action groups
    - wazuh-write
    - delete
  description: "Full CRUD for Wazuh indices"
```

## Status

Every OpenSearch security CR reports:

- **Phase**: `Pending`, `Ready` or `Failed`. With several `clusterRefs`, `status.clusterStatuses[]` holds the phase per cluster.
- **Spec changes**: `status.driftDetected` is `true` when the last reconcile applied a spec that differs from the one applied before, and `status.lastDriftTime` records when. Despite its name, this field does not compare the CR with what OpenSearch stores.

```bash
kubectl get osuser -n wazuh

# NAME            PHASE   DRIFT   AGE
# admin           Ready   false   2d
# analyst         Ready   true    5h    # spec changed at the last reconcile

kubectl describe osuser analyst -n wazuh
```

### Changes made directly in OpenSearch

The operator writes the CR to OpenSearch at each reconcile, but it does not watch OpenSearch. A change made in the security plugin or the dashboard stays until the next reconcile of the CR: a change of the CR, a restart of the operator, or the periodic resync of controller-runtime (about every 10 hours). Make changes in the CR, not in OpenSearch.

## Events

The operator emits Kubernetes events for the OpenSearch security CRs. `kubectl describe` shows them:

| Event Type | Reason           | Description                                  |
| ---------- | ---------------- | -------------------------------------------- |
| Normal     | `Synced`         | Resource successfully synchronized           |
| Normal     | `Deleted`        | Resource deleted from OpenSearch             |
| Warning    | `SyncFailed`     | Failed to sync to OpenSearch                 |
| Warning    | `ConnectionError`| Failed to connect to OpenSearch              |
| Warning    | `PasswordError`  | Failed to retrieve password (OpenSearchUser) |
| Warning    | `DeleteFailed`   | Failed to delete from OpenSearch             |

### View Events

```bash
# View events for a specific resource
kubectl describe osuser my-user -n wazuh

# View all events in namespace
kubectl get events -n wazuh --field-selector involvedObject.kind=OpenSearchUser
```

## Validation Constraints

The OpenSearch security CRDs enforce these validation rules:

| CRD              | Field                        | Constraint                                 |
| ---------------- | ---------------------------- | ------------------------------------------ |
| `OpenSearchUser` | `description`                | Max 1024 characters                        |
| `OpenSearchRole` | `description`                | Max 1024 characters                        |
| `OpenSearchRole` | `indexPermissions[].indexPatterns`   | At least 1 item required          |
| `OpenSearchRole` | `indexPermissions[].allowedActions`  | At least 1 item required          |
| `OpenSearchRole` | `tenantPermissions[].tenantPatterns` | At least 1 item required          |
| `OpenSearchRole` | `tenantPermissions[].allowedActions` | At least 1 item required          |

## See Also

- [OpenSearch Index Management](opensearch-indices.md)
- [OpenSearch Security Examples](../examples/opensearch-security/), including `OpenSearchAuthConfig`
- [CRD Reference](../CRD-REFERENCE.md)
