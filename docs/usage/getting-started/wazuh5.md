# Getting started with Wazuh 5

This guide deploys a Wazuh 5.0 cluster with the operator, enrolls agents, and shows how to move agents from a Wazuh 4.14 cluster.

> **Alpha.** Wazuh 5 support uses `resources.wazuh.com/v1alpha1`. Fields may change between releases. Try it on a lab before you run it in production.

## How Wazuh 5 differs from Wazuh 4

Wazuh 5 is a rewrite upstream, not an upgrade of 4.x. The operator therefore gives it its own kinds, and both versions can run side by side under the same operator.

| | Wazuh 4.x | Wazuh 5.0 |
| --- | --- | --- |
| Cluster kind | `WazuhCluster` (`v1`) | `WazuhClusterV5` (`v1alpha1`) |
| Agent enrollment | Password on port 1515 | Token (`WazuhEnrollmentToken`) on port 1517 |
| Detection content | `WazuhRule`, `WazuhDecoder`, `WazuhCDBList` (files on the manager) | `WazuhIntegrationV5`, `WazuhDecoderV5`, `WazuhRuleV5`, `WazuhKVDB` (Content Manager in the indexer) |
| Manager backup | `WazuhBackup`, `WazuhRestore` | `WazuhBackupV5`, `WazuhRestoreV5` |
| Indexer and Server API access | `OpenSearch*`, `WazuhUser`, `WazuhRole` | The same kinds, with `kind: WazuhClusterV5` in `clusterRefs` |

A `WazuhCluster` refuses a 5.x version, and a `WazuhCluster` and a `WazuhClusterV5` cannot share a name in one namespace.

The operator issues the certificates of a `WazuhClusterV5` from its own CA, valid 10 years, and renews each certificate 30 days before it expires. It renews the CA 60 days before its expiry, in two steps: the pods first restart trusting both CAs, then the certificates are re-signed with the new CA and the pods restart again. The old CA stays trusted until it expires.

## Before you start

- The operator is installed (see [Installation](installation.md)).
- Your cluster has a default StorageClass, or you set `storageClassName`.
- Plan about 2 GiB of memory per indexer node and 1.5 GiB per manager node.

## 1. Deploy the cluster

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhClusterV5
metadata:
  name: wazuh5
  namespace: wazuh
spec:
  version: 5.0.0
  indexer:
    replicas: 3
    storageSize: 50Gi
    javaOpts: "-Xms1g -Xmx1g"
    resources:
      requests: {cpu: 500m, memory: 1536Mi}
      limits: {memory: 2Gi}
  manager:
    master:
      resources:
        requests: {cpu: 250m, memory: 512Mi}
        limits: {memory: 1536Mi}
    workers:
      replicas: 1
  dashboard:
    enabled: true
```

```bash
kubectl create namespace wazuh
kubectl apply -f wazuh5.yaml
kubectl get wazuhclusterv5 -n wazuh -w
```

The cluster reaches `Ready` after a few minutes. You can also deploy it with the `wazuh-cluster` Helm chart: set `cluster.enabled=false`, `clusterV5.enabled=true`, and put the spec under `clusterV5.spec`.

For a single-node lab, use `indexer.replicas: 1` and `manager.workers.replicas: 0`.

## 2. Log in to the dashboard

The operator generates every password in the `wazuh5-credentials` Secret.

```bash
kubectl get secret wazuh5-credentials -n wazuh \
  -o jsonpath='{.data.WAZUH_INDEXER_ADMIN_PASSWORD}' | base64 -d; echo
kubectl port-forward svc/wazuh5-dashboard -n wazuh 5601:443
```

Open <https://localhost:5601> and log in as `admin`.

To choose the passwords yourself, or to rotate one, see the passwords section of the [WazuhClusterV5 reference](../CRD-REFERENCE.md#wazuhclusterv5).

## 3. Enroll agents

Wazuh 5.0 agents enroll with a token. A `WazuhEnrollmentToken` asks the manager for one, keeps it in a Secret, and renews it before it expires.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhEnrollmentToken
metadata:
  name: agents
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
  ttl: 7d
```

Pass the token to the agent as `WAZUH_ENROLLMENT_TOKEN`. The token carries the manager address, `wazuh5-manager-agents.wazuh.svc` by default.

```yaml
apiVersion: v1
kind: Pod
metadata:
  name: agent-a
  namespace: wazuh
spec:
  containers:
    - name: agent
      image: wazuh/wazuh-agent:5.0.0
      env:
        - name: WAZUH_AGENT_NAME
          value: agent-a
        - name: WAZUH_ENROLLMENT_TOKEN
          valueFrom:
            secretKeyRef: {name: agents, key: token}
```

Agents outside Kubernetes need an address they can reach: expose `wazuh5-manager-agents` with `manager.agentsService` (for example a LoadBalancer), add that name or IP to `manager.agentAddresses`, and set it as the token's `address`.

**Wazuh 4.x agents** can still enroll on port 1515 with the password of the `wazuh5-manager-enrollment` Secret, and connect on port 1514 while `manager.legacyAgents` is `true`. Their events and inventory do not reach the indexer, so upgrade them to 5.0.

## 4. Add detection content

Wazuh 5 keeps custom decoders and rules in the indexer's Content Manager. Create a `WazuhIntegrationV5` for each log source, then attach `WazuhDecoderV5`, `WazuhRuleV5` and `WazuhKVDB` objects to it. A rule produces findings once a Security Analytics detector uses it: create detectors in the dashboard.

The [Wazuh 5 detection content reference](../CRD-REFERENCE.md#wazuh-5-detection-content) has the fields and a complete example.

## 5. Manage access and alerting

The indexer and Server API kinds work on both versions. Add `kind: WazuhClusterV5` to each `clusterRefs` entry:

```yaml
clusterRefs:
  - name: wazuh5
    namespace: wazuh
    kind: WazuhClusterV5
```

This applies to `OpenSearchUser`, `OpenSearchRole`, `OpenSearchRoleMapping`, the index and alerting kinds, `WazuhUser`, `WazuhRole`, `WazuhAgentGroup` and `WazuhAgentGroupAssignment`. See [Cluster references](../CRD-REFERENCE.md#cluster-references).

## 6. Back up the manager

`WazuhBackupV5` archives the manager data to S3, GCS or Azure, once or on a schedule. The archive includes the agent database as it is when the backup runs.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhBackupV5
metadata:
  name: nightly
  namespace: wazuh
spec:
  clusterRef:
    name: wazuh5
  schedule: "0 2 * * *"
  retention:
    maxBackups: 7
  storage:
    type: s3
    bucket: wazuh-backups
    region: eu-west-1
    credentialsSecret:
      name: s3-credentials   # keys: access-key, secret-key
```

To restore, create a `WazuhRestoreV5` with `source.backupRef` set to the backup. The operator saves the current data to a `pre-restore` archive first. Indexer data is backed up separately, with OpenSearch snapshots. See [WazuhBackupV5 and WazuhRestoreV5](../CRD-REFERENCE.md#wazuhbackupv5-and-wazuhrestorev5).

## 7. Move agents from Wazuh 4.14

There is no in-place upgrade from 4.x. Run Wazuh 5 next to your 4.14 cluster and move the agents with a `WazuhMigration`. It carries agent IDs, names, keys and groups, and optionally the Server API users and the enrollment password, so the agents reconnect without enrolling again.

1. Deploy the `WazuhClusterV5` and wait until it is `Ready`. Don't let agents enroll on it yet: they would take IDs the import needs.
2. Create a `WazuhMigration` with `dryRun: true` and read its output in `status`.
3. Delete it and create it again without `dryRun`. The 4.14 managers stop during the migration; their volumes stay.
4. Point the agents to `wazuh5-manager-agents` on port 1514, for example by changing the DNS record they use.
5. Upgrade the agents to 5.0 when you are ready, then delete the 4.14 `WazuhCluster`.

```yaml
apiVersion: resources.wazuh.com/v1alpha1
kind: WazuhMigration
metadata:
  name: to-wazuh5
  namespace: wazuh        # namespace of the 4.14 cluster
spec:
  source:
    name: wazuh
  target:
    name: wazuh5
  withRBAC: true
  dryRun: true
```

Rules, decoders, CDB lists, the manager configuration and indexer users are not migrated: rewrite them with the Wazuh 5 kinds. The [WazuhMigration reference](../CRD-REFERENCE.md#wazuhmigration) lists every step, what is left behind, and how to copy the 4.14 alerts.

## Limits of the alpha

- Wazuh 5.0.0 is the only supported 5.x version.
- `spec.files` of a `WazuhAgentGroup` does not support `WazuhClusterV5` yet.
- The operator has been tested on single-node clusters with local storage. Report what you see on multi-node clusters with network storage in the [issues](https://github.com/MaximeWewer/wazuh-operator/issues).
