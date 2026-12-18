# Installation Guide

This guide installs the Wazuh Operator in your Kubernetes cluster. The same operator runs Wazuh 4.x (`WazuhCluster`) and Wazuh 5.0 alpha (`WazuhClusterV5`).

## Prerequisites

See [Prerequisites and Requirements](prerequisites.md) for the full list.

**Quick check:**

```bash
kubectl version --client  # 1.25+
helm version              # 3.0+
kubectl get storageclass  # StorageClass available
```

## Installation Methods

The CRDs are too large for `helm install`. Render the chart with `helm template` and apply it with `kubectl apply --server-side`.

The chart does not create the operator namespace by default (`namespace.create: false`). Create it first:

```bash
kubectl create namespace wazuh-operator
```

### Method 1: Helm (Recommended)

#### Install the Operator

```bash
# From the OCI registry (published releases)
helm template wazuh-operator oci://ghcr.io/maximewewer/charts/wazuh-operator \
  --version <version> --namespace wazuh-operator | kubectl apply --server-side -f -

# Or from a local clone of the repository
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator | kubectl apply --server-side -f -
```

#### Verify Installation

```bash
# Check operator pod
kubectl get pods -n wazuh-operator

# Expected output:
# NAME                                              READY   STATUS    RESTARTS   AGE
# wazuh-operator-controller-manager-xxxxx-xxxxx     1/1     Running   0          1m
```

#### Configuration Options

```bash
# Install with custom values
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set operator.resources.limits.memory=1Gi \
  --set operator.image.tag=v1.0.0 | kubectl apply --server-side -f -
```

Key values:

- `operator.image.repository`: operator image
- `operator.image.tag`: image tag
- `operator.resources`: resource limits and requests
- `crds.install`: install the CRDs (default: `true`)
- `operator.clusterDomain`: Kubernetes DNS domain (default: `cluster.local`)

#### Custom Cluster Domain

If your cluster uses a custom DNS domain (for example a custom CoreDNS configuration), set it on the operator:

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set operator.clusterDomain=svc.company.internal | kubectl apply --server-side -f -
```

The operator uses this domain in every generated TLS certificate and service address. Common cases:

- `svc.company.local`: corporate environments
- `k8s.prod.example.com`: multi-cluster setups
- a domain imposed by your security policy

### Method 2: CRDs with kubectl, operator with Helm

Use this when you manage the CRDs separately, for example from a GitOps repository.

#### Install CRDs

```bash
kubectl apply --server-side -f config/crd/bases/
```

#### Deploy the Operator without its CRDs

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set crds.install=false | kubectl apply --server-side -f -
```

The chart also creates the operator RBAC (ServiceAccount, ClusterRole and bindings).

### Method 3: From Source

```bash
# Clone repository
git clone https://github.com/MaximeWewer/wazuh-operator.git
cd wazuh-operator

# Build the image (it must be reachable from your cluster, e.g. eval $(minikube docker-env) first)
make docker-build IMG=wazuh-operator:dev

# Deploy the chart with that image
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set operator.image.repository=wazuh-operator \
  --set operator.image.tag=dev | kubectl apply --server-side -f -
```

`make deploy` renders the chart with its default image and ignores `IMG`.

## Post-Installation

### Verify CRDs

```bash
kubectl get crds | grep wazuh

# Expected (40 CRDs total):
# opensearchactiongroups.resources.wazuh.com
# opensearchauthconfigs.resources.wazuh.com
# opensearchcomponenttemplates.resources.wazuh.com
# opensearchdashboardobjects.resources.wazuh.com
# opensearchindextemplates.resources.wazuh.com
# opensearchindices.resources.wazuh.com
# opensearchismpolicies.resources.wazuh.com
# opensearchmonitors.resources.wazuh.com
# opensearchnotificationchannels.resources.wazuh.com
# opensearchrestores.resources.wazuh.com
# opensearchrolemappings.resources.wazuh.com
# opensearchroles.resources.wazuh.com
# opensearchsnapshotpolicies.resources.wazuh.com
# opensearchsnapshotrepositories.resources.wazuh.com
# opensearchsnapshots.resources.wazuh.com
# opensearchtenants.resources.wazuh.com
# opensearchusers.resources.wazuh.com
# wazuhactiveresponses.resources.wazuh.com
# wazuhagentgroupassignments.resources.wazuh.com
# wazuhagentgroups.resources.wazuh.com
# wazuhbackups.resources.wazuh.com
# wazuhbackupsv5.resources.wazuh.com
# wazuhcdblists.resources.wazuh.com
# wazuhcertificates.resources.wazuh.com
# wazuhclusters.resources.wazuh.com
# wazuhclustersv5.resources.wazuh.com
# wazuhdecoders.resources.wazuh.com
# wazuhdecodersv5.resources.wazuh.com
# wazuhenrollmenttokens.resources.wazuh.com
# wazuhfilebeats.resources.wazuh.com
# wazuhintegrations.resources.wazuh.com
# wazuhintegrationsv5.resources.wazuh.com
# wazuhkvdbs.resources.wazuh.com
# wazuhmigrations.resources.wazuh.com
# wazuhrestores.resources.wazuh.com
# wazuhrestoresv5.resources.wazuh.com
# wazuhroles.resources.wazuh.com
# wazuhrules.resources.wazuh.com
# wazuhrulesv5.resources.wazuh.com
# wazuhusers.resources.wazuh.com
```

### Check Operator Logs

```bash
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager -f
```

### Deploy a Test Cluster

This deploys a Wazuh 4.x `WazuhCluster`. For Wazuh 5.0 (alpha), follow [Getting started with Wazuh 5](wazuh5.md).

```bash
# Using Helm
helm template wazuh-cluster ./charts/wazuh-cluster \
  --namespace wazuh | kubectl apply -f -

# Or using kubectl
kubectl create namespace wazuh
kubectl apply -f docs/usage/examples/quick-start/01-minimal-cluster.yaml
```

## Upgrading

See the [Upgrade Guide](../operations/upgrade-guide.md) for the pre-upgrade checklist and rollback steps.

### Operator Upgrade

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set operator.image.tag=v1.1.0 | kubectl apply --server-side -f -
```

### CRD Upgrade

The chart upgrades the CRDs with the operator. To upgrade them on their own:

```bash
kubectl apply --server-side -f config/crd/bases/
```

## Uninstalling

### Uninstall Operator

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator | kubectl delete -f -
```

This also deletes the CRDs when `crds.install` is `true`. Delete your clusters first (see below).

### Uninstall CRDs (Caution!)

**Warning**: deleting the CRDs deletes every `WazuhCluster`, `WazuhClusterV5` and other custom resource they define.

```bash
kubectl delete -f config/crd/bases/
```

## Troubleshooting

### Operator Not Starting

```bash
# Check events
kubectl describe pod -n wazuh-operator -l app.kubernetes.io/name=wazuh-operator

# Check logs
kubectl logs -n wazuh-operator deploy/wazuh-operator-controller-manager
```

### CRDs Not Found

```bash
# Verify CRDs are installed
kubectl get crds | grep wazuh

# Reinstall if needed
kubectl apply --server-side -f config/crd/bases/
```

### Permission Errors

Check that the RBAC resources exist:

```bash
kubectl get clusterrole | grep wazuh
kubectl get clusterrolebinding | grep wazuh
```

## Next Steps

- [Quick Start](quick-start.md): deploy your first Wazuh 4.x cluster
- [Getting started with Wazuh 5](wazuh5.md): deploy Wazuh 5.0 (alpha)
- [CRD Reference](../CRD-REFERENCE.md): API documentation
- [Examples](../examples/): sample configurations
