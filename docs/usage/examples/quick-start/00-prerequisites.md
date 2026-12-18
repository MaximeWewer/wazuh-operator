# Prerequisites for Quick Start

Check these requirements before you deploy a Wazuh cluster.

## Kubernetes Cluster

- [ ] Kubernetes version 1.25 or higher
- [ ] `kubectl` configured and connected to your cluster
- [ ] Cluster has at least 4GB RAM available
- [ ] Storage provisioner for PersistentVolumeClaims (e.g., default StorageClass)

## Wazuh Operator

- [ ] CRDs installed: `kubectl get crd wazuhclusters.resources.wazuh.com`
- [ ] Operator running: `kubectl get pods -n wazuh-operator`

### Install the Operator

If the operator is not installed yet, install it with Helm. The chart also installs the CRDs (`crds.install`, default `true`).

```bash
# Install the operator and its CRDs via Helm
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator | kubectl apply --server-side -f -
```

## Verify Prerequisites

```bash
# Check Kubernetes version
kubectl version

# Check available storage
kubectl get sc

# Check operator status
kubectl get pods -n wazuh-operator
kubectl logs -f deploy/wazuh-operator-controller-manager -n wazuh-operator
```

## Next Steps

When every prerequisite is met, go on to [01-minimal-cluster.yaml](./01-minimal-cluster.yaml).
