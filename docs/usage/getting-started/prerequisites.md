# Prerequisites and Requirements

This page lists everything you need to run the Wazuh Operator. Other pages link here instead of repeating it.

## Supported Wazuh versions

| Wazuh                 | Custom resource  | API version                    |
| --------------------- | ---------------- | ------------------------------ |
| 4.9.0 to 4.14.x       | `WazuhCluster`   | `resources.wazuh.com/v1`       |
| 5.0.0 (alpha)         | `WazuhClusterV5` | `resources.wazuh.com/v1alpha1` |

Wazuh 5 is not an in-place upgrade of 4.x. See [Getting started with Wazuh 5](wazuh5.md) and the [CRD Reference](../CRD-REFERENCE.md#wazuh-versions).

## Kubernetes Cluster Requirements

| Requirement            | Minimum                 | Recommended                   |
| ---------------------- | ----------------------- | ----------------------------- |
| **Kubernetes Version** | 1.25+                   | 1.28+                         |
| **RAM**                | 8GB                     | 16GB+                         |
| **Storage**            | Dynamic PV provisioning | SSD-backed StorageClass       |
| **Network**            | ClusterIP support       | Ingress controller (optional) |

## Required Tools

### For Users (Deployment)

| Tool                                               | Minimum Version | Purpose         |
| -------------------------------------------------- | --------------- | --------------- |
| [kubectl](https://kubernetes.io/docs/tasks/tools/) | 1.25+           | Kubernetes CLI  |
| [Helm](https://helm.sh/docs/intro/install/)        | 3.0+            | Package manager |

### For Developers (Contributing)

| Tool                                                 | Minimum Version | Purpose                  |
| ---------------------------------------------------- | --------------- | ------------------------ |
| [Go](https://go.dev/dl/)                             | 1.27+           | Build operator           |
| [Docker](https://docs.docker.com/get-docker/)        | 20.10+          | Container builds         |
| [Make](https://www.gnu.org/software/make/)           | 3.81+           | Build automation         |
| [Minikube](https://minikube.sigs.k8s.io/docs/start/) | 1.30+           | Local testing (optional) |

## Quick Verification

```bash
# Check Kubernetes
kubectl version --client

# Check Helm
helm version

# For developers
go version
docker --version
make --version
```

## Cluster Requirements

### Storage

You need a StorageClass with dynamic provisioning:

```bash
# Check available StorageClasses
kubectl get storageclass

# Verify default StorageClass exists
kubectl get storageclass -o name | grep -q default && echo "Default StorageClass found"
```

### RBAC

Installing the CRDs needs cluster-admin privileges. Check that your user can create them:

```bash
kubectl auth can-i create customresourcedefinitions --all-namespaces
```

### Resource Quotas

If your cluster enforces resource quotas, check that each profile fits:

| Profile         | CPU Requests | Memory Requests | Storage |
| --------------- | ------------ | --------------- | ------- |
| XS (testing)    | ~1.5 cores   | ~3Gi            | ~15Gi   |
| S (development) | ~3.5 cores   | ~7Gi            | ~40Gi   |
| M (staging)     | ~10 cores    | ~19Gi           | ~210Gi  |
| L (production)  | ~22 cores    | ~44Gi           | ~500Gi  |
| XL (enterprise) | ~70 cores    | ~140Gi          | ~1.7Ti  |

See the [Sizing Guide](../features/sizing.md) for detailed resource planning.

## Optional Components

### Prometheus Operator

ServiceMonitor and PodMonitor support needs the Prometheus Operator:

```bash
# Check if Prometheus Operator is installed
kubectl get crd servicemonitors.monitoring.coreos.com
```

## Next Steps

- [Installation Guide](installation.md): install the operator
- [Quick Start](quick-start.md): deploy your first Wazuh 4.x cluster
- [Getting started with Wazuh 5](wazuh5.md): deploy Wazuh 5.0 (alpha)
