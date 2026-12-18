# ArgoCD Integration

This directory contains ArgoCD Application manifests that deploy the Wazuh Operator and Wazuh clusters.

## Prerequisites

- ArgoCD installed in your cluster
- Access to the Wazuh Operator Helm charts or Git repository

## Quick Start

1. **Install the operator Application**:

```bash
kubectl apply -f operator-application.yaml
```

1. **Install a Wazuh cluster Application**:

```bash
kubectl apply -f cluster-application.yaml
```

## Files

- `operator-application.yaml`: ArgoCD Application for the operator
- `cluster-application.yaml`: ArgoCD Application for a Wazuh cluster
- `appproject.yaml`: optional AppProject for isolation

## Customization

### Using Helm Values

To customize the deployment, edit the `helm.values` section of the Application manifests:

```yaml
spec:
  source:
    helm:
      values: |
        operator:
          resources:
            limits:
              memory: 1Gi
```

### Using Kustomize

To keep your cluster manifests in Kustomize instead of Helm values, install the operator with
`operator-application.yaml`, then point a second Application at a directory of your own GitOps
repository. This repository does not ship that directory: it holds your `WazuhCluster` (or
`WazuhClusterV5`) and your content resources.

```yaml
# wazuh/production/kustomization.yaml, in your repository
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: wazuh
resources:
  - ../base               # WazuhCluster, WazuhRule, OpenSearchUser...
patches:
  - path: cluster-size.yaml
```

```yaml
# The Application that syncs it
spec:
  source:
    repoURL: https://github.com/<your-org>/<your-gitops-repo>.git
    path: wazuh/production
    targetRevision: main
```

The manifests in [`docs/usage/examples/`](../../) are a good starting point for `../base`.

## Multi-Environment Setup

For multiple environments, create one Application per environment, each with its own:

- `spec.destination.namespace`
- `spec.source.helm.values`
- `spec.source.targetRevision` (for different versions)

## Sync Policies

The examples use manual sync. To sync automatically:

```yaml
spec:
  syncPolicy:
    automated:
      prune: true
      selfHeal: true
    syncOptions:
      - CreateNamespace=true
```
