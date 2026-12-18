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

For a Kustomize-based deployment, point `path` at an overlay. This repository ships no overlay, so use one from your own repository:

```yaml
spec:
  source:
    repoURL: https://github.com/MaximeWewer/wazuh-operator.git
    path: config/overlays/production
    targetRevision: main
```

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
