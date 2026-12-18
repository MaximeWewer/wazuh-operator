# Production Deployment Guide

This directory contains production-ready configurations for Wazuh 4.x clusters.

## Overview

The production configuration includes:

- High availability with multiple replicas
- Pod anti-affinity (required for the indexer, preferred for the manager) and pod disruption budgets
- Prometheus monitoring (indexer and Wazuh exporters, ServiceMonitor)
- TLS with hot reload (certificate renewal without a pod restart)
- A dedicated storage class, and node selectors for dedicated nodes
- Log rotation for automated cleanup
- Email alerting

## Prerequisites

- Kubernetes cluster with sufficient resources (see resource requirements below)
- A StorageClass named `fast-ssd` (or edit `spec.storageClassName` in the manifest)
- Dedicated nodes labeled with `node-role.kubernetes.io/wazuh: "true"` (optional)
- Prometheus Operator CRDs, for the `ServiceMonitor` (optional; disable monitoring if they are absent)
- SMTP server for email alerts (optional)
- A secrets workflow (External Secrets, Vault, Sealed Secrets). The inline
  Secrets in the manifest are placeholders: replace them and do not commit them.

## Resource Requirements

| Component            | CPU Request | Memory Request | Storage    |
| -------------------- | ----------- | -------------- | ---------- |
| Manager Master       | 1000m       | 2Gi            | 100Gi      |
| Manager Workers (x3) | 1000m each  | 2Gi each       | 100Gi each |
| Indexer (x3)         | 2000m each  | 16Gi each      | 500Gi each |
| Dashboard (x2)       | 500m each   | 1Gi each       | -          |
| **Total**            | **~11 CPU** | **~58Gi**      | **~1.9Ti** |

> The indexer memory request equals its limit (16Gi), which gives Guaranteed QoS.
> The JVM heap is 50% of it (8g). Adjust both to your data volume, and reduce
> them for smaller setups.

## Two example manifests

This directory has two **independent** examples. Apply one, not both:

- **`wazuhcluster-production.yaml`** (cluster `wazuh-production`): the main
  production reference. The file holds the cluster and its placeholder
  Secrets.
- **`secrets-inline.yaml`** (cluster `wazuh-secure`): an alternative that
  shows inline-credential mode (Secrets and OpenSearch users wired into
  the cluster). See [Credentials](../../features/credentials.md).

## Deployment Steps

### 1. Create Namespace

```bash
kubectl create namespace wazuh
```

### 2. Replace the placeholder passwords

Edit the Secret values in `wazuhcluster-production.yaml`
(`REPLACE_WITH_...`). In a real production setup, manage them with a secrets
operator (External Secrets, Vault, Sealed Secrets) and delete the inline Secret blocks.

### 3. Deploy Cluster

```bash
kubectl apply -f wazuhcluster-production.yaml
```

### 4. Monitor Deployment

```bash
kubectl get wazuhcluster -n wazuh -w
kubectl get pods -n wazuh -w
```

## Configuration Highlights

### Log Rotation

The manifest configures automated log cleanup:

- Schedule: Weekly on Sunday at midnight
- Retention: 30 days
- Max file size: 500MB (a file is deleted when it is too old or too large)
- Paths: `/var/ossec/logs/alerts/`, `/var/ossec/logs/archives/`

### Email Alerts

Set your SMTP server in `wazuhcluster-production.yaml`, under `spec.manager.config`:

```yaml
global:
  emailNotification: true
  smtpServer: "smtp.internal.company.com"
  emailFrom: "wazuh@company.com"
  emailTo: "soc@company.com"
```

### Ingress

The production example exposes the dashboard through an Ingress:

```yaml
ingress:
  enabled: true
  ingressClassName: "nginx"
  hosts:
    - host: wazuh.company.com
```

## Security Considerations

1. **Change every default password** before deployment.
2. Use Kubernetes Secrets or an external secret manager.
3. Enable network policies to restrict traffic.
4. Use TLS for all communications (enabled by default).
5. Rotate certificates regularly.

## Backup Strategy

1. **Indexer data**: automate backups with an `OpenSearchSnapshotPolicy`.
2. **Manager state**: schedule a `WazuhBackup` (see [../wazuh-backup/](../wazuh-backup/)).
3. **Configuration**: keep the WazuhCluster YAML in version control.
4. **Secrets**: use an external secret manager (HashiCorp Vault, AWS Secrets Manager).

## Troubleshooting

For common troubleshooting steps, see [quick-start/02-verify-deployment.md](../quick-start/02-verify-deployment.md).
