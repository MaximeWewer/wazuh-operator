# Wazuh Operator - Quick Start Guide

This guide deploys the operator and a Wazuh 4.x cluster on a local Minikube, using the scripts in `dev_scripts/`.

> **Wazuh 5:** this guide deploys Wazuh 4.x (`WazuhCluster`). For Wazuh 5.0 (alpha), see [Getting started with Wazuh 5](wazuh5.md).

[![One manifest, a whole SIEM](../../assets/videos/01-one-manifest.webp)](../../assets/videos/01-one-manifest.mp4)

*What this guide ends with: one `WazuhCluster` manifest, a running Wazuh stack (20s). Click for the full-resolution MP4 with sound.*

## Quick Start (2 commands)

Run these from the repository root:

```bash
# 1. Deploy everything (operator + full cluster)
./dev_scripts/wazuh-dev.sh deploy

# 2. Check status
./dev_scripts/wazuh-dev.sh status
```

## Prerequisites

See [Prerequisites and Requirements](prerequisites.md) for the full list.

**Quick check:**

```bash
docker --version && minikube version && kubectl version --client && helm version
```

## Essential Commands

### Deployment

```bash
# Standard deployment (profile S - recommended)
./dev_scripts/wazuh-dev.sh deploy

# Minimal deployment (quick tests)
./dev_scripts/wazuh-dev.sh deploy XS

# Medium deployment (performance tests)
./dev_scripts/wazuh-dev.sh deploy M
```

### Monitoring

```bash
# Global status
./dev_scripts/wazuh-dev.sh status

# Logs and events
./dev_scripts/wazuh-dev.sh logs

# Specific logs
./dev_scripts/wazuh-dev.sh logs-operator
./dev_scripts/wazuh-dev.sh logs-manager
./dev_scripts/wazuh-dev.sh logs-indexer
./dev_scripts/wazuh-dev.sh logs-dashboard
```

### Dashboard Access

```bash
# Option 1: Open in browser (recommended)
./dev_scripts/wazuh-dev.sh dashboard

# Option 2: Manual port forwarding
./dev_scripts/wazuh-dev.sh port-forward
# Then access: https://localhost:5601
```

**Credentials** (local development only):

- Username: `admin`
- Password: `MyS3cureP@ssw0rd`

### Maintenance

```bash
# Full restart
./dev_scripts/wazuh-dev.sh restart

# Rebuild image only
./dev_scripts/wazuh-dev.sh rebuild

# Full cleanup
./dev_scripts/wazuh-dev.sh cleanup
```

### Debug

```bash
# Shell into a pod
./dev_scripts/wazuh-dev.sh shell-manager
./dev_scripts/wazuh-dev.sh shell-indexer

# Tests (runs make test)
./dev_scripts/wazuh-dev.sh test
```

## Sizing Profiles

| Profile  | Use Case                        | Resources          |
| -------- | ------------------------------- | ------------------ |
| **XS**   | CI/CD, quick tests              | ~3Gi RAM, ~1.5 CPU |
| **S**    | Local development (recommended) | ~7Gi RAM, ~3.5 CPU |
| **M**    | Staging, small production       | ~19Gi RAM, ~10 CPU |
| **L/XL** | Production, enterprise          | See sizing guide   |

For detailed resource requirements, see the [Sizing Guide](../features/sizing.md).

## Advanced Configuration

### Resource Customization

Create a `.env` file:

```bash
cp dev_scripts/.env.example .env
```

Edit `.env`:

```bash
# Example: More resources for performance testing
MINIKUBE_CPUS=8
MINIKUBE_MEMORY=16384
SIZING_PROFILE=M
```

Then deploy. `set -a` exports the variables to the script. Call `deploy-local.sh` directly: `wazuh-dev.sh deploy` sets the profile from its argument (default `S`) and ignores `SIZING_PROFILE`.

```bash
set -a && source .env && set +a && ./dev_scripts/deploy-local.sh
```

### Individual Scripts

To call the low-level scripts directly:

```bash
# Full deployment
./dev_scripts/deploy-local.sh

# Status
./dev_scripts/status.sh

# Cleanup
./dev_scripts/cleanup-local.sh
```

## Troubleshooting

### Problem: Pods in CrashLoopBackOff

```bash
# View logs
kubectl logs -n wazuh <pod-name> --previous

# View events
kubectl describe pod -n wazuh <pod-name>
```

### Problem: Not enough resources

```bash
# Increase Minikube resources
MINIKUBE_CPUS=6 MINIKUBE_MEMORY=12288 ./dev_scripts/wazuh-dev.sh deploy
```

### Problem: Image not found

```bash
# Check images in Minikube
minikube ssh --profile wazuh-dev -- docker images | grep wazuh

# Rebuild and redeploy
./dev_scripts/wazuh-dev.sh restart
```

### Problem: Minikube won't start

```bash
# Delete and recreate
minikube delete --profile wazuh-dev
./dev_scripts/wazuh-dev.sh deploy
```

## Complete Documentation

For more details, see:

- **[dev_scripts/README.md](../../../dev_scripts/README.md)**: full scripts documentation
- **[charts/wazuh-operator/](../../../charts/wazuh-operator/)**: operator Helm chart
- **[charts/wazuh-cluster/](../../../charts/wazuh-cluster/)**: cluster Helm chart
- **[docs/](../../)**: general documentation

## Deployed Architecture

After a successful deployment (profile S):

```text
+-----------------------------------+
|     Minikube Cluster              |
|     (4 CPUs, 8GB RAM, 40GB disk)  |
|                                   |
|  +-----------------------------+  |
|  | Namespace: wazuh-operator   |  |
|  | - Wazuh Operator (1 replica)|  |
|  +-----------------------------+  |
|                                   |
|  +-----------------------------+  |
|  | Namespace: wazuh            |  |
|  | - Manager Master (1 replica)|  |
|  | - Manager Worker (1 replica)|  |
|  | - Indexer (1 replica)       |  |
|  | - Dashboard (1 replica)     |  |
|  +-----------------------------+  |
+-----------------------------------+
```

## Typical Development Workflow

```bash
# 1. Initial deployment
./dev_scripts/wazuh-dev.sh deploy

# 2. Verify everything works
./dev_scripts/wazuh-dev.sh status

# 3. Access dashboard
./dev_scripts/wazuh-dev.sh dashboard

# 4. Make code changes...
vim controllers/wazuhcluster_controller.go

# 5. Redeploy with changes
./dev_scripts/wazuh-dev.sh restart

# 6. View logs
./dev_scripts/wazuh-dev.sh logs-operator

# 7. Debugging
./dev_scripts/wazuh-dev.sh shell-manager

# 8. Tests
./dev_scripts/wazuh-dev.sh test

# 9. Final cleanup
./dev_scripts/wazuh-dev.sh cleanup
```

## Usage Examples

### Quick Development

```bash
# Minimal deployment for quick tests
./dev_scripts/wazuh-dev.sh deploy XS

# Tests
./dev_scripts/wazuh-dev.sh test

# Cleanup
./dev_scripts/wazuh-dev.sh cleanup --force
```

### Performance Testing

```bash
# Deployment with more resources
cat > .env << EOF
MINIKUBE_CPUS=8
MINIKUBE_MEMORY=16384
MINIKUBE_DISK_SIZE=80g
SIZING_PROFILE=M
EOF

set -a && source .env && set +a && ./dev_scripts/deploy-local.sh
```

### Deep Debugging

```bash
# Real-time logs from all components
./dev_scripts/wazuh-dev.sh logs-operator &
./dev_scripts/wazuh-dev.sh logs-manager &
./dev_scripts/wazuh-dev.sh logs-indexer &
./dev_scripts/wazuh-dev.sh logs-dashboard &

# In another terminal
./dev_scripts/wazuh-dev.sh status
```

## Tips

1. **Use `wazuh-dev.sh` rather than the individual scripts.** It wraps them with shorter commands.
2. **Profile S suits local development.** It runs every component within 8GB of RAM.
3. **Use `restart` rather than `cleanup` then `deploy`.** It is faster.
4. **Builds run without cache** (`--no-cache`), so each build starts clean.
5. **The deploy script removes old operator images** to save disk space.

## Need Help?

```bash
# CLI help
./dev_scripts/wazuh-dev.sh help

# Individual script help
./dev_scripts/deploy-local.sh --help
./dev_scripts/cleanup-local.sh --help
./dev_scripts/status.sh --help
```

## Post-Deployment Checklist

- [ ] Minikube starts correctly
- [ ] Operator deployed and ready (1/1)
- [ ] Manager Master ready (1/1)
- [ ] Manager Worker ready (1/1 for profile S)
- [ ] Indexer ready (1/1)
- [ ] Dashboard ready (1/1)
- [ ] WazuhCluster CR status = Ready
- [ ] Dashboard accessible via browser
- [ ] Dashboard authentication works

When every item is checked, the deployment works.

## Release Cycle

```bash
# 1. Development
git checkout -b feature/my-feature
# ... make changes ...

# 2. Local test
./dev_scripts/wazuh-dev.sh deploy
./dev_scripts/wazuh-dev.sh test

# 3. Commit
git add .
git commit -m "feat: my feature"

# 4. Cleanup
./dev_scripts/wazuh-dev.sh cleanup

# 5. Push
git push origin feature/my-feature
```
