# Wazuh 5 end-to-end tests

`test/e2e/wazuh5` runs the operator against real Wazuh images in a minikube profile.

```bash
make test-e2e-wazuh5 MINIKUBE_PROFILE=wazuh5                  # every scenario
make test-e2e-wazuh5 MINIKUBE_PROFILE=wazuh5 SCENARIO=cluster # one of them
KIND_CLUSTER=wazuh5 E2E_INDEXERS=3 test/e2e/wazuh5/run.sh 'cluster || backup'
```

`run.sh` builds the operator and the `backup-tools` image from the tree and loads them into a
minikube profile (`MINIKUBE_PROFILE`) or a kind cluster (`KIND_CLUSTER`).

Use a throwaway profile: the run installs its own build of the operator in `wazuh-operator`. The
profile name is passed to every `kubectl` call, the current context is never used. Clusters are
kept small (one indexer with a 1 GB heap); plan 8 GB of memory and 10 GB of disk for the images.

| Scenario | Checks |
|---|---|
| `cluster` | 5.0 install with dashboard; agent enrolled with a token and its inventory indexed; worker added; every password rotated; certificates renewed before expiry; master and an indexer deleted, then recovered; worker drained; indexer scaled N → N+1 → N; cluster deleted and created again on its volumes |
| `backup` | on-demand backup to an S3 endpoint in the cluster (`rclone serve s3`), with a fresh copy of the agent database; agent and group deleted, then restored with their id; scheduled backups and retention |
| `migration` | 4.14 install with the last released operator; operator upgrade without restarting a 4.14 pod; 5.0 next to 4.14; dry run; migration of two agents that connect to 5.0 with their id, key and groups; 4.14 deleted |

| Variable | Effect |
|---|---|
| `E2E_BASELINE` | Release tag the operator is upgraded from (latest tag by default) |
| `E2E_INDEXERS` | Indexers of the `cluster` scenario (1 by default; 3 for an HA check) |
| `E2E_KEEP=1` | Keep the namespaces of a failed run; delete them before the next one |

A failure prints the pods, the status of the Wazuh resources, the events and the operator log.
The migration scenario downloads the official migration script from GitHub.
