# Log Rotation

The Wazuh Operator can clean up old manager log files on a schedule, through a Kubernetes CronJob, to keep the manager volumes from filling up.

Log rotation is a `WazuhCluster` (Wazuh 4.x) feature. For Wazuh 5, see [WazuhClusterV5](../CRD-REFERENCE.md#wazuhclusterv5).

## Overview

When you enable it, the operator creates a CronJob that runs a cleanup script on every manager pod (master and workers). The script deletes files by age, by size, or both.

## Configuration

Configure log rotation in the `manager.logRotation` section of the WazuhCluster spec:

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
spec:
  version: "4.9.0"
  manager:
    logRotation:
      enabled: true
      schedule: "0 0 * * 1" # Weekly on Monday at midnight
      retentionDays: 7 # Delete files older than 7 days
      maxFileSizeMB: 100 # Delete files larger than 100MB
      combinationMode: "or" # Delete if old OR large
      paths:
        - /var/ossec/logs/alerts/
        - /var/ossec/logs/archives/
```

## Configuration Options

| Field             | Type     | Default                  | Description                            |
| ----------------- | -------- | ------------------------ | -------------------------------------- |
| `enabled`         | bool     | `false`                  | Enable log rotation CronJob            |
| `schedule`        | string   | `0 0 * * 1`              | Cron schedule expression               |
| `retentionDays`   | int32    | `7`                      | Number of days to retain log files     |
| `maxFileSizeMB`   | int32    | `0`                      | Maximum file size in MB (0 = disabled) |
| `combinationMode` | string   | `or`                     | How age and size filters combine       |
| `paths`           | []string | alerts/, archives/       | Log paths to clean                     |
| `image`           | string   | `bitnami/kubectl:latest` | kubectl image for CronJob              |

## Combination Modes

`combinationMode` sets how the age and size filters combine:

- **`or`** (default): delete files that are old OR large. This cleans up more.
- **`and`**: delete only files that are old AND large. This cleans up less.

### Examples

With `retentionDays: 7` and `maxFileSizeMB: 100`:

| Mode  | Behavior                                                                |
| ----- | ----------------------------------------------------------------------- |
| `or`  | Delete files older than 7 days, AND delete files larger than 100MB      |
| `and` | Delete only files that are both older than 7 days AND larger than 100MB |

## Schedule Format

The schedule uses the standard cron format:

```text
┌───────────── minute (0 - 59)
│ ┌───────────── hour (0 - 23)
│ │ ┌───────────── day of month (1 - 31)
│ │ │ ┌───────────── month (1 - 12)
│ │ │ │ ┌───────────── day of week (0 - 6) (Sunday to Saturday)
│ │ │ │ │
* * * * *
```

Common schedules:

- `0 0 * * *` - Daily at midnight
- `0 0 * * 0` - Weekly on Sunday
- `0 0 * * 1` - Weekly on Monday (default)
- `0 0 1 * *` - Monthly on the 1st
- `0 */6 * * *` - Every 6 hours

## Default Paths

By default, the CronJob cleans these paths:

- `/var/ossec/logs/alerts/` - Alert log files
- `/var/ossec/logs/archives/` - Archive log files

To clean other log directories, list them in `paths`:

```yaml
logRotation:
  enabled: true
  paths:
    - /var/ossec/logs/alerts/
    - /var/ossec/logs/archives/
    - /var/ossec/logs/api/
```

## How It Works

1. The operator creates a CronJob, `<cluster-name>-log-rotation`, in the namespace of the WazuhCluster.
2. At the scheduled time, the CronJob runs a Job.
3. The Job pod runs `find` on each manager pod through `kubectl exec`.
4. `find` deletes the files that match the age and size criteria.

The Job selects the manager pods of its cluster with these labels:

```text
app.kubernetes.io/component=manager,app.kubernetes.io/instance=<cluster-name>
```

They match both the master and the worker pods.

## RBAC Requirements

The Job runs under its own ServiceAccount, `<cluster-name>-log-rotation`. The operator creates it, with a Role and RoleBinding of the same name that grant:

- `get` and `list` on `pods`, to find the manager pods
- `create` on `pods/exec`, to run the cleanup in them

The operator's default RBAC lets it create these resources.

## Verifying Log Rotation

### Check CronJob Status

```bash
kubectl get cronjob -n wazuh
```

### Check Recent Jobs

```bash
kubectl get jobs -n wazuh -l app.kubernetes.io/component=log-rotation
```

### View Job Logs

```bash
# Get the most recent job
JOB=$(kubectl get jobs -n wazuh -l app.kubernetes.io/component=log-rotation \
  --sort-by=.metadata.creationTimestamp -o jsonpath='{.items[-1].metadata.name}')

# View logs
kubectl logs -n wazuh job/$JOB
```

### Manual Trigger

To test log rotation by hand:

```bash
kubectl create job --from=cronjob/<cluster-name>-log-rotation manual-test -n wazuh
```

## Troubleshooting

### CronJob Not Running

1. Check the CronJob exists:

   ```bash
   kubectl get cronjob -n wazuh
   ```

2. Verify the schedule is correct:

   ```bash
   kubectl describe cronjob <cluster-name>-log-rotation -n wazuh
   ```

### Permission Errors

If jobs fail with permission errors:

1. Check the Job's RBAC permissions:

   ```bash
   kubectl auth can-i create pods/exec -n wazuh --as=system:serviceaccount:wazuh:<cluster-name>-log-rotation
   ```

2. Check that the `<cluster-name>-log-rotation` Role and RoleBinding exist

### No Files Deleted

1. Check that the retention settings match your expectations
2. Check the paths
3. Read the job logs to see which files were evaluated
