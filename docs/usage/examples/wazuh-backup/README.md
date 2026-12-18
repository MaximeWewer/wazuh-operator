# Wazuh Manager Backup Examples

Back up and restore the **Wazuh Manager** configuration and state (`WazuhBackup`,
`WazuhRestore`). For OpenSearch **indexer data** snapshots, see
[../opensearch-backup/](../opensearch-backup/).

A backup runs as a Job with the `backup-tools` image (rclone), which uploads to the object storage
directly: these CRDs need no indexer plugin. `wazuhcluster-with-plugins.yaml` adds the repository
plugins only if you also want indexer snapshots in the same bucket. For Wazuh 5, use
[`WazuhBackupV5` and `WazuhRestoreV5`](../../CRD-REFERENCE.md#wazuhbackupv5-and-wazuhrestorev5).

| File | Kind | Description |
| ---- | ---- | ----------- |
| [wazuhcluster-with-plugins.yaml](wazuhcluster-with-plugins.yaml) | WazuhCluster | Cluster with repository plugins, for indexer snapshots (optional) |
| [wazuhbackup-oneshot.yaml](wazuhbackup-oneshot.yaml) | WazuhBackup | One-shot backup |
| [wazuhbackup-scheduled.yaml](wazuhbackup-scheduled.yaml) | WazuhBackup | Scheduled backup (cron) |
| [wazuhbackup-gcs.yaml](wazuhbackup-gcs.yaml) | WazuhBackup | Backup to Google Cloud Storage |
| [wazuhbackup-azure.yaml](wazuhbackup-azure.yaml) | WazuhBackup | Backup to Azure Blob Storage |
| [wazuhrestore-basic.yaml](wazuhrestore-basic.yaml) | WazuhRestore | Restore from an S3 backup |

## Related Documentation

- [Backup and Restore](../../features/backup-restore.md)
- [Repository Plugins](../../features/repository-plugins.md)
