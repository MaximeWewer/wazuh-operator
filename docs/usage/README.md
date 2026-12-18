# User Documentation

Guides for people who deploy and run Wazuh with the operator. The feature pages describe the Wazuh 4.x `WazuhCluster` unless they say otherwise; Wazuh 5.0 (alpha) has its own getting-started guide.

## Getting started

- [Prerequisites](getting-started/prerequisites.md): tools and cluster requirements
- [Installation](getting-started/installation.md): install the operator
- [Quick Start](getting-started/quick-start.md): deploy a first Wazuh 4 cluster
- [Getting started with Wazuh 5](getting-started/wazuh5.md): deploy Wazuh 5.0, enroll agents, migrate from 4.14

## Features

### Core configuration

- [Inline Mode](features/inline-mode.md): define everything in the `WazuhCluster` spec
- [Credentials](features/credentials.md): generated passwords and Secrets
- [TLS](features/tls.md): certificates, renewal and hot reload
- [Sizing](features/sizing.md): resources for each cluster size

### Detection content

- [Detection Content](features/detection-content.md): rules, decoders, CDB lists, active response, integrations and agent groups, and how they reach `ossec.conf`

### Storage and scaling

- [Volume Expansion](features/volume-expansion.md): grow volumes online
- [Drain Strategy](features/drain-strategy.md): empty a node before a scale-down
- [Advanced Indexer Topology](features/advanced-indexer-topology.md): node pools and dedicated roles

### Observability

- [Monitoring](features/monitoring.md): Prometheus metrics and ServiceMonitor
- [OpenTelemetry](features/opentelemetry.md): traces of the operator

### Indexer management

- [OpenSearch Security](features/opensearch-security.md): users, roles, tenants
- [Index Management](features/opensearch-indices.md): templates and ISM policies
- [Dashboards as Code](features/dashboards-as-code.md): dashboards, visualizations and index patterns from Git

### Networking

- [Gateway API](features/gateway-api.md): expose services with HTTPRoute, TCPRoute and UDPRoute

### Other features

- [Backup and Restore](features/backup-restore.md): indexer snapshots and manager backups
- [Log Rotation](features/log-rotation.md): clean up component logs
- [Filebeat Configuration](features/filebeat-configuration.md): ship alerts from the manager to the indexer
- [Wazuh API Hosts](features/wazuh-api-hosts.md): Server API hosts of the dashboard
- [Wazuh API RBAC](features/wazuh-api-rbac.md): Server API users and roles
- [Repository Plugins](features/repository-plugins.md): snapshot repository plugins (S3, GCS, Azure)

## Operations

- [Production Deployment](operations/production-deployment.md): high availability, scaling, security, health checks
- [Upgrade Guide](operations/upgrade-guide.md): upgrade the operator and Wazuh, move from 4.x to 5.0

## Examples

- [Quick Start](examples/quick-start/): minimal deployment
- [Production](examples/production/): production configuration
- [Wazuh Cluster](examples/wazuh-cluster/): TLS, drain, monitoring, multi-namespace, Gateway API
- [Wazuh Content](examples/wazuh-content/): rules, decoders, CDB lists, active response, integrations, agent groups
- [Wazuh Certificate](examples/wazuh-certificate/): standalone TLS certificates
- [Filebeat](examples/filebeat/): log forwarding
- [Wazuh API RBAC](examples/wazuh-rbac/): Server API users and roles, including an external identity provider
- [Wazuh Backup](examples/wazuh-backup/): manager backup and restore
- [OpenSearch Security](examples/opensearch-security/): users, roles, tenants, authentication
- [OpenSearch Index](examples/opensearch-index/): indices, templates, ISM policies
- [OpenSearch Backup](examples/opensearch-backup/): snapshots, repositories, restore
- [GitOps](examples/gitops/): Argo CD and Flux

[examples/README.md](examples/README.md) lists the examples for each kind.

## Reference

- [CRD Reference](CRD-REFERENCE.md): fields and defaults of the 40 custom resources

## Troubleshooting

- [Common Issues](troubleshooting/common-issues.md): frequent problems and their fixes
- [Debugging Guide](troubleshooting/debugging.md): how to find out what the operator is doing

## Related resources

- [Developer Documentation](../dev/README.md)
- [Technical Reference](../reference/)
