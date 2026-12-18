# Gateway API Integration

The Wazuh Operator can expose Wazuh services through the [Kubernetes Gateway API](https://gateway-api.sigs.k8s.io/) instead of Ingress resources.

## Overview

Gateway API is the Kubernetes networking API that succeeds Ingress. It splits routing into role-oriented resources and supports TCP and UDP. The operator creates these routes:

- **HTTPRoute**: Dashboard UI, Manager API and Indexer REST API
- **TCPRoute**: agent enrollment (1515), agent events (1514) and cluster communication (1516)
- **UDPRoute**: syslog traffic (514)

## Prerequisites

### 1. Gateway API Implementation

Install a Gateway API implementation, for example:

- [Envoy Gateway](https://gateway.envoyproxy.io/)
- [Istio](https://istio.io/)
- [Traefik](https://traefik.io/)
- [NGINX Gateway Fabric](https://github.com/nginxinc/nginx-gateway-fabric)

### 2. Gateway API CRDs

Install the Gateway API Custom Resource Definitions:

```bash
# Standard CRDs (HTTPRoute) - required for HTTP traffic
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/latest/download/standard-install.yaml

# Experimental CRDs (TCPRoute, UDPRoute) - required for agent traffic and syslog
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/latest/download/experimental-install.yaml
```

### 3. Gateway Resource

Create the Gateway that your routes reference:

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: wazuh-gateway
  namespace: gateway-system
spec:
  gatewayClassName: envoy  # Or your implementation's class
  listeners:
    # HTTP listener for Dashboard, Manager API, Indexer
    - name: http
      protocol: HTTP
      port: 80
      allowedRoutes:
        namespaces:
          from: All
    # HTTPS listener (recommended for production)
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: wazuh-tls-secret
      allowedRoutes:
        namespaces:
          from: All
    # TCP listeners for agent traffic
    - name: agent-enrollment
      protocol: TCP
      port: 1515
      allowedRoutes:
        namespaces:
          from: All
    - name: agent-events
      protocol: TCP
      port: 1514
      allowedRoutes:
        namespaces:
          from: All
    # UDP listener for syslog
    - name: syslog
      protocol: UDP
      port: 514
      allowedRoutes:
        namespaces:
          from: All
```

## Enabling Gateway API in the Operator

Gateway API support is **disabled by default**, so the operator starts even when the Gateway API CRDs are missing.

### Enable via Helm

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set gatewayAPI.enabled=true | kubectl apply --server-side -f -
```

### Enable via Environment Variable

```yaml
env:
  - name: GATEWAY_API_ENABLED
    value: "true"
```

## Configuring WazuhCluster for Gateway API

Once the operator has Gateway API support enabled, configure routes in your `WazuhCluster` spec:

### Dashboard

```yaml
apiVersion: resources.wazuh.com/v1
kind: WazuhCluster
metadata:
  name: wazuh
  namespace: wazuh
spec:
  dashboard:
    replicas: 1
    gatewayAPI:
      enabled: true
      gatewayRef:
        name: wazuh-gateway
        namespace: gateway-system
      hostnames:
        - "wazuh.example.com"
      http:
        pathPrefix: "/"
```

### Manager (with TCP/UDP routes)

```yaml
spec:
  manager:
    master:
      gatewayAPI:
        enabled: true
        gatewayRef:
          name: wazuh-gateway
          namespace: gateway-system
        hostnames:
          - "wazuh-api.example.com"
        http:
          pathPrefix: "/"
        tcp:
          enabled: true
          enrollmentEnabled: true  # Port 1515
          eventsEnabled: true      # Port 1514
          clusterEnabled: false    # Port 1516 (usually internal)
        udp:
          enabled: true
          syslogPort: 514
```

### Indexer

```yaml
spec:
  indexer:
    replicas: 3
    gatewayAPI:
      enabled: true
      gatewayRef:
        name: wazuh-gateway
        namespace: gateway-system
      hostnames:
        - "opensearch.example.com"
      http:
        pathPrefix: "/"
```

## Complete Example

See the full example in [examples/wazuh-cluster/wazuhcluster-gateway-api.yaml](../examples/wazuh-cluster/wazuhcluster-gateway-api.yaml).

## Important Notes

### Mutual Exclusion with Ingress

You cannot enable Gateway API and Ingress on the same component. The validating webhook rejects a spec that enables both.

### CRD Availability

- **HTTPRoute** (standard channel): required for the Dashboard, Manager API and Indexer REST API
- **TCPRoute** (experimental channel): required for agent enrollment, events and cluster communication
- **UDPRoute** (experimental channel): required for syslog traffic

Without the experimental CRDs, TCP and UDP routes fail. The error message explains how to install the CRDs.

### Operator Behavior

| Operator Setting | Cluster Setting | Behavior |
|------------------|-----------------|----------|
| `gatewayAPI.enabled=false` | `gatewayAPI.enabled=true` | `GatewayAPIDisabled` warning event, no routes |
| `gatewayAPI.enabled=true` | `gatewayAPI.enabled=false` | No routes; the operator removes orphaned ones |
| `gatewayAPI.enabled=true` | `gatewayAPI.enabled=true` | Routes created and managed |

## Troubleshooting

### "Gateway API support is disabled"

The `WazuhCluster` shows this `GatewayAPIDisabled` warning event:

```text
GatewayAPI is configured but operator Gateway API support is disabled
```

The operator runs without Gateway API support. Enable it:

```bash
helm template wazuh-operator ./charts/wazuh-operator \
  --namespace wazuh-operator \
  --set gatewayAPI.enabled=true | kubectl apply --server-side -f -
```

### "Gateway API CRDs not installed"

Install the required CRDs:

```bash
# For HTTPRoute
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/latest/download/standard-install.yaml

# For TCPRoute and UDPRoute
kubectl apply -f https://github.com/kubernetes-sigs/gateway-api/releases/latest/download/experimental-install.yaml
```

### Routes not being created

1. Check that the operator has Gateway API support enabled.
2. Check that the Gateway exists and is ready.
3. Check that `gatewayRef` in your `WazuhCluster` points to that Gateway.
4. Read the operator logs for the detailed error:

```bash
kubectl logs -n wazuh-operator deployment/wazuh-operator-controller-manager | grep -i gateway
```
