# Developer Documentation

Documentation for developers who work on the Wazuh Operator. The operator manages Wazuh 4.x clusters (`resources.wazuh.com/v1`) and, in alpha, Wazuh 5.0 clusters (`resources.wazuh.com/v1alpha1`).

## Contents

### Architecture

- [Operator Design](architecture/operator-design.md): overall operator architecture
- [Reconciliation Flow](architecture/reconciliation-flow.md): how reconciliation works
- [Certificate Reconciliation](architecture/certificate-reconciliation.md): TLS certificate internals
- [Wazuh 5 Support Plan](architecture/wazuh-v5-plan.md): decisions, open points and progress

### Testing

- [Testing Guide](testing/testing-guide.md): how to run and write tests
- [Wazuh 5 End-to-End Tests](e2e-wazuh5.md): the Wazuh 5 e2e suite on minikube or kind
- [Certificate Renewal Scenarios](testing/certificate-renewal-scenarios.md): certificate testing

### Contributing

- [Contributing Guide](contributing/CONTRIBUTING.md): how to contribute
- [Code Style](contributing/code-style.md): code conventions

## Quick Start

See [Prerequisites](../usage/getting-started/prerequisites.md) for required tools.

```bash
# Generate CRDs and code
make manifests generate

# Build the operator
make build

# Run tests
make test

# Run locally
make run

# Build Docker image
make docker-build IMG=wazuh-operator:dev
```

## Key Design Principles

1. **Config vs Builder Separation**: domain logic (config generation) stays separate from infrastructure (K8s resource creation).
2. **Declarative Management**: you configure everything through CRDs.
3. **Idempotent Reconciliation**: the same input always produces the same output.
4. **Status Reporting**: each resource reports detailed status to help debugging.

## Related Resources

- [User Documentation](../usage/README.md)
- [CRD Reference](../usage/CRD-REFERENCE.md)
- [Technical Reference](../reference/)
