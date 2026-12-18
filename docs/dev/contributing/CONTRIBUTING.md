# Contributing Guide

Thank you for contributing to the Wazuh Operator.

## Getting Started

### Prerequisites

- Go 1.27+
- Docker
- kubectl
- A Kubernetes cluster (minikube recommended for development)
- Make

### Setting Up Development Environment

```bash
# Clone the repository
git clone https://github.com/MaximeWewer/wazuh-operator.git
cd wazuh-operator

# Install dependencies
go mod download

# Generate code and manifests
make manifests generate

# Verify build
make build

# Run tests
make test
```

### Running Locally

```bash
# Start minikube
minikube start --cpus=4 --memory=8192

# Install CRDs
make install

# Run the operator locally
make run
```

## Development Workflow

### 1. Create a Branch

```bash
git checkout -b feature/my-feature
# or
git checkout -b fix/my-bugfix
```

### 2. Make Changes

Follow the code style guidelines in [code-style.md](code-style.md).

### 3. Test Your Changes

```bash
# Run unit tests
make test

# Build and test in cluster
make docker-build IMG=wazuh-operator:dev
minikube image load wazuh-operator:dev
make deploy IMG=wazuh-operator:dev

# Test with a sample cluster
kubectl apply -f docs/usage/examples/quick-start/01-minimal-cluster.yaml
```

### 4. Submit a Pull Request

1. Check that `make lint` reports `0 issues.` and that `make test` passes.
2. Push your branch.
3. Open a Pull Request against `main`.
4. Describe the change and how you tested it.
5. Request a review.

## Code Organization

### Adding a New CRD

1. Define the types in `api/v1/<name>_types.go` (Wazuh 4.x and shared kinds) or `api/v1alpha1/<name>_types.go` (Wazuh 5 kinds).
2. Add the controller in `controllers/`.
3. Register the controller in `cmd/wazuh-operator/main.go`.
4. Generate the manifests: `make manifests`.
5. Add an example in `docs/usage/examples/`.

### Adding a New Feature to WazuhCluster

1. Add the field to `WazuhClusterSpec` in `api/v1/wazuhcluster_types.go`.
2. Add a builder in `internal/wazuh/builder/` or `internal/opensearch/builder/`.
3. Update the reconciler in `internal/wazuh/reconciler/` or `internal/opensearch/reconciler/`.
4. Add tests.
5. Update the documentation.

Wazuh 5 (`WazuhClusterV5`) code lives in `internal/wazuh5/`. Its controller is `controllers/wazuhclusterv5_controller.go`.

## Pull Request Guidelines

### PR Title Format

```text
<type>(<scope>): <description>

Examples:
feat(cluster): add log rotation support
fix(certificates): handle renewal race condition
docs(readme): update installation instructions
refactor(indexer): simplify config builder
```

Types:

- `feat`: new feature
- `fix`: bug fix
- `docs`: documentation only
- `refactor`: code change that does not fix a bug or add a feature
- `test`: new or fixed tests
- `chore`: maintenance tasks

### PR Checklist

- [ ] Lint is clean (`make lint`)
- [ ] Tests pass (`make test`)
- [ ] Code builds (`make build`)
- [ ] Documentation updated
- [ ] CRD changes regenerated (`make manifests`)
- [ ] No breaking changes (or documented)

## Reporting Issues

### Bug Reports

Include:

1. Operator version
2. Kubernetes version
3. Wazuh version
4. Steps to reproduce
5. Expected and actual behavior
6. Relevant logs

### Feature Requests

Include:

1. Use case description
2. Proposed solution
3. Alternatives considered

## Code Review

Every submission needs a review. Reviewers check:

- Code quality and style
- Test coverage
- Documentation
- Backwards compatibility

## Community

- GitHub Issues: bug reports and feature requests
- Pull Requests: code contributions
- Discussions: general questions and ideas

## License

By contributing, you agree to license your contributions under the Apache License 2.0.
