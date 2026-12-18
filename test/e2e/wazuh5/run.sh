#!/usr/bin/env bash
# Builds the operator into a throwaway cluster and runs the Wazuh 5 e2e scenarios.
#   MINIKUBE_PROFILE=wazuh5 test/e2e/wazuh5/run.sh [cluster|migration|backup|"cluster || backup"]
#   KIND_CLUSTER=wazuh5 test/e2e/wazuh5/run.sh ...
# E2E_KEEP=1 keeps the namespaces of a failed run. E2E_BASELINE is the release
# tag the migration scenario upgrades from, the latest one by default.
# E2E_INDEXERS is the indexer size of the cluster scenario (1 by default).
set -euo pipefail

if [ -n "${KIND_CLUSTER:-}" ]; then
  context="kind-$KIND_CLUSTER"
elif [ -n "${MINIKUBE_PROFILE:-}" ]; then
  context="$MINIKUBE_PROFILE"
else
  echo "set MINIKUBE_PROFILE or KIND_CLUSTER to a throwaway cluster" >&2
  exit 1
fi
cd "$(dirname "$0")/../../.."
label="${1:-}"
baseline="${E2E_BASELINE:-$(git tag --list 'v*' --sort=-creatordate | head -1)}"
tag="e2e-$(git rev-parse --short HEAD)-$(date +%s)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# The backup jobs use the default backup-tools image: build it from this tree too.
tools=ghcr.io/maximewewer/wazuh-operator/backup-tools:latest
build() {
  docker build -q -t "wazuh-operator:$tag" -f build/operator/Dockerfile .
  docker build -q -t "$tools" build/backup-tools
}
if [ -n "${KIND_CLUSTER:-}" ]; then
  build
  kind load docker-image --name "$KIND_CLUSTER" "wazuh-operator:$tag" "$tools"
else
  (eval "$(minikube -p "$MINIKUBE_PROFILE" docker-env)" && build)
fi

render() { # chart, repository, tag, pull policy
  helm template wazuh-operator "$1" -n wazuh-operator \
    --set operator.image.repository="$2" --set operator.image.tag="$3" --set operator.image.pullPolicy="$4"
}
render charts/wazuh-operator wazuh-operator "$tag" Never > "$work/current.yaml"
mkdir "$work/baseline"
git archive "$baseline" charts/wazuh-operator | tar -x -C "$work/baseline"
render "$work/baseline/charts/wazuh-operator" ghcr.io/maximewewer/wazuh-operator "${baseline#v}" IfNotPresent > "$work/baseline.yaml"

kubectl --context "$context" create ns wazuh-operator --dry-run=client -o yaml |
  kubectl --context "$context" apply -f - > /dev/null

echo "operator $tag, upgraded from $baseline"
E2E_CONTEXT="$context" E2E_MANIFEST="$work/current.yaml" E2E_BASELINE_MANIFEST="$work/baseline.yaml" \
  go test -tags e2e ./test/e2e/wazuh5/ -count=1 -v -timeout 150m -ginkgo.v ${label:+-ginkgo.label-filter="$label"}
