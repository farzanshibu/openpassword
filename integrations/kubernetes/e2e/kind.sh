#!/usr/bin/env bash
# The operator and the Helm chart on a throwaway kind cluster, against a running OpenPassword server.
#
#   integrations/kubernetes/e2e/kind.sh <server url on this machine> <server data dir> <scratch dir>
#
# Needs docker, kind, kubectl, helm, go and node (KIND=/path/to/kind to use a particular one). The cluster has
# its own kubeconfig in the scratch directory, so no existing context is read or changed, and it is deleted at
# the end. The server must be reachable from containers as host.docker.internal.
set -euo pipefail
[ $# -eq 3 ] || { echo "usage: $0 <server url> <server data dir> <scratch dir>" >&2; exit 2; }
server=$1 data=$2
mkdir -p "$3"
tmp=$(cd "$3" && pwd)
root=$(cd "$(dirname "$0")/../../.." && pwd)
kind=${KIND:-kind}
cluster=opw-e2e-$$
export KUBECONFIG="$tmp/kubeconfig-$cluster"
export HELM_CACHE_HOME="$tmp/helm/cache" HELM_CONFIG_HOME="$tmp/helm/config" HELM_DATA_HOME="$tmp/helm/data"
cli_image=openpassword-cli:e2e operator_image=openpassword-operator:e2e

cleanup() {
  "$kind" delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || true
  rm -f "$KUBECONFIG"
}
trap cleanup EXIT

docker build -q -f "$root/docker/cli.Dockerfile" -t "$cli_image" "$root"
docker build -q -f "$root/integrations/kubernetes/Dockerfile" -t "$operator_image" "$root/integrations"
"$kind" create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 180s
"$kind" load docker-image --name "$cluster" "$cli_image" "$operator_image"

host=$(docker exec "$cluster-control-plane" getent ahostsv4 host.docker.internal | awk 'NR==1 {print $1}')
port=${server##*:}
export OPW_E2E_CLUSTER=$cluster OPW_E2E_SERVER_FROM_CLUSTER="http://$host:${port%/}"

node --experimental-strip-types --no-warnings "$root/integrations/go/e2e/with-connect.ts" \
  --server "$server" --data "$data" --tmp "$tmp" -- \
  go test -C "$root/integrations/kubernetes" -count=1 -v -timeout 20m ./e2e
