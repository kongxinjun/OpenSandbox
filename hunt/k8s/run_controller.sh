#!/bin/sh
# Controller on the host against the kind cluster, with snapshot (pause/resume) flags.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/.cache/osb-hunt}
REG_IP=${REG_IP:-$(cat "$OUT/kube/registry_ip")}
(cd "$ROOT/kubernetes" && go build -o "$OUT/controller" ./cmd/controller)
exec env KUBECONFIG="$OUT/kube/kind.kubeconfig" "$OUT/controller" \
  --health-probe-bind-address=:18091 --metrics-bind-address=0 \
  --image-committer-image=osb-hunt/image-committer:dev \
  --snapshot-registry="$REG_IP:5000/sandboxes" --snapshot-registry-insecure=true \
  --commit-job-timeout=5m "$@"
