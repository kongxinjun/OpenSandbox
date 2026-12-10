#!/bin/sh
# Lifecycle server inside the kind network (container "osb-hunt-k8s-server"),
# published on 127.0.0.1:${HUNT_PORT:-18081}. Colima gives user networks no
# upstream DNS, hence --dns. A route to the Pod CIDR via the node lets the server, and probes run with `docker exec`, reach Pod IPs.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/.cache/osb-hunt}
PORT=${HUNT_PORT:-18081}
CONFIG=${HUNT_K8S_CONFIG:-k8s-incluster.toml}
docker rm -f osb-hunt-k8s-server >/dev/null 2>&1 || true
NODE_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "kind").IPAddress}}' osb-hunt-control-plane)
POD_CIDR=$(KUBECONFIG="$OUT/kube/kind.kubeconfig" kubectl get node osb-hunt-control-plane -o jsonpath='{.spec.podCIDR}')
docker run -d --name osb-hunt-k8s-server --label osb-hunt=1 --network kind --dns 8.8.8.8 --cap-add NET_ADMIN \
  -e UV_PYTHON=3.12 -e UV_PYTHON_DOWNLOADS=never \
  -p 127.0.0.1:$PORT:$PORT \
  -v "$ROOT":/src -v "$OUT/kube":/kube:ro -v osb-hunt-k8s-venv:/venv -v osb-hunt-uvcache:/root/.cache/uv \
  -e SANDBOX_CONFIG_PATH=/src/hunt/config/$CONFIG \
  osb-hunt/k8s-server:dev sh -c "ip route add $POD_CIDR via $NODE_IP && uv sync --frozen -q && exec uv run --frozen python -m opensandbox_server.main" >/dev/null
for i in $(seq 1 120); do
  curl -fs "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && { echo "server up on :$PORT (pod CIDR $POD_CIDR via $NODE_IP)"; exit 0; }
  sleep 1
done
docker logs --tail 30 osb-hunt-k8s-server; exit 1
