#!/bin/sh
# Kind cluster for the Kubernetes runtime, round 3:
#   * registry:2 container "osb-hunt-registry" on the kind network at a fixed
#     IP (REG_IP:5000, plain HTTP) for pause/resume snapshots; the node's
#     containerd trusts it via certs.d, commit Jobs push with --insecure;
#   * osb-hunt/execd:dev, busybox, osb-hunt/image-committer:dev loaded;
#   * CRDs applied, namespace "opensandbox";
#   * osb-hunt/k8s-server:dev image (the server runs from the mounted checkout
#     inside the kind network; see run_server.sh).
# Controller: run_controller.sh (host). Teardown: teardown.sh.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/hunt/k8s"
OUT=${OUT:-$HOME/.cache/osb-hunt}
mkdir -p "$OUT/committer-img" "$OUT/kube"
kind get clusters | grep -qx osb-hunt || kind create cluster --config "$HERE/kind.yaml" --wait 120s
kind get kubeconfig --name osb-hunt > "$OUT/kube/kind.kubeconfig"
kind get kubeconfig --name osb-hunt --internal > "$OUT/kube/kind-internal.kubeconfig"
SUBNET=$(docker network inspect kind -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' | tr ' ' '\n' | grep -v : | head -1)
REG_IP=${REG_IP:-$(echo "$SUBNET" | awk -F. '{print $1"."$2".250.5"}')}
echo "$REG_IP" > "$OUT/kube/registry_ip"
docker inspect osb-hunt-registry >/dev/null 2>&1 || docker run -d --restart=no --name osb-hunt-registry --label osb-hunt=1 registry:2
docker network inspect kind -f '{{range .Containers}}{{.Name}} {{end}}' | grep -q osb-hunt-registry || \
  docker network connect --ip "$REG_IP" kind osb-hunt-registry
docker exec osb-hunt-control-plane sh -c "mkdir -p /etc/containerd/certs.d/$REG_IP:5000 && printf '[host.\"http://$REG_IP:5000\"]\n  capabilities = [\"pull\", \"resolve\"]\n  skip_verify = true\n' > /etc/containerd/certs.d/$REG_IP:5000/hosts.toml"
# image-committer
ARCH=$(go env GOARCH)
(cd "$ROOT/kubernetes" && for b in image-committer qemu-checkpoint-helper vmstate-loader; do
   CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH go build -o "$OUT/committer-img/$b" ./cmd/$b; done)
[ -f "$OUT/committer-img/nerdctl" ] || (curl -fsSL -o "$OUT/nerdctl.tgz" \
   "https://github.com/containerd/nerdctl/releases/download/v1.7.6/nerdctl-1.7.6-linux-$ARCH.tar.gz" \
   && tar -xzf "$OUT/nerdctl.tgz" -C "$OUT/committer-img" nerdctl)
cp "$HERE/committer-image/Dockerfile" "$OUT/committer-img/"
docker build -q -t osb-hunt/image-committer:dev "$OUT/committer-img"
docker build -q -t osb-hunt/k8s-server:dev "$HERE/server-image"
for img in osb-hunt/execd:dev osb-hunt/image-committer:dev busybox:latest; do
  docker save --platform "linux/$ARCH" "$img" -o "$OUT/img.tar" 2>/dev/null || docker save "$img" -o "$OUT/img.tar"
  kind load image-archive "$OUT/img.tar" --name osb-hunt
done
rm -f "$OUT/img.tar"
export KUBECONFIG="$OUT/kube/kind.kubeconfig"
kubectl apply -f "$ROOT/kubernetes/config/crd/bases/" >/dev/null
kubectl get ns opensandbox >/dev/null 2>&1 || kubectl create ns opensandbox
echo "ready: KUBECONFIG=$KUBECONFIG registry=$REG_IP:5000"
