#!/bin/sh
# Start kgate (fault-injecting K8s API proxy) as container "osb-hunt-kgate" on the kind
# network, published on 127.0.0.1:16444, and write two kubeconfigs that go through it:
#   $OUT/kube/kgate-internal.kubeconfig  (server in the kind network: http://osb-hunt-kgate:6444)
#   $OUT/kube/kgate.kubeconfig           (host controller: http://127.0.0.1:16444)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HOME/.cache/osb-hunt}
K=$OUT/kube; mkdir -p "$K/kgate-certs"
KC=$K/kind-internal.kubeconfig
kubectl --kubeconfig "$KC" config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > "$K/kgate-certs/ca.crt"
kubectl --kubeconfig "$KC" config view --raw -o jsonpath='{.users[0].user.client-certificate-data}' | base64 -d > "$K/kgate-certs/client.crt"
kubectl --kubeconfig "$KC" config view --raw -o jsonpath='{.users[0].user.client-key-data}' | base64 -d > "$K/kgate-certs/client.key"
(cd "$HERE/kgate" && CGO_ENABLED=0 GOOS=linux GOARCH=$(go env GOARCH) go build -o "$K/kgate-certs/kgate" .)
docker rm -f osb-hunt-kgate >/dev/null 2>&1 || true
docker run -d --name osb-hunt-kgate --label osb-hunt=1 --network kind -p 127.0.0.1:16444:6444 \
  -v "$K/kgate-certs":/certs:ro busybox:latest /certs/kgate >/dev/null
for name in kgate-internal:http://osb-hunt-kgate:6444 kgate:http://127.0.0.1:16444; do
  f=${name%%:*}; url=${name#*:}
  cat > "$K/$f.kubeconfig" <<KC
apiVersion: v1
kind: Config
clusters: [{name: kgate, cluster: {server: "$url"}}]
users: [{name: kgate, user: {}}]
contexts: [{name: kgate, context: {cluster: kgate, user: kgate, namespace: opensandbox}}]
current-context: kgate
KC
done
sleep 1; curl -fs http://127.0.0.1:16444/version >/dev/null && echo "kgate up"
