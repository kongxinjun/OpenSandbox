#!/bin/sh
# Build osb-hunt/egress:dev from this checkout: host cross-compile, then a
# debian-slim runtime with nftables and the pinned mitmproxy (see Dockerfile).
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/.cache/osb-hunt/egress-img}
ARCH=${ARCH:-$(go env GOARCH)}
TAG=${TAG:-osb-hunt/egress:dev}
rm -rf "$OUT" && mkdir -p "$OUT"
cd "$ROOT/components/egress"
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o "$OUT/egress" .
CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o "$OUT/egress-trace" ./tools/egress-trace
(cd ../internal && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o "$OUT/supervisor" ./cmd/supervisor)
cp scripts/cleanup.sh requirements-mitmproxy.txt "$OUT/"
cp mitmproxy/config.yaml "$OUT/mitmproxy-config.yaml"
cp -R mitmscripts "$OUT/mitmscripts"
cp "$ROOT/hunt/egress-image/Dockerfile" "$OUT/"
docker build -q -t "$TAG" "$OUT"
