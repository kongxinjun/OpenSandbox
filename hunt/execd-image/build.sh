#!/bin/sh
# Build osb-hunt/execd:dev from the current checkout: execd and supervisor are
# cross-compiled on the host (RACE=1 builds execd with -race, needs CGO and a
# linux cross toolchain, so it is off by default); bwrap, the session gate and
# the launcher are built statically in an alpine stage like the official image.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:-$HOME/.cache/osb-hunt/execd-img}
ARCH=${ARCH:-$(go env GOARCH)}
TAG=${TAG:-osb-hunt/execd:dev}
mkdir -p "$OUT"
(cd "$ROOT/components/execd" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o "$OUT/execd" ./main.go)
(cd "$ROOT/components/internal" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -o "$OUT/opensandbox-supervisor" ./cmd/supervisor)
cp "$ROOT/components/execd/bootstrap.sh" "$ROOT/components/execd/native/session-gate.c" \
   "$ROOT/components/execd/native/launcher.c" "$OUT/"
cp "$(dirname "$0")/Dockerfile" "$OUT/"
docker build -q -t "$TAG" "$OUT"
