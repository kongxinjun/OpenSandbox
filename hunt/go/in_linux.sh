#!/bin/sh
# Run a command inside a privileged golang container with this checkout
# mounted at /src (Colima shares $HOME, so the worktree must live there) and
# a persistent module/build cache volume. Linux-only tests (nft, netns,
# cgroups, bwrap, uid/gid) and the bash differential fuzz run here.
#   hunt/go/in_linux.sh 'cd components/execd && go test -race ./...'
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMG=${GO_IMAGE:-golang:1.26-bookworm}
exec docker run --rm --privileged --cgroupns=host \
  -v "$ROOT":/src -w /src \
  -v osb-hunt-gocache:/root/.cache -v osb-hunt-gomod:/go/pkg/mod \
  -e GOFLAGS=-buildvcs=false -e FUZZTIME="${FUZZTIME:-60s}" \
  "$IMG" bash -c "$*"
