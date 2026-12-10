#!/bin/sh
# Remove everything setup.sh / run_server.sh created (images are kept unless PRUNE=1).
set -u
docker rm -f osb-hunt-k8s-server osb-hunt-registry >/dev/null 2>&1
kind delete cluster --name osb-hunt
docker volume rm osb-hunt-k8s-venv osb-hunt-uvcache >/dev/null 2>&1
if [ "${PRUNE:-0}" = 1 ]; then
  docker rmi osb-hunt/image-committer:dev osb-hunt/k8s-server:dev registry:2 $(docker images --format "{{.Repository}}:{{.Tag}}" | grep ^kindest/node) >/dev/null 2>&1
fi
true
