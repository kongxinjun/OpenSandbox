#!/bin/sh
set -eu
docker build -q -t "${TAG:-osb-hunt/tools:dev}" "$(dirname "$0")"
