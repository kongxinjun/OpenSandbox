#!/bin/sh
set -eu
docker build -q -t "${TAG:-osb-hunt/jupyter:dev}" "$(dirname "$0")"
