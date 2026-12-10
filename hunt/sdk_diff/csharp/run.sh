#!/bin/sh
# Runs Program.cs in mcr.microsoft.com/dotnet/sdk:9.0 on the Docker VM's host network.
# The server runs on the macOS host: reach it through Colima's host address, and
# let the SDK proxy execd through the server (sandbox ports are VM-local anyway).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
PORT=${OSB_DOMAIN##*:}
exec docker run --rm --network host -v "$ROOT":/src -v osb-hunt-nuget:/root/.nuget \
  -e OSB_DOMAIN="${OSB_HOST_FROM_VM:-host.lima.internal}:$PORT" -e OSB_API_KEY -e OSB_IMAGE -e OSB_SERVER_PROXY=1 \
  -e DOTNET_CLI_TELEMETRY_OPTOUT=1 -w /src/hunt/sdk_diff/csharp mcr.microsoft.com/dotnet/sdk:9.0 \
  sh -c 'dotnet run -c Release -p:TargetFrameworks=net9.0 2>/tmp/err.log || { tail -30 /tmp/err.log >&2; exit 1; }'
