# Runs the lifecycle server from the mounted checkout inside the kind network,
# so the server (and docker exec'd probes) can reach Pod IPs directly.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iproute2 curl ca-certificates && rm -rf /var/lib/apt/lists/*
ENV UV_PROJECT_ENVIRONMENT=/venv UV_LINK_MODE=copy
WORKDIR /src/server
