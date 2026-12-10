# Sandbox image for network probes: curl, CA tooling (bootstrap.sh installs
# the egress MITM CA with update-ca-certificates), bash, python3, dig, nc.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      curl ca-certificates bash python3 dnsutils netcat-openbsd iproute2 procps \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
