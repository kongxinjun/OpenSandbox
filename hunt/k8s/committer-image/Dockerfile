# Hunt-only image-committer: host-built binaries + nerdctl on debian slim,
# same layout as kubernetes/Dockerfile.image-committer.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl procps iproute2 && rm -rf /var/lib/apt/lists/* && mkdir -p /var/run/containerd
COPY nerdctl image-committer qemu-checkpoint-helper vmstate-loader /usr/local/bin/
RUN chmod +x /usr/local/bin/*
WORKDIR /workspace
ENTRYPOINT ["/usr/local/bin/image-committer"]
