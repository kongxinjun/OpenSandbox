# Hunt-only egress sidecar: host-built binaries on debian bookworm slim with
# iptables/nftables and the pinned mitmproxy (CPython 3.11), laid out like the
# official components/egress/Dockerfile so dns+nft, transparent MITM and the
# Credential Vault paths all run. Debug tools of the official image are left out.
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      iptables iproute2 nftables ca-certificates curl dnsutils procps python3 python3-pip \
    && rm -rf /var/lib/apt/lists/*
COPY requirements-mitmproxy.txt /tmp/requirements-mitmproxy.txt
RUN useradd -r -u 10042 -d /var/lib/mitmproxy -s /usr/sbin/nologin mitmproxy \
    && mkdir -p /var/lib/mitmproxy/.mitmproxy && chown -R mitmproxy:mitmproxy /var/lib/mitmproxy \
    && pip3 install --no-cache-dir --break-system-packages -r /tmp/requirements-mitmproxy.txt \
    && mitmdump --version && mkdir -p /var/egress/mitmscripts
COPY mitmproxy-config.yaml /var/lib/mitmproxy/.mitmproxy/config.yaml
RUN chown mitmproxy:mitmproxy /var/lib/mitmproxy/.mitmproxy/config.yaml
COPY egress supervisor egress-trace cleanup.sh /opt/opensandbox-egress/
RUN chmod 0755 /opt/opensandbox-egress/* && ln -s /opt/opensandbox-egress/egress /egress \
    && ln -s /opt/opensandbox-egress/egress-trace /usr/local/bin/egress-trace
COPY mitmscripts /var/egress/mitmscripts
RUN chmod -R a+rX /var/egress/mitmscripts \
    && PYTHONPATH=/var/egress/mitmscripts python3 -c \
       'from credential_bound_h2 import dependency_versions_supported as ok; raise SystemExit(0 if ok() else 1)'
ENTRYPOINT ["/opt/opensandbox-egress/supervisor", "--pre-start=/opt/opensandbox-egress/cleanup.sh", \
            "--name=egress", "--grace-period=20s", "--", "/opt/opensandbox-egress/egress"]
