# Hunt-only execd image: host cross-compiled execd + supervisor on busybox,
# plus the native isolation helpers (static bwrap, session gate, launcher)
# built the same way as components/execd/Dockerfile, so isolated sessions and
# the hardening launcher can be exercised. No ebpf variant.
FROM alpine:3.20 AS native
RUN apk add --no-cache git musl-dev meson ninja gcc libcap-dev libcap-static pkgconfig bash
COPY session-gate.c launcher.c /build/
RUN gcc -Os -static -s -Wall -Wextra -Werror -o /build/opensandbox-session-gate /build/session-gate.c \
 && gcc -Os -static -s -Wall -Wextra -Werror -o /build/opensandbox-launcher /build/launcher.c
RUN git clone --depth 1 --branch v0.11.2 https://github.com/containers/bubblewrap /build/bwrap
WORKDIR /build/bwrap
RUN rm /usr/lib/libcap.so /usr/lib/libcap.so.2 && \
    meson setup builddir -Dprefix=/usr -Dman=disabled -Dtests=false -Dsupport_setuid=false \
      -Ddefault_library=static -Dc_link_args='-static' && \
    ninja -C builddir && cp builddir/bwrap /build/bwrap-bin

FROM busybox:latest
COPY --from=native /build/bwrap-bin /usr/local/bin/bwrap
COPY --from=native /build/opensandbox-session-gate /usr/local/libexec/opensandbox-session-gate
COPY --from=native /build/opensandbox-session-gate /opt/opensandbox/opensandbox-session-gate
COPY --from=native /build/opensandbox-launcher /usr/local/libexec/opensandbox-launcher
COPY --from=native /build/opensandbox-launcher /opt/opensandbox/opensandbox-launcher
COPY execd /execd
COPY opensandbox-supervisor /opensandbox-supervisor
COPY bootstrap.sh /bootstrap.sh
RUN chmod 0755 /execd /opensandbox-supervisor /bootstrap.sh /usr/local/bin/bwrap \
      /usr/local/libexec/opensandbox-session-gate /usr/local/libexec/opensandbox-launcher \
      /opt/opensandbox/opensandbox-session-gate /opt/opensandbox/opensandbox-launcher
WORKDIR /
ENTRYPOINT ["/execd"]
