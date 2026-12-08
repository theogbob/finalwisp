# finalwisp container image (static Linux x86_64 binary, FROM scratch).
# Build context: a directory with the static release binary `finalwisp` (from bench/release.sh or the release tarball)
# and BUILDINFO. Example (from the repo root):
#   bench/release.sh && bench/package.sh "$VER" && tar -xzf pkg/finalwisp-$VER-x86_64-linux.tar.gz -C pkg
#   docker build -f contrib/docker/Dockerfile -t finalwisp:$VER pkg/finalwisp-$VER-x86_64-linux
#
# Run (--stop-timeout must exceed --drain-secs + 2 s; default drain is 30 s, Docker stop default is 10 s):
#   docker run -d --name finalwisp -p 6001:6001 --stop-timeout 35 --memory 1g finalwisp:$VER
#
# Built-in wss:// (pure-userspace TLS; no host kernel `tls` module required):
#   docker run -d --name finalwisp -p 443:6001 --stop-timeout 35 --memory 1g \
#     -v /etc/finalwisp/tls:/tls:ro finalwisp:$VER \
#     --host 0.0.0.0 --port 6001 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem
#   (CMD is replaced when arguments follow the image name, so repeat --host/--port.)
#
# The image starts with `--preset public`. Inspect effective settings:
#   docker run --rm finalwisp:$VER --show-config
# Drop the preset with `--preset none`, or override individual settings
# (e.g. --no-block-smtp, --max-streams-per-conn 0, --max-conns-per-ip 0, --no-fd-admission).
#
# File descriptors: Docker defaults to soft 1024; finalwisp raises its soft limit to the hard limit at startup
# (up to 1048576). To set both explicitly: --ulimit nofile=1048576:1048576.
# Optional for high-throughput wss:// downloads: --ulimit memlock=-1 allows auto TLS TX MSG_ZEROCOPY.
FROM scratch
ARG REVISION=unknown
LABEL org.opencontainers.image.title="finalwisp" \
      org.opencontainers.image.description="Wisp v1/v2 server (static Linux x86_64 binary)" \
      org.opencontainers.image.revision="${REVISION}"
COPY --chmod=0555 finalwisp /finalwisp
COPY --chmod=0444 BUILDINFO LICENSE NOTICE /
# Numeric uid/gid: scratch has no /etc/passwd (65532 = nonroot).
USER 65532:65532
EXPOSE 6001
STOPSIGNAL SIGTERM
ENTRYPOINT ["/finalwisp", "--preset", "public"]
# Inside a container 127.0.0.1 would be unreachable from the published port.
CMD ["--host", "0.0.0.0", "--port", "6001"]
