# Run it as a service

Start finalwisp at boot and stop it cleanly: as a systemd unit, as a Docker container, or in Kubernetes.

- [systemd](#systemd)
- [Docker](#docker)
- [Kubernetes](#kubernetes)
- [Optional host TCP tuning (WAN BBR and CUBIC)](#optional-host-tcp-tuning-wan-bbr-and-cubic)
- [Signals: reload and graceful shutdown](#signals-reload-and-graceful-shutdown)

## systemd

A hardened unit file is in [`contrib/finalwisp.service`](../contrib/finalwisp.service).

```sh
sudo cp contrib/finalwisp.service /etc/systemd/system/
sudoedit /etc/systemd/system/finalwisp.service   # adjust ExecStart
sudo systemctl daemon-reload
sudo systemctl enable --now finalwisp
```

What the unit does:

- Starts finalwisp with `--public`: the built-in public-site DoS limits (inspect with
  `finalwisp --public --show-config`; see [securing a public server](public-server.md)). Options after it in
  `ExecStart` override it; remove it or write `--preset none` for a server without limits. Behind a reverse proxy on
  this host, add `--trusted-proxy 127.0.0.1`.
- Runs as a dynamic user (`DynamicUser=yes`), with no root and a read-only view of the system.
- `systemctl reload finalwisp` sends `SIGHUP` (reloads TLS certificates atomically; harmless no-op when TLS is off);
  `systemctl stop` sends `SIGTERM` (graceful drain). `TimeoutStopSec=40` exceeds the default 30 s drain plus 2 s.
- `LimitNOFILE=1048576` for high connection and stream counts.
- `MemoryMax=` (commented out) sets the cgroup memory budget that finalwisp follows automatically; see
  [memory budget](memory.md#memory-budget).

Changes you may need:

- **Files to read** (`--tls-key`, `--auth-file`, `--cert-auth-key`): replace `DynamicUser=yes` with `User=finalwisp`
  (`useradd --system finalwisp`) and keep files in `/etc/finalwisp`, owned `root:finalwisp`, mode 640.
- **Ports below 1024** (e.g. `:443`): uncomment `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
- **High-throughput `wss://` downloads:** uncomment `LimitMEMLOCK=infinity` so Linux `MSG_ZEROCOPY`
  (`--tls-tx-zerocopy auto`) has pinned-memory headroom.
- **A config file:** `ExecStart=/usr/local/bin/finalwisp --config /etc/finalwisp.conf`.
- **Unix socket for a local proxy:** add `RuntimeDirectory=finalwisp`, `RuntimeDirectoryMode=2750`, `Group=www-data`.

None of the unit's hardening flags get in the way: built-in TLS is pure userspace (no `tls` kernel module needed), and
finalwisp only reads `/proc`, `/sys/fs/cgroup`, `/etc/resolv.conf`, `/etc/hosts`, and its configured files. Running
finalwisp in its own systemd unit also gives it a dedicated cgroup for accurate memory accounting.

## Docker

The image is `ghcr.io/theogbob/finalwisp`. Each release has a tag (`v2.0.0`), and `latest` is the newest release.

```sh
docker run -d --name finalwisp -p 6001:6001 --stop-timeout 35 --memory 1g ghcr.io/theogbob/finalwisp:latest
```

That serves plain `ws://` on port 6001 of every host address.

### Docker with built-in `wss://`

Built-in TLS is pure userspace and needs no host kernel modules:

```sh
docker run -d --name finalwisp -p 443:6001 --stop-timeout 35 --memory 1g \
  -v /etc/finalwisp/tls:/tls:ro ghcr.io/theogbob/finalwisp:latest \
  --host 0.0.0.0 --port 6001 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem
```

Make sure the mounted certificate and key are readable by uid `65532`. Optionally add `--ulimit memlock=-1` to allow
auto TLS TX `MSG_ZEROCOPY`.

### Docker behind a reverse proxy on the same host

Publish the port on `127.0.0.1` only, and trust the Docker bridge gateway:

```sh
docker run -d --name finalwisp -p 127.0.0.1:6001:6001 --stop-timeout 35 --memory 1g ghcr.io/theogbob/finalwisp:latest \
  --host 0.0.0.0 --port 6001 --trusted-proxy 172.17.0.1
```

- The host proxy forwards to `127.0.0.1:6001` (see [reverse proxy](reverse-proxy.md)).
- Inside the container, traffic through the published port arrives from the bridge gateway (`172.17.0.1` on the
  default bridge; check `docker network inspect bridge`).

### Build the image yourself

[`contrib/docker/Dockerfile`](../contrib/docker/Dockerfile) builds a tiny `FROM scratch` image with the static binary,
`BUILDINFO`, `LICENSE`, `NOTICE`, and non-root uid `65532`:

```sh
# in the unpacked release directory (holds finalwisp and BUILDINFO)
docker build -f /path/to/contrib/docker/Dockerfile -t finalwisp:VERSION .
docker run -d --name finalwisp -p 6001:6001 --stop-timeout 35 --memory 1g finalwisp:VERSION
```

### What to know about the image

- `ENTRYPOINT` is `["/finalwisp", "--preset", "public"]` and `CMD` is `["--host", "0.0.0.0", "--port", "6001"]`.
  Arguments after the image name replace `CMD` only, so repeat `--host 0.0.0.0 --port 6001` when passing extra flags.
- Inspect effective settings: `docker run --rm finalwisp:VERSION --show-config`. Drop the preset with `--preset none`,
  or override single flags (e.g. `--no-block-smtp`, `--max-streams-per-conn 0`, `--max-conns-per-ip 0`).
- File descriptors: finalwisp automatically raises its soft limit to the container's hard limit (up to `1048576`). To
  set both explicitly, pass `--ulimit nofile=1048576:1048576`.
- `--stop-timeout 35`: Docker's default 10 s stop timeout is shorter than the 30 s graceful drain. Either raise
  `--stop-timeout` or lower `--drain-secs 7`.
- `--memory` becomes finalwisp's automatic cgroup memory budget.

## Kubernetes

Set `terminationGracePeriodSeconds` to at least `40` (or pass `--drain-secs 25`). Container `resources.limits.memory`
becomes the automatic memory budget. No host kernel modules or privileged pods are needed for `wss://`.

## Optional host TCP tuning (WAN BBR and CUBIC)

finalwisp never writes kernel sysctls and runs well on stock Linux hosts, but two optional host-level settings help
significantly on real WAN traffic (especially interactive browsing with pauses between page loads):

- **Preferred: load `tcp_bbr` on the host.** Default `--tcp-cc auto-bbr` enables per-socket BBR for direct WAN clients
  automatically whenever `tcp_bbr` is loaded (no sysctl changes or `CAP_NET_ADMIN` needed inside systemd or Docker):

  ```sh
  echo tcp_bbr | sudo tee /etc/modules-load.d/tcp_bbr.conf
  sudo modprobe tcp_bbr
  ```

  BBR paces traffic cleanly under loss and avoids Linux CUBIC's idle congestion-window reset.
- **Fallback for CUBIC-only hosts (when `tcp_bbr` cannot be loaded):** Because Wisp carries every browser tab's streams
  over a single TCP connection, Linux CUBIC's default `tcp_slow_start_after_idle=1` collapses that entire connection
  back to 10 packets after a few seconds of idle think time. On hosts that must stay on CUBIC, disabling that reset
  avoids the cold-restart stall on subsequent page loads:

  ```sh
  # host sysctl (or pass --sysctl net.ipv4.tcp_slow_start_after_idle=0 to docker run)
  sudo sysctl -w net.ipv4.tcp_slow_start_after_idle=0
  ```

  Prefer `tcp_bbr` over `tcp_slow_start_after_idle=0` when available, since BBR paces bursts natively while unpaced
  CUBIC sends line-rate bursts when resuming after idle.

## Signals: reload and graceful shutdown

| signal | effect |
|---|---|
| `SIGHUP` | Reload TLS certificate files atomically (all or nothing; old certs stay on error). With no TLS configured, logs a note and keeps running. |
| `SIGTERM`, `SIGINT` | Graceful shutdown (below). |
| a second `SIGTERM` or `SIGINT` | Exit immediately. |

A graceful shutdown:

1. Stops accepting new connections after draining already-queued backlog entries and closes listeners.
2. Sends WebSocket close `1001` ("going away") to idle Wisp connections immediately.
3. Lets active streams finish until they close or `--drain-secs` (default `30` s) expires.
4. Sends `1001` to remaining clients and exits `0`.

| supervisor | default kill timeout | what to do |
|---|---|---|
| systemd | `TimeoutStopSec=90s` | shipped unit sets `40` |
| Docker | `10` s | `--stop-timeout 35` or `--drain-secs 7` |
| Kubernetes | `terminationGracePeriodSeconds: 30` | set `40` or `--drain-secs 25` |
