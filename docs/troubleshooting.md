# Troubleshooting

Find a problem by symptom, with its cause and fix. The last section lists known limits.

First verify the server answers (use `https://` for built-in TLS):

```sh
curl -i http://HOST:PORT/
# HTTP/1.1 200 OK
# Server: finalwisp/2.0.0
# ...
# finalwisp/2.0.0: this is a Wisp server
```

Then inspect effective settings without starting the server:

```sh
finalwisp YOUR-OPTIONS --show-config
```

## Common issues

### The client cannot connect at all

- By default finalwisp listens on `127.0.0.1:6001`. Pass `--listen 0.0.0.0:6001` (or `:443` with TLS) for direct
  clients, or route through your reverse proxy.
- If `curl http://HOST:PORT/` prints the Wisp banner, the network path works and the issue is WebSocket upgrade
  headers (`Upgrade: websocket`, `Connection: Upgrade`) in an intermediate proxy.

### Browser console says "mixed content"

Browsers block `ws://` connections from `https://` pages. Use `wss://` via [built-in TLS](tls.md) (no kernel module
required) or a [reverse proxy](reverse-proxy.md).

### Connections drop after ~60 s or ~100 s of idle time

finalwisp does not time out idle connections. nginx's `proxy_read_timeout` defaults to 60 s (raise it to `3600s` per
[reverse-proxy.md](reverse-proxy.md#nginx)); Cloudflare closes idle WebSockets after ~100 s.

### All clients hit per-IP limits together

finalwisp is seeing your proxy's IP instead of client IPs. Add `--trusted-proxy <PROXY_CIDR>` and ensure the proxy
sets `X-Forwarded-For` (or use `--proxy-protocol` behind a TCP load balancer).

### `tls-tx-zc` shows `off (mode=auto, slots=0/w)` at startup

Auto TLS TX `MSG_ZEROCOPY` stays off quietly when `RLIMIT_MEMLOCK` is below `16 MiB` (e.g. Linux's default `8 MiB`
unprivileged limit), when the memory budget is tight, or off Linux. With a finite `RLIMIT_MEMLOCK >= 16 MiB`, auto mode
scales per-worker zero-copy slots down to fit half the process memlock limit (shared per UID across processes on Linux).
Everything still works normally over plain `send()`. To enable full zero-copy slots on Linux, raise memlock
(`LimitMEMLOCK=infinity` in systemd or `--ulimit memlock=-1` in Docker).

### Streams fail with `0x48` (blocked)

Blocked by destination policy (loopback, private/RFC1918, CGNAT, and the server's own interface addresses are blocked
by default; `--public` also blocks SMTP ports 25/465/587), or UDP was requested with `--no-udp` or `--upstream`.

### Streams fail with `0x42` for short internal names

finalwisp resolves full DNS names and ignores `search` domains in `/etc/resolv.conf`. Use the FQDN or add an entry to
`/etc/hosts` (plus `--allow-private` if the target is on a private subnet).

### Streams fail with `0x49` (throttled)

Hit `--max-streams-per-conn`, `--stream-rate-per-ip`, the per-connection concurrent DNS cap (32), usable file
descriptor limit, upload stall timeout (5 s without progress under `MEM_HARD`), or cgroup `MEM_HARD` (90% of budget).
Check `finalwisp_memory_level` and `finalwisp_refused_*_total` in `/metrics` or `--metrics-interval`.

### `426 Upgrade Required` on plain `https://` GET

When `--sni-alpn-split` is enabled, finalwisp expects HTTP/2 (`h2`) web traffic to splice to your backend web server
and only terminates `http/1.1` WebSocket upgrades locally; plain HTTP/1.1 non-Upgrade `GET` requests return `426`.

### `Address already in use` with `--workers >= 16`

At `>= 16` workers on Linux, `--reuseport auto` runs an exclusive-bind pre-check before enabling `SO_REUSEPORT` so a
second instance cannot accidentally steal traffic from an already-running server. Stop the existing listener (or pass
`--reuseport` explicitly if you intentionally want multiple processes sharing a port).

### High CPU or timeouts when `nf_conntrack` fills

On hosts with stateful NAT/firewalls or Docker's default bridge network, check
`sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max`. Raise `nf_conntrack_max` or bypass
conntrack for Wisp traffic.

## Startup warnings

finalwisp never modifies kernel sysctls; it only warns about host limits at startup:

| warning | why it matters | fix |
|---|---|---|
| open-file limit below 65536 | each connection and stream consumes 1 fd | `LimitNOFILE=1048576` (systemd) or `--ulimit nofile=1048576:1048576` (Docker) |
| clamping `--workers` to fit memory budget | each worker needs a 2 MiB scratch arena + pool headroom | raise `--mem-budget` / `MemoryMax=` or lower `--workers` |
| `--metrics-listen` not loopback | `/metrics` has no auth or TLS | bind `127.0.0.1:PORT` or restrict with firewall |
| `--config` secret readable by group/others | config file contains `--upstream` credentials | `chmod 600` the config file |
| `--tcp-cc auto-bbr` / `bbr`: `tcp_bbr` unavailable | `tcp_bbr` kernel module not loaded (`auto-bbr` logs an info hint and keeps the system default) | `modprobe tcp_bbr` (persist in `/etc/modules-load.d/`); on CUBIC-only hosts, see [host TCP tuning](service.md#optional-host-tcp-tuning-wan-bbr-and-cubic) |

## Known limits

- Official static release binaries target **Linux x86_64**. macOS and FreeBSD compile and run via the `poll(2)`
  fallback backend (`cd server && cargo build --release --locked`).
- UDP is refused when `--upstream` is set (SOCKS5 UDP associate and HTTP CONNECT UDP are not implemented).
- UDP streams have no idle timeout and stay open until the client closes the stream or the connection ends.
- `--allow-host` restricts hostnames only; add `--no-direct-ip` as well if you also want to forbid direct IP literals.
- SIGHUP reloads TLS certificates only; changing other options in `--config` requires a restart.
