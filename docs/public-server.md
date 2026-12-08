# Securing a public server

Start a server that anyone can reach with `--public` (shorthand for `--preset public`), and understand what it bounds
and how to layer extra policy rules on top.

```sh
# direct wss:// (recommended)
finalwisp --public --listen 0.0.0.0:443 --tls-cert fullchain.pem --tls-key privkey.pem

# behind nginx or Caddy on this host
finalwisp --public --host 127.0.0.1 --port 6001 --trusted-proxy 127.0.0.1
```

- [What is on by default](#what-is-on-by-default)
- [What `--public` sets](#what---public-sets)
- [Additional limits and policy](#additional-limits-and-policy)
- [File descriptors and capacity planning](#file-descriptors-and-capacity-planning)
- [Destination policy](#destination-policy)
- [DNS behavior](#dns-behavior)

## What is on by default

Even without `--public`, finalwisp refuses loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0`, `::`), private and
reserved target ranges (RFC 1918, CGNAT `100.64.0.0/10`, link-local, ULA), IPv4-mapped IPv6 forms that hide a blocked
IPv4 address, and the server's own interface addresses (read at startup; fails closed if interface enumeration fails).
It also raises its soft `RLIMIT_NOFILE` to the hard limit (up to `1,048,576`) and enables the automatic cgroup/host
memory budget.

Both the systemd unit and the Docker image start with `--public`. Run `finalwisp --public --show-config` to inspect
every effective setting on your host.

## What `--public` sets

`--public` is sized for high-volume public sites (50-100+ TB/mo, schools, mobile carriers, and large CGNAT exit IPs)
so legitimate shared-IP users are not clipped while single-origin abuse is bounded:

| setting | value | what it does | override / off |
|---|---|---|---|
| `block-smtp` | on | Blocks outbound TCP mail ports 25, 465, and 587 to prevent spam relaying | `--no-block-smtp` |
| `max-conns` | `100000` | Global concurrent connection cap | `--max-conns 0` |
| `max-streams-per-conn` | `1024` | Max concurrent streams per connection (well above busy browser pages) | `--max-streams-per-conn 0` |
| `max-conns-per-ip` | `4096` | Concurrent connections per IPv4 address or IPv6 `/64` | `--max-conns-per-ip 0` |
| `conn-rate-per-ip` | `2000/4096` | New connections/s and burst per IPv4 or IPv6 `/64` | `--conn-rate-per-ip 0` |
| `stream-rate-per-ip` | `20000/65536` | New streams/s and burst per IPv4 or IPv6 `/64` | `--stream-rate-per-ip 0` |
| `fd-admission` | on | Refuses new connections above 7/8 of usable file descriptors so existing streams stay healthy | `--no-fd-admission` |
| `mem-budget` | `auto` | Follows cgroup `MemoryMax` (or half of host RAM) via a 1 Hz memory valve | `--mem-budget SIZE` or `0` |

Per-IP limits use a lock-free two-level atomic GCRA table: IPv4 addresses are tracked individually, while IPv6 clients
are tracked by both `/64` (fairness) and `/48` (subnet-rotation abuse bucket, checked before debiting `/64`).

## Additional limits and policy

Any option can be added or overridden after `--public` (or in a `--config` file):

- **Tighter per-IP caps** for private/small deployments: `--max-conns-per-ip 64 --conn-rate-per-ip 20/60 --stream-rate-per-ip 200/500`.
- **Web-only egress:** `--allow-ports tcp:80,tcp:443 --no-udp` (remember that a TCP port allowlist alone does not block
  UDP unless you also pass `--no-udp` or omit UDP ports).
- **Domain and CIDR filtering:** `--block-host`, `--allow-host`, `--block-dest`, `--allow-dest`, `--no-direct-ip`,
  `--no-ipv6-targets`.
- **Authentication:** `--auth-file FILE` (Wisp v2 `user:password` credentials) or `--cert-auth-key FILE` (repeatable
  ed25519 public key PEMs). Authentication requires Wisp v2; v1 clients are refused.
- **Hide version banners:** `--no-motd --no-server-header` omits the default `finalwisp/2.0.0` Wisp v2 MOTD and HTTP
  `Server:` header.

## File descriptors and capacity planning

Each connection takes 1 fd, each open TCP/UDP stream takes 1 fd, and a plaintext connection using `splice(2)` borrows
a 2-fd pipe from a bounded process-wide `PipePool`.

- Typical active browser proxy users hold ~50-95 concurrent streams (`~60-100` fds per active user).
- Raise the hard open-file limit to `1048576` (`LimitNOFILE=1048576` in systemd, `--ulimit nofile=1048576:1048576` in
  Docker). finalwisp warns at startup if usable fds are below 65,536.
- **Memory density:** In v2, idle and keeping-up connections own zero heap buffers (`256 B` conn, `128 B` stream):
  100,000 idle connections take ~30 MiB RSS (~71 MiB with `--public` rate tables).
- **Connection tracking (`nf_conntrack`):** On hosts with stateful NAT/firewalls or Docker's default bridge network,
  `net.netfilter.nf_conntrack_max` (often 262,144) can fill before file descriptors do. Raise `nf_conntrack_max` or
  bypass conntrack (`NOTRACK`) on busy public nodes.

## Destination policy

- **Own-interface SSRF guard** is checked before `--allow-dest` (use `--allow-self` only if you intentionally want
  clients to reach the server's own addresses).
- **Cloud 1:1 NAT / Elastic IPs** that do not appear on local network interfaces are not in the auto-detected own-IP
  set; add them to `--block-dest` explicitly.
- **Host allowlists and IP literals are orthogonal:** `--allow-host example.com` restricts *hostname* lookups, while
  direct IP literals still follow IP rules unless you also pass `--no-direct-ip`.
- An allowed hostname never overrides a blocked IP range: a domain in `--allow-host` that resolves to `127.0.0.1` or
  `10.0.0.1` is still blocked unless `--allow-loopback` / `--allow-private` / `--allow-dest` permits that IP.
- Block rules always beat allow rules (`--block-host` beats `--allow-host`, `--block-dest` beats `--allow-dest`,
  `--block-ports` beats `--allow-ports`).

## DNS behavior

finalwisp v2 includes a built-in, in-loop nonblocking DNS resolver inside every worker thread (no blocking
`getaddrinfo` thread pool):

- Coalesces duplicate in-flight lookups, caps concurrent resolving streams per connection (32), uses CSPRNG TXIDs,
  falls back to TCP on truncated replies (`TC=1`), interleaves IPv4/IPv6 answers (RFC 8305) with sequential fallback,
  and refreshes hot cache entries asynchronously (stale-while-revalidate).
- Automatically pools UDP DNS sockets for trusted loopback resolvers (`127.0.0.0/8`, `::1`, e.g. `systemd-resolved`)
  and uses fresh per-query sockets for remote resolvers (override with `--dns-pool` or custom `--dns-server IP[:PORT]`,
  up to 3 servers).
