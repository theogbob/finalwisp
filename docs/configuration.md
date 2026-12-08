# Configuration reference

Every option `finalwisp 2.0.0` accepts, grouped to match `finalwisp --help-all`. The binary itself is the source of
truth: `finalwisp --help` prints the 18 everyday options and quickstart; `finalwisp --help-all` prints every option
and tuning override.

All limits are off or at safe defaults unless you pass `--public` or set them explicitly. A plain `finalwisp` serves
`ws://127.0.0.1:6001/` with auto-tuned Linux defaults (UDP GRO/GSO, WAN BBR when `tcp_bbr` is available, memory-safe
TLS TX `MSG_ZEROCOPY`, `SO_REUSEPORT` at `>= 16` workers, and automatic cgroup memory budgeting).

- [How options are read](#how-options-are-read)
- [Config file](#config-file)
- [Core](#core)
- [TLS & Fronting](#tls--fronting)
- [Limits & Policy](#limits--policy)
- [Proxy & Upstream](#proxy--upstream)
- [Tuning & Overrides](#tuning--overrides)

## How options are read

- Options are applied left to right; later flags override earlier ones (`--port 7000 --port 7001` listens on `7001`).
- `--public` / `--preset public` applies first, then `--config FILE` at its position on the command line, then later
  command-line flags. A list flag given on the command line replaces the config file's list for that flag.
- A bare positive integer sets the port (`finalwisp 7000` is `--port 7000`).
- Value flags accept space or `=` (`--port 7000` or `--port=7000`).
- Repeatable comma-separated list flags: `--allow-dest`, `--block-dest`, `--allow-host`, `--block-host`,
  `--allow-ports`, `--block-ports`, `--trusted-proxy`, `--proxy-protocol-from`, `--proxy-protocol`.
- Repeatable single-value flags: `--dns-server` (up to 3), `--tls-cert` / `--tls-key` (paired), `--cert-auth-key`.
- Sizes (`--mem-budget`) accept `K`, `M`, `G` (powers of 1024). Rates (`--conn-rate-per-ip`, `--stream-rate-per-ip`)
  take `R` or `R/B` (`0` or `off` disables).
- Negation switches: `--no-block-smtp`, `--no-fd-admission`, `--no-udp-gso`, `--no-reuseport`, `--no-motd`,
  `--no-server-header`.
- Invalid options or config-file errors exit with status `2` before opening any socket.

## Config file

`--config FILE` reads a flat `key [value]` file (at most 1 MiB, max 16 KiB per line, UTF-8, no control characters, no
nested `config` includes):

```text
# /etc/finalwisp.conf
public
host 127.0.0.1
port 6001
trusted-proxy 127.0.0.1
motd welcome to my wisp server
dns-server 1.1.1.1
mem-budget 1G
```

- Write option names without leading dashes (`port 6001`, `block-smtp`, `no-motd`).
- Blank lines and `#` comment lines are ignored; values are trimmed without shell quoting.
- Parse errors report `FILE:LINE` and option name without echoing values (protecting secrets). If a config file holds
  `upstream` credentials and is readable by group/others, finalwisp warns at startup (`chmod 600` it).
- Re-read requires restart (`SIGHUP` reloads TLS certificates only).

## Core

| option | alias / short | value | default | what it does |
|---|---|---|---|---|
| `--listen` | `-l` | `ADDR` | `127.0.0.1:6001` | Listen `IP:PORT` shorthand |
| `--host` | `-H` | `IP` | `127.0.0.1` | Listen IP address |
| `--port` | `-p` | `PORT` | `6001` | Listen TCP port `1-65535` (bare `PORT` accepted) |
| `--public` | | | off | Public-site DoS preset (50-100+ TB/mo scale; see [public-server.md](public-server.md)) |
| `--preset` | | `public\|none` | `none` | Built-in preset (`public` or `none`) |
| `--config` | | `FILE` | none | Read flat `key value` options from `FILE` |
| `--workers` | `--threads`, `-w` | `N` | available CPUs | Worker threads (`1-1024`; clamped if needed to fit `--mem-budget`) |
| `--listen-unix` | | `PATH` | off | Also listen on a Unix domain socket (plain `ws://`) |
| `--unix-mode` | | `OCTAL` | `660` | Octal permissions (`0-777`) for `--listen-unix` |
| `--auth-file` | `--password` | `FILE` | none | Wisp v2 `user:password` credentials file (requires Wisp v2) |
| `--cert-auth-key` | | `FILE` | none | Wisp v2 ed25519 public key PEM bundle (repeatable; requires Wisp v2) |
| `--motd` | | `TEXT` | `finalwisp/<ver>` | Wisp v2 `INFO` message of the day (`--no-motd` or `--motd ""` disables) |
| `--no-server-header` | | | off | Omit `Server: finalwisp/<ver>` HTTP header and version string in `200` banner |
| `--metrics-listen` | | `ADDR` | off | Prometheus HTTP `/metrics` listen address (bare `PORT` = `127.0.0.1:PORT`) |
| `--metrics-interval` | | `SECS` | `0` | Write one `ev=metrics` line to stderr every `SECS` (`0` = off) |
| `--log-level` | | `LEVEL` | `info` | Stderr log level: `error`, `warn`, `info`, or `debug` |
| `--check` | | | | Validate config and exit `0` (exit `2` on error) |
| `--show-config` | | | | Validate config, print effective settings, and exit `0` |
| `--help` | `-h` | | | Print the 18 everyday options and quickstart |
| `--help-all` | | | | Print all grouped options and tuning overrides |
| `--version` | `-V` | | | Print version (`finalwisp 2.0.0`) and exit |

## TLS & Fronting

| option | value | default | what it does |
|---|---|---|---|
| `--tls-cert` | `FILE` | none | TLS certificate chain PEM for `wss://` (repeatable for multi-cert SNI) |
| `--tls-key` | `FILE` | none | TLS private key PEM, one per `--tls-cert` (`SIGHUP` reloads atomically) |
| `--tls-cipher-order` | `server\|client` | `server` | Cipher preference (`server` prefers `AES-128-GCM > AES-256-GCM > ChaCha20`) |
| `--tls-crypto` | `auto\|aws-lc\|ring` | `auto` | Record AEAD backend (`auto`: `ring` on VAES-AVX2 non-AVX512 x86_64, `aws-lc` elsewhere; handshakes always use `aws-lc-rs` with PQ `X25519MLKEM768`) |
| `--tls-tx-zerocopy` | `auto\|on\|off` | `auto` | Linux `wss://` TX `MSG_ZEROCOPY` for bulk downloads (`>= 16 KiB` when memlock allows) |
| `--sni-passthrough` | `ADDR` | off | Forward non-matching TLS SNI at L4 via zero-copy `splice()` to `host:port` or `unix:/path` with PROXY v2 |
| `--sni-alpn-split` | | off | With `--sni-passthrough`: forward `h2`, `acme-tls/1`, and non-`http/1.1` ALPN; terminate `http/1.1` locally |

## Limits & Policy

| option | alias | value | default | what it does |
|---|---|---|---|---|
| `--max-conns` | | `N` | `100000` | Global concurrent connection cap (`0` = off) |
| `--max-streams-per-conn` | | `N` | `1024` | Max concurrent streams per connection (`0` = off) |
| `--max-conns-per-ip` | | `N` | `0` (`4096` in `--public`) | Max concurrent connections per IPv4 or IPv6 `/64` (`0` = off) |
| `--conn-rate-per-ip` | | `R[/B]` | off (`2000/4096` in `--public`) | New connections/s and burst per IPv4 or IPv6 `/64` (`0` = off) |
| `--stream-rate-per-ip` | | `R[/B]` | off (`20000/65536` in `--public`) | New streams/s and burst per IPv4 or IPv6 `/64` (`0` = off) |
| `--mem-budget` | | `SIZE` | `auto` | Memory budget (`>= 16M`, `auto` cgroup/host, or `0` = off) |
| `--fd-admission` | | | off (on in `--public`) | Refuse new connections above 7/8 usable fds (`--no-fd-admission` to unset) |
| `--no-nofile-raise` | | | off | Keep startup soft `RLIMIT_NOFILE` instead of raising to hard limit |
| `--allow-loopback` | | | off | Allow loopback and unspecified destinations |
| `--allow-private` | | | off | Allow private, link-local, CGNAT, and reserved destinations |
| `--allow-self` | | | off | Allow connecting to the server's own interface addresses |
| `--allow-dest` | | `CIDRS` | none | Allow destination CIDRs (beats class blocks; repeatable) |
| `--block-dest` | | `CIDRS` | none | Block destination CIDRs (checked first; repeatable) |
| `--allow-host` | | `NAMES` | none | Allow destination domains (exact/subdomain or `*.wild`; pair with `--no-direct-ip` to block raw IPs) |
| `--block-host` | | `NAMES` | none | Block destination domains (wins over `--allow-host`) |
| `--allow-ports` | | `PORTS` | none | Allow port ranges `[tcp:\|udp:]N[-M]` |
| `--block-ports` | | `PORTS` | none | Block port ranges `[tcp:\|udp:]N[-M]` (wins over `--allow-ports`) |
| `--block-smtp` | | | off (on in `--public`) | Block TCP mail ports `25`, `465`, `587` (`--no-block-smtp` to unset) |
| `--no-direct-ip` | | | off | Refuse direct IP literals (including `inet_aton` hex/octal/short forms) |
| `--no-ipv6-targets` | | | off | Refuse IPv6 target addresses (IPv4-mapped counts as IPv4) |
| `--no-udp` | `--disable-udp` | | off | Refuse Wisp UDP streams (`CLOSE 0x48`) |

## Proxy & Upstream

| option | alias | value | default | what it does |
|---|---|---|---|---|
| `--trusted-proxy` | `--trust-proxy` | `CIDRS` | none | Trusted reverse-proxy CIDRs for real-IP header |
| `--real-ip-header` | | `NAME` | `x-forwarded-for` | Header carrying client IP from trusted proxy |
| `--proxy-protocol` | | `tcp\|unix\|both` | off | Require PROXY protocol v1/v2 on TCP, Unix, or both |
| `--proxy-protocol-from` | | `CIDRS` | none | Allowed load-balancer CIDRs for `--proxy-protocol tcp` |
| `--upstream` | | `URL` | none | Upstream `socks5://`, `socks5h://`, or `http://` proxy URL |
| `--upstream-trust-dns` | | | off | Required acknowledgment for remote DNS with `--upstream socks5h://` |
| `--upstream-pipeline` | | | off | Pipeline SOCKS5 greeting, auth, and CONNECT in one write (`4 -> 2 RTT`) |

## Tuning & Overrides

| option | alias | value | default | what it does |
|---|---|---|---|---|
| `--connect-timeout` | | `SECS` | `10` | Target TCP connect timeout in seconds (`1-86400`) |
| `--drain-secs` | `--drain-timeout` | `SECS` | `30` | Graceful `SIGTERM`/`SIGINT` drain timeout (`0-86400`) |
| `--dns-server` | `--dns` | `IP[:PORT]` | `/etc/resolv.conf` | Custom DNS upstream server (repeatable up to 3) |
| `--dns-pool` | | | auto (loopback) | Force pooled UDP DNS sockets even for remote upstreams |
| `--udp-gso` | | | on (Linux) | Linux `UDP_SEGMENT` TX GSO (`--no-udp-gso` to disable) |
| `--reuseport` | | | auto (`>= 16` workers) | Per-worker Linux `SO_REUSEPORT` (`--no-reuseport` to disable) |
| `--tcp-cc` | | `auto-bbr\|system\|bbr` | `auto-bbr` | Client TCP congestion control (`auto-bbr`: non-proxy WAN `>= 5 ms` if `tcp_bbr` present) |
| `--graceful-close` | | | off | Close finished target sockets with FIN instead of `SO_LINGER` RST |
