# finalwisp

The fastest [Wisp server](https://github.com/MercuryWorkshop/wisp-protocol) for Linux. Written in Rust, one static
binary, with every feature a public Wisp server is likely to need.

Wisp is a protocol that carries many TCP and UDP connections over one WebSocket. Web proxies that run in the browser
use it: the page opens a WebSocket to a Wisp server, and the server opens the real connections to the internet.
finalwisp is that server.

- [Install](#install)
- [Quick start](#quick-start): on your machine, direct `wss://`, behind nginx or Caddy, in Docker
- [Features](#features)
- [Performance](#performance)
- [Documentation](#documentation)

## Install

finalwisp is one static binary for Linux on x86_64. It needs nothing else on the machine.

```sh
V=v2.1.0
curl -LO https://github.com/theogbob/finalwisp/releases/download/$V/finalwisp-$V-x86_64-linux.tar.gz
curl -LO https://github.com/theogbob/finalwisp/releases/download/$V/SHA256SUMS
tar -xzf finalwisp-$V-x86_64-linux.tar.gz
sha256sum -c SHA256SUMS      # must print OK twice: the download, and the binary inside it
sudo install -m 0755 finalwisp-$V-x86_64-linux/finalwisp /usr/local/bin/finalwisp
finalwisp --version          # finalwisp 2.1.0
```

All versions are on the [Releases](https://github.com/theogbob/finalwisp/releases) page. To build it yourself (Linux,
macOS, or BSD), see [Building](#building).

## Quick start

### 1. Try it on your machine

```sh
finalwisp
```

That serves `ws://127.0.0.1:6001/`. Point any Wisp client at it. Only programs on the same machine can reach it.

To check that it runs, in a second terminal:

```sh
curl http://127.0.0.1:6001/
# finalwisp/2.1.0: this is a Wisp server
```

### 2. Direct `wss://` (recommended for public servers)

Browsers do not let a page loaded over `https://` open a `ws://` connection to another machine, so a public server
needs `wss://`. finalwisp includes built-in pure-userspace TLS 1.3 and 1.2 (no `tls` kernel module required; works in
Docker, on Linux 5.15+, macOS, and BSD):

```sh
finalwisp --public --listen 0.0.0.0:443 --tls-cert fullchain.pem --tls-key privkey.pem
```

Sharing port 443 with an existing website (Caddy or nginx)? finalwisp can sit on `:443` in front of your web server
with zero-copy L4 passthrough (`--sni-passthrough` + `--sni-alpn-split`), terminating Wisp `wss://` locally while
forwarding HTTP/2 web traffic and ACME challenges straight through with PROXY protocol v2. See
[Built-in TLS](docs/tls.md#sharing-port-443-with-a-website).

### 3. Behind nginx or Caddy

If you prefer a reverse proxy to hold port 443 and certificates while finalwisp stays on `127.0.0.1`:

```sh
finalwisp --public --trusted-proxy 127.0.0.1
```

- `--public` turns on the built-in DoS limits sized for high-volume public sites (50-100+ TB/mo scale).
- `--trusted-proxy 127.0.0.1` lets finalwisp read each client's real address from the proxy.

Caddy (handles certificates automatically):

```caddy
wisp.example.com {
    reverse_proxy 127.0.0.1:6001
}
```

nginx: use the [server block](docs/reverse-proxy.md#nginx) in the reverse proxy guide. Clients connect to
`wss://wisp.example.com/`.

### 4. Docker

```sh
# plain ws:// on port 6001
docker run -d --name finalwisp -p 6001:6001 --stop-timeout 35 --memory 1g ghcr.io/theogbob/finalwisp:latest

# built-in wss:// (no host kernel modules needed)
docker run -d --name finalwisp -p 443:6001 --stop-timeout 35 --memory 1g \
  -v /etc/finalwisp/tls:/tls:ro ghcr.io/theogbob/finalwisp:latest \
  --host 0.0.0.0 --port 6001 --tls-cert /tls/fullchain.pem --tls-key /tls/privkey.pem

# behind nginx or Caddy on the same host
docker run -d --name finalwisp -p 127.0.0.1:6001:6001 --stop-timeout 35 --memory 1g ghcr.io/theogbob/finalwisp:latest \
  --host 0.0.0.0 --port 6001 --trusted-proxy 172.17.0.1
```

The image starts with `--preset public`. [Docker](docs/service.md#docker) covers options, memory, open files, and TLS.

## Features

- **Wisp v1 and v2:** TCP and UDP streams, password (`0x02`) and ed25519 key (`0x03`) authentication, default
  versioned MOTD (`0x04`) and HTTP `Server:` header (customizable or disableable), legacy wsproxy (`/p/host:port`).
- **Built-in pure-userspace TLS 1.3 and 1.2:** powered by `rustls` with post-quantum `X25519MLKEM768` handshakes
  (`aws-lc-rs`) and CPU-matched record AEAD (`--tls-crypto auto|aws-lc|ring`: 512-bit VAES-AVX512 via `aws-lc` on
  Zen 4/5 & Intel SPR+, 256-bit VAES-AVX2 via `ring` on Zen 3 & Alder/Raptor Lake; AES-128-GCM, AES-256-GCM, ChaCha20),
  full RX/TX KeyUpdate on every OS/kernel, multi-cert SNI, SIGHUP reload, and optional `:443` SNI/ALPN L4 passthrough
  (`--sni-passthrough`, `--sni-alpn-split`). Zero `tls.ko` / kTLS dependency.
- **Auto-tuned by default on Linux (no sysctls required):** `splice(2)` plaintext downloads, Linux `UDP_GRO` +
  `UDP_SEGMENT` TX GSO, per-socket WAN BBR (`auto-bbr`, falls back quietly if `tcp_bbr` is absent), memory-safe TLS TX
  `MSG_ZEROCOPY` (`auto`), automatic `SO_REUSEPORT` at `>= 16` workers, and an automatic cgroup memory budget. Every
  default can be overridden (`--help-all`).
- **Public-site protection (`--public`):** host, port, and CIDR allow/block lists; SSRF / own-interface / loopback /
  private / SMTP blocking; lock-free two-level IPv6 `/64` + `/48` rate limiting; file-descriptor admission; 1 Hz cgroup
  memory valve; in-loop nonblocking DNS with coalescing and stale-while-revalidate refresh.
- **Hosting & observability:** real client IPs via `X-Forwarded-For` or PROXY protocol v1/v2, Unix socket listener
  (`--listen-unix`), upstream SOCKS5/SOCKS5h/HTTP proxy (with Tor `.onion` support and optional SOCKS5 pipelining),
  Prometheus `/metrics`, graceful `SIGTERM` drain, flat `--config` files, and a clean 18-flag `--help` (`--help-all`
  for all 62 options).

## Performance

finalwisp 2.1 builds on the zero-allocation v2 core (`128 B` stream, `256 B` connection, pure-userspace hybrid TLS)
with major real-world gains on proxied browsing, interactive responsiveness under load, multi-destination churn, and
WAN downloads:

### Paired `v2.1.0` vs `v2.0.1` (Multi-Box Tier 2: two 2-core EPYC VPSes + Zen 5 Linux 7.0)

- **Browsing behind nginx (`50-100 Mbit`, real nginx 1.24.0):** **`4.7x-12.0x` faster** median page loads alongside
  active downloads (`~1.3-1.45 s -> 120-137 ms`), with `0.98x-1.08x` CPU/MiB on plain 300 Mbit downloads and no CUBIC
  stall regression.
- **Interactive latency beside bulk `wss://`:** **`4.3x-5.1x` lower** `rr` p99 (`39.5 -> 7.7 ms`, `41.6 -> 9.7 ms`) and
  **`2.16x-2.34x`** higher mixed `wss://` browse requests/s (trading ~8.5% bulk share only when CPU is 100% saturated).
- **Multi-destination stream churn (64-256 destinations):** **`2.66x-2.72x` faster** (`-61%` cycles/op) on Zen 5 and
  **`1.08x-1.19x` faster** (`-16%` to `-27%` CPU/stream) on 2-core EPYC VPSes, with zero refusals at `nofile=1024`.
- **100 ms BBR WAN downloads & `wss://` connchurn:** **`+16%-18%`** on real VPS BBR links (`+27%` emulated `ws://`)
  with `<= 0.1 MiB` extra RSS, plus **`+5.5%-6.1%`** `wss://` connection churn on 2-core VPSes (`+9.3%` on laptop).

### Paired `v2.0.0` vs `v1.6.0` and Rust competitors (2-core VPS, loopback, `n=16` paired)

- **Plain `ws://` vs `v1.6.0`:** `1.33x-1.37x` stream churn, `1.05x-1.24x` `10x10` upload, `1.07x-1.19x` single-stream
  download, `1.12x-2.68x` `10x10` full-duplex echo with `0` TCP memory pressure, and **`3x-5x` lower peak RAM**
  (`7-8 MiB` vs `22-117 MiB`).
- **Encrypted `wss://` vs `v1.6.0` kTLS (13/13 paired wins across two 2-core VPSes, measured on the classical `X25519`
  baseline):** `1.10x-1.72x` faster across upload, download, request/response, and TLS connection churn (`1.26x-1.50x`
  faster than v2's earlier kTLS prototype at `20%-26%` lower CPU), plus **`+5.6%` to `+8.0%`** additional throughput on
  real/bridged NIC `wss://` downloads from auto `MSG_ZEROCOPY`. Final `v2.0.0` adds post-quantum `X25519MLKEM768`
  handshakes (falling back cleanly to classical `X25519`, with a small extra ML-KEM encapsulation cost on PQ handshakes)
  and CPU-matched record AEAD (`--tls-crypto auto`: `ring` on non-AVX512 VAES CPUs, 512-bit `aws-lc` on AVX-512 CPUs).
- **vs `wisp-rust` (`279ab84`) and `epoxy-server` (`63872c7`, `rewrite-perf`) on 2-core VPS:** `1.03x-1.30x` faster
  than `wisp-rust` at `2.5x-4.3x` lower RSS (`8.4` vs `20.6-36.0 MiB`); `1.13x-1.67x` faster than `epoxy-server` across
  download, upload, churn, and request/response.
- **UDP & large-host scaling:** `+53.25%` bulk UDP download throughput from Linux `UDP_GRO` (`7.1x` `recvmmsg`
  coalescing); `55.0 GiB/s` (`440 Gbps`) loopback download at `143.5 MiB` RSS on a 64-core EPYC; `29.6 MiB` RSS for
  100,000 idle connections (`70.8 MiB` with `--public` rate tables active).
- **`:443` SNI/ALPN fronting vs Caddy L7 reverse proxy:** `3.80x` download, `3.25x` upload, `3.15x` connection churn,
  and `1.68x` request/response (`< 1%` off direct TLS).

Full tables, methodology, and earlier 5-server showdown numbers: [benchmarks](docs/benchmarks.md).

## Documentation

Start at the [documentation index](docs/README.md). The short list:

| I want to ... | page |
|---|---|
| install it and run it for the first time | [Getting started](docs/getting-started.md) |
| serve `wss://` directly or front Caddy/nginx on `:443` | [Built-in TLS](docs/tls.md) |
| put it behind nginx, Caddy, or Cloudflare | [Reverse proxy](docs/reverse-proxy.md) |
| run it under systemd, Docker, or Kubernetes | [Run it as a service](docs/service.md) |
| open it to the public | [Securing a public server](docs/public-server.md) |
| send all traffic through a proxy or Tor | [Upstream proxy and Tor](docs/upstream-proxy.md) |
| read the logs and the metrics | [Logs and metrics](docs/logs-metrics.md) |
| plan memory or run on a small host | [Memory](docs/memory.md) |
| fix a problem | [Troubleshooting](docs/troubleshooting.md) |
| look up an option | [Configuration reference](docs/configuration.md), `finalwisp --help`, or `finalwisp --help-all` |
| see or repeat the benchmarks | [Benchmarks](docs/benchmarks.md), [Benchmarking](docs/benchmarking.md) |

## Platforms & Limits

- **Primary target:** Linux x86_64 (5.15+ / 6.1+ / 6.8+ / 7.x; official static release binaries).
- **Other Unix platforms:** Compiles and runs on macOS and FreeBSD via a thin `poll(2)` fallback backend (including full
  `ws://` and built-in `wss://`).
- **Known limits:** See [Troubleshooting: known limits](docs/troubleshooting.md#known-limits).

## Building

```sh
bench/release.sh   # static, reproducible Linux x86_64 build; needs rustup, clang, and static glibc (libc6-dev)
```

Same commit, same toolchain, same `clang` and `libc6-dev` package: same binary, byte for byte. On macOS or FreeBSD,
build directly with `cd server && cargo build --release --locked`. Details:
[build it yourself](docs/getting-started.md#build-it-yourself).

## Help and security

Questions and bugs: open an [issue](https://github.com/theogbob/finalwisp/issues). Security problems: see
[SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE) (third-party notices in [NOTICE](NOTICE))
