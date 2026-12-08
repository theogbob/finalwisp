# Built-in TLS

Serve `wss://` directly from finalwisp with pure-userspace TLS 1.3 and 1.2 (`rustls` with post-quantum `X25519MLKEM768`
handshakes via `aws-lc-rs`, and CPU-matched `aws-lc`/`ring` record AEAD). No `tls` kernel module (kTLS) is needed: it
works out of the box on Linux 5.15+/6.1+/6.8+/7.x, inside Docker containers, and on macOS/BSD.

```sh
finalwisp --public --listen 0.0.0.0:443 \
  --tls-cert /etc/finalwisp/fullchain.pem --tls-key /etc/finalwisp/privkey.pem
```

Clients then connect to `wss://YOUR-NAME/`. Port 443 needs `CAP_NET_BIND_SERVICE` when running without root (the
[systemd unit](service.md#systemd) shows how); ports from 1024 up need no capabilities.

- [How it works](#how-it-works)
- [Setup, SNI, and renewal](#setup-sni-and-renewal)
- [Sharing port 443 with a website](#sharing-port-443-with-a-website)
- [TLS TX zero-copy (`--tls-tx-zerocopy`)](#tls-tx-zero-copy---tls-tx-zerocopy)

## How it works

finalwisp terminates TLS 1.3 and 1.2 directly inside each worker thread using `rustls` (`aws-lc-rs` provider) for the
unbuffered handshake and CPU-matched in-place AEAD (`aws-lc` or `ring`) right next to SIMD WebSocket unmasking.

- **No kernel module:** `modprobe tls` / `CONFIG_TLS` is no longer required.
- **Post-quantum key exchange:** TLS 1.3 handshakes negotiate `X25519MLKEM768` automatically with modern browsers and
  fall back seamlessly to classical `X25519` for older clients.
- **CPU-matched record crypto (`--tls-crypto`):** defaults to `auto`, which picks `ring` on x86_64 CPUs with 256-bit
  VAES-AVX2 and no AVX-512 (such as AMD Zen 3 and Intel Alder/Raptor Lake) and `aws-lc` on AVX-512 CPUs (512-bit
  VAES-AVX512 on Zen 4/5 and Intel Sapphire Rapids+) and all other architectures. Pass `--tls-crypto aws-lc` or
  `--tls-crypto ring` to force a specific record AEAD backend.
- **Full TLS 1.3 `KeyUpdate` everywhere:** both client-initiated RX `KeyUpdate` (with spam protection) and
  server-initiated TX `KeyUpdate` work on every Linux kernel and Unix OS.
- **Stateless session resumption:** `rustls`'s `aws-lc-rs` `Ticketer` (AES-256-CBC + HMAC-SHA256, 6-hour key rotation)
  issues two stateless TLS 1.3 tickets per handshake with zero per-session server RAM.
- **Server cipher preference:** defaults to `--tls-cipher-order server` (`AES-128-GCM > AES-256-GCM > ChaCha20` on
  AES-capable CPUs); pass `--tls-cipher-order client` to follow the client's list.
- **ECDSA certificates recommended:** ECDSA P-256 certificates cut cold TLS handshake CPU by roughly `3.7x` compared
  to RSA-2048.

## Setup, SNI, and renewal

- **Several hostnames (SNI).** Repeat the pair:
  `--tls-cert a.pem --tls-key a.key --tls-cert b.pem --tls-key b.key`. Each handshake picks the first certificate
  matching the client's SNI, or falls back to the first pair.
- **Live certificate renewal.** Send `SIGHUP` (`systemctl reload finalwisp`) after updating certificate files. All
  pairs are reloaded atomically; if any file fails to load, the previous certificates stay active. Open connections keep
  their existing sessions. (Sending `SIGHUP` to a plain `ws://` server logs a harmless info message and never exits.)
- **File permissions.** The service user must be able to read the private key. With certbot, use a deploy hook that
  copies renewed files to `/etc/finalwisp` (`chown root:finalwisp`, `chmod 640`) and runs `systemctl reload finalwisp`.

## Sharing port 443 with a website

When port 443 must serve both a website (Caddy or nginx) and Wisp `wss://`, you have two choices:

1. **Fronting mode (fastest — recommended for high-traffic servers):** Put finalwisp on `:443` with
   `--sni-passthrough ADDR` (and optionally `--sni-alpn-split`), forwarding non-Wisp TLS connections at L4 via zero-copy
   `splice()` with a PROXY protocol v2 header straight to Caddy or nginx:

   ```sh
   finalwisp --public --listen 0.0.0.0:443 \
     --tls-cert /etc/finalwisp/wisp-fullchain.pem --tls-key /etc/finalwisp/wisp-privkey.pem \
     --sni-passthrough 127.0.0.1:8443 --sni-alpn-split
   ```

   - **Different domains (`--sni-passthrough` alone):** Connections matching your `--tls-cert` SAN/CN terminate locally
     in finalwisp; every other SNI splices untouched to Caddy/nginx on `127.0.0.1:8443` (or `unix:/run/caddy.sock`).
   - **Same domain (`--sni-passthrough` + `--sni-alpn-split`):** Even on the same hostname, HTTP/2 (`h2`), ACME
     (`acme-tls/1`), and non-HTTP/1.1 ALPN connections splice raw to Caddy/nginx, while WebSocket `http/1.1` (and
     ALPN-less) connections terminate locally in finalwisp. Plain non-Upgrade `GET` requests that land on finalwisp in
     ALPN-split mode receive `426 Upgrade Required`.
   - In benchmarks fronting Caddy, `--sni-alpn-split` ran `3.80x` faster on download, `3.25x` on upload, `3.15x` on
     connection churn, and `1.68x` on request/response compared to Caddy L7 reverse proxying (within `< 1%` of direct
     TLS).

2. **Standard reverse proxy:** Keep Caddy or nginx on `:443` and proxy `/wisp/` to finalwisp on `127.0.0.1:6001` (see
   [Reverse proxy](reverse-proxy.md)). Simpler when you want path-based routing under an existing HTTP/2 proxy.

## TLS TX zero-copy (`--tls-tx-zerocopy`)

On Linux, `--tls-tx-zerocopy` defaults to `auto`. For encrypted `wss://` bulk downloads (`>= 16 KiB` payloads),
finalwisp checks at startup that `SO_ZEROCOPY` works, the memory budget allows pinned slots, and `RLIMIT_MEMLOCK` has
sufficient headroom. When enabled, bulk ciphertext records are sent with `MSG_ZEROCOPY`, cutting kernel TX copies
(`+5.6%` to `+8.0%` throughput on `virtio-net` and bridged `veth` links).

- If `RLIMIT_MEMLOCK` is tight (for example Linux's default `8 MiB` unprivileged limit), `auto` stays cleanly off with
  no warnings or failures. To let `auto` enable under systemd or Docker, set `LimitMEMLOCK=infinity` (systemd) or
  `--ulimit memlock=-1` (Docker).
- Every worker enforces a strict slot cap, orphan TTL cap on abrupt closes, and automatic demotion to plain `send()`
  under memory pressure (`MEM_SOFT`), `ENOBUFS`, or kernel copy fallback.
- Override with `--tls-tx-zerocopy off` (never use) or `--tls-tx-zerocopy on` (enable whenever `SO_ZEROCOPY` is
  supported, warning if `RLIMIT_MEMLOCK` is small).
