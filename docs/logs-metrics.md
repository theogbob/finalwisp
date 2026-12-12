# Logs and metrics

Inspect server status, Wisp close codes, periodic logfmt summaries, and Prometheus `/metrics`.

```sh
finalwisp --metrics-listen 9464
curl -s http://127.0.0.1:9464/metrics | head
```

- [Logging](#logging)
- [Wisp close codes](#wisp-close-codes)
- [Metrics and Prometheus](#metrics-and-prometheus)

## Logging

All log output goes to stderr (`journalctl -u finalwisp` under systemd). Writing happens on a dedicated bounded log
thread so a slow stderr reader never stalls worker threads; dropped lines are counted (`ev=log_dropped n=`, metric
`finalwisp_log_dropped_total`).

`--log-level` controls verbosity:

| level | what is written |
|---|---|
| `error` | Fatal startup errors, reload errors, and critical failures |
| `warn` | Errors plus startup/runtime warnings and misconfiguration hints |
| `info` (default) | Startup banner, graceful shutdown, SIGHUP reloads, `ev=metrics` lines (when `--metrics-interval > 0`) |
| `debug` | Detailed capability line, DNS resolver summary, TCP CC / BBR availability notes, and diagnostic events |

Secrets (auth passwords, private keys, upstream proxy credentials) are never logged. `--upstream` URLs with
credentials are redacted as `scheme://***@host:port`.

## Wisp close codes

What a client sees when finalwisp closes a stream:

| code | meaning |
|---|---|
| `0x02` | Target closed the connection (normal EOF) |
| `0x03` | Network error on an open stream |
| `0x41` | Invalid `CONNECT` (unknown stream type, port 0, malformed hostname) |
| `0x42` | Unreachable (DNS lookup failed or no route to host) |
| `0x43` | Connect timeout (`--connect-timeout`) |
| `0x44` | Target refused the connection (`ECONNREFUSED`) |
| `0x47` | Open target stopped answering |
| `0x48` | Blocked by destination policy, `--no-udp`, or UDP with `--upstream` |
| `0x49` | Throttled: stream limit, per-IP rate limit, concurrent DNS cap (32/conn), fd limit, or `MEM_HARD` / upload stall |
| `0x04`, `0xc0`-`0xc2` | (Whole connection) incompatible Wisp v2 `INFO`, bad password, bad key signature, or auth required |

WebSocket close codes: `1000` normal, `1001` server shutting down (graceful drain), `1002` protocol error, `1009`
frame exceeds 16 MiB limit.

**PONG-ordered CLOSE (`pinggate`):** For non-browser clients (upgrades without an `Origin` header), when a target ends
an open TCP stream normally, finalwisp sends a WebSocket ping behind the stream's last data and holds the Wisp `CLOSE`
until the client's pong returns (up to 250 ms) so clients cannot drop trailing data read in the same socket batch as
`CLOSE`. Browsers (`Origin` header), `0x49` throttles, and UDP streams send `CLOSE` immediately.

## Metrics and Prometheus

Worker counters use single-writer relaxed atomics (zero hot-path locks). Expose them in two ways (usable together):

- `--metrics-interval SECS`: prints one `finalwisp: ev=metrics up=...` logfmt line to stderr every `SECS` seconds,
  plus `ev=metrics_final` at shutdown.
- `--metrics-listen [ADDR:]PORT`: serves `GET /metrics` in Prometheus text format (`0.0.4`) on its own port (bare
  port binds `127.0.0.1`). Scrapes are served off the housekeeping thread with a 2 s deadline so a stuck scraper never
  affects Wisp workers.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: finalwisp
    scrape_interval: 15s
    static_configs:
      - targets: ["127.0.0.1:9464"]
```

The `/metrics` endpoint has **no authentication and no TLS**. Keep it on loopback or a private interface (finalwisp
warns on non-loopback binds). No metric exposes client IPs, destination hostnames, MOTD text, or secrets.

Key metric families:
- **Traffic & lifecycle:** `finalwisp_accepted_total`, `finalwisp_upgrades_total`, `finalwisp_connects_total`,
  `finalwisp_udp_streams_total`, `finalwisp_upload_bytes_total`, `finalwisp_download_bytes_total`,
  `finalwisp_splice_bytes_total`, `finalwisp_closes_total{reason="0x.."}`.
- **TLS & zero-copy:** `finalwisp_tls_handshakes_total`, `finalwisp_tls_resumed_total`, `finalwisp_tls13_handshakes_total`,
  `finalwisp_tls_keyupdates_received_total`, `finalwisp_tls_keyupdates_sent_total`, `finalwisp_tls_zc_sends_total`,
  `finalwisp_tls_zc_copied_total`, `finalwisp_tls_zc_enobufs_total`, `finalwisp_tls_zc_orphans_total`.
- **Admission & health gauges:** `finalwisp_conns`, `finalwisp_streams`, `finalwisp_fds`, `finalwisp_pooled_target_sockets`,
  `finalwisp_pool_blocks`, `finalwisp_memory_level` (`0`=normal, `1`=soft, `2`=hard), `finalwisp_memory_used_bytes`,
  `finalwisp_refused_*_total`, `finalwisp_refused_policy_total`, `finalwisp_build_info{version="..."}`.
