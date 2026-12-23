# finalwisp documentation

Every page starts with what it gets you and a block you can copy. The explanation comes after.

## I want to ...

**Run it for the first time**

| I want to ... | page |
|---|---|
| install finalwisp and start it | [Getting started](getting-started.md) |
| put my options in a file | [Configuration reference: config file](configuration.md#config-file) |
| build it from source | [Getting started: build it yourself](getting-started.md#build-it-yourself) |

**Put it on the internet**

| I want to ... | page |
|---|---|
| serve `wss://` directly or front Caddy/nginx on `:443` | [Built-in TLS](tls.md) |
| put it behind nginx, Caddy, or Cloudflare | [Reverse proxy](reverse-proxy.md) |
| start it at boot with systemd | [Run it as a service: systemd](service.md#systemd) |
| run it in Docker or Kubernetes | [Run it as a service: Docker](service.md#docker) |
| open it to everyone (`--public`) | [Securing a public server](public-server.md) |
| decide where clients may connect | [Securing a public server: destination policy](public-server.md#destination-policy) |
| let only my own clients in | [Configuration reference: auth](configuration.md#core) |
| send all traffic through a SOCKS or HTTP proxy, or Tor | [Upstream proxy and Tor](upstream-proxy.md) |

**Operate it**

| I want to ... | page |
|---|---|
| see real client addresses behind my proxy | [Reverse proxy: how the client address is read](reverse-proxy.md#how-the-client-address-is-read) |
| read the logs and Wisp close codes | [Logs and metrics](logs-metrics.md) |
| scrape metrics with Prometheus | [Logs and metrics: metrics](logs-metrics.md#metrics-and-prometheus) |
| give it a memory limit | [Memory](memory.md) |
| reload certificates or stop cleanly without cutting clients | [Run it as a service: signals](service.md#signals-reload-and-graceful-shutdown) |
| fix a problem | [Troubleshooting](troubleshooting.md) |
| look up an option | [Configuration reference](configuration.md) |

**Measure it, build it, change it**

| I want to ... | page |
|---|---|
| see how it compares with other Wisp servers | [Benchmarks](benchmarks.md) |
| run the same tests on my hardware | [Benchmarking](benchmarking.md) |
| see what changed in a release | [Changelog](../CHANGELOG.md) |
| report a bug or a security problem | [Contributing](../CONTRIBUTING.md), [Security](../SECURITY.md) |

## All pages

| page | what is in it |
|---|---|
| [Getting started](getting-started.md) | Install, first run, clients from other machines, config file basics, building. |
| [Built-in TLS](tls.md) | Pure-userspace TLS 1.3/1.2 (`rustls` + `aws-lc-rs`/`ring`, PQ `X25519MLKEM768`, `--tls-crypto`), SNI, SIGHUP reload, `:443` fronting (`--sni-passthrough` + `--sni-alpn-split`), `--tls-tx-zerocopy`. |
| [Reverse proxy](reverse-proxy.md) | nginx, Caddy, Cloudflare, real client IPs, Unix socket listener, PROXY protocol v1/v2. |
| [Run it as a service](service.md) | systemd unit, Docker image, Kubernetes, SIGHUP reload, and SIGTERM graceful drain. |
| [Securing a public server](public-server.md) | `--public` preset, lock-free per-IP rate limiting, file descriptors, destination policy, in-loop DNS. |
| [Upstream proxy and Tor](upstream-proxy.md) | SOCKS5/SOCKS5h (with optional pipelining) and HTTP CONNECT upstream proxying; Tor `.onion`. |
| [Logs and metrics](logs-metrics.md) | Log levels, Wisp close codes, stderr `ev=metrics`, and Prometheus `/metrics`. |
| [Memory](memory.md) | Automatic cgroup memory valve (`MEM_SOFT`/`MEM_HARD`), zero-heap-owner connection sizing, kernel TCP memory. |
| [Troubleshooting](troubleshooting.md) | Problems by symptom, startup hints, known limits. |
| [Configuration reference](configuration.md) | All options matching `finalwisp --help` and `finalwisp --help-all`, config file syntax, `--public`. |
| [Benchmarks](benchmarks.md) | Verified v2.1.0 and v2.0.0 multi-box Tier 2 results, competitor comparisons, and methodology. |
| [Benchmarking](benchmarking.md) | The `wbench` load generator and test tools. |
| [Deployment guide](deployment.md) | Index pointing to the split deployment pages above. |

The CLI mirrors this layout: `finalwisp --help` prints the 18 everyday options and quickstart, and
`finalwisp --help-all` prints every option and tuning override grouped by category.
