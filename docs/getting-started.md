# Getting started

This page takes you from nothing to a running Wisp server on one Linux machine, and explains what it prints.

```sh
finalwisp          # after the install below: serves ws://127.0.0.1:6001/
```

- [Install](#install)
- [First run](#first-run)
- [Clients from other machines](#clients-from-other-machines)
- [Options in a config file](#options-in-a-config-file)
- [Build it yourself](#build-it-yourself)
- [Next steps](#next-steps)

## Install

```sh
V=v2.0.0
curl -LO https://github.com/theogbob/finalwisp/releases/download/$V/finalwisp-$V-x86_64-linux.tar.gz
curl -LO https://github.com/theogbob/finalwisp/releases/download/$V/SHA256SUMS
tar -xzf finalwisp-$V-x86_64-linux.tar.gz
sha256sum -c SHA256SUMS      # must print OK twice: the download, and the binary inside it
sudo install -m 0755 finalwisp-$V-x86_64-linux/finalwisp /usr/local/bin/finalwisp
finalwisp --version          # finalwisp 2.0.0
```

finalwisp is one static binary for Linux on x86_64. It has no runtime dependencies and no minimum glibc version.

What the commands do:

1. Download `finalwisp-VERSION-x86_64-linux.tar.gz` and `SHA256SUMS` from the
   [Releases](https://github.com/theogbob/finalwisp/releases) page.
2. Unpack and check. `SHA256SUMS` covers the tarball and the binary inside it, so `sha256sum -c SHA256SUMS` prints
   `OK` twice. Stop if it does not.
3. Install it: copy the binary to `/usr/local/bin/finalwisp`. Any directory works; the binary needs no other file.

The tarball also holds `BUILDINFO`: the commit, toolchain, compiler, and checksum of the build.

## First run

```sh
finalwisp
```

```text
finalwisp listening on ws://127.0.0.1:6001/
  threads       4
  preset        none
finalwisp: hint: mail ports 25, 465 and 587 are open to clients. Fix: --block-smtp (part of --preset public).
```

That serves `ws://127.0.0.1:6001/`. Point any Wisp client at it. Wisp works on any path that ends with `/`, so
`ws://127.0.0.1:6001/wisp/` works too.

finalwisp auto-tunes itself for Linux by default (UDP GRO/GSO, WAN BBR when the kernel has `tcp_bbr`, memory-safe TLS
TX `MSG_ZEROCOPY`, `SO_REUSEPORT` at `>= 16` workers, and an automatic cgroup memory budget). It never writes sysctls.

To inspect every effective setting without starting the server (or validate a config file with `--check`):

```sh
finalwisp --show-config
finalwisp --config /etc/finalwisp.conf --check
```

`finalwisp --help` prints the 18 everyday options and quickstart; `finalwisp --help-all` prints all options and tuning
overrides grouped by category.

To check it from the same machine, in a second terminal:

```sh
curl -i http://127.0.0.1:6001/
# HTTP/1.1 200 OK
# Server: finalwisp/2.0.0
# Content-Type: text/plain
# Connection: close
# Content-Length: 40
#
# finalwisp/2.0.0: this is a Wisp server
```

Stop it with Ctrl-C. Open connections get up to 30 seconds to finish (`--drain-secs`); a second Ctrl-C exits at once
(see [reload and graceful shutdown](service.md#signals-reload-and-graceful-shutdown)).

## Clients from other machines

By default finalwisp listens on `127.0.0.1`: only programs on the same machine can reach it. To accept clients from
other machines without a proxy:

```sh
finalwisp --listen 0.0.0.0:6001
```

No root is needed. A port below 1024 needs the `CAP_NET_BIND_SERVICE` capability (the
[systemd unit](service.md#systemd) shows how).

Browsers do not let a page loaded over `https://` open a `ws://` connection to another machine (mixed content). That
is a browser rule, not a finalwisp rule. A public web proxy therefore needs `wss://`: use finalwisp's
[built-in TLS](tls.md) directly (no kernel module required), or put a [reverse proxy](reverse-proxy.md) in front. For
a public server, also read [securing a public server](public-server.md).

Open files: each connection and each stream use one file descriptor, and a connection that uses splice two more. At
startup finalwisp raises its own soft limit to the hard limit, up to 1048576 (`--no-nofile-raise` keeps the soft
limit). If the hard limit is low, raise it (`LimitNOFILE=` in systemd, `ulimit -n`, or `--ulimit nofile=` in Docker),
for example to 1048576. The server warns at startup below 65536.

## Options in a config file

Every option can live in a flat `key value` file, one per line, without the dashes:

```text
# /etc/finalwisp.conf
public
host 127.0.0.1
port 6001
trusted-proxy 127.0.0.1
```

```sh
finalwisp --config /etc/finalwisp.conf
```

Options after `--config` on the command line override the file, and the file overrides the preset. The full syntax is
in the [configuration reference](configuration.md#config-file). The file is read only at startup: restart after a
change.

## Build it yourself

```sh
bench/release.sh
# output: server/target/x86_64-unknown-linux-gnu/release/finalwisp and BUILDINFO
bench/release.sh --compare-ci BUILDINFO   # checks matching libc6-dev first, then verifies the exact md5
```

Building the static Linux x86_64 release needs `rustup` (toolchain pinned in `rust-toolchain.toml`), `clang`, `cc`/`ld`
(`build-essential`), and static glibc 2.34 or newer (`libc6-dev` on Debian/Ubuntu, `glibc-static` on Fedora). The build
is bit-for-bit reproducible: same commit, pinned Rust toolchain, same `clang`, binutils, and `libc6-dev` package give
the exact same binary md5.

On macOS or FreeBSD (or for a non-static Linux build), compile directly with Cargo:

```sh
cd server && cargo build --release --locked
```

## Next steps

| I want to ... | page |
|---|---|
| serve `wss://` directly or front Caddy/nginx on `:443` | [Built-in TLS](tls.md) |
| put it behind nginx or Caddy | [Reverse proxy](reverse-proxy.md) |
| start it at boot, or run it in Docker | [Run it as a service](service.md) |
| open it to the public | [Securing a public server](public-server.md) |
| look up an option | [Configuration reference](configuration.md) |
| see everything else | [Documentation index](README.md) |
