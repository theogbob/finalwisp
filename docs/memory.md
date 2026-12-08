# Memory

Give finalwisp a memory limit that it stays under automatically, and understand its v2 memory layout.

```sh
finalwisp --mem-budget 1G        # or MemoryMax=1G in systemd, or docker run --memory 1g
```

- [How v2 uses memory](#how-v2-uses-memory)
- [Automatic memory budget & 1 Hz valve](#automatic-memory-budget--1-hz-valve)
- [Sizing and kernel TCP memory](#sizing-and-kernel-tcp-memory)

## How v2 uses memory

In finalwisp 2.0.0, an idle or keeping-up connection owns **zero heap buffers** (`Conn = 256 B`, `Stream = 128 B`):

- **Per-worker scratch:** one 2 MiB transparent-hugepage aligned read scratch buffer per worker thread.
- **Bounded 32 KiB `BlockPool`:** shared per-worker pool serving turn coalescing, partial writes, upload backpressure
  (`pend`), carry, and non-FIN WebSocket fragment reassembly. Allocation is fallible: when full, producers pause
  cleanly instead of allocating unbounded heap.
- **Process-wide `PipePool`:** bounded 512 KiB pipes for plaintext `splice(2)` downloads (at most 2 idle cached pipes
  per worker so idle workers never strand pipe quota).
- **Rate tables (when per-IP limits are active):** lock-free two-level `/64` + `/48` atomic tables (~24.4 MiB at
  100,000 `max-conns`, automatically scaled down on budgets below 256 MiB).

Measured footprints:
- **100,000 idle connections:** `29.6 MiB` RSS (limits off) / `70.8 MiB` RSS (`--public` with rate tables active).
- **Active 2-core VPS bulk/echo load:** `7-8 MiB` peak RSS (`VmHWM`).
- **64-core EPYC at 55 GiB/s loopback download:** `143.5 MiB` RSS.

## Automatic memory budget & 1 Hz valve

Where the budget comes from:

1. `--mem-budget SIZE`, if set (`>= 16M`; `--mem-budget 0` turns the valve off).
2. Else the cgroup v2/v1 memory limit (`MemoryMax=` in systemd, `--memory` in Docker, Kubernetes `limits.memory`).
3. Else half of the machine's RAM.

If `--workers` is too large to fit inside a tiny explicit budget, finalwisp clamps worker count at startup and logs a
warning so startup scratch arenas cannot trigger an immediate OOM.

A 1 Hz valve reads cgroup `memory.current` (or process + socket memory) and signals workers via an atomic control word:

| level | enters at | clears at | effect |
|---|---|---|---|
| `0` (normal) | | | normal operation |
| `1` (`MEM_SOFT`) | 80% | 70% | Evicts idle recycled target sockets, idle cached pipes, idle `MSG_ZEROCOPY` buffers (falling back to plain `send()`), and excess `BlockPool` free blocks |
| `2` (`MEM_HARD`) | 90% | 80% | Stops admitting new connections (reset at accept) and new streams (`CLOSE 0x49`), pauses upload readers holding `pend`, and closes stalled upload streams (`0x49`) after 5 s of no progress |

Run finalwisp in its own cgroup (a systemd unit or its own container) so other processes' memory does not count
against finalwisp's budget.

## Sizing and kernel TCP memory

- Under `MemoryMax=32M` and `MemoryMax=64M` cgroup limits (verified in `tests/compat/membudget.py`), finalwisp survives
  both 10x10 bulk downloads (`8 MiB` peak) and 10x20 hostile uploads to paused targets (`29 MiB` / `45 MiB` peak) with
  **zero OOM kills** and immediate recovery.
- **Host `net.ipv4.tcp_mem`:** Kernel socket buffers are bounded by the host-wide `tcp_mem` limit (default pressure
  threshold is ~6% of RAM). finalwisp's upload credit v3 + `credit_pace` keeps full-duplex traffic out of TCP memory
  pressure (`0/16` pressure events in 2-core VPS `echo-10x10` tests). On very small hosts serving hundreds of stalled
  downloads to slow clients, raise `net.ipv4.tcp_mem` or cap `--max-streams-per-conn` / `--max-conns-per-ip`.
