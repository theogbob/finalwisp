//! Worker control word, deferred queue, epoch-fenced `token-one` accept coordinator, and
//! Wisp v1/v2 TCP/UDP/TLS worker event loop (v2 architecture spec §§2.2-2.5, 4).
//!
//! Invariant: zero `libc::`, zero `#[cfg]` (other than `cfg(test)`), zero `dyn`.

use std::collections::hash_map::RandomState;
use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{Config, SniTarget, TcpCc, TlsTxZc};
use crate::core::blocks::{BlockChain, BlockId, BlockPool, BLOCK_SIZE, NIL_BLK, POOL_IDLE_FLOOR};
use crate::core::conn::{
    aimd_next, cflags, frame_quantum, seqflags, tflags, xflags, ClientIdentity, Conn, ConnState,
    HttpScratch, ParseCursor, PongSequencer, WriterState, GATE_CAP_MS, PING_TAG, PONG_LATE_MS,
};
use crate::log::Level;
use crate::metrics::{s as st, WorkerStats};
use crate::tls::{self, Drive, Session, TlsServer};
use crate::dns::{Lookup, Resolver, ResolverConf};
use crate::core::stream::{
    plan_dial, sflags, CreditStream, DialPlan, Grant, Park, PendingConnect, ProxyHs, ProxyStep,
    SockOwner, SockSlot, Stream, StreamState, StreamTable, CREDIT_WINIT, NIL, NO_BUCKET,
};
use crate::core::timers::{TimerEntry, TimerKind, TimerWheel};
use crate::io::sock::{self, ReadOutcome, ScratchArena, SCRATCH_LEN};
use crate::io::{Dir, Engine, EngineWake, Ev, Family, Kind, Pipe, Ready, Release, Released, Slot, SlotKind, Target};
use crate::limits::{Limits, PinnedSlot, PreparedLimits, CLOCK_BASE_NS, UNIX_PEER};
use crate::proto::http::{self, HttpErr};
use crate::proto::{proxyproto, sni};
use crate::upstream::{self, Upstream};
use crate::proto::wisp::{
    self, ConnectTarget, CLOSE_AUTH_REQUIRED, CLOSE_BLOCKED, CLOSE_INVALID, CLOSE_NETWORK,
    CLOSE_THROTTLED, CLOSE_TIMEOUT, CLOSE_UNREACH, CLOSE_VOLUNTARY, PKT_CLOSE,
    PKT_CONNECT, PKT_CONTINUE, PKT_DATA, PKT_INFO, STREAM_TCP, STREAM_UDP,
};
use crate::proto::ws::{
    parse_ws_hdr, rot_mask, unmask_in_place, validate_close_payload, write_ws_hdr, WsErr,
    OP_BIN, OP_CLOSE, OP_CONT, OP_PING, OP_PONG, OP_TEXT,
};

const SCRATCH_HEADROOM: usize = 160;
const READ_CAP: usize = SCRATCH_LEN - SCRATCH_HEADROOM;
/// Userspace TLS RX scratch headroom: max TLS 1.2 record (18,437 B) + WS carry (160 B), 64 B aligned.
const SCRATCH_HEADROOM_TLS: usize = 18_624;
const READ_CAP_TLS: usize = SCRATCH_LEN - SCRATCH_HEADROOM_TLS;
const TLS_RX_READ_CAP: usize = 1536 * 1024;
const TLS_TX_SLOTS: usize = 16;
/// Unpressured partial-record idle timeout (60 s for slow mobile/WAN; drops to `pend_stall_ms` under pressure).
const TLS_PARTIAL_IDLE_MS: u32 = 60_000;
const BUDGET_READ: usize = 8;
const UP_BUCKETS: usize = 64;
const UP_RANGES: usize = 136;
const PEND_LOW: usize = 125 * 1024;
const BIG_FRAME: usize = 256 * 1024;
const PREOPEN_CONN_MAX_BLOCKS: usize = 32;
const NON_FINAL_CONNECT_MS: u64 = 500;
const READ_OVER_CAP: usize = 64 * 1024;
const TINFO_BUDGET_PER_SWEEP: u16 = 100;
const WAN_MIN_RTT_US: u32 = 2_000;
const BBR_MIN_RTT_US: u32 = 5_000;
/// Send-buffer-limited WAN clients: write retry period, retries before re-qualifying (one that finds the queue drained by
/// less than `SND_RETRY_DRAIN` costs 8), and the smallest autotuning limit where any of this is worth a timer.
const SND_RETRY_MS: u64 = 10;
const SND_RETRIES: u8 = 50;
const SND_RETRY_DRAIN: u32 = 4096;
const SND_RETRY_WMEM: u32 = 512 * 1024;
/// PONG-clocked download window (`window_pong`): its floor, and the rate (B/s) below which it holds one round trip of
/// data instead of two (a queue costs more time there, unused capacity fewer bytes).
const WINDOW_MIN: u64 = 32 * 1024;
const WINDOW_SLOW: u64 = 850_000;
const WINDOW_PING: usize = 40;
/// How long after the last reply beside a bulk download the window stays (ms). Without one it only costs CPU and gives
/// up the deep queue that rides out loss, so plain downloads, one stream or many, run without it.
const WINDOW_HOLD_MS: u64 = 30_000;
const PROBE_MIN_DRAIN: u32 = 4 * 1024;
const MIN_DRAIN_OVER: u32 = 40 * 1024;
const MIN_DRAIN_INCRED: u32 = 20 * 1024;
/// Pauses take effect between client reads, so a read already in hand may carry a connection or
/// worker past its `pend` cap by up to one read before the hard `0x49` close applies.
const PAUSE_SLACK: usize = READ_CAP;
const MAX_FRAG_BYTES: usize = 1024 * 1024; // 1 MiB per-conn non-FIN fragment cap
const HTTP_TIMEOUT_MS: u64 = 10_000;
const PROXY_TIMEOUT_MS: u64 = 5_000;
/// Lingering close: after a WS close the server reads and discards until the peer's EOF or this deadline, so
/// unread client bytes never turn the close into a reset (v1.6.0 `LINGER_PLAIN`).
const CLOSE_LINGER_MS: u64 = 5_000;
/// Wisp v2: a client that sends no INFO within this window is closed (adversarial case 17: < 13 s).
const WAIT_INFO_MS: u64 = 10_000;
/// Control messages may reach 16 MiB while the v2 handshake waits (INFO with large extension records).
const MAX_INFO_BYTES: usize = 16 * 1024 * 1024;
/// UDP download: `recvmmsg` slots of 64 KiB + 64 B cache-set skew in the 2 MiB scratch (supports `UDP_GRO`).
const UDP_SLOT: usize = 65_536 + 64;
const UDP_BATCH: usize = 16;
const UDP_TURN_BYTES: usize = 1024 * 1024;
const UDP_MAX: usize = 65_535;
/// Once-only log lines and the listener close shared by all workers (`AcceptCoordinator::once`).
const ONCE_DRAIN: u8 = 1;
const ONCE_TIMEOUT: u8 = 2;
const ONCE_NOW: u8 = 4;
const ONCE_LISTENER: u8 = 8;
const SWEEP_INTERVAL_MS: u64 = 50;
/// A bulk slice while small frames come in (one was served in the last `SMALL_IDLE_US`), and without them: each slice costs a
/// `poll` and splits batches, 9% of the CPU per MiB on a slow core.
const BULK_SLICE_US: u64 = 100;
const BULK_SLICE_IDLE_US: u64 = 1_000;
const SMALL_IDLE_US: u64 = 10_000;
const FD_PURGE_WAIT: Duration = Duration::from_millis(4);
const BULK_TURN_BYTES: usize = 64 * 1024;
const SWEEP_SCAN_CAP: usize = 4096;
const ADDR_HINT_CAP: usize = 64;
const ADDR_HINT_TTL_MS: u64 = 10_000;
/// Lean `pinggate` caps: held CLOSEs per connection / per worker before CLOSEs go out unheld.
const GATE_PER_CONN: u16 = 64;
const GATE_PER_WORKER: usize = 1024;
const ACCEPT_BURST_WINDOW_MS: u64 = 20;
const ACCEPT_FLOOD_EPOCH_DELTA: u64 = 32;
const ACCEPT_FLOOD_HOLD_MS: u64 = 40;
const ACCEPT_FLOOD_BATCH: u32 = 8;
const ACCEPT_CHECK_WORKERS: usize = 4;
/// Per-stream auxiliary bits stored off-struct in `Worker::stream_aux` (keeps `Stream <= 128 B`).
const AUX_BULK_TOKEN: u8 = 1 << 0;
const AUX_SMALL_SPLICE: u8 = 1 << 1;
const AUX_UDP_BURST: u8 = 1 << 2;
/// Max upload-frame count threshold (`since >= (credit / 4).clamp(1, DUPLEX_PARK_SINCE_CAP)`)
/// that treats a contending bulk splice stream as actively duplex rather than a quiet GET download.
const DUPLEX_PARK_SINCE_CAP: u32 = 32;
/// Userspace TLS: `TCP_NOTSENT_LOWAT` for bulk TLS connections (also LAN plain bulk floor).
const TLS_LOWAT: u32 = 128 * 1024;
/// Auto-safe Linux `MSG_ZEROCOPY` bounds: `<= 4` L2-hot slots/conn (`<= 2` when `live_conns > 4`),
/// `>= 32 KiB` min batch, `500 ms` slow-ACK stall gate, `100 ms` `ENOBUFS` backoff, `2 s` orphan TTL.
const ZC_CONN_MAX_SLOTS: usize = 4;
const ZC_MIN_WIRE: usize = 32 * 1024;
const ZC_CONN_STALL_MS: u64 = 500;
const ZC_ENOBUFS_COOLDOWN_MS: u64 = 100;
const ZC_ORPHAN_TTL_MS: u64 = 2_000;
const ZC_COPIED_LIMIT: u8 = 4;
const _: () = assert!(TLS_TX_SLOTS * tls::TLS_TX_SLOT_MAX <= sock::ZC_MIN_BUF_BYTES);

fn resolve_zc_for<E: Engine>(cfg: &Config, limits: &Limits) -> tls::ZcResolution {
    let so_ok = E::ZEROCOPY && cfg.tls_tx_zerocopy != TlsTxZc::Off && sock::probe_so_zerocopy();
    tls::resolve_tls_tx_zc(
        cfg.tls_tx_zerocopy, E::ZEROCOPY, so_ok, sock::has_cap_ipc_lock(),
        sock::get_rlimit_memlock(), cfg.workers, limits.worker_zc_slots(), sock::zc_buf_len(),
    )
}

/// Pre-connect target `SO_RCVBUF` (`max(256 KiB, rate * 500 ms)`) for slow clients (`< 850 KB/s`, ~6.8 Mbit/s),
/// always staying within stock Linux `2 * net.core.rmem_max` (~416 KiB).
#[inline]
fn slow_target_rcvbuf_for_rate(rate_bytes_s: u64) -> Option<u32> {
    (rate_bytes_s > 0 && rate_bytes_s < 850_000).then(|| ((rate_bytes_s / 2) as u32).max(256 * 1024))
}

/// Plain-TCP `TCP_NOTSENT_LOWAT`: `wan_lowat` (64 KiB) on multiplexed WAN/unknown-RTT links for
/// HOL p99; `>= 512 KiB` (1 full splice pipe) on solo or LAN/loopback so fast links never choke
/// while stalled/frozen readers stay strictly bounded below `tcp_wmem[2]`.
#[inline]
fn plain_bulk_lowat(wan_lowat: u32, rtt_us: Option<u32>, multi_stream: bool) -> u32 {
    if !multi_stream || rtt_us.is_some_and(|r| r > 0 && r < WAN_MIN_RTT_US) {
        wan_lowat.max(512 * 1024)
    } else {
        wan_lowat
    }
}
const PASS_BUF_CAP: usize = 128 * 1024;
const PASS_SPLICE_QUANTUM: usize = 256 * 1024;
const PASS_IDLE_MS: u64 = 600_000;
const PASS_HALF_MS: u64 = 60_000;
const PASS_STALL_MS: u64 = 15_000;
const P_C_EOF: u8 = 1 << 0;
const P_B_EOF: u8 = 1 << 1;
const P_C_SHUT: u8 = 1 << 2;
const P_B_SHUT: u8 = 1 << 3;
const P_NO_SPLICE: u8 = 1 << 4;

struct PassConn {
    gen: u32, conn_idx: u32, conn_gen: u32, bfd: RawFd, bslot: Slot, connecting: bool,
    deadline_ms: u64, idle_ms: u64, c2b_stall_ms: u64, b2c_stall_ms: u64,
    pre: Vec<u8>, pre_off: usize, c2b: BlockChain, b2c: BlockChain,
    c2b_pipe: Option<(Pipe, u32)>, b2c_pipe: Option<(Pipe, u32)>, flags: u8,
}

type HintKey = (u32, u32, u64, u16);

#[derive(Default)]
struct AddrHintCache(Vec<(HintKey, IpAddr, u64)>);

impl AddrHintCache {
    fn get(&mut self, key: HintKey, now_ms: u64) -> Option<IpAddr> {
        let e = self.0.remove(self.0.iter().position(|x| x.0 == key)?);
        if now_ms < e.2 { self.0.push(e); Some(e.1) } else { None }
    }
    fn put(&mut self, key: HintKey, ip: IpAddr, exp_ms: u64, now_ms: u64) {
        if exp_ms <= now_ms { return; }
        self.evict(key);
        if self.0.len() >= ADDR_HINT_CAP { self.0.remove(self.0.iter().position(|e| now_ms >= e.2).unwrap_or(0)); }
        self.0.push((key, ip, exp_ms));
    }
    fn evict(&mut self, key: HintKey) {
        if let Some(i) = self.0.iter().position(|e| e.0 == key) { self.0.remove(i); }
    }
}

/// Cold per-connection WAN RTT/proxy state allocated lazily in `Worker::conn_wan` (0 B idle).
#[derive(Clone, Copy, Debug, Default)]
struct ConnWan {
    ws_min_cur: u32,
    ws_min_prev: u32,
    win_rot_ms: u64,
    srtt_ws: u32,
    tcpi_min_rtt: u32,
    last_tcpi_ms: u32,
    /// Heuristic proxy-latch streak (`u8::MAX` = config-pinned via Unix/--trusted-proxy/--proxy-protocol).
    proxy_hits: u8,
    /// Cached non-app-limited client `tcpi_delivery_rate` (B/s) + sample/set timestamps (ms).
    client_rate: u64,
    client_rate_ms: u64,
    client_rate_set_ms: u64,
    /// PONG-clocked download window: frame bytes sent, confirmed and at the last marker PING; window (0 = none yet);
    /// round trip on an empty path and when it was taken; last send, last confirmation, last reply beside a bulk download (ms).
    pw_sent: u64, pw_acked: u64, pw_mark: u64, pw_win: u64, pw_min_us: u32, pw_min_ms: u64, pw_sent_ms: u64, pw_ms: u64, pw_req_ms: u64,
    /// Guard: rate sample start (ms, position), reference rate, slow samples in a row; until when two windows are open
    /// (0 = never a fast link so far) and until when there is no window.
    pw_rate_ms: u64, pw_rate_pos: u64, pw_ref: u64, pw_slow: u8, pw_open_ms: u64, pw_off_ms: u64,
    /// Last bulk frame, how long bulk waits at most behind a full window (ms), kernel pacing rate in force (B/s, 0 = none).
    pw_bulk_ms: u64, pw_wait: u64, pw_pace: u64,
    /// When the oldest unanswered marker of a run and the newest one left (ms); one past when the newest answered one did (us).
    pw_out_ms: u64, pw_mark_ms: u64, pw_seen_us: u64,
    /// `on_snd_retry`: send-queue depth after its last write, retries left before re-qualifying.
    snd_outq: u32, snd_left: u8,
}

impl ConnWan {
    /// The client gets replies beside a bulk download; `pw_req_ms` 0 = never yet.
    fn shared(&self, now: u64) -> bool { self.pw_req_ms != 0 && now < self.pw_req_ms + WINDOW_HOLD_MS }
    /// Measured, shared, not switched off, and the client confirmed new data within 2 s.
    fn window_on(&self, now: u64) -> bool { self.pw_win != 0 && now >= self.pw_off_ms && self.shared(now) && now < self.pw_ms + 2_000 }
    /// The window or its pacing rate decides how much is queued: `on_snd_retry` must not top up the send buffer against it.
    fn throttled(&self, now: u64) -> bool { self.pw_pace != 0 || self.window_on(now) }
    /// `pw_pace` is what the kernel took: a refused call is made again.
    fn set_pace(&mut self, fd: RawFd, pace: u64) { if sock::set_max_pacing_rate(fd, pace).is_ok() { self.pw_pace = pace; } }
}

#[inline]
const fn should_cap_local_tls_rx(min_rtt_us: u32, meminfo: [u32; 6]) -> bool {
    min_rtt_us >= 1 && min_rtt_us <= 250 && meminfo[0] <= 384 * 1024 && meminfo[1] <= 384 * 1024
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PassFlow { Done, More, Close }

/// `read_target` loop control returned by the splice step.
enum Flow {
    Next,
    Stop,
    Copy,
}

pub mod ctrl {
    pub const FD_PRESSURE: u32 = 1 << 0;
    pub const MEM_SOFT: u32 = 1 << 1;
    pub const MEM_HARD: u32 = 1 << 2;
    pub const DRAIN: u32 = 1 << 3;
    pub const RELOAD: u32 = 1 << 4;
}

/// Per-worker atomic control bitmask (v2 architecture spec §2.2 & §4 hook 5).
pub struct WorkerControl { bits: AtomicU32 }
impl WorkerControl {
    pub const fn new() -> Self { Self { bits: AtomicU32::new(0) } }
    #[inline] pub fn set_and_wake<W: EngineWake>(&self, mask: u32, waker: &W) { if (self.bits.fetch_or(mask, Ordering::AcqRel) & mask) != mask { waker.wake(); } }
    #[inline] pub fn clear(&self, mask: u32) { self.bits.fetch_and(!mask, Ordering::AcqRel); }
    #[inline] pub fn load(&self) -> u32 { self.bits.load(Ordering::Acquire) }
    #[inline] pub fn take_edge(&self, mask: u32) -> u32 { self.bits.fetch_and(!mask, Ordering::AcqRel) & mask }
}
impl Default for WorkerControl { fn default() -> Self { Self::new() } }

/// Deferred work item for phased worker turns (v2 architecture spec §4 hook 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeferredItem { Handshake { conn_idx: u32, conn_gen: u32 } }

pub struct DeferredQueue { items: VecDeque<DeferredItem> }
impl DeferredQueue {
    pub fn new() -> Self { Self { items: VecDeque::new() } }
    #[inline] pub fn push(&mut self, item: DeferredItem) { self.items.push_back(item); }
    #[inline] pub fn pop(&mut self) -> Option<DeferredItem> { self.items.pop_front() }
    #[inline] pub fn is_empty(&self) -> bool { self.items.is_empty() }
    #[inline] pub fn len(&self) -> usize { self.items.len() }
    pub fn retain<F: FnMut(&DeferredItem) -> bool>(&mut self, f: F) { self.items.retain(f); }
}
impl Default for DeferredQueue { fn default() -> Self { Self::new() } }

#[inline]
fn slab_alloc<T>(slots: &mut Vec<Option<T>>, free: &mut Vec<u32>, v: T) -> u32 {
    if let Some(i) = free.pop() { slots[i as usize] = Some(v); i } else { slots.push(Some(v)); slots.len() as u32 - 1 }
}
#[inline]
fn slab_free<T>(slots: &mut [Option<T>], free: &mut Vec<u32>, idx: u32) {
    if idx != NIL { if let Some(s) = slots.get_mut(idx as usize) { *s = None; free.push(idx); } }
}

pub const WORKER_HEALTHY: u8 = 0;
pub const WORKER_EMFILE: u8 = 1;
pub const WORKER_DEAD: u8 = 2;
const HOLDER_PAUSED: u16 = 0xffff;

#[repr(align(64))]
struct CacheLine<T>(T);

#[repr(align(64))]
struct AcceptWorkerSlot {
    state: AtomicU8,
    sleeping: AtomicBool,
    emfile_until_ms: AtomicU64,
}

/// Per-listener epoch-fenced adaptive accept coordinator with 10 ms watchdog
/// (v2 architecture spec §2.2, Track C + H4 balanced flood-pull).
pub struct AcceptCoordinator<W: EngineWake> {
    turn_epoch: CacheLine<AtomicU64>,
    pending_since_ms: CacheLine<AtomicU64>,
    flood_until_ms: CacheLine<AtomicU64>,
    flood_win_ms: AtomicU64,
    flood_win_epoch: AtomicU64,
    last_probe_ms: AtomicU64,
    slots: Vec<AcceptWorkerSlot>,
    wakers: Vec<W>,
    start: Instant,
    watchdog_ms: u64,
    once: AtomicU8,
    controls: Vec<Arc<WorkerControl>>,
}

impl<W: EngineWake> AcceptCoordinator<W> {
    #[cfg(test)]
    pub fn new(wakers: Vec<W>, watchdog_ms: u64) -> Self {
        Self::new_with_start(wakers, watchdog_ms, Instant::now())
    }

    pub fn new_with_start(wakers: Vec<W>, watchdog_ms: u64, start: Instant) -> Self {
        let n = wakers.len().max(1);
        let slots = (0..n)
            .map(|_| AcceptWorkerSlot {
                state: AtomicU8::new(WORKER_HEALTHY),
                sleeping: AtomicBool::new(false),
                emfile_until_ms: AtomicU64::new(0),
            })
            .collect();
        Self {
            turn_epoch: CacheLine(AtomicU64::new(1 << 16)),
            pending_since_ms: CacheLine(AtomicU64::new(0)),
            flood_until_ms: CacheLine(AtomicU64::new(0)),
            flood_win_ms: AtomicU64::new(0),
            flood_win_epoch: AtomicU64::new(1),
            last_probe_ms: AtomicU64::new(0),
            slots,
            wakers,
            start,
            watchdog_ms: watchdog_ms.max(1),
            once: AtomicU8::new(0),
            controls: Vec::new(),
        }
    }

    pub fn with_controls(self, controls: Vec<Arc<WorkerControl>>) -> Self { Self { controls, ..self } }
    /// Ask every worker to close its idle pooled sockets.
    fn purge_pools(&self) { for (c, w) in self.controls.iter().zip(&self.wakers) { c.set_and_wake(ctrl::FD_PRESSURE, w); } }
    /// Has a live worker other than `me` still to do so?
    fn purge_pending(&self, me: usize) -> bool {
        self.controls.iter().zip(&self.slots).enumerate()
            .any(|(i, (c, s))| i != me && c.load() & ctrl::FD_PRESSURE != 0 && s.state.load(Ordering::Relaxed) != WORKER_DEAD)
    }

    /// `true` for exactly one caller per `bit` (drain log lines, the listener close).
    pub fn once(&self, bit: u8) -> bool { self.once.fetch_or(bit, Ordering::AcqRel) & bit == 0 }
    pub fn wake_all(&self) { self.wakers.iter().for_each(|w| w.wake()); }
    #[inline] pub fn now_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
    #[inline] pub fn num_workers(&self) -> usize { self.wakers.len().max(1) }
    #[inline] pub fn has_multiple_workers(&self) -> bool { self.wakers.len() > 1 }
    #[inline] pub fn in_flood(&self, now_ms: u64) -> bool { now_ms < self.flood_until_ms.0.load(Ordering::Relaxed) }
    #[inline] pub fn mark_flood(&self, until_ms: u64) {
        if until_ms > self.flood_until_ms.0.load(Ordering::Relaxed) { self.flood_until_ms.0.store(until_ms, Ordering::Relaxed); }
    }
    /// Global epoch-delta flood trigger: >=32 accepts across all workers within 20 ms enables flood-pull.
    pub fn note_accept_epoch(&self, now_ms: u64, ep: u64) {
        let now = now_ms.max(1);
        let win = self.flood_win_ms.load(Ordering::Relaxed);
        let elapsed = now.saturating_sub(win);
        if win == 0 || elapsed >= ACCEPT_BURST_WINDOW_MS {
            if self.flood_win_ms.compare_exchange(win, now, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
                let prev = self.flood_win_epoch.swap(ep, Ordering::AcqRel);
                if win != 0 && elapsed < ACCEPT_BURST_WINDOW_MS * 2 && ep.saturating_sub(prev) >= ACCEPT_FLOOD_EPOCH_DELTA {
                    self.mark_flood(now + ACCEPT_FLOOD_HOLD_MS);
                }
            }
        } else {
            let prev = self.flood_win_epoch.load(Ordering::Relaxed);
            if ep.saturating_sub(prev) >= ACCEPT_FLOOD_EPOCH_DELTA {
                self.mark_flood(now + ACCEPT_FLOOD_HOLD_MS);
            }
        }
    }
    #[inline] pub fn is_healthy(&self, worker_idx: usize) -> bool { self.slots[worker_idx].state.load(Ordering::Relaxed) == WORKER_HEALTHY }
    #[inline] pub fn current_turn(&self) -> (u64, usize) { let r = self.turn_epoch.0.load(Ordering::Acquire); (r >> 16, (r & 0xffff) as usize) }
    #[inline] pub fn current_turn_seqcst(&self) -> (u64, usize) { let r = self.turn_epoch.0.load(Ordering::SeqCst); (r >> 16, (r & 0xffff) as usize) }
    #[inline] pub fn set_sleeping(&self, worker_idx: usize, sleeping: bool) {
        self.slots[worker_idx].sleeping.store(sleeping, if sleeping { Ordering::SeqCst } else { Ordering::Release });
    }

    pub fn handoff(&self, worker_idx: usize, expected_epoch: u64) -> bool {
        let next = self.pick_next_healthy(worker_idx);
        let next_holder = next.map(|i| i as u64).unwrap_or(HOLDER_PAUSED as u64);
        let cur = (expected_epoch << 16) | (worker_idx as u64);
        let nxt = ((expected_epoch + 1) << 16) | next_holder;
        if self.turn_epoch.0.compare_exchange(cur, nxt, Ordering::SeqCst, Ordering::Acquire).is_ok() {
            self.pending_since_ms.0.store(0, Ordering::Release);
            if let Some(n) = next {
                // Dekker barrier: wake only if target worker is sleeping in poll().
                if n != worker_idx && self.slots[n].sleeping.load(Ordering::SeqCst) {
                    self.wakers[n].wake();
                }
            }
            return true;
        }
        false
    }

    /// Steal the accept token if `lfd` has an unaccepted connection past `watchdog_ms`,
    /// or resume accepting once an all-EMFILE backoff expires (at most 1 prober per tick).
    pub fn watchdog_tick(&self, caller_idx: usize, lfd: RawFd) -> bool {
        let raw = self.turn_epoch.0.load(Ordering::Acquire);
        let epoch = raw >> 16;
        let holder = (raw & 0xffff) as usize;
        if holder == HOLDER_PAUSED as usize {
            if let Some(next) = self.pick_next_healthy(caller_idx) {
                let nxt = ((epoch + 1) << 16) | (next as u64);
                if self.turn_epoch.0.compare_exchange(raw, nxt, Ordering::AcqRel, Ordering::Acquire).is_ok() {
                    self.pending_since_ms.0.store(0, Ordering::Release);
                    self.wakers[next].wake();
                    return true;
                }
            }
            return false;
        }
        if self.wakers.len() <= 1 {
            return false;
        }
        let now = self.now_ms().max(1);
        let interval = (self.watchdog_ms / 2).max(1);
        let last = self.last_probe_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < interval {
            return false;
        }
        if self.last_probe_ms.compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return false;
        }
        if !sock::fd_readable_now(lfd) {
            if self.pending_since_ms.0.load(Ordering::Relaxed) != 0 {
                self.pending_since_ms.0.store(0, Ordering::Release);
            }
            return false;
        }
        let since = self.pending_since_ms.0.load(Ordering::Acquire);
        if since == 0 {
            let _ = self.pending_since_ms.0.compare_exchange(0, now, Ordering::AcqRel, Ordering::Relaxed);
            return false;
        }
        if now.saturating_sub(since) < self.watchdog_ms || holder == caller_idx {
            return false;
        }
        let Some(next) = self.pick_next_healthy(holder) else { return false };
        let nxt = ((epoch + 1) << 16) | (next as u64);
        if self.turn_epoch.0.compare_exchange(raw, nxt, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            self.pending_since_ms.0.store(now, Ordering::Release);
            self.wakers[next].wake();
            return true;
        }
        false
    }

    pub fn mark_emfile(&self, worker_idx: usize, backoff_ms: u64) {
        self.slots[worker_idx].emfile_until_ms.store(self.now_ms().saturating_add(backoff_ms), Ordering::Release);
        self.slots[worker_idx].state.store(WORKER_EMFILE, Ordering::Release);
    }

    pub fn mark_dead(&self, worker_idx: usize) {
        self.slots[worker_idx].state.store(WORKER_DEAD, Ordering::Release);
    }

    fn pick_next_healthy(&self, from: usize) -> Option<usize> {
        let n = self.wakers.len();
        let mut cached_now: Option<u64> = None;
        for step in 1..=n {
            let cand = (from + step) % n;
            let st = self.slots[cand].state.load(Ordering::Acquire);
            if st == WORKER_DEAD {
                continue;
            }
            if st == WORKER_EMFILE {
                let now = *cached_now.get_or_insert_with(|| self.now_ms());
                if now >= self.slots[cand].emfile_until_ms.load(Ordering::Acquire) {
                    let _ = self.slots[cand].state.compare_exchange(
                        WORKER_EMFILE, WORKER_HEALTHY, Ordering::AcqRel, Ordering::Acquire,
                    );
                    return Some(cand);
                }
                continue;
            }
            return Some(cand);
        }
        None
    }
}

/// Fast-path decode for an unfragmented FIN OP_BIN masked Wisp DATA frame (`len7 in 5..=126`).
/// Single-slice bounds check (preserving the 11/13 B split) + portable `from_le_bytes` / `rotate_right(8)`.
/// Returns `Some((hdr_plus_5, data_len, sid, data_mask))`.
#[inline(always)]
fn parse_fast_data_hdr(avail: &[u8]) -> Option<(usize, usize, u32, [u8; 4])> {
    if avail.len() < 11 { return None; }
    let (b0, b1) = (avail[0], avail[1]);
    if b0 != (0x80 | OP_BIN) || b1 < 0x85 || b1 == 0xff { return None; }
    let (hl, plen, tail9): (usize, usize, &[u8; 9]) = if b1 < 0xfe {
        (6, (b1 & 0x7f) as usize, avail[2..11].try_into().unwrap())
    } else if avail.len() >= 13 {
        let plen = u16::from_be_bytes([avail[2], avail[3]]) as usize;
        if plen < 126 { return None; }
        (8, plen, avail[4..13].try_into().unwrap())
    } else {
        return None;
    };
    if (tail9[4] ^ tail9[0]) != PKT_DATA { return None; }
    let m32 = u32::from_le_bytes(tail9[0..4].try_into().unwrap());
    let w4 = u32::from_le_bytes(tail9[5..9].try_into().unwrap());
    let rot = m32.rotate_right(8);
    Some((hl + 5, plen - 5, w4 ^ rot, rot.to_le_bytes()))
}

/// Upload source for `send_upload`: a scratch range (zero copy) or a reassembled message.
#[derive(Clone, Copy)]
enum Src<'a> {
    Scratch(usize, usize),
    Bytes(&'a [u8]),
}

impl<'a> Src<'a> {
    #[inline(always)]
    fn get<'b>(self, scratch: &'b ScratchArena) -> &'b [u8]
    where
        'a: 'b,
    {
        match self {
            Src::Scratch(a, b) => &scratch.as_slice()[a..b],
            Src::Bytes(d) => d,
        }
    }
}

struct UpBucket {
    stream_idx: u32,
    stream_gen: u32,
    ranges: [(u32, u32); UP_RANGES],
    len: usize,
}

impl UpBucket {
    const fn empty() -> Self {
        Self { stream_idx: NIL, stream_gen: 0, ranges: [(0, 0); UP_RANGES], len: 0 }
    }
}

const _: () = assert!(UP_BUCKETS < NO_BUCKET as usize);

/// Single-threaded Wisp v1/v2 worker generic over `E: Engine`.
/// Hot data-plane handles are packed into the leading 64-byte aligned cache lines.
#[repr(C, align(64))]
pub struct Worker<E: Engine> {
    // ---- Hot prefix (Lines 0..4): touched per packet/event across `&mut self` calls ----
    conns: Vec<Conn>,
    streams: Vec<Stream>,
    now_ms: u64,
    now_us: u64,
    sock_slots: Vec<SockSlot>,
    stream_table: StreamTable,
    up_n: usize,
    scratch: ScratchArena,
    up_bufs: Vec<UpBucket>,
    stats: Arc<WorkerStats>,
    dirty_clients: Vec<u32>,
    events: Vec<Ready>,
    cfg: Arc<Config>,
    pend_total: usize,
    ready_clients: VecDeque<(u32, u32)>,
    ready_streams: VecDeque<(u32, u32)>,
    bulk_end_us: u64,
    small_us: u64,
    round_up: usize, // rest of the bulk round: clients, streams, and visits a lane handoff may add
    round_down: usize,
    round_extra: usize,
    fd_no_wait_ms: u64,
    // ---- Warm/cold engine & pools ----
    pool: BlockPool,
    pub engine: E,
    pub id: usize,
    live_conns: usize,
    starve_pool: u64,
    held_total: usize,
    ctrl_emitted: bool,
    limits: Arc<Limits>,
    control: Arc<WorkerControl>,
    accept: Arc<AcceptCoordinator<E::Waker>>,
    stop: Arc<AtomicBool>,
    lfd: RawFd,
    armed_accept_epoch: u64,
    last_watchdog_epoch: u64,
    unix_lfd: Option<RawFd>,
    unix_accept: Option<Arc<AcceptCoordinator<E::Waker>>>,
    armed_unix_epoch: u64,
    last_unix_watchdog_epoch: u64,
    upstream: Option<Arc<Upstream>>,
    proxy_addrs: Option<(u64, Arc<Vec<IpAddr>>)>,
    shut_down: bool,
    start: Instant,
    last_sweep_ms: u64,
    last_watchdog_ms: u64,
    last_mem_ms: u64,
    sweep_pending_cur: usize,
    sweep_http_cur: usize,
    sweep_conn_cur: usize,
    sweep_pass_cur: usize,
    tls_hs_count: usize,
    tls_hs_acc: usize,
    self_poll_valve: bool,
    mem_soft_active: bool,
    mem_hard_active: bool,
    free_conns: Vec<u32>,
    http_bufs: Vec<Option<HttpScratch>>,
    free_http: Vec<u32>,
    free_streams: Vec<u32>,
    stream_aux: Vec<u8>,
    pending_connects: Vec<Option<PendingConnect>>,
    free_pending: Vec<u32>,
    credits: Vec<CreditStream>,
    free_credits: Vec<u32>,
    pool_waiters: VecDeque<(u32, u32)>,
    pend_paused: Vec<(u32, u32)>,
    pong_streams: Vec<(u32, u32)>,
    new_connecting: Vec<(u32, u32, SocketAddr)>,
    timers: TimerWheel,
    expired_timers: Vec<TimerEntry>,
    deferred: DeferredQueue,
    /// M3: in-loop resolver, pre-encoded Wisp v2 INFO frame, UDP fds by stream index, drain state.
    dns: Resolver,
    info: Vec<u8>,
    udp_fds: Vec<RawFd>,
    drain_deadline_ms: u64,
    drain_expired: bool,
    drain_ready: bool,
    /// M5: TLS (None = ws://), TLS sessions by `Conn::tls_slot`, metrics, key auth (secret, INFO challenge offset).
    tls: Option<Arc<TlsServer>>,
    tls_sess: Vec<Option<Session>>,
    free_tls: Vec<u32>,
    key_secret: [u8; 32],
    info_ch: usize,
    auth_on: bool,
    auth_nonces: Vec<u64>,
    next_auth_nonce: u64,
    /// `:443` SNI passthrough cold slab (populated only for non-matching SNI connections).
    pass_conns: Vec<Option<PassConn>>,
    free_pass: Vec<u32>,
    pass_gen: u32,
    pass_blocks: usize,
    preopen_pend_blocks: usize,
    own_accept_retry_ms: u64,
    /// W1/W2/W4 WAN state: lazy cold per-conn WAN slab, rate-budgeted `TCP_INFO`, BBR flag, latch read slack.
    conn_wan: Vec<Option<ConnWan>>,
    free_wan: Vec<u32>,
    tinfo_budget_rem: u16,
    bbr_enabled: bool,
    sndbuf_max: u32,
    listener_bbr: bool,
    cur_read_slack: usize,
    sweep_conn_pass: u32,
    held_conns: Vec<(u32, u32)>,
    addr_hints: AddrHintCache,
    addr_hint_hasher: RandomState,
    /// Pure-userspace `ring` TLS RX/TX scratch & bounded partial-record pools (0 B when TLS unused).
    tls_small_carry: Vec<[u8; tls::SMALL_CARRY_CAP]>,
    free_small_carry: Vec<u32>,
    tls_ct_blocks: usize,
    tls_ws_tail: [u8; SCRATCH_HEADROOM],
    tls_ws_tail_len: u16,
    in_tls_batch: bool,
    tls_tx_buf: Vec<u8>,
    /// Auto-safe Linux `MSG_ZEROCOPY` TX pool for `wss://` bulk downloads (0 B when unused/off).
    zc_worker_cap: usize,
    zc_live_slots: usize,
    zc_orphan_slots: usize,
    zc_free: Vec<sock::ZcBuf>,
    zc_orphans: VecDeque<(u64, u16)>,
    zc_enobufs_streak: u8,
    zc_enobufs_until_ms: u64,
    zc_last_use_ms: u64,
}

const _: () = assert!(std::mem::align_of::<Worker<crate::io::DefaultEngine>>() == 64);
const _: () = assert!(
    std::mem::offset_of!(Worker<crate::io::DefaultEngine>, now_us) < 64
        && std::mem::offset_of!(Worker<crate::io::DefaultEngine>, up_n) < 128
        && std::mem::offset_of!(Worker<crate::io::DefaultEngine>, stats) < 192
);

impl<E: Engine> Drop for Worker<E> {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

impl<E: Engine> Worker<E> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: usize,
        mut engine: E,
        cfg: Arc<Config>,
        limits: Arc<Limits>,
        control: Arc<WorkerControl>,
        accept: Arc<AcceptCoordinator<E::Waker>>,
        stop: Arc<AtomicBool>,
        lfd: RawFd,
    ) -> io::Result<Self> {
        engine.listener_add(lfd, Slot::new(SlotKind::Listener, 0, 0))?;
        engine.set_pool_cap(limits.pool_cap());
        let scratch = ScratchArena::new()?;
        let pool = BlockPool::new(cfg.block_pool_cap_blocks);
        let up_bufs = (0..UP_BUCKETS).map(|_| UpBucket::empty()).collect();
        let start = limits.start_instant();
        let dns = Resolver::new(
            ResolverConf::load(&cfg.dns_servers, cfg.dns_pool),
            Arc::clone(limits.fd_gate()),
        );
        let udp_on = !cfg.disable_udp && !cfg.policy.disable_udp && cfg.upstream.is_none();
        let keys = !cfg.cert_auth_keys.is_empty();
        let auth_on = !cfg.auth.is_empty() || keys;
        let (body, ch) = wisp::build_info(udp_on, !cfg.auth.is_empty(), keys, cfg.motd.as_deref());
        let mut h = [0u8; 10];
        let hl = write_ws_hdr(&mut h, OP_BIN, body.len());
        let info = [&h[..hl], &body[..]].concat();
        let mut key_secret = [0u8; 32];
        if keys {
            sock::fill_random(&mut key_secret)?; // fail closed: never a predictable challenge
        }
        let self_poll_valve = !accept.has_multiple_workers();
        let bbr_enabled = cfg.tcp_cc != TcpCc::System && sock::bbr_available();
        let listener_bbr = bbr_enabled && cfg.tcp_cc == TcpCc::Bbr && sock::listener_inherits_bbr(lfd);
        let zc_res = resolve_zc_for::<E>(&cfg, &limits);
        let zc_worker_cap = if zc_res.enabled { zc_res.worker_slots } else { 0 };
        Ok(Self {
            id, engine, cfg, limits, control, accept, stop, lfd,
            armed_accept_epoch: 0, last_watchdog_epoch: 0,
            unix_lfd: None, unix_accept: None, armed_unix_epoch: 0, last_unix_watchdog_epoch: 0,
            upstream: None, proxy_addrs: None, shut_down: false, start, now_ms: 0, now_us: 0, bulk_end_us: 0, small_us: 0, round_up: 0, round_down: 0, round_extra: 0, fd_no_wait_ms: 0,
            last_sweep_ms: 0, last_watchdog_ms: 0, last_mem_ms: 0,
            sweep_pending_cur: 0, sweep_http_cur: 0, sweep_conn_cur: 0, sweep_pass_cur: 0, tls_hs_count: 0, tls_hs_acc: 0,
            self_poll_valve, mem_soft_active: false, mem_hard_active: false,
            scratch, pool, conns: Vec::with_capacity(64), free_conns: Vec::new(), live_conns: 0,
            http_bufs: Vec::new(), free_http: Vec::new(), streams: Vec::with_capacity(128), free_streams: Vec::new(),
            stream_aux: Vec::new(),
            sock_slots: Vec::with_capacity(128), pending_connects: Vec::new(), free_pending: Vec::new(),
            credits: Vec::with_capacity(64), free_credits: Vec::new(), stream_table: StreamTable::with_capacity(128),
            events: Vec::with_capacity(512), ready_clients: VecDeque::with_capacity(128),
            ready_streams: VecDeque::with_capacity(256), pool_waiters: VecDeque::new(),
            dirty_clients: Vec::with_capacity(64), pend_paused: Vec::new(), pong_streams: Vec::with_capacity(32),
            new_connecting: Vec::with_capacity(32), timers: TimerWheel::new(), expired_timers: Vec::new(),
            deferred: DeferredQueue::new(), up_bufs, up_n: 0, pend_total: 0, starve_pool: 8 * 1024 * 1024,
            held_total: 0, ctrl_emitted: false, dns, info, udp_fds: Vec::new(),
            drain_deadline_ms: 0, drain_expired: false, drain_ready: false,
            tls: None, tls_sess: Vec::new(), free_tls: Vec::new(), stats: Arc::new(WorkerStats::default()),
            key_secret, info_ch: if ch > 0 { hl + ch } else { 0 }, auth_on,
            auth_nonces: Vec::new(), next_auth_nonce: 0,
            pass_conns: Vec::new(), free_pass: Vec::new(), pass_gen: 0, pass_blocks: 0,
            preopen_pend_blocks: 0, own_accept_retry_ms: 0,
            conn_wan: Vec::new(), free_wan: Vec::new(),
            tinfo_budget_rem: TINFO_BUDGET_PER_SWEEP, bbr_enabled, sndbuf_max: sock::sndbuf_autotune_max(), listener_bbr, cur_read_slack: 0,
            sweep_conn_pass: 0, held_conns: Vec::new(), addr_hints: AddrHintCache::default(), addr_hint_hasher: RandomState::new(),
            tls_small_carry: Vec::new(), free_small_carry: Vec::new(), tls_ct_blocks: 0,
            tls_ws_tail: [0u8; SCRATCH_HEADROOM], tls_ws_tail_len: 0, in_tls_batch: false,
            tls_tx_buf: Vec::new(),
            zc_worker_cap, zc_live_slots: 0, zc_orphan_slots: 0, zc_free: Vec::new(),
            zc_orphans: VecDeque::new(), zc_enobufs_streak: 0, zc_enobufs_until_ms: 0, zc_last_use_ms: 0,
        })
    }

    pub fn attach_m5b(&mut self, unix: Option<(RawFd, Arc<AcceptCoordinator<E::Waker>>)>, upstream: Option<Arc<Upstream>>) -> io::Result<()> {
        if let Some((ulfd, uacc)) = unix {
            self.engine.listener_add(ulfd, Slot::new(SlotKind::Listener, 1, 0))?;
            self.unix_lfd = Some(ulfd);
            self.unix_accept = Some(uacc);
        }
        self.upstream = upstream;
        Ok(())
    }

    /// M5 attachments: the shared TLS server (wss://) and this worker's metrics slot.
    pub fn with_extras(mut self, tls: Option<Arc<TlsServer>>, stats: Arc<WorkerStats>) -> Self {
        self.tls = tls;
        self.stats = stats;
        self
    }

    #[inline]
    fn refresh_clock(&mut self) {
        let el = self.start.elapsed();
        self.now_ms = el.as_millis() as u64;
        self.now_us = el.as_micros() as u64;
    }

    #[cfg(test)]
    pub fn live_conns(&self) -> usize {
        self.live_conns
    }

    pub fn run(&mut self) -> io::Result<()> {
        sock::disable_thread_cancel();
        while !self.stop.load(Ordering::Relaxed) {
            let (sigs, name) = sock::stop_signals();
            if sigs > 0 && self.drain_tick(sigs, name) {
                break;
            }
            let idle_wait = if !self.accept.has_multiple_workers() {
                Duration::from_millis(SWEEP_INTERVAL_MS)
            } else {
                Duration::from_millis(self.cfg.accept_watchdog_ms.min(SWEEP_INTERVAL_MS))
            };
            self.step(Some(idle_wait))?;
        }
        self.shutdown_all();
        Ok(())
    }

    /// Graceful drain after SIGTERM/SIGINT; `true` = this worker is done. First signal: serve the backlog, close
    /// the listener, send WS close 1001 to every connection without a stream (and to each one as its last stream
    /// ends); at `--drain-timeout` 1001 to all. A second signal (or `--drain-timeout 0`) exits at once.
    fn drain_tick(&mut self, sigs: u32, name: &str) -> bool {
        if sigs >= 2 || self.cfg.drain_timeout_ms == 0 {
            if self.accept.once(ONCE_NOW) {
                crate::log!(Level::Info, "{name}: exiting now");
                self.accept.wake_all();
            }
            return true;
        }
        self.refresh_clock();
        if self.drain_deadline_ms == 0 {
            self.drain_deadline_ms = self.now_ms + self.cfg.drain_timeout_ms;
            if self.accept.once(ONCE_DRAIN) {
                crate::log!(Level::Info, "{name}: shutting down (drain up to {} s)", self.cfg.drain_timeout_ms / 1000);
                self.accept.wake_all();
            }
            if self.cfg.use_reuseport() {
                let _ = self.accept_batch_on(false, 512);
                sock::shutdown_listener(self.lfd);
            }
            if self.accept.once(ONCE_LISTENER) {
                // Bound the final accept sweep so an incoming flood cannot overrun `--drain-timeout`.
                if !self.cfg.use_reuseport() {
                    let _ = self.accept_batch_on(false, 512);
                    sock::shutdown_listener(self.lfd);
                }
                if let Some(ulfd) = self.unix_lfd {
                    let _ = self.accept_batch_on(true, 512);
                    sock::shutdown_listener(ulfd);
                }
            }
            self.drain_idle();
        }
        if !self.drain_expired && self.now_ms >= self.drain_deadline_ms {
            self.drain_expired = true;
            if self.accept.once(ONCE_TIMEOUT) {
                crate::log!(Level::Info, "drain timeout ({} s): closing every connection", self.cfg.drain_timeout_ms / 1000);
            }
            for ci in 0..self.conns.len() as u32 {
                match self.conns[ci as usize].state {
                    ConnState::Ws => self.ws_fail(ci, 1001),
                    ConnState::Http | ConnState::Tls | ConnState::SniPeek | ConnState::Pass => self.close_client(ci),
                    _ => {}
                }
            }
            self.drain_ready = false;
        }
        self.live_conns == 0 || self.drain_ready || self.now_ms >= self.drain_deadline_ms + CLOSE_LINGER_MS
    }

    /// 1001 to every Wisp connection without a stream; refresh whether only finished closes remain.
    fn drain_idle(&mut self) {
        for ci in 0..self.conns.len() {
            let (st, sc, hc, ts) = { let c = &self.conns[ci]; (c.state, c.stream_count, c.held_count, c.tls_slot) };
            if st == ConnState::Ws && sc == 0 && hc == 0 {
                self.ws_fail(ci as u32, 1001);
            } else if matches!(st, ConnState::Tls | ConnState::SniPeek) {
                self.close_client(ci as u32); // a handshake in progress has no stream to finish
            } else if st == ConnState::Pass {
                let close_now = self.pass_conns.get_mut(ts as usize).and_then(Option::as_mut).is_none_or(|p| {
                    if p.connecting || (p.pre_off >= p.pre.len() && p.c2b.is_empty() && p.b2c.is_empty() && p.c2b_pipe.is_none() && p.b2c_pipe.is_none()) {
                        true
                    } else {
                        p.idle_ms = p.idle_ms.min(self.now_ms + 5_000);
                        p.deadline_ms = p.deadline_ms.min(p.idle_ms);
                        false
                    }
                });
                if close_now { self.close_client(ci as u32); }
            }
        }
        self.drain_ready = (0..self.conns.len() as u32).all(|ci| {
            let c = &self.conns[ci as usize];
            c.state == ConnState::Free
                || (c.state == ConnState::Closing && c.out.is_empty() && c.has_flag(cflags::SHUT_WR)
                    && self.zc_inflight_len(ci) == 0)
        });
    }

    #[inline]
    fn evict_pool_release(&mut self, max: usize, idle_before_ms: u64) {
        let ev = self.engine.pool_evict(max, idle_before_ms);
        if ev > 0 { self.limits.fd_release(ev); }
    }

    fn shed_idle_fds(&mut self) {
        self.dns.evict_idle(&mut self.engine);
        self.evict_pool_release(usize::MAX, u64::MAX);
        self.control.clear(ctrl::FD_PRESSURE);
    }

    #[inline]
    fn close_rejected_fd(&mut self, fd: RawFd, is_unix: bool) {
        if !is_unix { sock::set_linger_abort(fd); }
        self.engine.close(fd, Slot(0));
    }

    pub fn shutdown_all(&mut self) {
        if self.shut_down { return; }
        self.shut_down = true;
        for ci in 0..self.conns.len() {
            if self.conns[ci].state != ConnState::Free { self.close_client(ci as u32); }
        }
        self.dns.shutdown(&mut self.engine);
        self.evict_pool_release(usize::MAX, u64::MAX);
        self.evict_zc_idle();
        self.accept.mark_dead(self.id);
        if let Some(ref ua) = self.unix_accept { ua.mark_dead(self.id); }
    }

    /// Execute one phased worker turn (v2 architecture spec §4 hook 6).
    pub fn step(&mut self, max_wait: Option<Duration>) -> io::Result<usize> {
        self.finalize_new_connecting();
        self.maybe_arm_listener();
        self.handle_control_word();

        let has_work = !self.ready_clients.is_empty()
            || !self.ready_streams.is_empty()
            || !self.dirty_clients.is_empty()
            || !self.deferred.is_empty();

        let wait = if has_work {
            Some(Duration::ZERO)
        } else {
            let mut w = max_wait;
            if let Some(dl) = self.timers.next_deadline_ms() {
                let d = Duration::from_millis(dl.saturating_sub(self.now_ms));
                w = Some(w.map_or(d, |cur| cur.min(d)));
            }
            w
        };

        let zero_wait = matches!(wait, Some(d) if d.is_zero());
        let mut poll_wait = wait;
        let mut marked_sleep = false;
        if !zero_wait && self.drain_deadline_ms == 0 && self.accept.has_multiple_workers() {
            self.set_all_sleeping(true);
            marked_sleep = true;
            let tcp_due = !self.cfg.use_reuseport() && {
                let (ep, holder) = self.accept.current_turn_seqcst();
                holder == self.id && ep != self.armed_accept_epoch
            };
            let unix_due = self.unix_accept.as_ref().is_some_and(|ua| {
                let (uep, uh) = ua.current_turn_seqcst();
                uh == self.id && uep != self.armed_unix_epoch
            });
            if tcp_due || unix_due {
                self.set_all_sleeping(false);
                marked_sleep = false;
                poll_wait = Some(Duration::ZERO);
            }
        }
        self.engine.poll(poll_wait, &mut self.events)?;
        if marked_sleep { self.set_all_sleeping(false); }
        // Always refresh monotonic clock so sustained ready-queue work never freezes
        // sweeps, connect/HTTP/linger timeouts, pinggate expiry, or the accept watchdog.
        self.refresh_clock();
        let n_events = self.events.len();

        // Phase 1: Dispatch kernel readiness events.
        let mut est_io = false;
        for i in 0..n_events {
            let ev = self.events[i];
            if ev.slot == Slot::WAKE {
                self.handle_control_word();
                self.maybe_arm_listener();
            } else if ev.slot.kind() == Some(SlotKind::Listener) {
                self.on_listener_ready(ev.slot);
            } else if ev.slot.kind() == Some(SlotKind::Client) {
                est_io |= self.on_client_event(ev.slot, ev.ev);
            } else if ev.slot.kind() == Some(SlotKind::Target) {
                let live = self.sock_slots.get(ev.slot.idx() as usize)
                    .is_some_and(|ss| ss.slot == ev.slot && matches!(ss.owner, SockOwner::Stream { .. }));
                self.on_target_event(ev.slot, ev.ev);
                est_io |= live;
            } else if ev.slot.kind() == Some(SlotKind::Udp) {
                self.run_ready_stream(ev.slot.idx(), ev.slot.gen());
                self.small_us = self.now_us;
                est_io = true;
            } else if ev.slot.kind() == Some(SlotKind::Dns) {
                self.dns.on_ready(ev.slot, self.now_ms, &mut self.engine, &mut self.timers);
                self.drain_dns_events();
            } else if ev.slot.kind() == Some(SlotKind::Pass) {
                self.on_pass_event(ev.slot, ev.ev);
                est_io = true;
            }
        }

        // Phase 2: Drain ready clients and ready streams.
        let est_io = est_io || !self.ready_clients.is_empty() || !self.ready_streams.is_empty();
        if !self.ready_clients.is_empty() || !self.ready_streams.is_empty() { self.run_bulk_slice(); }
        // Nothing queued: the round is over, even if its slice ended with the last visit. Handshakes wait for that.
        if self.ready_clients.is_empty() && self.ready_streams.is_empty() { (self.round_up, self.round_down) = (0, 0); }

        // Phase 3: Turn-end coalesced flush & pool-waiter wakeup.
        if !self.dirty_clients.is_empty() {
            self.flush_dirty();
        }
        if !self.pool_waiters.is_empty() {
            self.wake_pool_waiters();
        }

        // Phase 4: Timers, watchdog, and periodic sweeps.
        if !self.timers.is_empty() {
            self.run_timers();
        }
        if self.now_ms.saturating_sub(self.last_sweep_ms) >= SWEEP_INTERVAL_MS {
            self.last_sweep_ms = self.now_ms;
            self.run_periodic_sweep();
        }
        if self.now_ms.saturating_sub(self.last_watchdog_ms) >= (self.cfg.accept_watchdog_ms / 2).max(1) {
            self.last_watchdog_ms = self.now_ms;
            if !self.cfg.use_reuseport() {
                let (ep, _) = self.accept.current_turn();
                if self.drain_deadline_ms == 0 && ep == self.last_watchdog_epoch {
                    let _ = self.accept.watchdog_tick(self.id, self.lfd);
                } else {
                    self.last_watchdog_epoch = ep;
                }
            }
            if let (Some(ulfd), Some(ua)) = (self.unix_lfd, self.unix_accept.as_ref()) {
                let (uep, _) = ua.current_turn();
                if self.drain_deadline_ms == 0 && uep == self.last_unix_watchdog_epoch {
                    let _ = ua.watchdog_tick(self.id, ulfd);
                } else {
                    self.last_unix_watchdog_epoch = uep;
                }
            }
        }
        self.maybe_arm_listener();
        if n_events > 0 && self.drain_deadline_ms == 0 && self.accept.has_multiple_workers() {
            if !self.cfg.use_reuseport() && self.accept.in_flood(self.now_ms) {
                self.try_flood_pull(false);
            }
            if self.unix_accept.as_ref().is_some_and(|ua| ua.in_flood(self.now_ms)) {
                self.try_flood_pull(true);
            }
        }

        // Phase 5: TLS handshake steps, queue-first: 1 live step per turn while established I/O ran, else 4.
        // Beside bulk that is one per round, not per slice: a handshake flood must not take turns from users 1:1.
        if !self.deferred.is_empty() && self.round_up + self.round_down == 0 {
            let (mut ran, limit) = (0usize, if est_io { 1 } else { 4 });
            while ran < limit {
                let Some(DeferredItem::Handshake { conn_idx: ci, conn_gen: cg }) = self.deferred.pop() else { break };
                if self.conn_alive(ci, cg) && self.conns[ci as usize].state == ConnState::Tls {
                    self.conns[ci as usize].tflags &= !tflags::HS_QUEUED;
                    self.tls_step(ci);
                    ran += 1;
                }
            }
        }
        Ok(n_events)
    }

    /// One slice of bulk work, then back to `poll`: a small frame waits for one bulk item, never for all of them.
    /// Bulk runs in rounds that continue over slices: every client and stream ready at the start once, so data collects
    /// between visits. A stream that hands its connection's lane to the next one adds a visit, `BUDGET_READ` per round; one
    /// that has data left waits, or it would send crumbs. A slice lasts at least as long as this turn's small-frame work,
    /// so neither kind crowds out the other.
    fn run_bulk_slice(&mut self) {
        if !self.dirty_clients.is_empty() { self.flush_dirty(); }
        let turn_us = self.now_us;
        self.refresh_clock();
        let slice_us = if turn_us - self.small_us < SMALL_IDLE_US { BULK_SLICE_US } else { BULK_SLICE_IDLE_US };
        self.bulk_end_us = self.now_us + slice_us.max(self.now_us - turn_us);
        if self.round_up + self.round_down == 0 {
            (self.round_up, self.round_down, self.round_extra) = (self.ready_clients.len(), self.ready_streams.len(), BUDGET_READ);
        }
        while self.round_up + self.round_down > 0 {
            if self.round_up > 0 {
                let Some((ci, cg)) = self.ready_clients.pop_front() else { self.round_up = 0; return };
                self.round_up -= 1;
                if self.conn_alive(ci, cg) {
                    self.conns[ci as usize].clear_flag(cflags::IN_READY);
                    self.read_client(ci);
                }
            } else {
                let Some((si, sg)) = self.ready_streams.pop_front() else { self.round_down = 0; return };
                self.round_down -= 1;
                if self.stream_alive(si, sg) {
                    self.streams[si as usize].clear_flag(sflags::IN_READY);
                    if self.run_ready_stream(si, sg) && self.round_extra > 0 {
                        self.round_down += 1;
                        self.round_extra -= 1;
                    }
                }
            }
            if self.bulk_slice_over() { return; }
        }
    }

    /// `IN_READY` is the caller's: UDP runs this on readiness too, while an entry of the stream may still be queued.
    /// True when it queued the next stream of its connection's lane.
    fn run_ready_stream(&mut self, si: u32, sg: u32) -> bool {
        if !self.stream_alive(si, sg) { return false; }
        let (ci, cg) = (self.streams[si as usize].conn_idx, self.streams[si as usize].conn_gen);
        let had_baton = self.take_bulk_token(si);
        if self.streams[si as usize].state == StreamState::Open && self.streams[si as usize].park != Park::Parked {
            self.streams[si as usize].park = Park::Run;
            self.read_target(si, sg);
            if self.stream_alive(si, sg)
                && self.streams[si as usize].state == StreamState::Open
                && self.streams[si as usize].park == Park::Run
                && self.streams[si as usize].has_flag(sflags::PACE_HELD)
            {
                self.streams[si as usize].clear_flag(sflags::PACE_HELD);
                self.streams[si as usize].set_flag(sflags::PACE_RELEASED);
                self.maybe_grant_credit(si, sg);
                if self.stream_alive(si, sg) {
                    self.streams[si as usize].clear_flag(sflags::PACE_RELEASED);
                }
            }
        }
        had_baton && self.conn_alive(ci, cg) && self.pump_parked_bulk(ci)
    }

    #[inline]
    fn bulk_slice_over(&mut self) -> bool {
        self.refresh_clock();
        self.now_us >= self.bulk_end_us
    }

    fn wake_pool_waiters(&mut self) {
        let data_cap = self.pool.data_cap_blocks();
        if self.pool_waiters.is_empty() || self.pool.live_blocks() >= data_cap {
            return;
        }
        let tx_ok = self.pool.live_blocks() + data_cap / 4 < data_cap;
        let mut woken = 0usize;
        let scan = self.pool_waiters.len().min(32);
        for _ in 0..scan {
            if woken >= 16 || self.pool.live_blocks() >= data_cap {
                break;
            }
            let Some((si, sg)) = self.pool_waiters.pop_front() else { break };
            if !self.stream_alive(si, sg) || self.streams[si as usize].state != StreamState::Open {
                continue;
            }
            let ci = self.streams[si as usize].conn_idx;
            if !tx_ok
                && self.streams[si as usize].has_flag(sflags::BULK)
                && self.conns[ci as usize].has_flag(cflags::TLS)
            {
                self.pool_waiters.push_back((si, sg));
                continue;
            }
            self.unpark_one(si);
            woken += 1;
        }
    }

    fn handle_control_word(&mut self) {
        let bits = self.control.load();
        if bits == 0 && !self.mem_soft_active && !self.mem_hard_active {
            return;
        }
        let soft = (bits & ctrl::MEM_SOFT) != 0;
        let hard = (bits & ctrl::MEM_HARD) != 0;
        let fd_press = (bits & ctrl::FD_PRESSURE) != 0;
        if fd_press || (soft && !self.mem_soft_active) {
            self.shed_idle_fds();
            self.pool.shrink_idle(POOL_IDLE_FLOOR);
            if soft { self.evict_zc_idle(); }
        }
        let hard_cleared = self.mem_hard_active && !hard;
        self.mem_soft_active = soft;
        self.mem_hard_active = hard;
        if hard_cleared { self.resume_pend_paused_if_ready(); }
        let _ = self.control.take_edge(ctrl::RELOAD);
    }

    #[inline]
    fn set_all_sleeping(&self, sleeping: bool) {
        self.accept.set_sleeping(self.id, sleeping);
        if let Some(ref ua) = self.unix_accept { ua.set_sleeping(self.id, sleeping); }
    }

    // ---- Accept (Per-Listener Epoch-Fenced Token-One: TCP idx 0 + optional Unix idx 1) ----

    #[inline]
    fn acc_for(&self, is_unix: bool) -> Option<(&Arc<AcceptCoordinator<E::Waker>>, RawFd)> {
        if is_unix { Some((self.unix_accept.as_ref()?, self.unix_lfd?)) } else { Some((&self.accept, self.lfd)) }
    }

    #[inline]
    fn armed_epoch_mut(&mut self, is_unix: bool) -> &mut u64 {
        if is_unix { &mut self.armed_unix_epoch } else { &mut self.armed_accept_epoch }
    }

    fn maybe_arm_listener(&mut self) {
        if self.drain_deadline_ms != 0 { return; }
        if self.cfg.use_reuseport() {
            if self.armed_accept_epoch == 0 && self.now_ms >= self.own_accept_retry_ms { self.try_accept_on(false, 1); }
        } else {
            let (ep, holder) = self.accept.current_turn();
            if holder == self.id && ep != self.armed_accept_epoch { self.try_accept_on(false, ep); }
        }
        if let Some((uep, uh)) = self.unix_accept.as_ref().map(|ua| ua.current_turn()) {
            if uh == self.id && uep != self.armed_unix_epoch { self.try_accept_on(true, uep); }
        }
    }

    fn on_listener_ready(&mut self, ev_slot: Slot) {
        if self.drain_deadline_ms != 0 { return; }
        let is_unix = ev_slot.idx() == 1;
        if !is_unix && self.cfg.use_reuseport() {
            self.armed_accept_epoch = 0;
            self.try_accept_on(false, 1);
            return;
        }
        let Some((acc, _)) = self.acc_for(is_unix) else { return };
        let (ep, holder) = acc.current_turn();
        if holder != self.id || ev_slot.gen() != (ep as u32) { return; }
        *self.armed_epoch_mut(is_unix) = 0;
        self.try_accept_on(is_unix, ep);
    }

    /// Accept up to `max_n` connections from TCP or Unix listener. Returns `(accepted, hit_emfile)`.
    fn accept_batch_on(&mut self, is_unix: bool, max_n: u32) -> (u32, bool) {
        let Some((_, lfd)) = self.acc_for(is_unix) else { return (0, false) };
        let wait_proxy = if is_unix { self.limits.proxy_unix() } else { self.limits.proxy_tcp() };
        let ctrl_bits = self.control.load();
        let mut accepted = 0u32;
        let mut evicted_paused = false;
        let mut refused = false;
        let checked = self.accept_checked(is_unix);
        for _ in 0..max_n {
            if checked && !sock::accept_pending(lfd) { break; }
            // No fd left, but other workers hold idle ones: the client waits in the backlog while they close them, not this thread.
            if self.limits.fd_gate().full() {
                self.purge_idle_fds();
                if self.accept.purge_pending(self.id) { refused = true; break; }
            }
            let next = if is_unix {
                sock::accept_unix_one(lfd).map(|o| o.map(|fd| (fd, SocketAddr::new(UNIX_PEER, 0))))
            } else { sock::accept_one(lfd) };
            match next {
                Ok(Some((fd, peer))) => {
                    if (ctrl_bits & (ctrl::MEM_HARD | ctrl::DRAIN)) != 0 {
                        self.stats.add(st::REFUSED_MEM, 1);
                        self.close_rejected_fd(fd, is_unix);
                        refused = true;
                        continue;
                    }
                    if self.limits.fd_admission_paused() {
                        if !evicted_paused {
                            evicted_paused = true;
                            self.shed_idle_fds();
                        }
                        if self.limits.fd_admission_paused() {
                            self.limits.fd_gate().note_refuse_mark();
                            self.close_rejected_fd(fd, is_unix);
                            refused = true;
                            continue;
                        }
                    }
                    if !self.try_fd_acquire_evict(false) {
                        self.limits.fd_gate().note_refuse_conn();
                        self.close_rejected_fd(fd, is_unix);
                        if is_unix || !self.cfg.use_reuseport() {
                            if let Some((acc, _)) = self.acc_for(is_unix) { acc.mark_emfile(self.id, 50); }
                        }
                        return (accepted, true);
                    }
                    accepted += 1;
                    let rate_slot = match self.limits.admit_accept_ex(peer, is_unix, wait_proxy) {
                        Ok(rs) => rs,
                        Err(_) => {
                            self.close_rejected_fd(fd, is_unix);
                            self.limits.fd_release(1);
                            continue;
                        }
                    };
                    if is_unix { self.limits.note_accepted_unix(); }
                    self.admit_client_fd(fd, peer, is_unix, wait_proxy, rate_slot);
                }
                Ok(None) => break,
                Err(e) => {
                    if matches!(e.raw_os_error(), Some(24 | 23)) {
                        self.evict_pool_release(16, u64::MAX);
                        let _ = self.limits.recover_emfile(lfd);
                        if is_unix || !self.cfg.use_reuseport() {
                            if let Some((acc, _)) = self.acc_for(is_unix) { acc.mark_emfile(self.id, 50); }
                        }
                    }
                    return (accepted, true);
                }
            }
        }
        if refused {
            if is_unix || !self.cfg.use_reuseport() { if let Some((acc, _)) = self.acc_for(is_unix) { acc.mark_emfile(self.id, 50); } }
            return (accepted, true);
        }
        (accepted, false)
    }

    /// Look whether a connection waits before `accept4`? It costs a system call per accept: on few workers that is more
    /// than the empty `accept4` calls of a shared listener it saves.
    fn accept_checked(&self, is_unix: bool) -> bool { self.accept.num_workers() >= ACCEPT_CHECK_WORKERS && (is_unix || !self.cfg.use_reuseport()) }

    fn try_flood_pull(&mut self, is_unix: bool) {
        if !self.acc_for(is_unix).is_some_and(|(a, _)| a.is_healthy(self.id)) { return; }
        let avg = self.limits.live_conns() / self.accept.num_workers();
        if self.live_conns > avg.saturating_mul(2).saturating_add(4) { return; }
        let (got, _) = self.accept_batch_on(is_unix, ACCEPT_FLOOD_BATCH);
        if got >= ACCEPT_FLOOD_BATCH / 2 {
            let until = self.now_ms + ACCEPT_FLOOD_HOLD_MS;
            if let Some((acc, _)) = self.acc_for(is_unix) { acc.mark_flood(until); }
        }
    }

    fn try_accept_on(&mut self, is_unix: bool, ep: u64) {
        let own_tcp = !is_unix && self.cfg.use_reuseport();
        let multi = !own_tcp && self.accept.has_multiple_workers();
        let in_flood = multi && self.acc_for(is_unix).is_some_and(|(a, _)| a.in_flood(self.now_ms));
        let batch_cap: u32 = if !multi { 32 } else if in_flood { ACCEPT_FLOOD_BATCH } else { 1 };
        let (accepted, hit_err) = self.accept_batch_on(is_unix, batch_cap);
        if multi && accepted > 0 && !hit_err {
            if let Some((acc, _)) = self.acc_for(is_unix) { acc.note_accept_epoch(self.now_ms, ep); }
        }
        if hit_err || (accepted > 0 && multi) {
            *self.armed_epoch_mut(is_unix) = 0;
            if own_tcp {
                self.own_accept_retry_ms = self.now_ms.saturating_add(50);
            } else if let Some((acc, _)) = self.acc_for(is_unix) {
                acc.handoff(self.id, ep);
            }
        } else if let Some((_, lfd)) = self.acc_for(is_unix) {
            let lslot = Slot::new(SlotKind::Listener, u32::from(is_unix), ep as u32);
            if self.engine.listener_arm(lfd, lslot).is_ok() { *self.armed_epoch_mut(is_unix) = ep; }
            else if own_tcp { self.own_accept_retry_ms = self.now_ms.saturating_add(50); }
        }
    }

    fn admit_client_fd(&mut self, fd: RawFd, peer: SocketAddr, is_unix: bool, wait_proxy: bool, rate_slot: PinnedSlot) {
        if self.limits.small_budget_caps() { sock::apply_small_budget_caps(fd, true); }
        let (ci, cg) = self.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        if self.engine.register(fd, slot, Kind::Stream).is_err() {
            self.free_conn_slot(ci); self.engine.close(fd, slot);
            self.limits.release_conn(rate_slot); self.limits.fd_release(1);
            return;
        }
        let http_slot = self.alloc_http_scratch(ci, cg, self.now_ms + if wait_proxy { PROXY_TIMEOUT_MS } else { HTTP_TIMEOUT_MS });
        // Unix connections stay plain ws:// even under --tls-cert; TCP with PROXY runs PROXY before TLS/SNI.
        let sni_peek = !is_unix && !wait_proxy && self.tls.is_some() && self.cfg.sni_passthrough.is_some();
        let tls_slot = if is_unix || wait_proxy || sni_peek {
            NIL
        } else {
            match self.tls.as_ref().map(|t| tls::Handshake::new(&t.config, t.aead)) {
                None => NIL,
                Some(Some(hs)) => self.alloc_tls(Session::Hs(hs)),
                Some(None) => {
                    self.release_http_scratch(http_slot); self.free_conn_slot(ci);
                    self.engine.close(fd, slot); self.limits.release_conn(rate_slot); self.limits.fd_release(1);
                    return;
                }
            }
        };
        self.stats.add(st::ACCEPTED, 1);
        let c = &mut self.conns[ci as usize];
        c.fd = fd; c.slot = slot;
        c.state = if sni_peek { ConnState::SniPeek } else if tls_slot == NIL { ConnState::Http } else { ConnState::Tls };
        c.tls_slot = tls_slot; c.http_slot = http_slot; c.rate_slot = rate_slot;
        c.set_client_identity(if is_unix { ClientIdentity::unix() } else { ClientIdentity::from_socket_addr(peer) });
        c.flags = if E::SPLICE && self.cfg.splice { cflags::SPLICE_OK } else { 0 };
        if is_unix { c.xflags |= xflags::IS_UNIX; c.set_flag(cflags::LOWAT_SET); }
        if wait_proxy { c.xflags |= xflags::WAIT_PROXY; }
        c.seq = PongSequencer::new();
        self.live_conns += 1;
    }

    // ---- Slab Allocators ----

    fn alloc_conn(&mut self) -> (u32, u32) {
        if let Some(ci) = self.free_conns.pop() {
            let gen = self.conns[ci as usize].gen;
            self.conns[ci as usize] = Conn::new_free(gen);
            (ci, gen)
        } else {
            let ci = self.conns.len() as u32;
            self.conns.push(Conn::new_free(1));
            (ci, 1)
        }
    }

    fn free_conn_slot(&mut self, ci: u32) {
        let next_gen = self.conns[ci as usize].gen.wrapping_add(1).max(1);
        self.conns[ci as usize] = Conn::new_free(next_gen);
        self.free_conns.push(ci);
    }

    #[inline]
    fn conn_alive(&self, ci: u32, cg: u32) -> bool {
        self.conns.get(ci as usize).is_some_and(|c| c.state != ConnState::Free && c.gen == cg)
    }

    fn alloc_http_scratch(&mut self, conn_idx: u32, conn_gen: u32, deadline_ms: u64) -> u32 {
        let idx = if let Some(idx) = self.free_http.pop() {
            idx
        } else {
            self.http_bufs.push(None);
            (self.http_bufs.len() - 1) as u32
        };
        let h = self.http_bufs[idx as usize].get_or_insert_with(HttpScratch::new);
        h.buf.clear();
        h.conn_idx = conn_idx;
        h.conn_gen = conn_gen;
        h.deadline_ms = deadline_ms;
        idx
    }

    fn release_http_scratch(&mut self, idx: u32) {
        if idx == NIL {
            return;
        }
        if let Some(slot) = self.http_bufs.get_mut(idx as usize) {
            if self.free_http.len() < 16 {
                if let Some(h) = slot.as_mut() {
                    h.buf.clear();
                    h.conn_idx = NIL;
                    h.conn_gen = 0;
                    h.deadline_ms = 0;
                    if h.buf.capacity() > 4096 {
                        h.buf = Vec::with_capacity(512);
                    }
                }
            } else {
                *slot = None;
            }
            self.free_http.push(idx);
        }
    }

    fn alloc_stream(&mut self) -> (u32, u32) {
        if let Some(si) = self.free_streams.pop() {
            let gen = self.streams[si as usize].gen;
            self.streams[si as usize] = Stream::new_free(gen);
            (si, gen)
        } else {
            let si = self.streams.len() as u32;
            self.streams.push(Stream::new_free(1));
            (si, 1)
        }
    }

    fn free_stream_slot(&mut self, si: u32) {
        let next_gen = self.streams[si as usize].gen.wrapping_add(1).max(1);
        self.streams[si as usize] = Stream::new_free(next_gen);
        if let Some(b) = self.stream_aux.get_mut(si as usize) { *b = 0; }
        self.free_streams.push(si);
    }

    #[inline] fn aux_get(&self, si: u32) -> u8 { self.stream_aux.get(si as usize).copied().unwrap_or(0) }
    #[inline] fn aux_set(&mut self, si: u32, bit: u8) {
        let i = si as usize;
        if i >= self.stream_aux.len() { self.stream_aux.resize(i + 1, 0); }
        self.stream_aux[i] |= bit;
    }
    #[inline] fn aux_clear(&mut self, si: u32, bit: u8) { if let Some(b) = self.stream_aux.get_mut(si as usize) { *b &= !bit; } }
    #[inline] fn take_bulk_token(&mut self, si: u32) -> bool {
        if (self.aux_get(si) & AUX_BULK_TOKEN) == 0 { return false; }
        self.aux_clear(si, AUX_BULK_TOKEN);
        let (ci, cg) = (self.streams[si as usize].conn_idx, self.streams[si as usize].conn_gen);
        if self.conn_alive(ci, cg) { self.conns[ci as usize].xflags &= !xflags::BULK_INFLIGHT; }
        true
    }

    #[inline]
    fn stream_alive(&self, si: u32, sg: u32) -> bool {
        self.streams.get(si as usize).is_some_and(|s| s.state != StreamState::Free && s.gen == sg)
    }

    fn alloc_pending(&mut self, pc: PendingConnect) -> u32 { slab_alloc(&mut self.pending_connects, &mut self.free_pending, pc) }
    fn release_pending(&mut self, idx: u32) { slab_free(&mut self.pending_connects, &mut self.free_pending, idx); }
    fn alloc_tls(&mut self, sess: Session) -> u32 { slab_alloc(&mut self.tls_sess, &mut self.free_tls, sess) }

    fn ensure_credit(&mut self, si: u32) -> u32 {
        let existing = self.streams[si as usize].credit_idx;
        if existing != NIL {
            return existing;
        }
        let init = self.cfg.initial_credit;
        let idx = if let Some(i) = self.free_credits.pop() {
            self.credits[i as usize] = CreditStream::new(init);
            i
        } else {
            let i = self.credits.len() as u32;
            self.credits.push(CreditStream::new(init));
            i
        };
        self.streams[si as usize].credit_idx = idx;
        idx
    }

    fn release_credit(&mut self, idx: u32) {
        if idx != NIL {
            self.starve_pool = self.starve_pool.saturating_add(self.credits[idx as usize].extra);
            self.credits[idx as usize].extra = 0;
            self.free_credits.push(idx);
        }
    }

    // ---- Ready & Dirty Helpers ----

    #[inline]
    fn enqueue_client_ready(&mut self, ci: u32, cg: u32) {
        let c = &mut self.conns[ci as usize];
        if !c.has_flag(cflags::IN_READY) { c.set_flag(cflags::IN_READY); self.ready_clients.push_back((ci, cg)); }
    }
    /// True when this added an entry; the stream may be queued already.
    #[inline]
    fn enqueue_stream_ready(&mut self, si: u32, sg: u32) -> bool {
        let s = &mut self.streams[si as usize];
        let new = !s.has_flag(sflags::IN_READY);
        if new { s.set_flag(sflags::IN_READY); self.ready_streams.push_back((si, sg)); }
        new
    }
    #[inline]
    fn mark_dirty(&mut self, ci: u32) {
        let c = &mut self.conns[ci as usize];
        if !c.has_flag(cflags::DIRTY) { c.set_flag(cflags::DIRTY); self.dirty_clients.push(ci); }
    }

    // ---- Client Event Dispatch & Flushing ----

    fn on_client_event(&mut self, slot: Slot, ev: Ev) -> bool {
        let (ci, cg) = (slot.idx(), slot.gen());
        if !self.conn_alive(ci, cg) {
            return false;
        }
        if ev.has(Ev::ERR) {
            let c = &self.conns[ci as usize];
            if c.state == ConnState::Pass || !c.has_flag(cflags::TLS) || (c.tflags & tflags::ZC_ACTIVE) == 0 {
                self.close_client(ci); return false;
            }
            let drained = self.drain_zc_errqueue(ci);
            if (ev.has(Ev::HUP) || !drained) && sock::get_so_error(self.conns[ci as usize].fd) != 0 {
                self.close_client(ci); return false;
            }
            if ev.has(Ev::RDHUP) || ev.has(Ev::HUP) { self.conns[ci as usize].set_flag(cflags::RDHUP); }
            if !ev.has(Ev::IN) && self.maybe_finish_user_closing(ci) { return false; }
        }
        if ev.has(Ev::RDHUP) || ev.has(Ev::HUP) {
            self.conns[ci as usize].set_flag(cflags::RDHUP);
        }
        if self.conns[ci as usize].state == ConnState::Pass {
            self.pump_pass_conn(ci);
            return true;
        }
        if self.conns[ci as usize].state == ConnState::Tls {
            if ev.has(Ev::IN | Ev::RDHUP | Ev::HUP) || (ev.has(Ev::OUT) && self.tls_wants_write(ci)) {
                self.queue_handshake(ci, cg);
            }
            return false;
        }
        let mut did_io = false;
        if ev.has(Ev::OUT) {
            let c = &self.conns[ci as usize];
            if c.state == ConnState::Ws
                && (!c.out.is_empty() || !matches!(c.writer, WriterState::Idle) || c.has_flag(cflags::OWED_CONTROL))
            {
                did_io = true;
            }
            if !self.flush_client_out(ci) {
                return did_io;
            }
        }
        if (ev.has(Ev::IN) || ev.has(Ev::PRI) || ev.has(Ev::RDHUP) || ev.has(Ev::HUP))
            && self.conn_alive(ci, cg)
        {
            did_io |= self.conns[ci as usize].state == ConnState::Ws && ev.has(Ev::IN | Ev::PRI);
            self.conns[ci as usize].set_flag(cflags::READABLE);
            // A plain connection that also downloads (echo, sync) is read at once: queued behind its own spliced downloads,
            // its uploads become the backlog, fill every credit window, and the splices shrink (+20% CPU per MiB). TLS has
            // no splices, and there uploads must not overtake: encryption falls behind and the kernel buffers fill.
            let c = &self.conns[ci as usize];
            if (c.xflags & xflags::BULK_UP) != 0 && (c.has_flag(cflags::TLS) || !self.is_duplex(ci)) { self.enqueue_client_ready(ci, cg); }
            else {
                self.read_client(ci);
                if (self.conns[ci as usize].xflags & xflags::BULK_UP) == 0 { self.small_us = self.now_us; }
            }
        }
        did_io
    }

    fn flush_dirty(&mut self) {
        let mut i = 0;
        while i < self.dirty_clients.len() {
            let ci = self.dirty_clients[i];
            i += 1;
            if let Some(c) = self.conns.get_mut(ci as usize) {
                if c.state == ConnState::Free {
                    continue;
                }
                c.clear_flag(cflags::DIRTY);
                if !c.out.is_empty() || !matches!(c.writer, WriterState::Idle) || c.has_flag(cflags::OWED_CONTROL) {
                    let _ = self.flush_client_out(ci);
                }
            }
        }
        self.dirty_clients.clear();
    }

    /// Flush the unified client writer in order (`SpliceFrame` -> `Tail` -> `Idle`).
    /// Returns `false` if the client closed.
    fn flush_client_out(&mut self, ci: u32) -> bool {
        let c = &self.conns[ci as usize];
        if c.state == ConnState::Free { return false; }
        if c.has_flag(cflags::TLS) {
            return self.flush_user_tx(ci);
        }
        let (fd, cg) = (c.fd, c.gen);
        // Single-block fast path for established keeping-up WS connections (RR / small replies).
        if c.state == ConnState::Ws
            && matches!(c.writer, WriterState::Tail)
            && c.out.head != NIL_BLK
            && c.out.head == c.out.tail
            && !c.has_flag(cflags::OWED_CONTROL | cflags::OPAUSED)
            && c.parked_small_head == NIL
            && c.parked_bulk_head == NIL
        {
            let (head, total) = (c.out.head, c.out.bytes as usize);
            match sock::send_flags(fd, self.pool.get(BlockId(head)).readable(), 0) {
                Ok(Some(n)) if n == total => {
                    self.pool.release(BlockId(head));
                    let c = &mut self.conns[ci as usize];
                    c.out = crate::core::blocks::BlockChain::EMPTY;
                    c.writer = WriterState::Idle;
                    c.clear_flag(cflags::DIRTY);
                    return true;
                }
                Ok(Some(0)) | Err(_) => { self.close_client(ci); return false; }
                Ok(None) => {
                    let slot = self.conns[ci as usize].slot;
                    self.engine.rearm(slot, Dir::Out);
                    return true;
                }
                Ok(Some(n)) => {
                    self.conns[ci as usize].out.advance(&mut self.pool, n);
                }
            }
        }
        self.flush_client_out_slow(ci, cg, fd)
    }

    #[inline(never)]
    fn flush_client_out_slow(&mut self, ci: u32, cg: u32, fd: RawFd) -> bool {
        debug_assert_ne!(self.conns[ci as usize].state, ConnState::Free);
        let slot = self.conns[ci as usize].slot;
        if matches!(self.conns[ci as usize].writer, WriterState::SpliceFrame { .. }) {
            match self.flush_splice_frame(ci, fd) {
                Some(true) => {}
                Some(false) => { self.engine.rearm(slot, Dir::Out); return true; }
                None => { self.close_client(ci); return false; }
            }
        }
        if matches!(self.conns[ci as usize].writer, WriterState::Tail) {
            let mut out = self.conns[ci as usize].out;
            let res = out.writev_to(&mut self.pool, fd);
            self.conns[ci as usize].out = out;
            match res {
                Ok((written, would_block)) => {
                    if out.is_empty() {
                        self.conns[ci as usize].writer = WriterState::Idle;
                        self.conns[ci as usize].clear_flag(cflags::DIRTY);
                    } else if would_block {
                        self.engine.rearm(slot, Dir::Out);
                        if written == 0 { return true; }
                    }
                }
                Err(_) => { self.close_client(ci); return false; }
            }
        }
        if !self.conn_alive(ci, cg) { return false; }
        let (state, out_len, shut_wr, rdhup, opaused, has_small, has_bulk) = {
            let c = &self.conns[ci as usize];
            (c.state, c.out.len(), c.has_flag(cflags::SHUT_WR), c.has_flag(cflags::RDHUP),
             c.has_flag(cflags::OPAUSED), c.parked_small_head != NIL, c.parked_bulk_head != NIL)
        };
        if state == ConnState::Closing && out_len == 0 {
            if !shut_wr { self.conns[ci as usize].set_flag(cflags::SHUT_WR); sock::shutdown_write(fd); }
            if rdhup { sock::drain_rx_trunc(fd); self.close_client(ci); return false; }
        }
        if opaused && out_len <= self.cfg.out_ctrl_cap / 2 {
            self.conns[ci as usize].clear_flag(cflags::OPAUSED);
            if self.conns[ci as usize].has_flag(cflags::READABLE) { self.enqueue_client_ready(ci, cg); }
        }
        let copy_half = self.cfg.out_copy_cap / 2;
        if has_small && out_len < copy_half { self.release_parked_queue(ci, false); }
        if has_bulk && self.window_room(ci) > 0 {
            if self.conns[ci as usize].has_flag(cflags::SPLICE_OK) { self.pump_parked_bulk(ci); }
            else if out_len < copy_half { self.release_parked_queue(ci, true); }
        }
        self.conn_alive(ci, cg)
    }

    /// Drain the in-flight splice frame: WS+Wisp header (`MSG_MORE`), then the pipe payload.
    /// `Some(true)` = frame done (empty pipe pooled), `Some(false)` = client blocked, `None` = client
    /// write failed (the non-empty pipe is closed, never pooled).
    fn flush_splice_frame(&mut self, ci: u32, fd: RawFd) -> Option<bool> {
        let c = &mut self.conns[ci as usize];
        let WriterState::SpliceFrame { pipe, mut rem, hdr_buf, mut hdr_off, hdr_len } =
            std::mem::replace(&mut c.writer, WriterState::Idle)
        else {
            return Some(true);
        };
        let done = loop {
            let res = if hdr_off < hdr_len {
                sock::send_flags(fd, &hdr_buf[hdr_off as usize..hdr_len as usize], sock::MSG_MORE)
            } else if rem > 0 {
                sock::splice_from_pipe(pipe.rfd(), fd, rem as usize)
            } else {
                break Some(true);
            };
            match res {
                Ok(Some(n)) if n > 0 && hdr_off < hdr_len => hdr_off += n as u8,
                Ok(Some(n)) if n > 0 => rem -= n as u32,
                Ok(None) => break Some(false),
                _ => break None,
            }
        };
        let c = &mut self.conns[ci as usize];
        match done {
            Some(true) => {
                c.writer = if c.out.is_empty() { WriterState::Idle } else { WriterState::Tail };
                self.engine.pipe_put(pipe, true);
            }
            Some(false) => c.writer = WriterState::SpliceFrame { pipe, rem, hdr_buf, hdr_off, hdr_len },
            None => self.engine.pipe_put(pipe, false),
        }
        done
    }

    /// Enqueue control-plane bytes to client `out` (strict 1 MiB ceiling; draws from control reserve).
    fn push_client_bytes(&mut self, ci: u32, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let cg = self.conns[ci as usize].gen;
        if !self.conn_alive(ci, cg) {
            return false;
        }
        if self.conns[ci as usize].out.len() + data.len() > self.cfg.out_ctrl_cap {
            if !self.flush_client_out(ci) {
                return false;
            }
            if self.conns[ci as usize].out.len() + data.len() > self.cfg.out_ctrl_cap {
                self.close_client(ci);
                return false;
            }
        }
        let mut out = self.conns[ci as usize].out;
        if !out.try_push_slice_ctrl(&mut self.pool, data) {
            self.conns[ci as usize].out = out;
            if !self.flush_client_out(ci) {
                return false;
            }
            out = self.conns[ci as usize].out;
            if !out.try_push_slice_ctrl(&mut self.pool, data) {
                // Last resort: reserved turn block direct flush when nothing is queued ahead (plaintext only).
                let splicing = matches!(self.conns[ci as usize].writer, WriterState::SpliceFrame { .. });
                let is_tls = self.conns[ci as usize].has_flag(cflags::TLS);
                if out.is_empty() && !splicing && !is_tls && data.len() <= BLOCK_SIZE {
                    let tb = self.pool.turn_block_mut();
                    tb.reset();
                    tb.data[..data.len()].copy_from_slice(data);
                    let fd = self.conns[ci as usize].fd;
                    if let Ok(Some(n)) = sock::send_flags(fd, &tb.data[..data.len()], 0) {
                        if n == data.len() {
                            return true;
                        }
                    }
                }
                self.close_client(ci);
                return false;
            }
        }
        self.conns[ci as usize].out = out;
        if matches!(self.conns[ci as usize].writer, WriterState::Idle) {
            self.conns[ci as usize].writer = WriterState::Tail;
        }
        self.mark_dirty(ci);
        self.ctrl_emitted = true;
        true
    }

    fn push_ws_frame(&mut self, ci: u32, op: u8, payload: &[u8]) -> bool {
        let mut hdr = [0u8; 10];
        let hl = write_ws_hdr(&mut hdr, op, payload.len());
        self.push_client_bytes(ci, &hdr[..hl]) && self.push_client_bytes(ci, payload)
    }

    fn push_wisp_ctrl(&mut self, ci: u32, ptype: u8, sid: u32, body: &[u8]) -> bool {
        if ptype == PKT_CLOSE {
            self.stats.close(body[0]);
        }
        let mut buf = [0u8; 24];
        let n = wisp::encode_ctrl_ws(&mut buf, ptype, sid, body);
        self.push_client_bytes(ci, &buf[..n])
    }

    /// Bytes bulk streams may still send before the client is a full window behind (`sent - confirmed`); `usize::MAX`
    /// while the window is off. A full window lets one 16 KiB frame through every `pw_wait`: neither busy small streams
    /// nor late PONGs stop bulk, and after a loss TCP has new data to send, so it need not wait for its timeout.
    #[inline]
    fn window_room(&self, ci: u32) -> usize {
        let (wi, now) = (self.conns[ci as usize].seq.wan_idx, self.now_ms);
        let w = if wi != NIL { self.conn_wan[wi as usize].as_ref() } else { None };
        w.filter(|w| w.window_on(now)).map_or(usize::MAX, |w| {
            let room = (if now < w.pw_open_ms { w.pw_win * 2 } else { w.pw_win }).saturating_sub(w.pw_sent - w.pw_acked) as usize;
            if room == 0 && now >= w.pw_bulk_ms + w.pw_wait { 16 * 1024 } else { room }
        })
    }

    #[inline]
    fn window_count(&mut self, ci: u32, n: usize, bulk: bool) {
        let (wi, now) = (self.conns[ci as usize].seq.wan_idx, self.now_ms);
        if let Some(w) = (wi != NIL).then(|| self.conn_wan[wi as usize].as_mut()).flatten() {
            (w.pw_sent, w.pw_sent_ms) = (w.pw_sent + n as u64, now);
            if bulk { w.pw_bulk_ms = now; }
        }
    }

    /// Keyed tag of a marker PING that left at `at_us`: the client cannot make one, nor use one of another connection.
    fn marker_tag(&self, ci: u32, at_us: u64, p: &[u8]) -> [u8; 8] {
        self.addr_hint_hasher.hash_one((ci, self.conns[ci as usize].gen, at_us, &p[..WINDOW_PING - 8])).to_le_bytes()
    }

    /// Before a target read (`reply` = the first since the client wrote to that stream). While the window is wanted: mark
    /// the stream position with a PING every quarter window. The PING carries the position, the confirmed position and
    /// its age, and the clock, so its PONG needs no lookup, and the open sequencer PING, which a client that answers only
    /// the latest PING (RFC 6455 5.5.3) would skip. `false` = connection closed.
    fn window_mark(&mut self, ci: u32, reply: bool) -> bool {
        let (c, now) = (&self.conns[ci as usize], self.now_ms.max(1));
        if c.stream_count < 2 && c.seq.wan_idx == NIL { return true; }
        let (fd, proxied, wi) = (c.fd, (c.xflags & xflags::BEHIND_PROXY) != 0, self.ensure_conn_wan(ci));
        let w = self.conn_wan[wi as usize].as_mut().unwrap();
        let gap = !w.shared(now);
        if reply && w.pw_bulk_ms != 0 && now < w.pw_bulk_ms + 1_000 { w.pw_req_ms = now; }
        // The kernel spreads what a PONG releases: one window per empty-path round trip, all that the window lets through.
        let pace = if w.window_on(now) && (WAN_MIN_RTT_US..u32::MAX).contains(&w.pw_min_us) { w.pw_win * 1_000_000 / w.pw_min_us as u64 } else { 0 };
        if pace.abs_diff(w.pw_pace) > w.pw_pace / 8 { w.set_pace(fd, pace); }
        // An empty path, at most every 10 s: behind a proxy only a PING now tells its round trip, later ones queue.
        let empty = w.pw_sent == 0 || now - w.pw_sent_ms > 2_000;
        let clean = empty && (w.pw_min_ms == 0 || now - w.pw_min_ms > 10_000);
        if !w.shared(now) && !(clean && proxied) { return true; }
        let idle = gap || empty;
        // Taken as delivered, but not while a PING is unanswered: then only a PONG brings the window back.
        if empty && w.pw_acked >= w.pw_mark { (w.pw_acked, w.pw_ms) = (w.pw_sent, now); }
        if idle {
            if w.pw_open_ms != 0 { w.pw_open_ms = now + 1_000; }
            (w.pw_rate_pos, w.pw_rate_ms, w.pw_ref) = (w.pw_sent, now, 0);
        }
        // Nearly empty on a fast link: a page may burst through for two round trips. Bulk never lets it run that low.
        if w.pw_open_ms != 0 && w.pw_sent - w.pw_acked < w.pw_win / 4 {
            w.pw_open_ms = w.pw_open_ms.max(now + (w.pw_min_us as u64 / 500).min(1_000));
        }
        // No PONG for 2 s: the client may never send one, so a marker a second is enough to notice that it does again.
        let silent = w.pw_acked < w.pw_mark && now >= w.pw_ms.max(w.pw_out_ms) + 2_000;
        if !clean && (w.pw_sent - w.pw_mark < (w.pw_win / 4).max(WINDOW_MIN / 2) || (silent && now < w.pw_mark_ms + 1_000)) { return true; }
        if clean || w.pw_min_us == 0 { (w.pw_min_ms, w.pw_min_us) = (now, u32::MAX); }
        if !proxied {
            // A direct client's TCP knows the round trip: one slow handshake on a busy host is no WAN leg.
            match sock::min_rtt_us(fd) {
                Some(r) if r < WAN_MIN_RTT_US => {
                    if w.pw_pace > 0 { w.set_pace(fd, 0); }
                    w.pw_win = 0;
                    self.conns[ci as usize].xflags &= !xflags::WAN_LEG;
                    return true;
                }
                Some(r) => w.pw_min_us = r,
                None => {}
            }
        }
        if w.pw_acked >= w.pw_mark { w.pw_out_ms = now; }
        (w.pw_mark, w.pw_mark_ms) = (w.pw_sent, now);
        let mut p = [0u8; WINDOW_PING];
        p[..2].copy_from_slice(b"fp");
        p[2..10].copy_from_slice(&w.pw_sent.to_le_bytes());
        // After a pause most of what is unconfirmed arrived long ago: that PING gives no rate.
        p[10..18].copy_from_slice(&(if idle { w.pw_sent } else { w.pw_acked }).to_le_bytes());
        p[18..22].copy_from_slice(&(self.now_us as u32).to_le_bytes());
        p[22..24].copy_from_slice(&PING_TAG);
        p[24..28].copy_from_slice(&self.conns[ci as usize].seq.out_seq.to_le_bytes());
        p[28..32].copy_from_slice(&((now - w.pw_ms).min(4_000) as u32 * 1_000).to_le_bytes());
        let tag = self.marker_tag(ci, self.now_us, &p);
        p[32..].copy_from_slice(&tag);
        self.push_ws_frame(ci, OP_PING, &p)
    }

    /// Next window = one (slow link) or two round trips of an empty path, plus 10 ms for bursty ACKs, at the delivered
    /// rate, plus `WINDOW_MIN`. No window below a `WAN_MIN_RTT_US` round trip. It shrinks only while bulk fills it: gaps
    /// between requests say nothing about the link. `false` = not a PING of ours. Each one counts once: a PONG sent again
    /// has a confirmed position and is no newer than the last one taken.
    fn window_pong(&mut self, ci: u32, p: &[u8]) -> bool {
        let (wi, now) = (self.conns[ci as usize].seq.wan_idx, self.now_ms.max(1));
        let u64_at = |o: usize| u64::from_le_bytes(p[o..o + 8].try_into().unwrap());
        let (pos, base, t) = (u64_at(2), u64_at(10), u32::from_le_bytes(p[18..22].try_into().unwrap()));
        let rtt = (self.now_us as u32).wrapping_sub(t);
        let at = self.now_us.wrapping_sub(rtt as u64);
        if p[32..] != self.marker_tag(ci, at, p) { return false; }
        let Some(w) = (wi != NIL).then(|| self.conn_wan[wi as usize].as_mut()).flatten() else { return true };
        let on = (self.conns[ci as usize].xflags & (xflags::WAN_LEG | xflags::BEHIND_PROXY)) != 0; // cleared since the PING?
        if !on || pos > w.pw_mark || pos < w.pw_acked || base > pos || (pos == w.pw_acked && at < w.pw_seen_us) { return true; }
        w.pw_seen_us = at + 1;
        let (rtt, busy) = (rtt.max(1), w.pw_sent - w.pw_acked >= w.pw_win / 4 * 3);
        w.pw_min_us = w.pw_min_us.min(rtt);
        if pos > w.pw_acked || pos == w.pw_sent { w.pw_ms = now; } // a repeated PONG is no progress
        w.pw_acked = pos;
        if pos > base {
            // After lost PONGs `base` is older than a round trip: that data took longer than one to arrive.
            let age = u32::from_le_bytes(p[28..32].try_into().unwrap()) as u64;
            let took = rtt as u64 + if age > rtt as u64 { age } else { 0 };
            let (rate, min) = ((pos - base).min(1 << 30) * 1_000_000 / took, w.pw_min_us as u64);
            let span = if min < WAN_MIN_RTT_US as u64 { 1 << 30 } else if w.pw_open_ms == 0 || rate < WINDOW_SLOW { min + 10_000 } else { 2 * min + 10_000 };
            w.pw_win = (rate.min(1 << 32) * span / 1_000_000 + WINDOW_MIN).max(w.pw_win - if busy { w.pw_win / 64 } else { 0 });
            // That frame takes at most an eighth of the link. One slow sample (a loss) must not stretch the wait.
            let wait = (min / 1_000 + (128 << 20) / rate.max(1)).min(1_000);
            w.pw_wait = if w.pw_wait == 0 { wait } else { wait.min(w.pw_wait + w.pw_wait / 8 + 1) };
        }
        // Another sender's queue looks like our own and would shrink the window without end: after three busy samples in
        // a row under 3/4 of the reference rate, do without it for 30 s and learn the reference there.
        let dt = now - w.pw_rate_ms;
        if dt >= 250 && pos >= w.pw_rate_pos {
            let (rate, open) = ((pos - w.pw_rate_pos) * 1000 / dt, now < w.pw_open_ms || !w.window_on(now));
            w.pw_slow = if busy && !open && rate < w.pw_ref / 4 * 3 { w.pw_slow + 1 } else { 0 };
            if busy && (open || rate > w.pw_ref) { w.pw_ref = if w.pw_ref == 0 { rate } else { (w.pw_ref * 3 + rate) / 4 }; }
            if w.pw_slow >= 3 { (w.pw_off_ms, w.pw_ref, w.pw_slow) = (now + 30_000, 0, 0); }
            if w.pw_open_ms == 0 && busy && rate >= WINDOW_SLOW { (w.pw_open_ms, w.pw_ref) = (now + 1_000, 0); }
            (w.pw_rate_ms, w.pw_rate_pos) = (now, pos);
        }
        let c = &mut self.conns[ci as usize];
        if w.pw_min_us >= WAN_MIN_RTT_US && (c.xflags & xflags::BEHIND_PROXY) != 0 { c.xflags |= xflags::WAN_LEG; }
        if self.conns[ci as usize].parked_bulk_head != NIL && self.window_room(ci) > 0 {
            if self.conns[ci as usize].has_flag(cflags::SPLICE_OK) { self.pump_parked_bulk(ci); } else { self.release_parked_queue(ci, true); }
        }
        true
    }

    fn push_seq_ping(&mut self, ci: u32, seq: u32) -> bool {
        let out_empty = self.user_tx_queued(ci) == 0;
        let (fd, is_unix, pend_zero, wi) = {
            let c = &self.conns[ci as usize];
            (c.fd, (c.xflags & xflags::IS_UNIX) != 0, c.pend_bytes == 0, c.seq.wan_idx)
        };
        let maybe_wan = wi == NIL
            || self.conn_wan.get(wi as usize).and_then(|o| o.as_ref()).is_none_or(|w| {
                w.ws_min_cur == 0 || w.ws_min_cur >= WAN_MIN_RTT_US
            });
        // Skip ioctl(TIOCOUTQ/FIONREAD) on known < 2 ms loopback/LAN links where BEHIND_PROXY cannot fire;
        // also require idle worker/RX queue so saturated loopback uploads cannot inflate PONG RTT into a false proxy latch.
        let clean = pend_zero
            && out_empty
            && (is_unix
                || (maybe_wan
                    && self.ready_clients.is_empty()
                    && sock::outq_bytes(fd) == Some(0)
                    && sock::fionread(fd).is_ok_and(|n| n == 0)));
        if clean {
            self.conns[ci as usize].seq.flags |= seqflags::PING_CLEAN;
        } else {
            self.conns[ci as usize].seq.flags &= !seqflags::PING_CLEAN;
        }
        let mut payload = [0u8; 10];
        payload[0..2].copy_from_slice(&PING_TAG);
        payload[2..10].copy_from_slice(&(seq as u64).to_le_bytes());
        self.push_ws_frame(ci, OP_PING, &payload)
    }

    // ---- Client Read, HTTP Upgrade & Streaming WS/Wisp Parser ----

    #[inline(always)]
    fn disarm_client_read(&mut self, ci: u32, slot: Slot) {
        self.conns[ci as usize].clear_flag(cflags::READABLE);
        self.engine.rearm(slot, Dir::In);
    }

    #[inline(always)]
    fn is_duplex(&self, ci: u32) -> bool {
        let c = &self.conns[ci as usize];
        c.has_flag(cflags::DOWN_ACTIVE) || c.parked_bulk_head != NIL || matches!(c.writer, WriterState::SpliceFrame { .. })
    }

    #[inline(always)]
    fn clamp_duplex_budget(&self, ci: u32, read_budget: usize) -> usize {
        if self.cfg.duplex_read_bytes > 0 && (self.live_conns > 1 || self.conns[ci as usize].stream_count > 1) && self.is_duplex(ci) {
            read_budget.min(self.cfg.duplex_read_bytes)
        } else { read_budget }
    }

    #[inline(always)]
    fn client_read_paused(&mut self, ci: u32, cg: u32, is_tls: bool) -> bool {
        let c = &self.conns[ci as usize];
        if c.has_flag(cflags::HPAUSED | cflags::MPAUSED) {
            if c.has_flag(cflags::RDHUP) { self.close_client(ci); }
            return true;
        }
        let out_queued = if is_tls { self.user_tx_queued(ci) } else { c.out.len() };
        if out_queued > self.cfg.out_ctrl_cap || self.conns[ci as usize].has_flag(cflags::OPAUSED) {
            self.conns[ci as usize].set_flag(cflags::OPAUSED);
            return true;
        }
        let c = &self.conns[ci as usize];
        if c.state == ConnState::Ws
            && c.pend_bytes > 0
            && (self.pend_total > self.cfg.pend_worker_cap || self.mem_hard_active)
        {
            self.set_mpaused(ci, cg);
            return true;
        }
        false
    }

    #[inline(always)]
    fn maybe_flush_ctrl_after_read(&mut self, ci: u32, drained: bool, read_so_far: usize, read_budget: usize) -> bool {
        if read_so_far >= BULK_TURN_BYTES { self.conns[ci as usize].xflags |= xflags::BULK_UP; }
        else if drained { self.conns[ci as usize].xflags &= !xflags::BULK_UP; }
        if self.ctrl_emitted && (self.live_conns <= 1 || (!drained && read_so_far < read_budget)) {
            let c = &self.conns[ci as usize];
            if c.has_flag(cflags::DIRTY) && matches!(c.writer, WriterState::Tail) && !self.flush_client_out(ci) {
                return false;
            }
        }
        true
    }

    #[inline(always)]
    fn requeue_client_if_readable(&mut self, ci: u32, cg: u32) {
        if self.conn_alive(ci, cg) {
            let c = &self.conns[ci as usize];
            if c.has_flag(cflags::READABLE)
                && !c.has_flag(cflags::HPAUSED | cflags::MPAUSED | cflags::OPAUSED)
            {
                self.enqueue_client_ready(ci, cg);
            }
        }
    }

    fn read_client(&mut self, ci: u32) {
        if self.conns[ci as usize].has_flag(cflags::TLS) {
            return self.user_tls_read_client(ci);
        }
        let cg = self.conns[ci as usize].gen;
        let mut read_budget = if self.cfg.turn_read_bytes > 0 {
            self.cfg.turn_read_bytes
        } else {
            READ_CAP
        };
        let mut read_so_far = 0usize;

        for _ in 0..BUDGET_READ {
            if !self.conn_alive(ci, cg) {
                return;
            }
            let c = &self.conns[ci as usize];
            if c.state == ConnState::Pass {
                self.pump_pass_conn(ci);
                return;
            }
            if !c.has_flag(cflags::READABLE) {
                return;
            }
            let (fd, slot, state) = (c.fd, c.slot, c.state);
            read_budget = self.clamp_duplex_budget(ci, read_budget);
            if read_so_far >= read_budget {
                break;
            }

            if state == ConnState::Closing {
                let dst = &mut self.scratch.as_mut_slice()[SCRATCH_HEADROOM..SCRATCH_HEADROOM + 4096];
                match sock::read_into(fd, dst) {
                    ReadOutcome::Bytes(_) => continue,
                    ReadOutcome::WouldBlock => { self.disarm_client_read(ci, slot); return; }
                    ReadOutcome::Eof | ReadOutcome::Err(_) => {}
                }
                let c = &mut self.conns[ci as usize];
                c.set_flag(cflags::RDHUP);
                c.clear_flag(cflags::READABLE);
                if c.out.is_empty() { self.close_client(ci); }
                return;
            }

            if self.client_read_paused(ci, cg, false) {
                return;
            }

            if state == ConnState::SniPeek {
                self.try_handle_sni(ci);
                return;
            }
            if state == ConnState::Http {
                if (self.conns[ci as usize].xflags & xflags::WAIT_PROXY) != 0 {
                    if !self.try_handle_proxy(ci) || !self.conn_alive(ci, cg) {
                        return;
                    }
                    continue;
                }
                let mut tmp = [0u8; 4096];
                match sock::read_into(fd, &mut tmp) {
                    ReadOutcome::Bytes(n) => {
                        let hs = self.conns[ci as usize].http_slot;
                        if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) {
                            h.buf.extend_from_slice(&tmp[..n]);
                        }
                        let _ = self.try_handle_http(ci);
                        if !self.conn_alive(ci, cg) {
                            return;
                        }
                        if n < tmp.len() && !self.conns[ci as usize].has_flag(cflags::RDHUP) {
                            self.disarm_client_read(ci, slot);
                            return;
                        }
                        continue;
                    }
                    ReadOutcome::WouldBlock => { self.disarm_client_read(ci, slot); return; }
                    ReadOutcome::Eof | ReadOutcome::Err(_) => {
                        self.close_client(ci);
                        return;
                    }
                }
            }

            // WS state: read directly into shared 2 MiB ScratchArena at offset SCRATCH_HEADROOM.
            debug_assert_eq!(self.up_n, 0);
            let mut ask = READ_CAP.min(read_budget.saturating_sub(read_so_far).max(16384));
            if self.conns[ci as usize].over_credit_cnt > 0 || self.pend_total > self.cfg.pend_worker_cap || self.mem_hard_active {
                ask = ask.min(READ_OVER_CAP);
            }
            let outcome = {
                let dst = &mut self.scratch.as_mut_slice()[SCRATCH_HEADROOM..SCRATCH_HEADROOM + ask];
                sock::read_into(fd, dst)
            };
            let n = match outcome {
                ReadOutcome::Bytes(n) => n,
                ReadOutcome::WouldBlock => { self.disarm_client_read(ci, slot); return; }
                ReadOutcome::Eof | ReadOutcome::Err(_) => {
                    self.close_client(ci);
                    return;
                }
            };
            read_so_far += n;
            let drained = n < ask && !self.conns[ci as usize].has_flag(cflags::RDHUP);
            if drained {
                self.disarm_client_read(ci, slot);
            }

            let cl = self.take_carry_into_scratch(ci);
            self.ctrl_emitted = false;
            self.cur_read_slack = if ask > READ_OVER_CAP { n } else { 0 };
            self.process_ws_scratch(ci, SCRATCH_HEADROOM - cl, SCRATCH_HEADROOM + n);
            self.flush_all_staged();
            self.cur_read_slack = 0;
            self.finalize_new_connecting();
            if !self.conn_alive(ci, cg) {
                return;
            }
            // coal=1: flush CONTINUE/PING immediately for solo conns or before looping into another read.
            if !self.maybe_flush_ctrl_after_read(ci, drained, read_so_far, read_budget) {
                return;
            }
            if drained {
                return;
            }
        }
        self.requeue_client_if_readable(ci, cg);
    }

    #[inline]
    fn take_carry_into_scratch(&mut self, ci: u32) -> usize {
        let c = &mut self.conns[ci as usize];
        let cl = c.carry_len as usize;
        if cl == 0 { return 0; }
        let blk = c.carry_blk;
        if blk == NIL_BLK { return 0; }
        let off = c.carry_off as usize;
        c.carry_blk = NIL_BLK;
        c.carry_off = 0;
        c.carry_len = 0;
        {
            let b = self.pool.get(BlockId(blk));
            let dst = &mut self.scratch.as_mut_slice()[SCRATCH_HEADROOM - cl..SCRATCH_HEADROOM];
            dst.copy_from_slice(&b.data[off..off + cl]);
        }
        self.pool.release(BlockId(blk));
        // Refund full 32 KiB block capacity charged on store.
        self.aux_account(ci, 0, BLOCK_SIZE);
        cl
    }

    #[cold] #[inline(never)]
    fn store_carry_from_scratch(&mut self, ci: u32, start: usize, end: usize) -> bool {
        let len = end - start;
        if len == 0 {
            return true;
        }
        debug_assert!(len <= SCRATCH_HEADROOM);
        if self.in_tls_batch {
            self.tls_ws_tail[..len].copy_from_slice(&self.scratch.as_slice()[start..end]);
            self.tls_ws_tail_len = len as u16;
            return true;
        }
        debug_assert_eq!(self.conns[ci as usize].carry_blk, NIL_BLK, "store_carry_from_scratch would leak live carry_blk");
        if self.conns[ci as usize].pend_bytes as usize + BLOCK_SIZE
            > self.cfg.pend_conn_cap + PAUSE_SLACK + BLOCK_SIZE
            || self.pend_total + BLOCK_SIZE > self.cfg.pend_worker_cap + PAUSE_SLACK + BLOCK_SIZE
        {
            self.close_client(ci);
            return false;
        }
        let Some(blk) = self.pool.alloc() else {
            self.close_client(ci);
            return false;
        };
        {
            let src = &self.scratch.as_mut_slice()[start..end];
            let b = self.pool.get_mut(blk);
            b.data[..len].copy_from_slice(src);
            b.len = len as u32;
        }
        let c = &mut self.conns[ci as usize];
        c.carry_blk = blk.0;
        c.carry_off = 0;
        c.carry_len = len as u16;
        c.parse_since_ms = self.now_ms as u32;
        // Charge full 32 KiB block capacity against conn/worker pend caps.
        self.aux_account(ci, BLOCK_SIZE, 0);
        true
    }

    /// Pre-HTTP PROXY protocol v1/v2 peek + exact consume (v2 architecture spec §7 M5B). A split header's
    /// bytes are taken into the HTTP scratch as they arrive (`Partial` proves every peeked byte is header), so a
    /// level-triggered engine never wakes on them again; bytes after the header stay in the kernel for HTTP or TLS.
    #[cold]
    #[inline(never)]
    fn try_handle_proxy(&mut self, ci: u32) -> bool {
        let (fd, slot, is_unix, rdhup, hs) = {
            let c = &self.conns[ci as usize];
            (c.fd, c.slot, (c.xflags & xflags::IS_UNIX) != 0, c.has_flag(cflags::RDHUP), c.http_slot)
        };
        let mut buf = [0u8; proxyproto::MAX_HEADER];
        let mut held = self.http_bufs.get(hs as usize).and_then(Option::as_ref).map_or(0, |h| { buf[..h.buf.len()].copy_from_slice(&h.buf); h.buf.len() });
        let (len, src) = loop {
            let n = match sock::recv_peek(fd, &mut buf[held..]) {
                ReadOutcome::Bytes(n) => held + n,
                ReadOutcome::WouldBlock if !rdhup => { self.disarm_client_read(ci, slot); return false; }
                _ => { self.close_client(ci); return false; }
            };
            match proxyproto::parse(&buf[..n]) {
                proxyproto::Parse::Partial if rdhup => { self.close_client(ci); return false; }
                proxyproto::Parse::Partial => {
                    if !sock::recv_discard(fd, n - held) { self.close_client_rst(ci, is_unix); return false; }
                    if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) { h.buf.extend_from_slice(&buf[held..n]); }
                    held = n;
                }
                proxyproto::Parse::Bad => { self.limits.note_pp_bad(); self.close_client_rst(ci, is_unix); return false; }
                proxyproto::Parse::Done { len, src } => break (len, src),
            }
        };
        if len < held || !sock::recv_discard(fd, len - held) { self.close_client_rst(ci, is_unix); return false; }
        if let Some((ip, port)) = src { self.conns[ci as usize].set_client_identity(ClientIdentity::from_ip(ip, port)); }
        let id = self.conns[ci as usize].identity;
        match self.limits.admit_proxy_peer(id.ip(), id.is_unix_peer()) {
            Ok(rs) => self.conns[ci as usize].rate_slot = rs,
            Err(_) => { self.close_client_rst(ci, is_unix); return false; }
        }
        self.limits.note_pp_ok(src.is_none());
        let c = &mut self.conns[ci as usize];
        c.xflags &= !xflags::WAIT_PROXY;
        c.set_flag(cflags::PROXY_SEEN);
        let (hs, cg) = (c.http_slot, c.gen);
        if self.drain_deadline_ms != 0 { self.close_client(ci); return false; }
        if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) { h.buf.clear(); h.deadline_ms = self.now_ms + HTTP_TIMEOUT_MS; }
        if !is_unix && self.tls.is_some() {
            if self.cfg.sni_passthrough.is_some() {
                let c = &mut self.conns[ci as usize];
                c.state = ConnState::SniPeek;
                c.set_flag(cflags::READABLE);
                self.try_handle_sni(ci);
                return false;
            }
            self.begin_tls_handshake(ci, cg, &[]);
            return false;
        }
        true
    }

    #[inline(never)]
    fn begin_tls_handshake(&mut self, ci: u32, cg: u32, prefix: &[u8]) {
        let Some(hs) = self.tls.as_ref().and_then(|t| tls::Handshake::with_prefix(&t.config, t.aead, prefix)) else {
            self.close_client(ci);
            return;
        };
        let ts = self.alloc_tls(Session::Hs(hs));
        let c = &mut self.conns[ci as usize];
        (c.tls_slot, c.state) = (ts, ConnState::Tls);
        self.queue_handshake(ci, cg);
    }

    fn close_client_rst(&mut self, ci: u32, is_unix: bool) {
        if !is_unix && self.conns[ci as usize].state != ConnState::Free { sock::set_linger_abort(self.conns[ci as usize].fd); }
        self.close_client(ci);
    }

    fn try_handle_http(&mut self, ci: u32) -> bool {
        let cg = self.conns[ci as usize].gen;
        let hs = self.conns[ci as usize].http_slot;
        let parsed = {
            let Some(Some(h)) = self.http_bufs.get(hs as usize) else {
                self.close_client(ci);
                return true;
            };
            http::parse_upgrade(&h.buf)
        };
        let req = match parsed {
            Ok(None) => return false,
            Ok(Some(r)) => r,
            Err(e) => {
                let id = self.conns[ci as usize].identity;
                let existing_slot = self.conns[ci as usize].rate_slot.take();
                let res = {
                    let h = self.http_bufs[hs as usize].as_ref().unwrap();
                    self.limits.admit_upgrade_ex(id.ip(), id.is_unix_peer(), &h.buf, existing_slot)
                };
                let sh = self.cfg.server_header;
                let mut rbuf = [0u8; 256];
                let resp: &[u8] = match res {
                    Ok((_, slot)) => {
                        self.conns[ci as usize].rate_slot = slot;
                        if e == HttpErr::NotUpgrade {
                            if self.cfg.sni_alpn_split && self.conns[ci as usize].has_flag(cflags::TLS) {
                                http::http_status(426, sh)
                            } else {
                                let n = http::format_200_response(sh, &mut rbuf);
                                &rbuf[..n]
                            }
                        } else { http::http_status(400, sh) }
                    }
                    Err(_) => http::http_status(429, sh),
                };
                self.http_refuse(ci, resp);
                return true;
            }
        };
        let sh = self.cfg.server_header;
        let id = self.conns[ci as usize].identity;
        let (peer_ip, peer_port, is_unix_peer) = (id.ip(), id.port, id.is_unix_peer());
        let peer_is_loopback = !is_unix_peer && peer_ip.to_canonical().is_loopback();
        let peer_is_trusted = !is_unix_peer && self.cfg.trusted_proxies.iter().any(|c| c.contains(peer_ip));
        let existing_slot = self.conns[ci as usize].rate_slot.take();
        let upgrade_res = {
            let h = self.http_bufs[hs as usize].as_ref().unwrap();
            self.limits.admit_upgrade_ex(peer_ip, is_unix_peer, &h.buf[..req.consumed], existing_slot)
        };
        match upgrade_res {
            Ok((real_ip, new_slot)) => {
                let c = &mut self.conns[ci as usize];
                c.rate_slot = new_slot;
                if real_ip != peer_ip {
                    c.set_client_identity(ClientIdentity::from_ip(real_ip, peer_port));
                }
            }
            Err(_) => {
                self.http_refuse(ci, http::http_status(429, sh));
                return true;
            }
        }
        // Legacy wsproxy (`/prefix/host:port`): enforce auth, syntax, and pre-DNS/literal policy BEFORE 101.
        let proxy = match req.wsproxy.as_deref() {
            None => None,
            Some(_) if self.auth_on => {
                self.http_refuse(ci, http::http_status(403, sh));
                return true;
            }
            Some(path) => match http::parse_wsproxy(path) {
                Some((host, port)) => {
                    let blocked = match host.parse::<IpAddr>() {
                        Ok(ip) => self.admit_ip_target(false, &host, ip.to_canonical(), port).is_err(),
                        Err(_) => self.limits.admit_connect_request(false, &host, port).is_err(),
                    };
                    if blocked {
                        self.http_refuse(ci, http::http_status(403, sh));
                        return true;
                    }
                    Some((host, port))
                }
                None => {
                    self.http_refuse(ci, http::http_status(400, sh));
                    return true;
                }
            },
        };
        // Wisp v2 when the client offers a subprotocol, or always when auth is required (v1 cannot authenticate).
        let v2 = proxy.is_none() && (req.protocol.is_some() || self.auth_on);
        self.stats.add(st::UPGRADES, 1);
        self.stats.add(st::V2, v2 as u64);
        self.stats.add(st::WSPROXY, proxy.is_some() as u64);

        let rem_bytes = {
            let h = self.http_bufs[hs as usize].as_ref().unwrap();
            if req.consumed < h.buf.len() {
                h.buf[req.consumed..].to_vec()
            } else {
                Vec::new()
            }
        };
        self.release_http_scratch(hs);

        const UPGRADE_STACK_MAX: usize = 1024;
        let mut hbuf = [0u8; 320];
        let resp_len = http::format_101_response(&req.accept_key, req.protocol.as_deref(), sh, &mut hbuf);
        let hs_credit = self.cfg.initial_credit;
        let mut cbuf = [0u8; 24];
        let ctrl_len = if v2 || proxy.is_some() {
            0
        } else {
            wisp::encode_ctrl_ws(&mut cbuf, PKT_CONTINUE, 0, &hs_credit.to_le_bytes())
        };
        let (fd, is_tls, ts) = {
            let c = &mut self.conns[ci as usize];
            c.http_slot = NIL;
            c.state = ConnState::Ws;
            if req.is_browser {
                c.set_flag(cflags::IS_BROWSER);
            }
            if v2 {
                c.xflags |= xflags::WAIT_INFO;
                c.close_deadline_ms = (self.now_ms + WAIT_INFO_MS) as u32;
            } else if proxy.is_some() {
                c.xflags |= xflags::WSPROXY;
                c.clear_flag(cflags::SPLICE_OK);
            }
            (c.fd, c.has_flag(cflags::TLS), c.tls_slot)
        };
        let ch_bytes = if v2 && self.info_ch > 0 { Some(self.new_challenge(ci)) } else { None };
        let total = resp_len + if v2 { self.info.len() } else { ctrl_len };
        let tx_idle = self.conns[ci as usize].out.is_empty()
            && !self.conns[ci as usize].has_flag(cflags::OWED_CONTROL);
        let tls_hdr = if is_tls && tx_idle {
            match self.tls_sess.get(ts as usize) {
                Some(Some(Session::User(u))) if u.tx.ct_tail.is_empty() => Some(u.tx.proto.tx_hdr_len()),
                _ => None,
            }
        } else {
            None
        };
        // Fast stack path (<= 1024 B): coalesces 101 + CONTINUE/INFO in one send (and seals TLS in place,
        // avoiding BlockPool and tls_tx_buf allocation on upgrades).
        if total <= UPGRADE_STACK_MAX && tx_idle && (!is_tls || tls_hdr.is_some()) {
            let hdr = tls_hdr.unwrap_or(0);
            // Max TLS hdr (13 B TLS 1.2 GCM) + 1024 B plaintext + max TLS trl (17 B TLS 1.3) = 1054 <= 1088 B.
            let mut buf = [0u8; UPGRADE_STACK_MAX + 64];
            buf[hdr..hdr + resp_len].copy_from_slice(&hbuf[..resp_len]);
            if v2 {
                buf[hdr + resp_len..hdr + total].copy_from_slice(&self.info);
                if let Some(ch) = ch_bytes {
                    buf[hdr + resp_len + self.info_ch..hdr + resp_len + self.info_ch + 64].copy_from_slice(&ch);
                }
            } else if ctrl_len > 0 {
                buf[hdr + resp_len..hdr + total].copy_from_slice(&cbuf[..ctrl_len]);
            }
            if is_tls {
                let (wire, tx_rekey) = match self.tls_sess.get_mut(ts as usize) {
                    Some(Some(Session::User(u))) => match u.tx.seal_slot(tls::REC_APPDATA, &mut buf, total) {
                        Some(w) => (w, u.tx.needs_tx_rekey()),
                        None => { self.close_client(ci); return true; }
                    },
                    _ => { self.close_client(ci); return true; }
                };
                if tx_rekey {
                    self.conns[ci as usize].set_flag(cflags::OWED_CONTROL);
                }
                let Some(sent_all) = self.send_user_ct_wire(ci, fd, &buf[..wire]) else {
                    return true;
                };
                if sent_all && tx_rekey && !self.flush_user_tx(ci) {
                    return true;
                }
            } else {
                let sent = match sock::send_flags(fd, &buf[..total], 0) {
                    Ok(Some(0)) | Err(_) => { self.close_client(ci); return true; }
                    Ok(Some(n)) => n,
                    Ok(None) => 0,
                };
                if sent < total
                    && (!self.push_client_bytes(ci, &buf[sent..total]) || !self.flush_client_out(ci))
                {
                    return true;
                }
            }
        } else {
            if !self.push_client_bytes(ci, &hbuf[..resp_len]) {
                return true;
            }
            if v2 {
                let mut info = std::mem::take(&mut self.info);
                if let Some(ch) = ch_bytes {
                    info[self.info_ch..self.info_ch + 64].copy_from_slice(&ch);
                }
                let ok = self.push_client_bytes(ci, &info);
                self.info = info;
                if !ok {
                    return true;
                }
            } else if ctrl_len > 0 && !self.push_client_bytes(ci, &cbuf[..ctrl_len]) {
                return true;
            }
            if !self.flush_client_out(ci) {
                return true;
            }
        }
        if self.drain_deadline_ms != 0 {
            self.ws_fail(ci, 1001);
            return true;
        }
        self.maybe_init_wan_cc(ci, peer_is_loopback, peer_is_trusted);
        if let Some((host, port)) = proxy {
            if self.mem_hard_active {
                self.ws_fail(ci, 1011);
                return true;
            }
            let now_ns = self.now_us.saturating_mul(1_000).saturating_add(CLOCK_BASE_NS);
            if self.limits.admit_connect(&self.conns[ci as usize].rate_slot, 0, now_ns).is_err() {
                self.ws_fail(ci, 1011);
                return true;
            }
            let target = match host.parse::<std::net::IpAddr>() {
                Ok(ip) => ConnectTarget::Addr(SocketAddr::new(ip.to_canonical(), port)),
                Err(_) => ConnectTarget::Host(&host, port),
            };
            self.connect(ci, 0, STREAM_TCP, target, &host);
            self.finalize_new_connecting();
            if !self.conn_alive(ci, cg) {
                return true;
            }
        }
        let mut off = 0usize;
        while off < rem_bytes.len() && self.conn_alive(ci, cg) {
            let take = (rem_bytes.len() - off).min(READ_CAP);
            self.scratch.as_mut_slice()[SCRATCH_HEADROOM..SCRATCH_HEADROOM + take]
                .copy_from_slice(&rem_bytes[off..off + take]);
            self.process_ws_scratch(ci, SCRATCH_HEADROOM, SCRATCH_HEADROOM + take);
            self.flush_all_staged();
            self.finalize_new_connecting();
            off += take;
        }
        true
    }

    fn process_ws_scratch(&mut self, ci: u32, start: usize, end: usize) {
        let cg = self.conns[ci as usize].gen;
        self.conns[ci as usize].parse_since_ms = self.now_ms as u32;
        let mut pos = start;
        while pos < end {
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws {
                return;
            }
            match self.conns[ci as usize].cursor {
                ParseCursor::FrameHdr => {
                    let c = &self.conns[ci as usize];
                    if !c.has_flag(cflags::FRAG_ACTIVE) && (c.xflags & xflags::SLOW_WS) == 0 {
                        if let Some((hdr_plus_5, data_len, sid, dmask)) =
                            parse_fast_data_hdr(&self.scratch.as_slice()[pos..end])
                        {
                            pos += hdr_plus_5;
                            if self.dispatch_data_frame(ci, &mut pos, end, sid, data_len, dmask) {
                                return;
                            }
                            continue;
                        }
                    }
                    if !self.process_ws_hdr_slow(ci, cg, &mut pos, end) {
                        return;
                    }
                }
                ParseCursor::InData { sid, stream_idx, stream_gen, rem, total_len, mask } => {
                    let take = (rem as usize).min(end - pos);
                    unmask_in_place(&mut self.scratch.as_mut_slice()[pos..pos + take], mask);
                    let new_rem = rem - take as u32;
                    let mut drop_udp_rest = false;
                    if self.stream_alive(stream_idx, stream_gen) {
                        if self.streams[stream_idx as usize].has_flag(sflags::IS_UDP) {
                            drop_udp_rest = !self.udp_frag(ci, stream_idx, pos, pos + take, new_rem == 0);
                        } else {
                            self.stats.add(st::UP_BYTES, take as u64);
                            self.stage_upload(stream_idx, stream_gen, pos, pos + take);
                        }
                    } else if new_rem == 0
                        && !self.conns[ci as usize].frag.is_empty()
                        && !self.conns[ci as usize].has_flag(cflags::FRAG_ACTIVE)
                    {
                        self.clear_frag(ci); // a UDP datagram whose stream closed mid-frame
                    }
                    pos += take;
                    self.conns[ci as usize].cursor = if new_rem == 0 {
                        ParseCursor::FrameHdr
                    } else if drop_udp_rest {
                        ParseCursor::Skip { rem: new_rem }
                    } else {
                        ParseCursor::InData {
                            sid, stream_idx, stream_gen, rem: new_rem, total_len,
                            mask: rot_mask(mask, take),
                        }
                    };
                }
                ParseCursor::InFrag { .. } | ParseCursor::Skip { .. } => {
                    if !self.process_ws_cursor_cold(ci, &mut pos, end) {
                        return;
                    }
                }
            }
        }
    }

    #[cold] #[inline(never)]
    fn push_frag_scratch(&mut self, ci: u32, start: usize, end: usize, max_len: Option<usize>) -> bool {
        let take = end - start;
        let mut frag = self.conns[ci as usize].frag;
        let extra_blks = frag.extra_blocks_needed(&self.pool, take);
        let extra_bytes = extra_blks * BLOCK_SIZE;
        if max_len.is_some_and(|cap| frag.len() + take > cap)
            || self.conns[ci as usize].pend_bytes as usize + extra_bytes > self.cfg.pend_conn_cap
            || self.pend_total + extra_bytes > self.cfg.pend_worker_cap
        {
            self.clear_frag(ci);
            return false;
        }
        let ok = frag.try_push_slice(&mut self.pool, &self.scratch.as_slice()[start..end]);
        self.conns[ci as usize].frag = frag;
        if !ok {
            self.clear_frag(ci);
            return false;
        }
        if extra_blks > 0 {
            self.conns[ci as usize].frag_blocks =
                self.conns[ci as usize].frag_blocks.saturating_add(extra_blks as u16);
            self.aux_account(ci, extra_bytes, 0);
        }
        true
    }

    #[cold] #[inline(never)]
    fn process_ws_cursor_cold(&mut self, ci: u32, pos: &mut usize, end: usize) -> bool {
        match self.conns[ci as usize].cursor {
            ParseCursor::InFrag { fin, rem, mask } => {
                let take = (rem as usize).min(end - *pos);
                unmask_in_place(&mut self.scratch.as_mut_slice()[*pos..*pos + take], mask);
                let cap = self.frag_cap(ci);
                if !self.push_frag_scratch(ci, *pos, *pos + take, Some(cap)) {
                    self.ws_fail(ci, 1009);
                    return false;
                }
                let new_rem = rem - take as u32;
                *pos += take;
                if new_rem == 0 {
                    self.conns[ci as usize].cursor = ParseCursor::FrameHdr;
                    if fin { self.finish_fragmented_message(ci); }
                } else {
                    self.conns[ci as usize].cursor = ParseCursor::InFrag { fin, rem: new_rem, mask: rot_mask(mask, take) };
                }
            }
            ParseCursor::Skip { rem } => {
                let take = (rem as usize).min(end - *pos);
                *pos += take;
                self.conns[ci as usize].cursor = if take == rem as usize {
                    ParseCursor::FrameHdr
                } else {
                    ParseCursor::Skip { rem: rem - take as u32 }
                };
            }
            _ => {}
        }
        true
    }

    #[cold] #[inline(never)]
    fn process_ws_hdr_slow(&mut self, ci: u32, cg: u32, pos: &mut usize, end: usize) -> bool {
        let avail_len = end - *pos;
        let hdr = match parse_ws_hdr(&self.scratch.as_slice()[*pos..end]) {
            Ok(Some(h)) => h,
            Ok(None) => { let _ = self.store_carry_from_scratch(ci, *pos, end); return false; }
            Err(WsErr::TooBig) => { self.ws_fail(ci, 1009); return false; }
            Err(WsErr::Protocol) => { self.ws_fail(ci, 1002); return false; }
        };
        if !hdr.masked { self.ws_fail(ci, 1002); return false; }
        if hdr.op >= 0x8 {
            if avail_len < hdr.hdr_len + hdr.len {
                let _ = self.store_carry_from_scratch(ci, *pos, end);
                return false;
            }
            let (pstart, pend) = (*pos + hdr.hdr_len, *pos + hdr.hdr_len + hdr.len);
            unmask_in_place(&mut self.scratch.as_mut_slice()[pstart..pend], hdr.mask);
            let mut cbuf = [0u8; 125];
            cbuf[..hdr.len].copy_from_slice(&self.scratch.as_slice()[pstart..pend]);
            *pos = pend;
            self.flush_all_staged();
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { return false; }
            self.handle_ws_control(ci, hdr.op, &cbuf[..hdr.len], *pos < end);
            return true;
        }
        if self.conns[ci as usize].xflags & xflags::WSPROXY != 0 {
            // wsproxy: every data frame (any opcode, fragments included) is raw stream bytes.
            *pos += hdr.hdr_len;
            if hdr.len > 0 {
                self.conns[ci as usize].cursor = match self.stream_table.get(ci, 0) {
                    Some((si, sg)) => ParseCursor::InData {
                        sid: 0, stream_idx: si, stream_gen: sg,
                        rem: hdr.len as u32, total_len: hdr.len as u32, mask: hdr.mask,
                    },
                    None => ParseCursor::Skip { rem: hdr.len as u32 },
                };
            }
            return true;
        }
        if hdr.op == OP_CONT {
            if !self.conns[ci as usize].has_flag(cflags::FRAG_ACTIVE) { self.ws_fail(ci, 1002); return false; }
            if self.conns[ci as usize].frag.len() + hdr.len > self.frag_cap(ci) {
                self.clear_frag(ci);
                self.ws_fail(ci, 1009);
                return false;
            }
            *pos += hdr.hdr_len;
            if hdr.len == 0 {
                if hdr.fin { self.finish_fragmented_message(ci); }
            } else {
                self.conns[ci as usize].cursor = ParseCursor::InFrag { fin: hdr.fin, rem: hdr.len as u32, mask: hdr.mask };
            }
            return true;
        }
        if self.conns[ci as usize].has_flag(cflags::FRAG_ACTIVE) { self.ws_fail(ci, 1002); return false; }
        if !hdr.fin {
            if hdr.len > self.frag_cap(ci) { self.ws_fail(ci, 1009); return false; }
            self.conns[ci as usize].set_flag(cflags::FRAG_ACTIVE);
            self.conns[ci as usize].frag_op = hdr.op;
            *pos += hdr.hdr_len;
            if hdr.len > 0 {
                self.conns[ci as usize].cursor = ParseCursor::InFrag { fin: false, rem: hdr.len as u32, mask: hdr.mask };
            }
            return true;
        }
        if hdr.op == OP_TEXT {
            *pos += hdr.hdr_len;
            if hdr.len > 0 { self.conns[ci as usize].cursor = ParseCursor::Skip { rem: hdr.len as u32 }; }
            return true;
        }
        // 64-bit-length (>64 KiB) unfragmented FIN OP_BIN Wisp DATA (0x02).
        if hdr.len >= 5 {
            if avail_len < hdr.hdr_len + 5 {
                let _ = self.store_carry_from_scratch(ci, *pos, end);
                return false;
            }
            let s = &self.scratch.as_slice()[*pos + hdr.hdr_len..*pos + hdr.hdr_len + 5];
            if (s[0] ^ hdr.mask[0]) == PKT_DATA && (self.conns[ci as usize].xflags & xflags::SLOW_WS) == 0 {
                let rot = u32::from_le_bytes(hdr.mask).rotate_right(8);
                let sid = u32::from_le_bytes(s[1..5].try_into().unwrap()) ^ rot;
                *pos += hdr.hdr_len + 5;
                return !self.dispatch_data_frame(ci, pos, end, sid, hdr.len - 5, rot.to_le_bytes());
            }
        }
        // Non-DATA Wisp control packet (CONNECT / CLOSE / CONTINUE / INFO).
        if avail_len < hdr.hdr_len + hdr.len {
            if avail_len <= SCRATCH_HEADROOM {
                let _ = self.store_carry_from_scratch(ci, *pos, end);
                return false;
            }
            if hdr.len > self.frag_cap(ci) { self.ws_fail(ci, 1009); return false; }
            self.conns[ci as usize].set_flag(cflags::FRAG_ACTIVE);
            self.conns[ci as usize].frag_op = OP_BIN;
            *pos += hdr.hdr_len;
            self.conns[ci as usize].cursor = ParseCursor::InFrag { fin: true, rem: hdr.len as u32, mask: hdr.mask };
            return true;
        }
        let (pstart, pend) = (*pos + hdr.hdr_len, *pos + hdr.hdr_len + hdr.len);
        unmask_in_place(&mut self.scratch.as_mut_slice()[pstart..pend], hdr.mask);
        *pos = pend;
        if hdr.len <= 320 {
            let mut sbuf = [0u8; 320];
            sbuf[..hdr.len].copy_from_slice(&self.scratch.as_slice()[pstart..pend]);
            self.flush_all_staged();
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { return false; }
            self.handle_wisp_ctrl(ci, &sbuf[..hdr.len]);
        } else {
            let msg = self.scratch.as_slice()[pstart..pend].to_vec();
            self.flush_all_staged();
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { return false; }
            self.handle_wisp_ctrl(ci, &msg);
        }
        true
    }

    #[inline]
    fn frag_cap(&self, ci: u32) -> usize {
        if self.conns[ci as usize].xflags & xflags::WAIT_INFO != 0 { MAX_INFO_BYTES } else { MAX_FRAG_BYTES }
    }

    #[cold] #[inline(never)]
    fn clear_frag(&mut self, ci: u32) {
        let mut frag = self.conns[ci as usize].frag;
        frag.clear(&mut self.pool);
        self.conns[ci as usize].frag = frag;
        self.conns[ci as usize].clear_flag(cflags::FRAG_ACTIVE);
        let blks = std::mem::replace(&mut self.conns[ci as usize].frag_blocks, 0) as usize;
        if blks > 0 { self.aux_account(ci, 0, blks * BLOCK_SIZE); }
    }

    #[cold] #[inline(never)]
    fn finish_fragmented_message(&mut self, ci: u32) {
        let cg = self.conns[ci as usize].gen;
        let op = self.conns[ci as usize].frag_op;
        let msg = self.conns[ci as usize].frag.to_vec(&self.pool);
        self.clear_frag(ci);
        if op == OP_BIN {
            self.flush_all_staged();
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { return; }
            self.handle_wisp_ctrl(ci, &msg);
        }
    }

    fn handle_ws_control(&mut self, ci: u32, op: u8, payload: &[u8], trailing: bool) {
        let cg = self.conns[ci as usize].gen;
        match op {
            // RFC 6455 5.5.3: a PONG may answer only the latest PING. A PING flood that never reads loses the
            // PONGs past the control cap and stops being read (resumed once `out` drains to half), not reset.
            OP_PING if self.user_tx_queued(ci) + payload.len() + 2 > self.cfg.out_ctrl_cap => {
                self.conns[ci as usize].set_flag(cflags::OPAUSED);
            }
            OP_PING => {
                let _ = self.push_ws_frame(ci, OP_PONG, payload);
            }
            OP_PONG => {
                let window = payload.len() == WINDOW_PING && payload.starts_with(b"fp");
                if (window && !self.window_pong(ci, payload)) || !self.conn_alive(ci, cg) { return; }
                let now_us = self.now_us as u32;
                let res = self.conns[ci as usize].seq.on_pong(if window { &payload[22..32] } else { payload }, now_us);
                if let Some((seq, rtt_us, was_clean)) = res {
                    // Held CLOSEs covered by this PING (wrapping `held_seq <= seq`) go out in order.
                    self.release_held(ci, |s| seq.wrapping_sub(s.held_seq) < 0x8000_0000);
                    if !self.conn_alive(ci, cg) {
                        return;
                    }
                    self.credit_on_pong(ci, seq, rtt_us as u64, was_clean && !window);
                    if self.conn_alive(ci, cg) {
                        if let Some(next_seq) = self.conns[ci as usize]
                            .seq
                            .maybe_next_ping(self.now_ms as u32, now_us)
                        {
                            let _ = self.push_seq_ping(ci, next_seq);
                        }
                    }
                }
            }
            OP_CLOSE => match validate_close_payload(payload) {
                Ok(code) if !trailing => {
                    // Clean client-initiated RFC 6455 close with no trailing unread bytes
                    // (matches v1.6.0 Why::ClientClose): reply directly and close if flushed.
                    self.drop_client_streams(ci);
                    if !self.conn_alive(ci, cg) {
                        return;
                    }
                    let mut reply = [0x88u8, 2, 0, 0];
                    reply[2..4].copy_from_slice(&code.to_be_bytes());
                    if self.conns[ci as usize].out.is_empty()
                        && matches!(self.conns[ci as usize].writer, WriterState::Idle)
                        && !self.conns[ci as usize].has_flag(cflags::TLS)
                    {
                        let fd = self.conns[ci as usize].fd;
                        // `MSG_MORE`: the close reply leaves in one segment with the FIN of `close_client`.
                        match sock::send_flags(fd, &reply, sock::MSG_MORE) {
                            Ok(Some(4)) => {
                                self.close_client(ci);
                                return;
                            }
                            Ok(Some(n)) => {
                                if !self.push_client_bytes(ci, &reply[n..])
                                    || !self.conn_alive(ci, cg)
                                {
                                    return;
                                }
                            }
                            Ok(None) => {
                                if !self.push_client_bytes(ci, &reply) || !self.conn_alive(ci, cg) {
                                    return;
                                }
                            }
                            Err(_) => {
                                self.close_client(ci);
                                return;
                            }
                        }
                    } else if !self.push_client_bytes(ci, &reply) || !self.conn_alive(ci, cg) {
                        return;
                    }
                    self.conns[ci as usize].state = ConnState::Closing;
                    self.conns[ci as usize].close_deadline_ms =
                        (self.now_ms + CLOSE_LINGER_MS) as u32;
                    self.reset_user_rx_lowat(ci);
                    let _ = self.flush_client_out(ci);
                }
                Ok(code) | Err(code) => {
                    self.ws_fail(ci, code);
                }
            },
            _ => self.ws_fail(ci, 1002),
        }
    }

    #[cold] #[inline(never)]
    fn ws_fail(&mut self, ci: u32, code: u16) {
        let cg = self.conns[ci as usize].gen;
        if self.conns[ci as usize].state != ConnState::Ws {
            return;
        }
        self.stats.add(st::WS_ERR, (code >= 1002) as u64);
        // Stop immediately if enqueue closed the connection (prevents double-release / slot reuse).
        if !self.push_ws_frame(ci, OP_CLOSE, &code.to_be_bytes()) || !self.conn_alive(ci, cg) {
            return;
        }
        self.conns[ci as usize].state = ConnState::Closing;
        let dl = self.now_ms + CLOSE_LINGER_MS;
        self.conns[ci as usize].close_deadline_ms = dl as u32;
        self.reset_user_rx_lowat(ci);
        self.drop_client_streams(ci);
        self.release_held(ci, |_| true);
        if self.conn_alive(ci, cg) {
            let _ = self.flush_client_out(ci);
        }
    }

    // ---- Wisp v1 Control Packets ----

    fn handle_wisp_ctrl(&mut self, ci: u32, msg: &[u8]) {
        if msg.len() < 5 {
            if self.conns[ci as usize].xflags & xflags::WAIT_INFO != 0 {
                self.wait_info_reject(ci, msg.first() == Some(&PKT_INFO));
            }
            return;
        }
        let ptype = msg[0];
        let sid = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]);
        if self.conns[ci as usize].xflags & xflags::WAIT_INFO != 0 {
            return self.wait_info(ci, ptype, sid, msg);
        }
        match ptype {
            PKT_CONNECT => {
                self.cancel_held(ci, sid);
                let Some(req) = wisp::parse_connect(msg) else {
                    let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[CLOSE_INVALID]);
                    return;
                };
                let udp_on = !self.cfg.disable_udp && !self.cfg.policy.disable_udp && self.upstream.is_none();
                if req.stream_type != STREAM_TCP && (req.stream_type != STREAM_UDP || !udp_on) {
                    let r = if req.stream_type == STREAM_UDP { CLOSE_BLOCKED } else { CLOSE_INVALID };
                    let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[r]);
                    return;
                }
                if self.mem_hard_active {
                    let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[CLOSE_THROTTLED]);
                    return;
                }
                let stream_count = self.conns[ci as usize].stream_count as usize;
                let now_ns = self.now_us.saturating_mul(1_000).saturating_add(CLOCK_BASE_NS);
                if let Err(r) = self.limits.admit_connect(
                    &self.conns[ci as usize].rate_slot,
                    stream_count,
                    now_ns,
                ) {
                    let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[r.wisp_close_reason()]);
                    return;
                }
                let raw_host = std::str::from_utf8(&msg[8..]).unwrap_or("");
                self.connect(ci, sid, req.stream_type, req.target, raw_host);
            }
            PKT_DATA => {
                let body = &msg[5..];
                match self.stream_table.get(ci, sid).filter(|&(si, sg)| self.stream_alive(si, sg)) {
                    Some((si, _)) if self.streams[si as usize].has_flag(sflags::IS_UDP) => {
                        if body.len() <= UDP_MAX { self.stats.add(st::UP_BYTES, body.len() as u64); }
                        self.udp_send(si, Src::Bytes(body));
                    }
                    Some((si, sg)) => {
                        self.begin_data_packet(si, sg, body.len());
                        if !body.is_empty() {
                            self.stats.add(st::UP_BYTES, body.len() as u64);
                            self.send_upload(si, sg, Src::Bytes(body));
                        } else {
                            self.maybe_grant_credit(si, sg);
                        }
                    }
                    None => {}
                }
            }
            PKT_CLOSE => match self.stream_table.get(ci, sid) {
                Some((si, sg)) => self.close_stream_ex(si, sg, None, true),
                None => self.cancel_held(ci, sid),
            },
            _ => {} // CONTINUE, a repeated INFO after the handshake: ignored
        }
    }

    /// Wisp v2 handshake: the client's INFO (sid 0) is checked against the credentials, then CONTINUE.
    fn wait_info(&mut self, ci: u32, ptype: u8, sid: u32, msg: &[u8]) {
        if ptype == PKT_INFO && sid == 0 {
            let ch = self.challenge_for(ci);
            let auth = wisp::Auth { creds: &self.cfg.auth, keys: &self.cfg.cert_auth_keys, challenge: &ch };
            match wisp::check_info(&msg[5..], &auth) {
                Ok(()) => {
                    self.conns[ci as usize].xflags &= !xflags::WAIT_INFO;
                    let _ = self.push_wisp_ctrl(ci, PKT_CONTINUE, 0, &self.cfg.initial_credit.to_le_bytes());
                }
                Err(r) => self.wisp_reject(ci, r),
            }
        } else if ptype == PKT_CLOSE && sid == 0 {
            self.ws_fail(ci, 1000); // the client gave up during the handshake: a clean close
        } else {
            self.wait_info_reject(ci, ptype == PKT_INFO);
        }
    }

    fn wait_info_reject(&mut self, ci: u32, was_info: bool) {
        if was_info {
            self.wisp_reject(ci, wisp::CLOSE_INCOMPATIBLE);
        } else if self.auth_on {
            self.wisp_reject(ci, CLOSE_AUTH_REQUIRED);
        } else {
            self.ws_fail(ci, 1002);
        }
    }

    /// Refuse the whole connection: CLOSE(sid 0, reason) then WS close 1000.
    fn wisp_reject(&mut self, ci: u32, reason: u8) {
        self.stats.add(st::REJECTED, (reason >= wisp::CLOSE_BAD_PASSWORD) as u64);
        if self.push_wisp_ctrl(ci, PKT_CLOSE, 0, &[reason]) {
            self.ws_fail(ci, 1000);
        }
    }

    #[inline]
    fn admit_ip_target(&self, is_udp: bool, raw_host: &str, ip: IpAddr, port: u16) -> Result<(), u8> {
        if self.limits.needs_raw_host_check() {
            self.limits.admit_connect_request(is_udp, raw_host, port)?;
        }
        self.limits.admit_resolved_addr(is_udp, ip, port)
    }

    /// CONNECT (or a wsproxy target): IP literal -> policy + dial now; hostname -> pre-DNS policy + in-loop DNS.
    fn connect(&mut self, ci: u32, sid: u32, stream_type: u8, target: ConnectTarget<'_>, raw_host: &str) {
        let reject = |w: &mut Self, r: u8| {
            if w.conns[ci as usize].xflags & xflags::WSPROXY != 0 {
                w.ws_fail(ci, 1011);
            } else {
                let _ = w.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[r]);
            }
        };
        let is_udp = stream_type == STREAM_UDP;
        match target {
            ConnectTarget::Addr(addr) => {
                if let Err(code) = self.admit_ip_target(is_udp, raw_host, addr.ip(), addr.port()) {
                    return reject(self, code);
                }
                if let Some((si, sg)) = self.open_stream(ci, sid, stream_type, addr.port()) {
                    if is_udp {
                        self.udp_open(si, sg, addr);
                    } else {
                        self.dial_stream_addr(si, sg, addr);
                    }
                }
            }
            ConnectTarget::Host(name, port) => {
                if let Err(code) = self.limits.admit_connect_request(is_udp, name, port) {
                    return reject(self, code);
                }
                if self.upstream.as_ref().is_some_and(|u| u.remote_dns) {
                    let allow_lp = self.cfg.allow_loopback || self.cfg.policy.allow_loopback;
                    let prepared = match upstream::prepare_socks5h_name(name, allow_lp) {
                        Ok(n) => n,
                        Err(code) => return reject(self, code),
                    };
                    if let Some((si, sg)) = self.open_stream(ci, sid, stream_type, port) {
                        let proxy_addrs = self.proxy_list();
                        let mut pc = PendingConnect::resolving(si, sg, port, (NIL, 0));
                        pc.deadline_ms = self.now_ms + self.cfg.connect_timeout_ms;
                        pc.proxy = Some(Box::new(ProxyHs::new(Some(prepared.into()), proxy_addrs)));
                        self.streams[si as usize].pending_idx = self.alloc_pending(pc);
                        self.upstream_dial_proxy(si, sg);
                    }
                    return;
                }
                let trimmed = name.strip_suffix('.').unwrap_or(name);
                if trimmed.len() > 6 && trimmed.as_bytes()[trimmed.len() - 6..].eq_ignore_ascii_case(b".onion") {
                    return reject(self, CLOSE_UNREACH);
                }
                if self.conns[ci as usize].stream_count >= 32 {
                    let (mut cur, mut n_res) = (self.conns[ci as usize].streams_head, 0u32);
                    while cur != NIL {
                        let s = &self.streams[cur as usize];
                        if s.state == StreamState::Resolving { n_res += 1; if n_res >= 32 { return reject(self, CLOSE_THROTTLED); } }
                        cur = s.next_in_conn;
                    }
                }
                let Some((si, sg)) = self.open_stream(ci, sid, stream_type, port) else { return };
                self.streams[si as usize].set_flag(sflags::FALLBACK);
                let host_hash = (!is_udp && self.upstream.is_none()).then(|| self.hash_host(name));
                let now = self.now_ms;
                match self.dns.lookup(name, (si, sg), now, &mut self.engine, &mut self.timers) {
                    Lookup::Done(a, exp_ms) => {
                        let mut pc = PendingConnect::resolving(si, sg, port, (NIL, 0));
                        pc.host_hash = host_hash;
                        self.streams[si as usize].pending_idx = self.alloc_pending(pc);
                        self.dns_deliver(si, sg, a.iter(), exp_ms, true);
                    }
                    Lookup::Fail(r) => self.close_stream(si, sg, Some(r)),
                    Lookup::Wait(f) => {
                        let mut pc = PendingConnect::resolving(si, sg, port, f);
                        pc.host_hash = host_hash;
                        self.streams[si as usize].pending_idx = self.alloc_pending(pc);
                        self.drain_dns_events();
                    }
                }
                self.finalize_new_connecting();
            }
        }
    }

    // ---- Stream Open (Split for M3 DNS), 6-State Lifecycle & Target Pool ----

    /// Allocate a `Resolving` stream for `(ci, sid)` (a stream already on that id is closed first).
    fn open_stream(&mut self, ci: u32, sid: u32, stream_type: u8, _port: u16) -> Option<(u32, u32)> {
        if self.conns[ci as usize].state != ConnState::Ws {
            return None;
        }
        if let Some((old_si, old_sg)) = self.stream_table.get(ci, sid) {
            self.close_stream(old_si, old_sg, None);
            if self.conns[ci as usize].state != ConnState::Ws {
                return None;
            }
        }
        let cg = self.conns[ci as usize].gen;
        let (si, sg) = self.alloc_stream();
        self.stats.add(st::CONNECTS, 1);
        self.stats.add(st::UDP, (stream_type == STREAM_UDP) as u64);
        let init_credit = self.cfg.initial_credit;
        {
            let s = &mut self.streams[si as usize];
            s.conn_idx = ci;
            s.conn_gen = cg;
            s.sid = sid;
            s.state = StreamState::Resolving;
            s.park = Park::Run;
            s.credit = init_credit;
            s.allow = init_credit;
            s.u_bound_rem = init_credit;
            s.last_pend_progress_ms = self.now_ms as u32;
            if stream_type == STREAM_UDP {
                s.set_flag(sflags::IS_UDP);
            }
        }
        let prev_head = self.conns[ci as usize].streams_head;
        self.streams[si as usize].next_in_conn = prev_head;
        self.streams[si as usize].prev_in_conn = NIL;
        if prev_head != NIL {
            self.streams[prev_head as usize].prev_in_conn = si;
        }
        self.conns[ci as usize].streams_head = si;
        self.conns[ci as usize].stream_count += 1;
        self.stream_table.insert(ci, sid, si, sg);
        Some((si, sg))
    }

    #[inline]
    fn hash_host(&self, host: &str) -> u64 {
        let mut h = self.addr_hint_hasher.build_hasher();
        for b in host.strip_suffix('.').unwrap_or(host).bytes() { h.write_u8(b.to_ascii_lowercase()); }
        h.finish()
    }

    // ---- In-Loop DNS Glue & Sequential Address Fallback ----

    /// Apply resolver events: new addresses join the stream's fallback list (each one through the post-DNS
    /// destination policy), a waiting stream dials the next one, a finished lookup with nothing left closes.
    fn drain_dns_events(&mut self) {
        let mut i = 0;
        while i < self.dns.events.len() {
            let ev = self.dns.events[i];
            i += 1;
            let pi = if self.stream_alive(ev.si, ev.sg) { self.streams[ev.si as usize].pending_idx } else { NIL };
            if pi != NIL && self.pending_connects[pi as usize].as_ref().is_some_and(|pc| pc.flight == ev.flight) {
                self.dns_deliver(ev.si, ev.sg, ev.addrs.iter(), ev.exp_ms, ev.end);
            }
        }
        self.dns.events.clear();
        self.finalize_new_connecting();
    }

    fn dns_deliver(&mut self, si: u32, sg: u32, ips: impl Iterator<Item = std::net::IpAddr>, dns_exp_ms: u64, end: bool) {
        let s = &self.streams[si as usize];
        let (is_udp, st, ci, cg, pi) = (s.has_flag(sflags::IS_UDP), s.state, s.conn_idx, s.conn_gen, s.pending_idx as usize);
        let Some(pc) = self.pending_connects[pi].as_mut() else { return };
        for ip in ips {
            match self.limits.admit_resolved_addr(is_udp, ip, pc.port) {
                Ok(()) => pc.push(SocketAddr::new(ip.to_canonical(), pc.port)),
                Err(code) if pc.last_err == 0 => pc.last_err = code,
                Err(_) => {}
            }
        }
        pc.interleave_tail();
        pc.dns_exp_ms = pc.dns_exp_ms.min(dns_exp_ms);
        if end {
            pc.flight = (NIL, 0);
        }
        if self.upstream.is_none() && !is_udp && st == StreamState::Resolving && pc.addr_next == 0 {
            if let Some(key) = pc.host_hash.map(|h| (ci, cg, h, pc.port)) {
                if let Some(hint_ip) = self.addr_hints.get(key, self.now_ms) {
                    if let Some(k) = pc.addrs[..pc.addr_count as usize].iter().position(|a| a.is_some_and(|sa| sa.ip() == hint_ip)) {
                        if k > 0 { pc.addrs[..=k].rotate_right(1); pc.addr_next = 1; pc.interleave_tail(); pc.addr_next = 0; }
                        pc.used_hint = true;
                    } else if end { self.addr_hints.evict(key); }
                }
            }
        }
        if self.upstream.is_some() {
            if end && st == StreamState::Resolving {
                self.upstream_start_resolved(si, sg);
            }
            return;
        }
        if st == StreamState::Resolving {
            self.advance_dial(si, sg);
        } else if st == StreamState::Connecting && pc.addr_next < pc.addr_count {
            pc.deadline_ms = pc.deadline_ms.min(self.now_ms + NON_FINAL_CONNECT_MS.min(self.cfg.connect_timeout_ms));
        }
    }

    /// Dial the next address, keep waiting for the lookup, or close with the last error (0x42 if none).
    fn advance_dial(&mut self, si: u32, sg: u32) {
        let pi = self.streams[si as usize].pending_idx as usize;
        let Some(pc) = self.pending_connects[pi].as_mut() else { return };
        if let Some(addr) = pc.next_addr() {
            if self.streams[si as usize].has_flag(sflags::IS_UDP) {
                // Keep PendingConnect until udp_open succeeds so address-specific connect errors fall back.
                return self.udp_open(si, sg, addr);
            }
            let att_ms = if pc.addr_next < pc.addr_count {
                NON_FINAL_CONNECT_MS.min(self.cfg.connect_timeout_ms)
            } else {
                self.cfg.connect_timeout_ms
            };
            pc.deadline_ms = self.now_ms + att_ms;
            return self.dial_stream_addr(si, sg, addr);
        }
        if pc.flight.0 == NIL {
            let r = if pc.last_err != 0 { pc.last_err } else { CLOSE_UNREACH };
            self.close_stream(si, sg, Some(r));
        }
    }

    /// A connect attempt failed: with another address or a running lookup the stream goes back to `Resolving`
    /// (bytes stay in `pend`), else it closes with `reason`.
    fn connect_failed(&mut self, si: u32, sg: u32, reason: u8) {
        self.streams[si as usize].set_flag(sflags::HAD_ERROR);
        if self.streams[si as usize].has_flag(sflags::UPSTREAM_HS) {
            let pi = self.streams[si as usize].pending_idx;
            let step = self.pending_connects.get(pi as usize).and_then(|p| p.as_ref()).and_then(|pc| pc.proxy.as_ref()).map(|h| h.step);
            if step == Some(ProxyStep::TcpConnect) {
                return self.upstream_tcp_fail(si, sg, reason);
            }
            return self.upstream_fail(si, sg, reason, reason == CLOSE_TIMEOUT, true);
        }
        let pi = self.streams[si as usize].pending_idx;
        if let Some(pc) = self.pending_connects.get_mut(pi as usize).and_then(|p| p.as_mut()) {
            if reason == CLOSE_TIMEOUT { pc.had_timeout = true; }
            if reason != CLOSE_THROTTLED && pc.used_hint && pc.addr_next == 1 {
                if let Some(h) = pc.host_hash {
                    let s = &self.streams[si as usize];
                    self.addr_hints.evict((s.conn_idx, s.conn_gen, h, pc.port));
                }
            }
        }
        let fallback = pi != NIL && self.pending_connects[pi as usize].as_ref().is_some_and(|pc| pc.has_fallback());
        if !fallback || !self.streams[si as usize].has_flag(sflags::FALLBACK) {
            return self.close_stream(si, sg, Some(reason));
        }
        let pend_empty = self.streams[si as usize].pend_is_empty();
        self.release_stream_socket(si, Some(reason), pend_empty);
        let s = &mut self.streams[si as usize];
        s.state = StreamState::Resolving;
        s.clear_flag(sflags::HAD_ERROR | sflags::IS_V4 | sflags::RDHUP | sflags::URG);
        if let Some(pc) = self.pending_connects[pi as usize].as_mut() {
            pc.last_err = reason;
        }
        self.advance_dial(si, sg);
    }

    /// Drop a stream's DNS state: leave its flight (a flight nobody waits for stops) and free the slab entry.
    fn release_dns_pending(&mut self, si: u32, pi: u32) {
        let Some(pc) = self.pending_connects.get(pi as usize).and_then(|p| p.as_ref()) else { return };
        let (flight, waiter) = (pc.flight, (si, pc.stream_gen));
        if flight.0 != NIL {
            self.dns.leave(flight, waiter, self.now_ms, &mut self.engine, &mut self.timers);
        }
        self.release_pending(pi);
    }

    /// Few fds left: every worker closes its idle pooled sockets.
    fn purge_idle_fds(&mut self) { if self.limits.fd_gate().purge_due() { self.accept.purge_pools(); self.shed_idle_fds(); } }

    /// Take one fd. Idle pooled sockets never cost a stream its fd: when few are left every worker closes its own, and when
    /// none is left `wait` waits a few ms for the others to do so (they are woken; a worker that is stuck is not waited for twice).
    fn try_fd_acquire_evict(&mut self, wait: bool) -> bool {
        self.purge_idle_fds();
        if self.limits.fd_acquire(1) { return true; }
        self.shed_idle_fds();
        let t0 = Instant::now();
        while !self.limits.fd_acquire(1) {
            if !wait || !self.accept.purge_pending(self.id) || self.now_ms < self.fd_no_wait_ms { return self.limits.fd_acquire(1); }
            if t0.elapsed() >= FD_PURGE_WAIT { self.fd_no_wait_ms = self.now_ms + 1000; }
            std::thread::sleep(Duration::from_micros(50));
            self.control.clear(ctrl::FD_PRESSURE); // nothing pooled here: no worker may wait for this one
        }
        true
    }

    fn acquire_stream_fd(&mut self) -> bool {
        if self.try_fd_acquire_evict(true) { return true; }
        self.limits.fd_gate().note_refuse_stream();
        false
    }

    fn install_stream_target(&mut self, si: u32, sg: u32, target: Target, fam: Family) -> (RawFd, Slot) {
        let (fd, sock_slot) = (target.fd(), target.slot());
        let sock_idx = sock_slot.idx();
        if (sock_idx as usize) >= self.sock_slots.len() {
            self.sock_slots.resize_with(sock_idx as usize + 1, SockSlot::empty);
        }
        self.sock_slots[sock_idx as usize] = SockSlot {
            target: Some(target), slot: sock_slot,
            owner: SockOwner::Stream { stream_idx: si, stream_gen: sg },
        };
        let s = &mut self.streams[si as usize];
        s.sock_idx = sock_idx;
        s.state = StreamState::Connecting;
        if fam == Family::V4 { s.set_flag(sflags::IS_V4); }
        (fd, sock_slot)
    }

    /// Sample client `tcpi_delivery_rate` at most every 200 ms (non-Unix, `DOWN_ACTIVE` only; 10 s TTL).
    fn sample_client_rate(&mut self, ci: u32) -> u64 {
        let c = &self.conns[ci as usize];
        if (c.xflags & xflags::IS_UNIX) != 0 || !c.has_flag(cflags::DOWN_ACTIVE) { return 0; }
        let (fd, wi) = (c.fd, c.seq.wan_idx);
        if wi != NIL {
            if let Some(w) = self.conn_wan[wi as usize].as_ref() {
                if w.client_rate_ms != 0 && self.now_ms.saturating_sub(w.client_rate_ms) < 200 { return w.client_rate; }
            }
        }
        let ti = sock::tcp_info(fd);
        let wi = self.ensure_conn_wan(ci);
        let w = self.conn_wan[wi as usize].as_mut().unwrap();
        w.client_rate_ms = self.now_ms.max(1);
        if ti.is_some_and(|t| t.min_rtt_us >= WAN_MIN_RTT_US) { self.conns[ci as usize].xflags |= xflags::WAN_LEG; }
        if let Some(t) = ti.filter(|t| !t.app_limited && t.delivery_rate > 0 && t.delivered >= 20
            && t.ca_state == 0 && (t.snd_cwnd >= t.snd_ssthresh || t.min_rtt_us < WAN_MIN_RTT_US))
        {
            w.client_rate = t.delivery_rate;
            w.client_rate_set_ms = w.client_rate_ms;
        } else if ti.is_some_and(|t| t.app_limited && t.delivery_rate >= 850_000)
            || (w.client_rate != 0 && self.now_ms.saturating_sub(w.client_rate_set_ms) > 10_000)
        {
            w.client_rate = 0;
        }
        w.client_rate
    }

    #[inline]
    fn slow_client_target_rcvbuf(&mut self, ci: u32) -> Option<u32> {
        if self.limits.small_budget_caps() { None } else { slow_target_rcvbuf_for_rate(self.sample_client_rate(ci)) }
    }

    /// Dial a resolved `SocketAddr` for an allocated `Stream` (hook for M3 DNS & M5 upstream).
    fn dial_stream_addr(&mut self, si: u32, sg: u32, addr: SocketAddr) {
        if !self.stream_alive(si, sg) { return; }
        if self.upstream.is_some() {
            let proxy_addrs = self.proxy_list();
            let mut pc = PendingConnect::single(si, sg, addr, self.now_ms + self.cfg.connect_timeout_ms);
            pc.proxy = Some(Box::new(ProxyHs::new(None, proxy_addrs)));
            self.streams[si as usize].pending_idx = self.alloc_pending(pc);
            return self.upstream_dial_proxy(si, sg);
        }
        let DialPlan::Direct(dst_addr) = plan_dial(addr, None) else { unreachable!() };
        let (fam, v4_key) = match dst_addr {
            SocketAddr::V4(v4) => (Family::V4, Some((*v4.ip(), v4.port()))),
            SocketAddr::V6(_) => (Family::V6, None),
        };
        let slow_rcvbuf = self.slow_client_target_rcvbuf(self.streams[si as usize].conn_idx);
        if slow_rcvbuf.is_some() { self.streams[si as usize].set_flag(sflags::LOCAL_RX_CAP); }
        // Fast-path: pop a recycled IPv4 socket before touching global `limits.live_fds` atomics.
        // Never use or return a recycled socket when locking SO_RCVBUF for a slow client.
        let target = if let Some(t) = slow_rcvbuf.is_none().then_some(v4_key).flatten().and_then(|k| self.engine.target_open_pooled(k)) {
            t
        } else {
            if !self.acquire_stream_fd() { return self.connect_failed(si, sg, CLOSE_THROTTLED); }
            let pool_key = if slow_rcvbuf.is_some() { None } else { v4_key };
            match self.engine.target_open(fam, pool_key) {
                Ok(t) => {
                    if t.recycled() { self.limits.fd_release(1); }
                    else if self.limits.small_budget_caps() { sock::apply_small_budget_caps(t.fd(), false); }
                    else if let Some(want) = slow_rcvbuf { let _ = sock::set_rcvbuf(t.fd(), want); }
                    t
                }
                Err(e) => {
                    self.limits.fd_release(1);
                    return self.connect_failed(si, sg, sock::wisp_reason_from_io(&e));
                }
            }
        };

        let (fd, _sock_slot) = self.install_stream_target(si, sg, target, fam);
        match sock::connect_nonblocking(fd, dst_addr) {
            Ok(true) => { self.promote_connected(si); self.enqueue_stream_ready(si, sg); self.flush_stream_pending(si, sg, false); }
            Ok(false) => self.new_connecting.push((si, sg, dst_addr)),
            Err(e) => self.connect_failed(si, sg, sock::wisp_reason_from_io(&e)),
        }
    }

    // ---- Upstream Proxy Handshake (SOCKS5 / HTTP CONNECT, cold when --upstream unset) ----

    fn proxy_list(&mut self) -> Arc<Vec<IpAddr>> {
        let pa = &self.upstream.as_ref().expect("upstream").addrs;
        match &self.proxy_addrs {
            Some((g, l)) if *g == pa.gen() => Arc::clone(l),
            _ => { let (g, l) = pa.snapshot(); self.proxy_addrs = Some((g, Arc::clone(&l))); l }
        }
    }

    #[cold] #[inline(never)]
    fn upstream_start_resolved(&mut self, si: u32, sg: u32) {
        let proxy_addrs = self.proxy_list();
        let pi = self.streams[si as usize].pending_idx as usize;
        let Some(pc) = self.pending_connects[pi].as_mut() else { return };
        if pc.addr_count == 0 { let e = if pc.last_err != 0 { pc.last_err } else { CLOSE_UNREACH }; return self.close_stream(si, sg, Some(e)); }
        pc.sort_ipv4_first_and_cap(upstream::PROXY_TRIES);
        pc.deadline_ms = self.now_ms + self.cfg.connect_timeout_ms;
        pc.proxy = Some(Box::new(ProxyHs::new(None, proxy_addrs)));
        self.upstream_dial_proxy(si, sg);
    }

    #[cold] #[inline(never)]
    fn upstream_dial_proxy(&mut self, si: u32, sg: u32) {
        if !self.stream_alive(si, sg) { return; }
        let (up_port, pi) = (self.upstream.as_ref().expect("upstream").port, self.streams[si as usize].pending_idx as usize);
        let Some((pidx, proxy_ip, list_len, tgt_addr, last_err)) = self.pending_connects[pi].as_ref().and_then(|pc| {
            let hs = pc.proxy.as_ref()?;
            let pidx = hs.proxy_idx as usize;
            let t = pc.addrs.get(pc.addr_next as usize).and_then(|a| *a)
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), pc.port));
            Some((pidx, hs.proxy_addrs.get(pidx).copied(), hs.proxy_addrs.len(), t, pc.last_err))
        }) else { return };
        let Some(proxy_ip) = proxy_ip else {
            if let Some(ref up) = self.upstream { up.note_fail(); }
            return self.close_stream(si, sg, Some(if last_err != 0 { last_err } else { CLOSE_NETWORK }));
        };
        let DialPlan::Upstream(proxy_sa) = plan_dial(tgt_addr, Some(SocketAddr::new(proxy_ip, up_port))) else { unreachable!() };
        let fam = if proxy_sa.is_ipv4() { Family::V4 } else { Family::V6 };
        if !self.acquire_stream_fd() { return self.close_stream(si, sg, Some(CLOSE_THROTTLED)); }
        let slow_rcvbuf = self.slow_client_target_rcvbuf(self.streams[si as usize].conn_idx);
        let target = match self.engine.target_open(fam, None) {
            Ok(t) => {
                if self.limits.small_budget_caps() { sock::apply_small_budget_caps(t.fd(), false); }
                else if let Some(want) = slow_rcvbuf { let _ = sock::set_rcvbuf(t.fd(), want); }
                t
            }
            Err(e) => { self.limits.fd_release(1); return self.upstream_tcp_fail(si, sg, sock::wisp_reason_from_io(&e)); }
        };
        let (fd, sock_slot) = self.install_stream_target(si, sg, target, fam);
        self.streams[si as usize].set_flag(sflags::UPSTREAM_HS);
        if let Some(pc) = self.pending_connects[pi].as_mut() {
            let rem_ms = pc.deadline_ms.saturating_sub(self.now_ms);
            let rem_proxies = list_len.saturating_sub(pidx).max(1) as u64;
            let rem_targets = (pc.addr_count.saturating_sub(pc.addr_next)).max(1) as u64;
            let div = if rem_proxies > 1 { rem_proxies } else { rem_targets };
            let slice = if div > 1 { (rem_ms / div).max(1_000).min(rem_ms) } else { rem_ms };
            if let Some(hs) = pc.proxy.as_mut() {
                hs.step = ProxyStep::TcpConnect; hs.out.clear(); hs.held.clear(); hs.wpos = 0;
                hs.attempt_deadline_ms = self.now_ms.saturating_add(slice);
            }
        }
        match sock::connect_nonblocking(fd, proxy_sa) {
            Ok(true) => self.upstream_begin(si, sg),
            Ok(false) => self.engine.rearm(sock_slot, Dir::Out),
            Err(e) => self.upstream_tcp_fail(si, sg, sock::wisp_reason_from_io(&e)),
        }
    }

    #[cold] #[inline(never)]
    fn upstream_retry(&mut self, si: u32, sg: u32, pi: u32, reason: u8, advance_addr: bool) {
        self.release_stream_socket(si, Some(reason), true);
        self.streams[si as usize].clear_flag(sflags::HAD_ERROR | sflags::IS_V4 | sflags::RDHUP | sflags::URG);
        if let Some(pc) = self.pending_connects[pi as usize].as_mut() {
            pc.last_err = reason;
            if advance_addr {
                pc.addr_next += 1;
                if let Some(hs) = pc.proxy.as_mut() { hs.proxy_idx = 0; }
            } else if let Some(hs) = pc.proxy.as_mut() {
                hs.proxy_idx += 1;
            }
        }
        self.upstream_dial_proxy(si, sg);
    }

    #[cold] #[inline(never)]
    fn upstream_tcp_fail(&mut self, si: u32, sg: u32, reason: u8) {
        let pi = self.streams[si as usize].pending_idx;
        if pi != NIL && self.pending_connects[pi as usize].as_ref().is_some_and(|pc| {
            pc.proxy.as_ref().is_some_and(|hs| (hs.proxy_idx as usize + 1) < hs.proxy_addrs.len()) && self.now_ms < pc.deadline_ms
        }) {
            return self.upstream_retry(si, sg, pi, reason, false);
        }
        if let Some(ref up) = self.upstream { up.note_fail(); }
        self.close_stream(si, sg, Some(reason));
    }

    #[cold] #[inline(never)]
    fn upstream_begin(&mut self, si: u32, sg: u32) {
        let pi = self.streams[si as usize].pending_idx as usize;
        if let Some(pc) = self.pending_connects[pi].as_mut() {
            let up = self.upstream.as_ref().expect("upstream");
            let cur_ip = pc.addrs.get(pc.addr_next as usize).and_then(|a| *a).map(|a| a.ip());
            if let Some(hs) = pc.proxy.as_mut() {
                (hs.step, hs.out) = match up.kind {
                    upstream::Kind::Socks5 if self.cfg.upstream_pipeline => {
                        let dest = match &hs.name {
                            Some(n) => upstream::Dest::Name(n),
                            None => upstream::Dest::Ip(cur_ip.expect("ip")),
                        };
                        (ProxyStep::SocksMethod, upstream::socks_pipeline_request(up.socks_auth.as_deref(), dest, pc.port))
                    }
                    upstream::Kind::Socks5 => (ProxyStep::SocksMethod, upstream::socks_greeting(up.socks_auth.is_some()).to_vec()),
                    upstream::Kind::Http => (ProxyStep::HttpReply, upstream::http_request(cur_ip.expect("http ip"), pc.port, up.http_auth.as_deref())),
                };
                hs.wpos = 0;
            }
        }
        self.streams[si as usize].clear_flag(sflags::RDHUP);
        self.upstream_io(si, sg, Ev(0));
        if self.stream_alive(si, sg) && self.streams[si as usize].state == StreamState::Open {
            self.flush_stream_pending(si, sg, false);
            if self.stream_alive(si, sg) { self.read_target(si, sg); }
        }
    }

    #[cold] #[inline(never)]
    fn on_upstream_event(&mut self, si: u32, sg: u32, fd: RawFd, ev: Ev) {
        let pi = self.streams[si as usize].pending_idx;
        let Some(step) = self.pending_connects.get(pi as usize).and_then(|p| p.as_ref()).and_then(|pc| pc.proxy.as_ref()).map(|h| h.step) else {
            return self.close_stream(si, sg, Some(CLOSE_NETWORK));
        };
        if step == ProxyStep::TcpConnect {
            match check_connect_event::<E>(fd, ev) {
                None => {}
                Some(Ok(())) => self.upstream_begin(si, sg),
                Some(Err(reason)) => self.upstream_tcp_fail(si, sg, reason),
            }
            return;
        }
        self.upstream_io(si, sg, ev);
        if self.stream_alive(si, sg) && self.streams[si as usize].state == StreamState::Open {
            if (ev.has(Ev::RDHUP) || ev.has(Ev::HUP) || ev.has(Ev::ERR)) && sock::peer_closed(fd) {
                self.streams[si as usize].set_flag(sflags::RDHUP);
            }
            if !self.streams[si as usize].pend_is_empty() {
                self.flush_stream_pending(si, sg, false);
                if !self.stream_alive(si, sg) { return; }
            }
            self.read_target(si, sg);
        }
    }

    #[cold] #[inline(never)]
    fn upstream_io(&mut self, si: u32, sg: u32, ev: Ev) {
        let hup = ev.has(Ev::RDHUP) || ev.has(Ev::HUP) || ev.has(Ev::ERR);
        let mut buf = [0u8; upstream::HTTP_HEAD_MAX];
        loop {
            let Some((fd, sock_slot)) = self.stream_target(si) else { return };
            let pi = self.streams[si as usize].pending_idx as usize;
            // A split reply's bytes are held in `ProxyHs::held` (`Need` proves every peeked byte is reply), so a
            // level-triggered engine never wakes on them again; the target's first bytes stay in the kernel.
            let (step, held) = {
                let Some(hs) = self.pending_connects[pi].as_mut().and_then(|pc| pc.proxy.as_mut()) else { return };
                while hs.wpos < hs.out.len() {
                    match sock::send_flags(fd, &hs.out[hs.wpos..], 0) {
                        Ok(Some(0)) | Err(_) => return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false),
                        Ok(Some(n)) => hs.wpos += n,
                        Ok(None) => { self.engine.rearm(sock_slot, Dir::Out); return; }
                    }
                }
                buf[..hs.held.len()].copy_from_slice(&hs.held);
                (hs.step, hs.held.len())
            };
            let cap = if step == ProxyStep::HttpReply { upstream::HTTP_HEAD_MAX } else { 262 };
            let got = match sock::recv_peek(fd, &mut buf[held..cap]) {
                ReadOutcome::Bytes(n) => n,
                ReadOutcome::WouldBlock => 0,
                _ => return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false),
            };
            let (auth, b) = (self.upstream.as_ref().is_some_and(|u| u.socks_auth.is_some()), &buf[..held + got]);
            let parsed = match step {
                ProxyStep::SocksMethod => upstream::socks_method(b, auth),
                ProxyStep::SocksAuth => upstream::socks_auth_reply(b),
                ProxyStep::SocksReply => upstream::socks_reply(b),
                ProxyStep::HttpReply => upstream::http_reply(b),
                ProxyStep::TcpConnect => return,
            };
            match parsed {
                upstream::Parsed::Need if got > 0 => {
                    if !sock::recv_discard(fd, got) { return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false); }
                    if let Some(hs) = self.pending_connects[pi].as_mut().and_then(|pc| pc.proxy.as_mut()) { hs.held.extend_from_slice(&buf[held..held + got]); }
                }
                upstream::Parsed::Need if hup && sock::peer_closed(fd) => return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false),
                upstream::Parsed::Need => {
                    self.engine.rearm(sock_slot, Dir::In);
                    return;
                }
                upstream::Parsed::Fail { reason, retry } => return self.upstream_fail(si, sg, reason, retry, false),
                upstream::Parsed::Done { len, val } => {
                    if len < held || !sock::recv_discard(fd, len - held) { return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false); }
                    let up = self.upstream.as_ref().expect("upstream");
                    let pc = self.pending_connects[pi].as_mut().unwrap();
                    let (port, cur_ip) = (pc.port, pc.addrs.get(pc.addr_next as usize).and_then(|a| *a).map(|a| a.ip()));
                    let hs = pc.proxy.as_mut().unwrap();
                    hs.held.clear();
                    match (step, val) {
                        (ProxyStep::SocksMethod, val) if self.cfg.upstream_pipeline => {
                            if up.socks_auth.is_some() && val != 2 {
                                return self.upstream_fail(si, sg, CLOSE_NETWORK, false, false);
                            }
                            hs.step = if val == 2 { ProxyStep::SocksAuth } else { ProxyStep::SocksReply };
                            hs.out.clear();
                        }
                        (ProxyStep::SocksAuth, _) if self.cfg.upstream_pipeline => {
                            hs.step = ProxyStep::SocksReply;
                            hs.out.clear();
                        }
                        (ProxyStep::SocksMethod, 2) => { hs.step = ProxyStep::SocksAuth; hs.out = up.socks_auth.clone().expect("offered"); }
                        (ProxyStep::SocksMethod, _) | (ProxyStep::SocksAuth, _) => {
                            hs.step = ProxyStep::SocksReply;
                            hs.out = match &hs.name {
                                Some(n) => upstream::socks_request(upstream::Dest::Name(n), port),
                                None => upstream::socks_request(upstream::Dest::Ip(cur_ip.expect("ip")), port),
                            };
                        }
                        (ProxyStep::SocksReply, _) | (ProxyStep::HttpReply, _) => {
                            up.note_ok();
                            self.streams[si as usize].clear_flag(sflags::UPSTREAM_HS | sflags::RDHUP | sflags::FALLBACK);
                            self.promote_connected(si);
                            return;
                        }
                        (ProxyStep::TcpConnect, _) => return,
                    }
                    hs.wpos = 0;
                }
            }
        }
    }

    #[cold] #[inline(never)]
    fn upstream_fail(&mut self, si: u32, sg: u32, reason: u8, retry: bool, proxy_side: bool) {
        let pi = self.streams[si as usize].pending_idx;
        if retry && pi != NIL {
            if let Some(pc) = self.pending_connects[pi as usize].as_ref().filter(|pc| self.now_ms < pc.deadline_ms) {
                let more_proxy = pc.proxy.as_ref().is_some_and(|hs| (hs.proxy_idx as usize + 1) < hs.proxy_addrs.len());
                let more_addr = pc.proxy.as_ref().is_some_and(|hs| hs.name.is_none()) && (pc.addr_next + 1) < pc.addr_count;
                if more_addr && !(proxy_side && more_proxy) {
                    return self.upstream_retry(si, sg, pi, reason, true);
                }
                if proxy_side && more_proxy {
                    return self.upstream_retry(si, sg, pi, reason, false);
                }
            }
        }
        let step = self.pending_connects.get(pi as usize).and_then(|p| p.as_ref()).and_then(|pc| pc.proxy.as_ref()).map(|h| h.step);
        if !retry || (proxy_side && !matches!(step, Some(ProxyStep::SocksReply | ProxyStep::HttpReply))) {
            if let Some(ref up) = self.upstream { up.note_fail(); }
        }
        self.close_stream(si, sg, Some(reason));
    }

    fn finalize_new_connecting(&mut self) {
        if self.new_connecting.is_empty() {
            return;
        }
        let dl = self.now_ms + self.cfg.connect_timeout_ms;
        let mut i = 0;
        while i < self.new_connecting.len() {
            let (si, sg, dst_addr) = self.new_connecting[i];
            i += 1;
            if !self.stream_alive(si, sg) {
                continue;
            }
            if self.streams[si as usize].state != StreamState::Connecting {
                continue;
            }
            let pi = self.streams[si as usize].pending_idx;
            match self.pending_connects.get_mut(pi as usize).and_then(|p| p.as_mut()) {
                Some(pc) if pc.deadline_ms == u64::MAX => pc.deadline_ms = dl,
                Some(_) => {}
                None => {
                    let pc_idx = self.alloc_pending(PendingConnect::single(si, sg, dst_addr, dl));
                    self.streams[si as usize].pending_idx = pc_idx;
                }
            }
            let sock_idx = self.streams[si as usize].sock_idx;
            if sock_idx != NIL {
                if let Some(t) = self.sock_slots[sock_idx as usize].target.as_ref() {
                    let sock_slot = t.slot();
                    self.engine.rearm(sock_slot, Dir::Out);
                }
            }
        }
        self.new_connecting.clear();
    }

    // ---- Staged Upload Writev, 3-Level Pend Caps & Credit v2 ----

    #[inline(always)]
    fn begin_data_packet(&mut self, si: u32, sg: u32, data_len: usize) {
        if si == NIL || !self.stream_alive(si, sg) {
            return;
        }
        let s = &mut self.streams[si as usize];
        s.since += 1;
        s.u_recv += 1;
        s.u_bytes += data_len as u64;
        let len32 = data_len as u32;
        if len32 > s.u_pmax {
            s.u_pmax = len32;
            s.next_grant_since = 0;
        }
        if s.u_bound_rem > 0 {
            s.u_bound_rem -= 1;
        } else {
            let cidx = self.ensure_credit(si);
            let (recv, bytes, pmax) = {
                let s = &self.streams[si as usize];
                (s.u_recv, s.u_bytes, s.u_pmax)
            };
            let cs = &mut self.credits[cidx as usize];
            cs.sync_from_stream(recv, bytes, pmax);
            cs.viol += 1;
        }
    }

    /// Unmask and route one unfragmented Wisp DATA frame from `scratch[*pos..end]`.
    /// Returns `true` when the frame continues beyond `end` (cursor parked in `InData`).
    #[inline(always)]
    fn dispatch_data_frame(
        &mut self,
        ci: u32,
        pos: &mut usize,
        end: usize,
        sid: u32,
        data_len: usize,
        dmask: [u8; 4],
    ) -> bool {
        let (si, sg) = self.stream_table.get_or_nil(ci, sid);
        if si != NIL && self.streams[si as usize].has_flag(sflags::IS_UDP) && self.stream_alive(si, sg) {
            return self.udp_data(ci, pos, end, (si, sg, sid), data_len, dmask);
        }
        // Reserve 1 packet BEFORE forwarding any bytes so over-credit checks
        // apply on the very first chunk of a streaming frame.
        self.begin_data_packet(si, sg, data_len);
        if data_len == 0 {
            self.maybe_grant_credit(si, sg);
            return false;
        }
        let take = data_len.min(end - *pos);
        unmask_in_place(&mut self.scratch.as_mut_slice()[*pos..*pos + take], dmask);
        let data_start = *pos;
        *pos += take;
        if si != NIL && self.stream_alive(si, sg) {
            self.stats.add(st::UP_BYTES, take as u64);
            let s = &self.streams[si as usize];
            if take == data_len
                && data_len <= 1024
                && s.up_bucket == NO_BUCKET
                && s.state == StreamState::Open
                && s.pend_is_empty()
                && *pos == end
                && !self.in_tls_batch
            {
                self.send_scratch_range(si, sg, data_start, *pos);
            } else {
                self.stage_upload(si, sg, data_start, *pos);
            }
        }
        if take < data_len {
            self.conns[ci as usize].cursor = ParseCursor::InData {
                sid, stream_idx: si, stream_gen: sg,
                rem: (data_len - take) as u32, total_len: data_len as u32,
                mask: rot_mask(dmask, take),
            };
            return true;
        }
        false
    }

    #[inline]
    fn send_scratch_range(&mut self, si: u32, sg: u32, start: usize, end: usize) {
        self.send_upload(si, sg, Src::Scratch(start, end));
    }

    #[inline(always)]
    fn stream_target(&self, si: u32) -> Option<(RawFd, Slot)> {
        let sock_idx = self.streams[si as usize].sock_idx;
        if sock_idx == NIL {
            return None;
        }
        self.sock_slots[sock_idx as usize].target.as_ref().map(|t| (t.fd(), t.slot()))
    }

    /// Send now when open (or optimistically while connecting, except hostname streams that may still fall back).
    #[inline(always)]
    fn can_send(&self, si: u32) -> bool {
        let s = &self.streams[si as usize];
        s.pend_is_empty()
            && (s.state == StreamState::Open
                || (E::OPTIMISTIC_CONNECT_SEND
                    && s.state == StreamState::Connecting
                    && !s.has_flag(sflags::FALLBACK | sflags::UPSTREAM_HS)))
    }

    #[cold]
    fn fail_stream(&mut self, si: u32, sg: u32, reason: u8) {
        self.streams[si as usize].set_flag(sflags::HAD_ERROR);
        self.close_stream(si, sg, Some(reason));
    }

    /// Upload bytes to the target: send until `EAGAIN`, spill the rest into `pend` (also while `Resolving`).
    fn send_upload(&mut self, si: u32, sg: u32, src: Src<'_>) {
        let target = self.stream_target(si);
        if target.is_none() && self.streams[si as usize].state != StreamState::Resolving { return; }
        let (len, mut off) = (src.get(&self.scratch).len(), 0usize);
        if let Some((fd, sock_slot)) = target.filter(|_| self.can_send(si)) {
            let mut promoted = self.streams[si as usize].state == StreamState::Open;
            while off < len {
                match sock::send_flags(fd, &src.get(&self.scratch)[off..], 0) {
                    Ok(Some(0)) => return self.fail_stream(si, sg, CLOSE_NETWORK),
                    Ok(Some(wrote)) => {
                        if !promoted { promoted = true; self.promote_connected(si); }
                        self.streams[si as usize].set_flag(sflags::HAS_WRITTEN | sflags::WROTE_SINCE_READ);
                        off += wrote;
                    }
                    Ok(None) => { self.engine.rearm(sock_slot, Dir::Out); break; }
                    Err(e) => return self.fail_stream(si, sg, sock::wisp_reason_from_io(&e)),
                }
            }
        }
        if off < len && !self.spill_upload_pend(si, sg, src, off, target.map(|t| t.1)) {
            return;
        }
        self.after_stream_write(si, sg);
    }

    #[cold] #[inline(never)]
    fn spill_upload_pend(&mut self, si: u32, sg: u32, src: Src<'_>, off: usize, slot: Option<Slot>) -> bool {
        let tail_len = src.get(&self.scratch).len() - off;
        if !self.check_pend_caps_before_append(si, sg, tail_len) { return false; }
        let before = self.pool.live_blocks();
        let mut pend = self.streams[si as usize].pend();
        let ok = pend.try_push_slice(&mut self.pool, &src.get(&self.scratch)[off..]);
        let added = self.pool.live_blocks() - before;
        self.store_pend(si, sg, pend, ok, added, slot)
    }

    fn note_pend_added(&mut self, si: u32, was_empty: bool, added: usize) {
        let s = &mut self.streams[si as usize];
        if was_empty && !s.pend_is_empty() {
            s.last_pend_progress_ms = self.now_ms as u32;
            s.pend_drained_win = 0;
        }
        if added > 0 {
            s.pend_blocks = s.pend_blocks.saturating_add(added as u16);
            if s.is_preopen() {
                let ci = s.conn_idx;
                self.preopen_pend_blocks += added;
                self.conns[ci as usize].preopen_pend_blocks = self.conns[ci as usize].preopen_pend_blocks.saturating_add(added as u8);
            }
        }
    }

    #[inline]
    fn release_preopen_pend(&mut self, ci: u32, cg: u32, pblks: usize) {
        if pblks > 0 {
            self.preopen_pend_blocks = self.preopen_pend_blocks.saturating_sub(pblks);
            if self.conn_alive(ci, cg) {
                let c = &mut self.conns[ci as usize];
                c.preopen_pend_blocks = c.preopen_pend_blocks.saturating_sub(pblks as u8);
                if c.has_flag(cflags::HPAUSED) { self.recheck_pend_pause(ci, false); }
            }
        }
    }

    /// Commit a grown `pend` (`ok == false`: pool cap hit -> close 0x49); re-arm `EPOLLOUT` when a socket exists.
    fn store_pend(&mut self, si: u32, sg: u32, pend: crate::core::blocks::BlockChain, ok: bool, added: usize, slot: Option<Slot>) -> bool {
        let was_empty = self.streams[si as usize].pend_is_empty();
        self.streams[si as usize].set_pend(pend);
        if !ok {
            let (ci, cg) = (self.streams[si as usize].conn_idx, self.streams[si as usize].conn_gen);
            self.close_stream(si, sg, Some(CLOSE_THROTTLED));
            self.recheck_if_paused(ci, cg);
            return false;
        }
        self.note_pend_added(si, was_empty, added);
        if let Some(sl) = slot { self.engine.rearm(sl, Dir::Out); }
        true
    }

    #[inline(always)]
    fn stage_upload(&mut self, si: u32, sg: u32, start: usize, end: usize) {
        if start == end { return; }
        let bidx = self.streams[si as usize].up_bucket;
        if bidx != NO_BUCKET {
            let pos = bidx as usize;
            if self.up_bufs[pos].len == UP_RANGES {
                self.flush_bucket(pos);
                if !self.stream_alive(si, sg) { return; }
                self.streams[si as usize].up_bucket = bidx;
                self.up_bufs[pos].stream_idx = si;
                self.up_bufs[pos].stream_gen = sg;
            }
            let b = &mut self.up_bufs[pos];
            b.ranges[b.len] = (start as u32, end as u32);
            b.len += 1;
            return;
        }
        if self.up_n == UP_BUCKETS { self.flush_all_staged(); }
        let pos = self.up_n;
        self.up_n = pos + 1;
        self.streams[si as usize].up_bucket = pos as u8;
        let b = &mut self.up_bufs[pos];
        b.stream_idx = si;
        b.stream_gen = sg;
        b.ranges[0] = (start as u32, end as u32);
        b.len = 1;
    }

    #[inline]
    fn flush_all_staged(&mut self) {
        let n = self.up_n;
        if n == 0 {
            return;
        }
        for b in 0..n {
            if self.up_bufs[b].len > 0 {
                self.flush_bucket(b);
            }
        }
        self.up_n = 0;
    }

    #[inline(always)]
    fn promote_connected(&mut self, si: u32) {
        let s = &mut self.streams[si as usize];
        let (was_preopen, pblks, ci, cg, is_udp) = (s.is_preopen(), s.pend_blocks as usize, s.conn_idx, s.conn_gen, s.has_flag(sflags::IS_UDP));
        s.state = StreamState::Open;
        if was_preopen { self.release_preopen_pend(ci, cg, pblks); }
        let pc = std::mem::replace(&mut self.streams[si as usize].pending_idx, NIL);
        if pc != NIL {
            if self.upstream.is_none() && !is_udp {
                if let Some(p) = self.pending_connects.get(pc as usize).and_then(|x| x.as_ref()).filter(|p| p.addr_next > 1 && p.had_timeout) {
                    if let (Some(h), Some(sa)) = (p.host_hash, p.addrs[(p.addr_next - 1) as usize]) {
                        self.addr_hints.put((ci, cg, h, p.port), sa.ip(), self.now_ms.saturating_add(ADDR_HINT_TTL_MS).min(p.dns_exp_ms), self.now_ms);
                    }
                }
            }
            self.release_dns_pending(si, pc);
        }
    }

    fn flush_bucket(&mut self, bidx: usize) {
        let (si, sg, len) = (
            self.up_bufs[bidx].stream_idx,
            self.up_bufs[bidx].stream_gen,
            self.up_bufs[bidx].len,
        );
        if len == 0 {
            return;
        }
        self.up_bufs[bidx].len = 0;

        if !self.stream_alive(si, sg) {
            return;
        }
        self.streams[si as usize].up_bucket = NO_BUCKET;
        if self.streams[si as usize].has_flag(sflags::IS_UDP) {
            return self.udp_flush(si, bidx, len);
        }

        // Single-range fast path: direct send without building an iovec array (supports optimistic Connecting).
        if len == 1 {
            let (a, b) = self.up_bufs[bidx].ranges[0];
            self.send_scratch_range(si, sg, a as usize, b as usize);
            return;
        }

        let target = self.stream_target(si);
        if target.is_none() && self.streams[si as usize].state != StreamState::Resolving {
            return;
        }

        // Multi-range path (bulk upload): read directly from `up_bufs[bidx].ranges[ri..len]`
        // (safe because `len = 0` and `up_bucket = NO_BUCKET` prevent any re-entrant reuse).
        let mut ri = 0usize;
        let mut r_off = 0usize;
        if let Some((fd, sock_slot)) = target.filter(|_| self.can_send(si)) {
            let mut promoted = self.streams[si as usize].state == StreamState::Open;
            while ri < len {
                let res = sock::writev_ranges(
                    fd,
                    self.scratch.as_slice(),
                    &self.up_bufs[bidx].ranges[ri..len],
                    r_off,
                );
                match res {
                    Ok(Some(0)) => return self.fail_stream(si, sg, CLOSE_NETWORK),
                    Ok(Some(mut wrote)) => {
                        if !promoted { promoted = true; self.promote_connected(si); }
                        self.streams[si as usize].set_flag(sflags::HAS_WRITTEN | sflags::WROTE_SINCE_READ);
                        let ranges = &self.up_bufs[bidx].ranges;
                        while ri < len && wrote > 0 {
                            let (a, b) = ranges[ri];
                            let rem = (b - a) as usize - r_off;
                            if wrote >= rem { wrote -= rem; ri += 1; r_off = 0; } else { r_off += wrote; wrote = 0; }
                        }
                    }
                    Ok(None) => { self.engine.rearm(sock_slot, Dir::Out); break; }
                    Err(e) => return self.fail_stream(si, sg, sock::wisp_reason_from_io(&e)),
                }
            }
        }

        if ri < len {
            let mut total_add = 0usize;
            for &(a, b) in &self.up_bufs[bidx].ranges[ri..len] {
                total_add += (b - a) as usize;
            }
            total_add -= r_off;
            if !self.check_pend_caps_before_append(si, sg, total_add) {
                return;
            }
            let before = self.pool.live_blocks();
            let mut pend = self.streams[si as usize].pend();
            let ok = (ri..len).all(|k| {
                let (a, b) = self.up_bufs[bidx].ranges[k];
                let off = if k == ri { r_off } else { 0 };
                pend.try_push_slice(&mut self.pool, &self.scratch.as_slice()[a as usize + off..b as usize])
            });
            let added = self.pool.live_blocks() - before;
            if !self.store_pend(si, sg, pend, ok, added, target.map(|t| t.1)) {
                return;
            }
        }
        self.after_stream_write(si, sg);
    }

    #[cfg(test)]
    fn write_stream_direct(&mut self, si: u32, sg: u32, data: &[u8]) {
        if self.stream_alive(si, sg) && !data.is_empty() {
            self.send_upload(si, sg, Src::Bytes(data));
        }
    }

    #[inline]
    fn take_tinfo_budget(&mut self) -> bool {
        if self.tinfo_budget_rem > 0 {
            self.tinfo_budget_rem -= 1;
            true
        } else {
            false
        }
    }

    fn ensure_conn_wan(&mut self, ci: u32) -> u32 {
        let wi = self.conns[ci as usize].seq.wan_idx;
        if wi != NIL {
            return wi;
        }
        let wi = slab_alloc(&mut self.conn_wan, &mut self.free_wan, ConnWan { win_rot_ms: self.now_ms, ..Default::default() });
        self.conns[ci as usize].seq.wan_idx = wi;
        wi
    }

    #[inline]
    fn mark_behind_proxy(&mut self, ci: u32, config_pinned: bool) {
        if (self.conns[ci as usize].xflags & xflags::BEHIND_PROXY) == 0 {
            self.conns[ci as usize].xflags |= xflags::BEHIND_PROXY;
            self.stats.add(st::BEHIND_PROXY, 1);
        }
        if config_pinned {
            let wi = self.ensure_conn_wan(ci);
            if let Some(w) = self.conn_wan[wi as usize].as_mut() {
                w.proxy_hits = u8::MAX;
            }
        }
    }

    #[inline]
    fn conn_r_c_min(&self, ci: u32) -> u64 {
        let c = &self.conns[ci as usize];
        let wi = c.seq.wan_idx;
        if wi == NIL {
            return 0;
        }
        let Some(w) = self.conn_wan.get(wi as usize).and_then(Option::as_ref) else { return 0 };
        let ws_min = match (w.ws_min_cur, w.ws_min_prev) {
            (0, b) => b,
            (a, 0) => a,
            (a, b) => a.min(b),
        } as u64;
        let behind_proxy = (c.xflags & xflags::BEHIND_PROXY) != 0;
        if behind_proxy || w.tcpi_min_rtt == 0 {
            ws_min
        } else if ws_min == 0 {
            w.tcpi_min_rtt as u64
        } else {
            // Direct client: trust kernel tcpi_min_rtt directly (no ws_min/2 bloat inflation).
            (w.tcpi_min_rtt as u64).min(ws_min)
        }
    }

    /// W1: per-upgrade BBR gate (`--tcp-cc auto-bbr` skips loopback, Unix, trusted proxies, PROXY protocol, passthrough;
    /// `--tcp-cc bbr` forces all TCP via listener inheritance on Linux) and W2: config-pinned `BEHIND_PROXY` latch.
    fn maybe_init_wan_cc(&mut self, ci: u32, peer_is_loopback: bool, peer_is_trusted: bool) {
        let (fd, is_unix, proxy_seen) = {
            let c = &self.conns[ci as usize];
            (c.fd, (c.xflags & xflags::IS_UNIX) != 0, c.has_flag(cflags::PROXY_SEEN))
        };
        if is_unix || peer_is_trusted || proxy_seen {
            self.mark_behind_proxy(ci, true);
            if is_unix {
                return;
            }
        }
        let proxy_hop = peer_is_loopback || peer_is_trusted || proxy_seen;
        // One TCP_INFO read for the WAN flag and the BBR gate; a proxy or loopback peer needs neither.
        let rtt = if proxy_hop { None } else { sock::min_rtt_us(fd) };
        if rtt.is_some_and(|r| r >= WAN_MIN_RTT_US) { self.conns[ci as usize].xflags |= xflags::WAN_LEG; }
        if !self.bbr_enabled {
            return;
        }
        match self.cfg.tcp_cc {
            TcpCc::Bbr => {
                if self.listener_bbr || sock::set_tcp_cc_bbr(fd) {
                    self.stats.add(st::BBR_SET, 1);
                }
            }
            TcpCc::AutoBbr if !proxy_hop => {
                if let Some(rtt) = rtt {
                    let wi = self.ensure_conn_wan(ci);
                    if let Some(w) = self.conn_wan[wi as usize].as_mut() {
                        w.tcpi_min_rtt = rtt;
                        w.last_tcpi_ms = (self.now_ms as u32).max(1);
                    }
                    if rtt >= BBR_MIN_RTT_US && sock::set_tcp_cc_bbr(fd) {
                        self.stats.add(st::BBR_SET, 1);
                    }
                }
            }
            _ => {}
        }
    }

    /// W4: latch over-credit mode on first violation, snapshotting solo/multi thresholds and `pend_at_latch`.
    fn latch_over_credit(&mut self, ci: u32, si: u32) {
        if self.streams[si as usize].has_flag(sflags::OVER_CREDIT) {
            return;
        }
        let multi = self.conns[ci as usize].stream_count > 1;
        let max_h = ((self.cfg.pend_stream_cap / 2) / BLOCK_SIZE).clamp(1, 255) as u8;
        let (h_def, l_def) = if multi { (5u8, 3u8) } else { (8u8, 4u8) };
        let h_blk = h_def.min(max_h);
        let l_blk = l_def.min(h_blk.saturating_sub(1).max(1));
        let s = &mut self.streams[si as usize];
        s.set_flag(sflags::OVER_CREDIT);
        s.over_h_blocks = h_blk;
        s.over_l_blocks = l_blk;
        s.pend_at_latch = s.acct;
        self.conns[ci as usize].over_credit_cnt = self.conns[ci as usize].over_credit_cnt.saturating_add(1);
    }

    fn check_pend_caps_before_append(&mut self, si: u32, sg: u32, add: usize) -> bool {
        let (ci, cg, preopen, pend_blocks, extra_blks, already_over, viol, since, allow) = {
            let s = &self.streams[si as usize];
            let viol = if s.credit_idx != NIL { self.credits[s.credit_idx as usize].viol } else { 0 };
            (
                s.conn_idx, s.conn_gen, s.is_preopen(), s.pend_blocks as usize,
                s.pend().extra_blocks_needed(&self.pool, add),
                s.has_flag(sflags::OVER_CREDIT), viol, s.since, s.allow,
            )
        };
        let new_blocks = pend_blocks + extra_blks;
        let (mut want_h, mut want_m) = (false, false);
        if preopen {
            let conn_preopen = self.conns[ci as usize].preopen_pend_blocks as usize + extra_blks;
            let worker_preopen_cap = (self.pool.data_cap_blocks() / 4)
                .min(self.cfg.pend_worker_cap / (4 * BLOCK_SIZE)).max(1);
            if conn_preopen > 2 * PREOPEN_CONN_MAX_BLOCKS
                || self.preopen_pend_blocks + extra_blks > worker_preopen_cap
            {
                self.close_stream(si, sg, Some(CLOSE_THROTTLED));
                return false;
            }
            if conn_preopen > PREOPEN_CONN_MAX_BLOCKS { want_h = true; }
        }
        let (new_stream, add_acct) = (new_blocks * BLOCK_SIZE, extra_blks * BLOCK_SIZE);
        let over_credit = already_over || viol > 0 || since > allow;

        if over_credit {
            self.latch_over_credit(ci, si);
            let (h_over, latch) = {
                let s = &self.streams[si as usize];
                (s.over_h_blocks as usize * BLOCK_SIZE, s.pend_at_latch as usize)
            };
            let read_slack = READ_OVER_CAP.max(self.cur_read_slack);
            if (self.mem_hard_active && new_stream > h_over)
                || new_stream > self.cfg.pend_stream_cap + BIG_FRAME
                || new_stream > latch.max(h_over) + BIG_FRAME + read_slack
            {
                self.close_stream(si, sg, Some(CLOSE_THROTTLED));
                return false;
            }
            if new_stream > h_over { want_h = true; }
        } else if new_stream > self.cfg.pend_stream_cap {
            if new_stream > self.cfg.pend_stream_cap + BIG_FRAME {
                self.close_stream(si, sg, Some(CLOSE_THROTTLED));
                return false;
            }
            want_h = true;
        }
        let slack = if !over_credit && !self.mem_hard_active && !self.limits.small_budget_caps() { PAUSE_SLACK * 2 } else { PAUSE_SLACK };
        let conn_new = self.conns[ci as usize].pend_bytes as usize + add_acct;
        if conn_new > self.cfg.pend_conn_cap {
            if conn_new > self.cfg.pend_conn_cap + slack { self.close_stream(si, sg, Some(CLOSE_THROTTLED)); return false; }
            want_h = true;
        }
        let worker_new = self.pend_total + add_acct;
        if worker_new > self.cfg.pend_worker_cap {
            if worker_new > self.cfg.pend_worker_cap + slack { self.close_stream(si, sg, Some(CLOSE_THROTTLED)); return false; }
            want_m = true;
        }
        if want_h { self.set_hpaused(ci); }
        if want_m { self.set_mpaused(ci, cg); }
        true
    }

    fn set_hpaused(&mut self, ci: u32) {
        let c = &mut self.conns[ci as usize];
        if !c.has_flag(cflags::HPAUSED) {
            if !c.has_flag(cflags::MPAUSED) { c.pause_since_ms = self.now_ms as u32; }
            c.set_flag(cflags::HPAUSED);
        }
    }

    fn set_mpaused(&mut self, ci: u32, cg: u32) {
        let c = &mut self.conns[ci as usize];
        if !c.has_flag(cflags::MPAUSED) {
            if !c.has_flag(cflags::HPAUSED) { c.pause_since_ms = self.now_ms as u32; }
            c.set_flag(cflags::MPAUSED);
            self.pend_paused.push((ci, cg));
        }
    }

    /// Account carry/fragment block-granularity bytes without mutating per-stream `over_streams`.
    fn aux_account(&mut self, ci: u32, add: usize, sub: usize) {
        self.pend_total = self.pend_total.saturating_add(add).saturating_sub(sub);
        let c = &mut self.conns[ci as usize];
        if c.state == ConnState::Free {
            if sub > add {
                self.resume_pend_paused_if_ready();
            }
            return;
        }
        c.pend_bytes = (c.pend_bytes as usize).saturating_add(add).saturating_sub(sub) as u32;
        self.recheck_pend_pause(ci, add > sub);
    }

    /// Account per-stream `pend` byte transitions (`sflags::PEND_HELD` owns `over_streams` 1:1).
    fn pend_account(&mut self, ci: u32, si: u32, new: usize, old: usize) {
        self.pend_total = self.pend_total.saturating_add(new).saturating_sub(old);
        if !self.conn_alive(ci, self.streams[si as usize].conn_gen) {
            self.streams[si as usize].clear_flag(sflags::PEND_HELD);
            if old > new {
                self.resume_pend_paused_if_ready();
            }
            return;
        }
        let (hi, lo, was_held) = {
            let s = &self.streams[si as usize];
            let (hi, lo) = if s.has_flag(sflags::OVER_CREDIT) {
                (s.over_h_blocks as usize * BLOCK_SIZE, s.over_l_blocks as usize * BLOCK_SIZE)
            } else {
                let rm = self.cfg.pend_stream_cap / 4 * 3;
                (rm, rm)
            };
            (hi, lo, s.has_flag(sflags::PEND_HELD))
        };
        let now_held = if was_held { new > lo } else { new > hi };
        let c = &mut self.conns[ci as usize];
        c.pend_bytes = (c.pend_bytes as usize).saturating_add(new).saturating_sub(old) as u32;
        if !was_held && now_held {
            self.streams[si as usize].set_flag(sflags::PEND_HELD);
            c.over_streams = c.over_streams.saturating_add(1);
        } else if was_held && !now_held {
            self.streams[si as usize].clear_flag(sflags::PEND_HELD);
            c.over_streams = c.over_streams.saturating_sub(1);
        }
        self.recheck_pend_pause(ci, new > old);
    }

    fn clear_pause_flag(&mut self, ci: u32, cg: u32, flag: u16) {
        let c = &mut self.conns[ci as usize];
        c.clear_flag(flag);
        if !c.has_flag(cflags::HPAUSED | cflags::MPAUSED) { c.pause_since_ms = 0; }
        if c.has_flag(cflags::READABLE) { self.enqueue_client_ready(ci, cg); }
    }

    fn resume_pend_paused_if_ready(&mut self) {
        if !self.mem_hard_active
            && self.pend_total <= self.cfg.pend_worker_cap / 4 * 3
            && !self.pend_paused.is_empty()
        {
            for (pci, pcg) in std::mem::take(&mut self.pend_paused) {
                if self.conn_alive(pci, pcg) && self.conns[pci as usize].has_flag(cflags::MPAUSED) {
                    self.clear_pause_flag(pci, pcg, cflags::MPAUSED);
                }
            }
        }
    }

    #[inline]
    fn recheck_if_paused(&mut self, ci: u32, cg: u32) {
        if self.conn_alive(ci, cg) && self.conns[ci as usize].has_flag(cflags::HPAUSED | cflags::MPAUSED) { self.recheck_pend_pause(ci, false); }
    }

    fn recheck_pend_pause(&mut self, ci: u32, grew: bool) {
        let c = &self.conns[ci as usize];
        let cg = c.gen;
        if !grew && c.has_flag(cflags::HPAUSED) && c.over_streams == 0
            && (c.pend_bytes as usize) <= self.cfg.pend_conn_cap / 4 * 3
            && (c.preopen_pend_blocks as usize) <= PREOPEN_CONN_MAX_BLOCKS / 4 * 3
        {
            self.clear_pause_flag(ci, cg, cflags::HPAUSED);
        }
        if grew {
            if self.pend_total > self.cfg.pend_worker_cap { self.set_mpaused(ci, cg); }
        } else {
            if self.conns[ci as usize].has_flag(cflags::MPAUSED) && self.conns[ci as usize].pend_bytes == 0 {
                self.clear_pause_flag(ci, cg, cflags::MPAUSED);
                self.pend_paused.retain(|&(i, _)| i != ci);
            }
            self.resume_pend_paused_if_ready();
        }
    }

    fn flush_stream_pending(&mut self, si: u32, sg: u32, from_probe: bool) {
        if !self.stream_alive(si, sg) || self.streams[si as usize].pend_is_empty() {
            return;
        }
        let sock_idx = self.streams[si as usize].sock_idx;
        if sock_idx == NIL {
            return;
        }
        let (fd, sock_slot) = match self.sock_slots[sock_idx as usize].target.as_ref() {
            Some(t) => (t.fd(), t.slot()),
            None => return,
        };
        let before = self.pool.live_blocks();
        let mut pend = self.streams[si as usize].pend();
        let res = pend.writev_to(&mut self.pool, fd);
        let freed = before - self.pool.live_blocks();
        let (preopen, ci, cg) = {
            let s = &mut self.streams[si as usize];
            s.set_pend(pend);
            if freed > 0 { s.pend_blocks = s.pend_blocks.saturating_sub(freed as u16); }
            (s.is_preopen(), s.conn_idx, s.conn_gen)
        };
        if preopen { self.release_preopen_pend(ci, cg, freed); }
        match res {
            Ok((sent, would_block)) => {
                if sent > 0 {
                    let contested = self.cfg.public_preset
                        && (self.pend_total > self.cfg.pend_worker_cap / 2 || self.mem_soft_active);
                    let s = &mut self.streams[si as usize];
                    s.set_flag(sflags::HAS_WRITTEN | sflags::WROTE_SINCE_READ);
                    s.pend_drained_win = s.pend_drained_win.saturating_add(sent as u32);
                    let floor = if contested {
                        if s.has_flag(sflags::OVER_CREDIT) { MIN_DRAIN_OVER } else { MIN_DRAIN_INCRED }
                    } else if from_probe {
                        PROBE_MIN_DRAIN
                    } else {
                        1
                    };
                    if s.pend_drained_win >= floor || pend.is_empty() {
                        s.last_pend_progress_ms = self.now_ms as u32;
                        s.pend_drained_win = 0;
                    }
                }
                if would_block && !pend.is_empty() {
                    self.engine.rearm(sock_slot, Dir::Out);
                }
                self.after_stream_write(si, sg);
            }
            Err(e) => self.fail_stream(si, sg, sock::wisp_reason_from_io(&e)),
        }
    }

    #[inline]
    fn after_stream_write(&mut self, si: u32, sg: u32) {
        if !self.stream_alive(si, sg) {
            return;
        }
        let s = &self.streams[si as usize];
        if s.pend_is_empty() && s.has_flag(sflags::CLIENT_CLOSED) { return self.close_stream(si, sg, None); }
        if s.pend_is_empty()
            && s.acct == 0
            && s.since < s.next_grant_since
            && s.has_flag(sflags::CREDIT_EASED)
        {
            return;
        }
        let new_acct = if s.pend_is_empty() { 0 } else { s.pend_blocks as usize * BLOCK_SIZE };
        let ci = s.conn_idx;
        let old = std::mem::replace(&mut self.streams[si as usize].acct, new_acct as u32) as usize;
        if self.streams[si as usize].has_flag(sflags::OVER_CREDIT) {
            let cur = self.streams[si as usize].acct;
            self.streams[si as usize].pend_at_latch = self.streams[si as usize].pend_at_latch.min(cur);
        }
        if new_acct != old {
            self.pend_account(ci, si, new_acct, old);
        }
        if !self.streams[si as usize].has_flag(sflags::CLIENT_CLOSED) { self.maybe_grant_credit(si, sg); }
    }

    fn maybe_grant_credit(&mut self, si: u32, sg: u32) {
        if si == NIL || !self.stream_alive(si, sg) {
            return;
        }
        let (state, ci, cg, sid, backlog, since, credit, parked, u_recv, u_bytes, u_pmax) = {
            let s = &self.streams[si as usize];
            (
                s.state, s.conn_idx, s.conn_gen, s.sid, s.pend_len(), s.since, s.credit,
                s.park != Park::Run, s.u_recv, s.u_bytes, s.u_pmax,
            )
        };
        if !matches!(state, StreamState::Open | StreamState::Connecting)
            || u_recv == 0
            || self.streams[si as usize].has_flag(sflags::CLIENT_CLOSED)
            || !self.conn_alive(ci, cg)
            || self.conns[ci as usize].state != ConnState::Ws
        {
            return;
        }
        let is_new = self.streams[si as usize].credit_idx == NIL;
        let cidx = self.ensure_credit(si);
        if is_new {
            let cs = &mut self.credits[cidx as usize];
            cs.has_mark = true;
            cs.mark_us = self.now_us;
            cs.mark_cons = 0;
            cs.mark_bytes = 0;
            cs.mark_recv = 0;
        }
        self.credits[cidx as usize].sync_from_stream(u_recv, u_bytes, u_pmax);

        self.credits[cidx as usize].backlog(backlog as u64, PEND_LOW as u64);
        if backlog < PEND_LOW {
            self.streams[si as usize].set_flag(sflags::CREDIT_EASED);
        } else {
            self.streams[si as usize].clear_flag(sflags::CREDIT_EASED);
        }
        let active = self.conns[ci as usize].seq.credit_active(self.now_ms as u32);
        let wan = self.conn_r_c_min(ci) >= WAN_MIN_RTT_US as u64;
        if is_new && active && wan {
            if let Some(p) = self.conns[ci as usize].seq.after_continue(self.now_ms as u32, self.now_us as u32) {
                let _ = self.push_seq_ping(ci, p);
                if !self.stream_alive(si, sg) {
                    return;
                }
            }
        }
        let grant_n = if active {
            let cap = (self.cfg.pend_stream_cap - self.cfg.pend_stream_cap / 16) as u64;
            match self.credits[cidx as usize].grant(backlog as u64, since, credit, cap, wan) {
                Grant::Continue(n) => {
                    if parked {
                        self.streams[si as usize].set_flag(sflags::PACE_HELD);
                        return;
                    }
                    let was_held = self.streams[si as usize].has_flag(sflags::PACE_RELEASED);
                    self.streams[si as usize].clear_flag(sflags::PACE_RELEASED);
                    if !was_held && since >= credit {
                        self.credits[cidx as usize].starved = true;
                    }
                    n
                }
                Grant::Probe => {
                    let (pseq, emit) = self.conns[ci as usize]
                        .seq
                        .probe(self.now_ms as u32, self.now_us as u32);
                    self.credits[cidx as usize].probe = pseq;
                    self.credits[cidx as usize].probe_recv = self.credits[cidx as usize].recv;
                    if let Some(p) = emit {
                        let _ = self.push_seq_ping(ci, p);
                    }
                    return;
                }
                Grant::No => {
                    let thr = self.credits[cidx as usize]
                        .min_grant_since(true, wan, self.cfg.initial_credit, credit);
                    self.streams[si as usize].next_grant_since = thr;
                    return;
                }
            }
        } else {
            let init = self.cfg.initial_credit;
            let half_base = (credit.min(init) / 2).max(1);
            let half = if (u_pmax as u64) < 8192 { half_base.clamp(1, 32) } else { half_base };
            if since >= half && backlog < PEND_LOW {
                if parked {
                    self.streams[si as usize].set_flag(sflags::PACE_HELD);
                    return;
                }
                self.streams[si as usize].clear_flag(sflags::PACE_RELEASED);
                if (u_pmax as u64) < 8192 {
                    let pkt = (u_bytes / u_recv.max(1)).max(256);
                    let big = (u_pmax as u64).max(pkt);
                    let cap = (self.cfg.pend_stream_cap - self.cfg.pend_stream_cap / 16) as u64;
                    let hi = (cap / (2 * big)).max(1);
                    (CREDIT_WINIT / pkt).clamp(init.min(1024) as u64, 1024).min(hi) as u32
                } else {
                    init
                }
            } else {
                self.streams[si as usize].next_grant_since = half;
                return;
            }
        };

        if !self.push_wisp_ctrl(ci, PKT_CONTINUE, sid, &grant_n.to_le_bytes()) {
            return;
        }
        let (ep, emit_ping) = {
            let seq = &mut self.conns[ci as usize].seq;
            let ep = seq.epoch();
            let p = if seq.out_seq == 0 {
                seq.after_continue(self.now_ms as u32, self.now_us as u32)
            } else {
                seq.flags |= seqflags::CREDIT_WAIT;
                None
            };
            (ep, p)
        };
        if let Some(p) = emit_ping {
            let _ = self.push_seq_ping(ci, p);
        }
        if !self.stream_alive(si, sg) {
            return;
        }
        self.credits[cidx as usize].pushed(ep, grant_n);
        let thr = self.credits[cidx as usize].min_grant_since(active, wan, self.cfg.initial_credit, grant_n);
        let brem = self.credits[cidx as usize].bound_rem();
        let s = &mut self.streams[si as usize];
        s.allow = grant_n.saturating_add(s.allow.saturating_sub(s.since));
        s.since = 0;
        s.credit = grant_n;
        s.next_grant_since = thr;
        s.u_bound_rem = brem;
    }

    fn credit_on_pong(&mut self, ci: u32, seq: u32, rtt_us: u64, was_clean: bool) {
        let (cg, fd, is_unix, peer_loopback) = {
            let c = &self.conns[ci as usize];
            (c.gen, c.fd, (c.xflags & xflags::IS_UNIX) != 0, c.identity.ip().to_canonical().is_loopback())
        };
        // Collect live streams and count active uploaders BEFORE updating RTT/proxy state.
        self.pong_streams.clear();
        let mut active_up = 0u32;
        let mut cur = self.conns[ci as usize].streams_head;
        while cur != NIL {
            let s = &self.streams[cur as usize];
            if !s.has_flag(sflags::CLIENT_CLOSED) {
                self.pong_streams.push((cur, s.gen));
                let mark_recv = if s.credit_idx != NIL { self.credits[s.credit_idx as usize].mark_recv } else { 0 };
                if !s.pend_is_empty() || s.u_recv > mark_recv { active_up += 1; }
            }
            cur = s.next_in_conn;
        }
        let siblings = active_up > 1;
        let now32 = self.now_ms as u32;
        let wi = self.ensure_conn_wan(ci);
        let rtt32 = rtt_us.clamp(1, u32::MAX as u64) as u32;
        let mut need_k = false;
        {
            let w = self.conn_wan[wi as usize].as_mut().unwrap();
            if self.now_ms.saturating_sub(w.win_rot_ms) >= 10_000 {
                w.ws_min_prev = w.ws_min_cur;
                w.ws_min_cur = 0;
                w.win_rot_ms = self.now_ms;
            }
            w.srtt_ws = if w.srtt_ws == 0 { rtt32 } else { ((w.srtt_ws as u64 * 3 + rtt_us) / 4) as u32 };
            if !is_unix && (w.last_tcpi_ms == 0 || now32.wrapping_sub(w.last_tcpi_ms) >= 1_000) {
                need_k = true;
            }
        }
        if need_k && self.take_tinfo_budget() {
            if let Some(k_rtt) = sock::min_rtt_us(fd) {
                let w = self.conn_wan[wi as usize].as_mut().unwrap();
                w.tcpi_min_rtt = k_rtt;
                w.last_tcpi_ms = now32.max(1);
            }
        }
        // Feed ws_min only from idle-clean PONGs, or from TIOCOUTQ==0 PONGs on known proxy / < 2 ms local hops
        // (and bootstrap PONG #1), preventing bloated-FIFO queueing from inflating direct-client RTT floors.
        let (srtt_ws, latch_proxy) = {
            let behind_now = (self.conns[ci as usize].xflags & xflags::BEHIND_PROXY) != 0;
            let w = self.conn_wan[wi as usize].as_mut().unwrap();
            let local_hop = is_unix
                || behind_now
                || (w.tcpi_min_rtt > 0 && w.tcpi_min_rtt < WAN_MIN_RTT_US && (active_up == 0 || peer_loopback));
            let clean_idle = was_clean && active_up == 0;
            if clean_idle
                || (was_clean && local_hop)
                || (w.ws_min_cur == 0 && w.ws_min_prev == 0)
                || (w.ws_min_cur > 0 && rtt32 < w.ws_min_cur)
            {
                w.ws_min_cur = if w.ws_min_cur == 0 { rtt32 } else { w.ws_min_cur.min(rtt32) };
            }
            let ws_min = match (w.ws_min_cur, w.ws_min_prev) {
                (0, b) => b,
                (a, 0) => a,
                (a, b) => a.min(b),
            }.max(1) as u64;
            let mut latch = false;
            if !is_unix && w.proxy_hits != u8::MAX && was_clean && w.tcpi_min_rtt > 0 {
                let gap = ws_min > (w.tcpi_min_rtt as u64).saturating_mul(2).saturating_add(5_000);
                if w.tcpi_min_rtt >= WAN_MIN_RTT_US || !gap {
                    w.proxy_hits = 0;
                    self.conns[ci as usize].xflags &= !xflags::BEHIND_PROXY;
                } else if active_up == 0 || peer_loopback {
                    w.proxy_hits = w.proxy_hits.saturating_add(1).min(u8::MAX - 1);
                    if w.proxy_hits >= 3 { latch = true; }
                }
            }
            (w.srtt_ws as u64, latch)
        };
        if is_unix {
            self.mark_behind_proxy(ci, true);
        } else if latch_proxy {
            self.mark_behind_proxy(ci, false);
        }
        let r_c_min = self.conn_r_c_min(ci).max(1);
        let wan = r_c_min >= WAN_MIN_RTT_US as u64;
        let (r_c_op, r_c_est) = if !wan {
            (rtt_us.max(1), rtt_us.max(1))
        } else {
            let cap_rtt = r_c_min.saturating_mul(3) / 2;
            (srtt_ws.min(cap_rtt).max(1), rtt_us.min(cap_rtt).max(1))
        };

        let n = self.pong_streams.len();
        for i in 0..n {
            let (si, sg) = self.pong_streams[i];
            if self.stream_alive(si, sg) {
                let (u_recv, u_bytes, u_pmax, backlog, existing_cidx, is_open, is_udp) = {
                    let s = &mut self.streams[si as usize];
                    s.clear_flag(sflags::CREDIT_EASED);
                    s.next_grant_since = 0;
                    (
                        s.u_recv, s.u_bytes, s.u_pmax, s.pend_len() as u64, s.credit_idx,
                        s.state == StreamState::Open, s.has_flag(sflags::IS_UDP),
                    )
                };
                if u_recv > 0 || existing_cidx != NIL {
                    let cidx = self.ensure_credit(si);
                    let active_sample = backlog > 0 || u_recv > self.credits[cidx as usize].mark_recv;
                    let last_tinfo = self.credits[cidx as usize].last_tinfo_ms;
                    let target_ti = if is_open
                        && !is_udp
                        && wan
                        && active_sample
                        && (last_tinfo == 0 || now32.wrapping_sub(last_tinfo) >= 50)
                        && self.take_tinfo_budget()
                    {
                        self.credits[cidx as usize].last_tinfo_ms = now32.max(1);
                        self.stream_target(si).and_then(|(tfd, _)| {
                            self.stats.add(st::TINFO_TARGET, 1);
                            sock::tcp_info(tfd)
                        })
                    } else {
                        None
                    };
                    let cs = &mut self.credits[cidx as usize];
                    cs.sync_from_stream(u_recv, u_bytes, u_pmax);
                    cs.on_pong(
                        seq, rtt_us, r_c_est, r_c_min, r_c_op, backlog, PEND_LOW as u64,
                        siblings, self.now_us, wan, is_open, target_ti,
                    );
                    cs.starve_grow(&mut self.starve_pool);
                    self.streams[si as usize].u_bound_rem = cs.bound_rem();
                }
            }
        }
        for i in 0..n {
            if !self.conn_alive(ci, cg) {
                return;
            }
            let (si, sg) = self.pong_streams[i];
            self.maybe_grant_credit(si, sg);
        }
    }

    // ---- Target Events, Download Copy Path & Intrusive Parked Queues ----

    fn on_target_event(&mut self, slot: Slot, ev: Ev) {
        let Some(ss) = self.sock_slots.get(slot.idx() as usize) else { return };
        if ss.slot != slot {
            return;
        }
        let SockOwner::Stream { stream_idx: si, stream_gen: sg } = ss.owner else { return };
        if !self.stream_alive(si, sg) {
            return;
        }
        let Some(fd) = ss.target.as_ref().map(|t| t.fd()) else { return };
        if ev.has(Ev::PRI) {
            self.streams[si as usize].set_flag(sflags::URG);
        }
        if ev.has(Ev::RDHUP) || ev.has(Ev::HUP) || ev.has(Ev::ERR) {
            self.streams[si as usize].set_flag(sflags::RDHUP);
        }

        match self.streams[si as usize].state {
            StreamState::Connecting => {
                let (ci, cg) = (self.streams[si as usize].conn_idx, self.streams[si as usize].conn_gen);
                if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws {
                    self.close_stream(si, sg, None);
                    return;
                }
                if self.streams[si as usize].has_flag(sflags::UPSTREAM_HS) {
                    self.on_upstream_event(si, sg, fd, ev);
                    return;
                }
                match check_connect_event::<E>(fd, ev) {
                    None => return,
                    Some(Err(reason)) => { self.connect_failed(si, sg, reason); return; }
                    Some(Ok(())) => {}
                }
                self.promote_connected(si);
                if !self.streams[si as usize].pend_is_empty() {
                    self.flush_stream_pending(si, sg, false);
                    if !self.stream_alive(si, sg) {
                        return;
                    }
                }
                if ev.has(Ev::IN) || ev.has(Ev::PRI) || ev.has(Ev::RDHUP) || ev.has(Ev::HUP) || ev.has(Ev::ERR) {
                    self.read_target(si, sg);
                }
            }
            StreamState::Open => {
                let cc = self.streams[si as usize].has_flag(sflags::CLIENT_CLOSED);
                if (ev.has(Ev::OUT) || (cc && ev.has(Ev::ERR | Ev::HUP))) && !self.streams[si as usize].pend_is_empty() {
                    self.flush_stream_pending(si, sg, false);
                    if !self.stream_alive(si, sg) { return; }
                }
                if cc { if ev.has(Ev::IN | Ev::PRI | Ev::RDHUP | Ev::HUP | Ev::ERR) { self.discard_target_rx(fd, slot); } return; }
                // Bytes for a drained stream the client just wrote to: a new response on a reused stream, young again.
                // Not while the download window is full: one-byte writes would carry a download past it.
                let s = &self.streams[si as usize];
                if s.has_flag(sflags::BULK | sflags::YOUNG_MAX) && s.has_flag(sflags::WROTE_SINCE_READ) && !s.has_flag(sflags::IN_READY) && s.park == Park::Run
                    && (self.conns[s.conn_idx as usize].xflags & xflags::WAN_LEG) != 0 && self.window_room(s.conn_idx) > 0
                {
                    self.streams[si as usize].flags &= !(sflags::BULK | sflags::YOUNG_MAX);
                }
                if ev.has(Ev::IN) || ev.has(Ev::PRI) || ev.has(Ev::RDHUP) || ev.has(Ev::HUP) || ev.has(Ev::ERR) {
                    if self.streams[si as usize].has_flag(sflags::BULK) { self.enqueue_stream_ready(si, sg); }
                    else {
                        self.read_target_open(si, sg, fd, slot);
                        if !self.streams[si as usize].has_flag(sflags::BULK) { self.small_us = self.now_us; }
                    }
                }
            }
            _ => {}
        }
    }

    /// A stream its client closed only finishes its upload. What the target still sends is dropped, or a target that
    /// writes before it reads on would block; `poll` needs a rearm for the rest and for what comes later.
    fn discard_target_rx(&mut self, fd: RawFd, slot: Slot) { if sock::drain_rx_trunc(fd) { self.engine.rearm(slot, Dir::In); } }

    fn park_stream(&mut self, si: u32, is_bulk: bool) {
        let s = &mut self.streams[si as usize];
        if s.park == Park::Parked { return; }
        s.park = Park::Parked;
        s.clear_flag(sflags::PACE_RELEASED);
        let read = s.has_flag(sflags::LANE_READ);
        s.clear_flag(sflags::LANE_READ);
        let ci = s.conn_idx;
        let c = &mut self.conns[ci as usize];
        // Bulk lane: a stream that got no frame this turn queues after the last such waiter, ahead
        // of streams that just sent one (else the same stream wins every release on a slow client).
        let after = match (is_bulk, read) {
            (false, _) => c.parked_small_tail,
            (true, true) => c.parked_bulk_tail,
            (true, false) => std::mem::replace(&mut c.parked_bulk_wait, si),
        };
        let (head, tail) = if is_bulk { (&mut c.parked_bulk_head, &mut c.parked_bulk_tail) } else { (&mut c.parked_small_head, &mut c.parked_small_tail) };
        let next = if after == NIL { std::mem::replace(head, si) } else { std::mem::replace(&mut self.streams[after as usize].next_aux, si) };
        if next == NIL { *tail = si; }
        self.streams[si as usize].next_aux = next;
        if is_bulk && !self.limits.small_budget_caps() { let _ = self.sample_client_rate(ci); }
    }

    /// Pop at most one live bulk waiter from `parked_bulk` with an explicit baton (`K=1`).
    /// Returns `true` iff a waiter was woken and that added an entry to `ready_streams` (it may have had one).
    fn pump_parked_bulk(&mut self, ci: u32) -> bool {
        let c = &self.conns[ci as usize];
        if c.state != ConnState::Ws || !c.has_flag(cflags::SPLICE_OK) || !matches!(c.writer, WriterState::Idle) || (c.xflags & xflags::BULK_INFLIGHT) != 0 || self.window_room(ci) == 0 {
            return false;
        }
        while self.conns[ci as usize].parked_bulk_head != NIL {
            let si = self.conns[ci as usize].parked_bulk_head;
            let nxt = self.streams[si as usize].next_aux;
            let c = &mut self.conns[ci as usize];
            c.parked_bulk_head = nxt;
            if nxt == NIL { c.parked_bulk_tail = NIL; }
            if c.parked_bulk_wait == si { c.parked_bulk_wait = NIL; }
            self.streams[si as usize].next_aux = NIL;
            if self.streams[si as usize].state != StreamState::Open { continue; }
            self.conns[ci as usize].xflags |= xflags::BULK_INFLIGHT;
            self.aux_set(si, AUX_BULK_TOKEN);
            return self.unpark_one(si);
        }
        false
    }

    fn release_parked_queue(&mut self, ci: u32, is_bulk: bool) {
        if is_bulk { self.conns[ci as usize].parked_bulk_wait = NIL; }
        loop {
            let c = &mut self.conns[ci as usize];
            let (head, tail) = if is_bulk { (&mut c.parked_bulk_head, &mut c.parked_bulk_tail) } else { (&mut c.parked_small_head, &mut c.parked_small_tail) };
            let si = *head;
            if si == NIL { break; }
            let nxt = std::mem::replace(&mut self.streams[si as usize].next_aux, NIL);
            *head = nxt;
            if nxt == NIL { *tail = NIL; }
            self.unpark_one(si);
        }
    }

    fn unpark_one(&mut self, si: u32) -> bool {
        let s = &mut self.streams[si as usize];
        if s.state != StreamState::Open { return false; }
        let sg = s.gen;
        s.park = Park::Released;
        // Deferred to Phase 2 ready_streams loop (zero re-entrancy into flush_client_out);
        // PACE_HELD clears only after read_target runs without re-parking.
        self.enqueue_stream_ready(si, sg)
    }

    fn read_target(&mut self, si: u32, sg: u32) {
        if !self.stream_alive(si, sg) { return; }
        let s = &self.streams[si as usize];
        if s.state != StreamState::Open || s.park != Park::Run || s.has_flag(sflags::CLIENT_CLOSED) { return; }
        if s.has_flag(sflags::IS_UDP) { return self.udp_read(si, sg); }
        let sock_idx = s.sock_idx;
        if sock_idx == NIL { self.close_stream(si, sg, None); return; }
        let Some(t) = self.sock_slots[sock_idx as usize].target.as_ref() else { return };
        let (fd, sock_slot) = (t.fd(), t.slot());
        self.read_target_open(si, sg, fd, sock_slot);
    }

    /// Download framing: Wisp DATA, or raw WS binary frames on a wsproxy connection (no splice there).
    #[inline]
    fn read_target_open(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot) {
        let ci = self.streams[si as usize].conn_idx as usize;
        if self.conns.get(ci).is_some_and(|c| c.xflags & xflags::WSPROXY != 0) { self.read_target_wsproxy(si, sg, fd, sock_slot); }
        else { self.read_framed::<false>(si, sg, fd, sock_slot); }
    }

    #[cold] #[inline(never)]
    fn read_target_wsproxy(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot) { self.read_framed::<true>(si, sg, fd, sock_slot); }

    fn read_framed<const RAW: bool>(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot) {
        // (Wisp payload prefix, small header, 126-form header): 5/7/9 for Wisp DATA, 0/2/4 for raw WS.
        let (ex, hs, hb) = if RAW { (0usize, 2usize, 4usize) } else { (5, 7, 9) };
        for iter in 0..BUDGET_READ {
            if iter > 0 && !self.stream_alive(si, sg) { return; }
            let s = &self.streams[si as usize];
            if s.state != StreamState::Open || s.park != Park::Run || s.has_flag(sflags::CLIENT_CLOSED) { return; }
            let (ci, cg, sid, rdhup, urg, bulk, small_rx, reply) = (
                s.conn_idx, s.conn_gen, s.sid, s.has_flag(sflags::RDHUP), s.has_flag(sflags::URG), s.has_flag(sflags::BULK),
                s.has_flag(sflags::SMALL_RX), s.flags & (sflags::BULK | sflags::WROTE_SINCE_READ) == sflags::WROTE_SINCE_READ,
            );
            if !self.conn_alive(ci, cg) { self.close_stream(si, sg, None); return; }
            if self.conns[ci as usize].state != ConnState::Ws { return; }

            // Zero-copy bulk download (`splice`), or pure-userspace TLS L2-hot record-shaped TX fast path.
            if !RAW && (self.conns[ci as usize].xflags & (xflags::WAN_LEG | xflags::BEHIND_PROXY)) != 0 {
                if !self.window_mark(ci, reply) || !self.stream_alive(si, sg) { return; }
                if bulk && self.window_room(ci) == 0 { self.park_stream(si, true); return; }
            }
            if bulk {
                let flow = if self.conns[ci as usize].has_flag(cflags::SPLICE_OK) {
                    self.splice_target(si, sg, fd, sock_slot)
                } else if !RAW && self.conns[ci as usize].has_flag(cflags::TLS) {
                    self.user_tls_tx_target(si, sg, fd, sock_slot)
                } else { Flow::Copy };
                match flow { Flow::Next => continue, Flow::Stop => return, Flow::Copy => {} }
            }

            // Copy-path output cap (`out_copy_cap`, default 128 KiB).
            if self.user_tx_queued(ci) >= self.cfg.out_copy_cap {
                self.park_stream(si, bulk);
                return;
            }

            let Some((blk_id, base_off, free_space, was_fresh)) = self.conns[ci as usize].out.try_reserve_tail(&mut self.pool, 4096) else {
                // Worker-wide pool-waiter queue: resumes when ANY connection frees blocks.
                self.streams[si as usize].park = Park::Parked;
                self.pool_waiters.push_back((si, sg));
                return;
            };

            // Adaptive header offset: read at +7 for SMALL_RX streams (zero copy_within on RR)
            // and at +9 for large/bulk streams (zero copy_within on downloads).
            let max_read = (free_space - hb).min(BLOCK_SIZE - hb);
            let read_off = if small_rx { base_off + hs } else { base_off + hb };
            let outcome = sock::read_into(fd, &mut self.pool.get_mut(blk_id).data[read_off..read_off + max_read]);

            match outcome {
                ReadOutcome::Bytes(n) => {
                    self.stats.add(st::DOWN_BYTES, n as u64);
                    let plen = n + ex;
                    let b = self.pool.get_mut(blk_id);
                    let frame_len = if plen <= 125 {
                        let ho = if small_rx { base_off }
                            else if was_fresh { b.head = (hb - hs) as u32; hb - hs }
                            else { b.data.copy_within(base_off + hb..base_off + hb + n, base_off + hs); base_off };
                        b.data[ho] = 0x80 | OP_BIN; b.data[ho + 1] = plen as u8;
                        if !RAW { b.data[ho + 2] = PKT_DATA; b.data[ho + 3..ho + 7].copy_from_slice(&sid.to_le_bytes()); }
                        b.len = (ho + 2 + plen) as u32;
                        2 + plen
                    } else {
                        if small_rx { b.data.copy_within(base_off + hs..base_off + hs + n, base_off + hb); }
                        b.data[base_off] = 0x80 | OP_BIN; b.data[base_off + 1] = 126;
                        b.data[base_off + 2] = (plen >> 8) as u8; b.data[base_off + 3] = plen as u8;
                        if !RAW { b.data[base_off + 4] = PKT_DATA; b.data[base_off + 5..base_off + 9].copy_from_slice(&sid.to_le_bytes()); }
                        b.len = (base_off + 4 + plen) as u32;
                        4 + plen
                    };

                    let c = &mut self.conns[ci as usize];
                    c.out.bytes += frame_len as u32;
                    c.set_flag(cflags::DOWN_ACTIVE);
                    if matches!(c.writer, WriterState::Idle) { c.writer = WriterState::Tail; }
                    self.mark_dirty(ci);

                    let s = &mut self.streams[si as usize];
                    s.clear_flag(sflags::WROTE_SINCE_READ);
                    s.set_flag(sflags::LANE_READ);
                    if plen <= 125 { if !small_rx { s.set_flag(sflags::SMALL_RX); } }
                    else if small_rx { s.clear_flag(sflags::SMALL_RX); }
                    if n >= max_read && max_read >= 16384 {
                        // A response keeps the small lane for its first ~224 KiB on a multiplexed WAN link, so a page
                        // does not queue behind sibling downloads.
                        let c = &self.conns[ci as usize];
                        let young = !bulk && s.flags < sflags::YOUNG_MAX && c.stream_count > 1 && (c.xflags & xflags::WAN_LEG) != 0;
                        // Cap local multiplexed wss:// bulk target RX buffers before autotuning triggers tcp_mem pressure.
                        if !bulk && s.flags < sflags::YOUNG_ONE && !RAW && !s.has_flag(sflags::LOCAL_RX_CAP)
                            && self.upstream.is_none() && self.conns[ci as usize].has_flag(cflags::TLS)
                            && self.conns[ci as usize].stream_count >= 4
                            && !self.limits.small_budget_caps()
                            && sock::tcp_info(fd).zip(sock::so_meminfo(fd)).is_some_and(|(t, m)| should_cap_local_tls_rx(t.min_rtt_us, m))
                            && sock::set_rcvbuf(fd, 384 * 1024).is_ok()
                        {
                            s.set_flag(sflags::LOCAL_RX_CAP);
                        }
                        if young { s.flags += sflags::YOUNG_ONE; } else { s.set_flag(sflags::BULK); }
                        self.maybe_arm_bulk_lowat(ci);
                    }
                    self.window_count(ci, frame_len, bulk);

                    if self.conns[ci as usize].out.len() >= self.cfg.out_copy_cap / 2 && !self.flush_client_out(ci) { return; }
                    if n < max_read && !rdhup && !urg { self.engine.rearm(sock_slot, Dir::In); return; }
                }
                other => {
                    if was_fresh {
                        let mut out = self.conns[ci as usize].out;
                        out.rollback_fresh_tail(&mut self.pool, blk_id);
                        self.conns[ci as usize].out = out;
                    }
                    match other {
                        ReadOutcome::WouldBlock => { self.streams[si as usize].clear_flag(sflags::URG); self.engine.rearm(sock_slot, Dir::In); }
                        ReadOutcome::Eof => self.close_stream(si, sg, Some(CLOSE_VOLUNTARY)),
                        ReadOutcome::Err(e) => { self.streams[si as usize].set_flag(sflags::HAD_ERROR); self.close_stream(si, sg, Some(sock::wisp_reason_from_io(&e))); }
                        ReadOutcome::Bytes(_) => unreachable!(),
                    }
                    return;
                }
            }
        }
        self.enqueue_stream_ready(si, sg);
    }

    #[inline]
    fn maybe_arm_bulk_lowat(&mut self, ci: u32) {
        let c = &mut self.conns[ci as usize];
        if c.has_flag(cflags::LOWAT_SET) { return; }
        let lowat = if c.has_flag(cflags::TLS) {
            c.set_flag(cflags::LOWAT_SET);
            TLS_LOWAT
        } else if c.stream_count > 1 {
            c.set_flag(cflags::LOWAT_SET);
            let rtt = sock::tcp_info(c.fd).map(|ti| if ti.min_rtt_us > 0 { ti.min_rtt_us } else { ti.rtt_us });
            plain_bulk_lowat(self.cfg.notsent_lowat_plain, rtt, true)
        } else {
            plain_bulk_lowat(self.cfg.notsent_lowat_plain, None, false)
        };
        let _ = sock::set_notsent_lowat(c.fd, lowat);
    }

    /// One zero-copy download frame: splice target -> pipe, hand the pipe to the client writer as an
    /// exclusive `SpliceFrame`, and adapt the `aimd-dyn` quantum to whether it drained in one flush.
    fn splice_target(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot) -> Flow {
        let (ci, sid) = (self.streams[si as usize].conn_idx, self.streams[si as usize].sid);
        if !self.conns[ci as usize].has_flag(cflags::LOWAT_SET) && self.conns[ci as usize].stream_count > 1 { self.maybe_arm_bulk_lowat(ci); }
        // Queued small frames (CONTINUE/PING/sibling replies) go first so the frame starts on an idle writer.
        if matches!(self.conns[ci as usize].writer, WriterState::Tail)
            && (!self.flush_client_out(ci) || !self.stream_alive(si, sg))
        {
            return Flow::Stop;
        }
        if !matches!(self.conns[ci as usize].writer, WriterState::Idle) {
            self.park_stream(si, true);
            return Flow::Stop;
        }
        let Some(pipe) = self.engine.pipe_get() else { return Flow::Copy };
        let c = &self.conns[ci as usize];
        let q = frame_quantum(c.aimd_quantum, c.stream_count > 1, pipe.cap()).min(self.window_room(ci).clamp(16 * 1024, 1 << 30) as u32);
        let n = match sock::splice_to_pipe(fd, pipe.wfd(), q as usize) {
            ReadOutcome::Bytes(n) => {
                self.stats.add(st::DOWN_BYTES, n as u64);
                self.stats.add(st::SPLICE_BYTES, n as u64);
                n
            }
            res => {
                self.engine.pipe_put(pipe, true);
                return self.splice_stalled(si, sg, fd, sock_slot, res);
            }
        };
        let mut hdr_buf = [0u8; 16];
        let hl = write_ws_hdr((&mut hdr_buf[..10]).try_into().unwrap(), OP_BIN, n + 5);
        hdr_buf[hl] = PKT_DATA;
        hdr_buf[hl + 1..hl + 5].copy_from_slice(&sid.to_le_bytes());
        let c = &mut self.conns[ci as usize];
        let (cfd, cg) = (c.fd, c.gen);
        c.set_flag(cflags::DOWN_ACTIVE);
        c.writer = WriterState::SpliceFrame { pipe, rem: n as u32, hdr_buf, hdr_off: 0, hdr_len: hl as u8 + 5 };
        let s = &mut self.streams[si as usize];
        s.clear_flag(sflags::WROTE_SINCE_READ);
        s.set_flag(sflags::LANE_READ);
        // Demote sticky BULK after 2 consecutive small splices (< 16 KiB) so post-burst trickles return to copy path.
        if n < 16 * 1024 {
            if (self.aux_get(si) & AUX_SMALL_SPLICE) != 0 {
                self.streams[si as usize].clear_flag(sflags::BULK);
                self.aux_clear(si, AUX_SMALL_SPLICE);
            } else {
                self.aux_set(si, AUX_SMALL_SPLICE);
            }
        } else {
            self.aux_clear(si, AUX_SMALL_SPLICE);
        }
        self.window_count(ci, n, true);
        if !self.flush_client_out_slow(ci, cg, cfd) {
            return Flow::Stop;
        }
        let full = matches!(self.conns[ci as usize].writer, WriterState::Idle);
        let sibling_waiting = self.conns[ci as usize].parked_bulk_head != NIL
            || (self.conns[ci as usize].xflags & xflags::BULK_INFLIGHT) != 0;
        self.conns[ci as usize].aimd_quantum = aimd_next(q, full, n);
        if full {
            if sibling_waiting {
                // flush_client_out already pumped one waiter if idle; yield after 1 frame.
                // Actively uploading duplex streams park onto `parked_bulk` so `credit_pace` keeps
                // `PACE_HELD` held until download backpressure actually clears; pure/quiet downloads
                // keep `Park::Run` in `ready_streams` to avoid K=1 serialization under TCP pressure.
                self.pump_parked_bulk(ci);
                if self.stream_alive(si, sg) {
                    let s = &self.streams[si as usize];
                    if s.has_flag(sflags::PACE_HELD) || s.since >= (s.credit / 4).clamp(1, DUPLEX_PARK_SINCE_CAP) {
                        self.park_stream(si, true);
                    } else {
                        self.enqueue_stream_ready(si, sg);
                    }
                }
                return Flow::Stop;
            }
            if self.bulk_slice_over() {
                self.enqueue_stream_ready(si, sg);
                return Flow::Stop;
            }
            return Flow::Next;
        }
        if self.stream_alive(si, sg) {
            self.park_stream(si, true);
        }
        Flow::Stop
    }

    /// Splice moved nothing: at the TCP urgent mark demote to `read()` (which steps over it), on
    /// `EAGAIN` wait, when unsupported use the copy path for this connection, else close the stream.
    fn splice_stalled(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot, res: ReadOutcome) -> Flow {
        let s = &mut self.streams[si as usize];
        let maybe_mark = match res {
            ReadOutcome::Eof => true,
            ReadOutcome::WouldBlock => s.has_flag(sflags::URG),
            _ => false,
        };
        if maybe_mark && sock::at_mark(fd) {
            s.clear_flag(sflags::BULK);
            return Flow::Next;
        }
        match res {
            ReadOutcome::WouldBlock => {
                s.clear_flag(sflags::URG);
                self.engine.rearm(sock_slot, Dir::In);
            }
            ReadOutcome::Err(e) if sock::splice_unsupported(&e) => {
                s.clear_flag(sflags::BULK);
                let ci = s.conn_idx;
                self.conns[ci as usize].clear_flag(cflags::SPLICE_OK);
                self.conns[ci as usize].xflags &= !xflags::BULK_INFLIGHT;
                if self.conns[ci as usize].out.len() < self.cfg.out_copy_cap / 2 {
                    self.release_parked_queue(ci, true);
                }
                return Flow::Next;
            }
            ReadOutcome::Err(e) => {
                s.set_flag(sflags::HAD_ERROR);
                self.close_stream(si, sg, Some(sock::wisp_reason_from_io(&e)));
            }
            _ => self.close_stream(si, sg, Some(CLOSE_VOLUNTARY)),
        }
        Flow::Stop
    }

    // ---- Stream & Client Teardown (Idempotent Split for M2 pinggate) ----

    /// Release physical Target socket immediately (idempotent; M2 `pinggate` calls this on `Draining`
    /// before holding CLOSE in `CloseHeld`).
    fn release_stream_socket(&mut self, si: u32, reason: Option<u8>, pend_was_empty: bool) {
        if self.streams[si as usize].has_flag(sflags::IS_UDP) {
            if let Some(fd) = self.udp_fds.get_mut(si as usize).map(|f| std::mem::replace(f, -1)).filter(|&f| f >= 0) {
                self.engine.close(fd, Slot::new(SlotKind::Udp, si, self.streams[si as usize].gen));
                self.limits.fd_release(1);
            }
            return;
        }
        let sock_idx = std::mem::replace(&mut self.streams[si as usize].sock_idx, NIL);
        if sock_idx == NIL {
            return;
        }
        let s = &self.streams[si as usize];
        let recycle_ok = reason.is_none() && pend_was_empty && s.recycle_eligible();
        let abort_ok = reason.is_none()
            && pend_was_empty
            && !s.has_flag(sflags::RDHUP | sflags::HAD_ERROR | sflags::WROTE_SINCE_READ)
            && s.has_flag(sflags::HAS_WRITTEN);
        // A pooled socket keeps its fd and kernel memory: none while either is short.
        let recycle_ok = recycle_ok && !self.mem_soft_active && !self.limits.fd_under_pressure();
        let ss = &mut self.sock_slots[sock_idx as usize];
        ss.owner = SockOwner::Free;
        if let Some(target) = ss.target.take() {
            let how = if self.cfg.graceful_close || reason.is_some() {
                Release::GracefulClose
            } else if recycle_ok && E::RECYCLE {
                Release::Recycle
            } else if abort_ok {
                Release::LingerAbort
            } else {
                Release::GracefulClose
            };
            let released = self.engine.target_release(target, how);
            if released != Released::Pooled { self.limits.fd_release(1); }
            if matches!(released, Released::Pooled | Released::PooledSwapped) {
                // Fds may have run short since the check above, and that purge is over: this socket must not stay.
                if self.limits.fd_under_pressure() { self.shed_idle_fds(); } else { self.limits.fd_gate().note_pooled(); }
            }
        }
    }

    fn close_stream(&mut self, si: u32, sg: u32, reason: Option<u8>) { self.close_stream_ex(si, sg, reason, false); }

    /// `drain`: the client's Wisp CLOSE, the only end that may outlive this call. A connection that goes away takes all its
    /// streams with it, or their fds, blocks and accounting would stay behind and hit whoever gets its slot next.
    fn close_stream_ex(&mut self, si: u32, sg: u32, reason: Option<u8>, drain: bool) {
        if !self.stream_alive(si, sg) {
            return;
        }
        let bidx = self.streams[si as usize].up_bucket;
        if bidx != NO_BUCKET {
            let pos = bidx as usize;
            if self.up_bufs[pos].len > 0 {
                self.flush_bucket(pos);
                if !self.stream_alive(si, sg) {
                    return;
                }
            } else {
                self.streams[si as usize].up_bucket = NO_BUCKET;
            }
        }

        // Client Wisp CLOSE with queued upload bytes: unlink for sid reuse and drain `pend` before closing.
        let (dci, dcg, dsid, dst, dpend, was_cc) = { let s = &self.streams[si as usize]; (s.conn_idx, s.conn_gen, s.sid, s.state, !s.pend_is_empty(), s.has_flag(sflags::CLIENT_CLOSED)) };
        if drain && !was_cc && dpend && dst == StreamState::Open && !self.streams[si as usize].has_flag(sflags::IS_UDP) && self.conn_alive(dci, dcg) && self.conns[dci as usize].state == ConnState::Ws {
            let (ho, cr, wp) = {
                let s = &mut self.streams[si as usize];
                let r = (s.has_flag(sflags::OVER_CREDIT), std::mem::replace(&mut s.credit_idx, NIL), s.park == Park::Parked);
                s.park = Park::Run; s.set_flag(sflags::CLIENT_CLOSED);
                s.clear_flag(sflags::PACE_HELD | sflags::PACE_RELEASED | sflags::OVER_CREDIT); r
            };
            if ho { self.conns[dci as usize].over_credit_cnt = self.conns[dci as usize].over_credit_cnt.saturating_sub(1); }
            self.stream_table.remove_if(dci, dsid, si, sg); self.release_credit(cr);
            if wp { self.unlink_parked(dci, si); }
            if self.take_bulk_token(si) { self.pump_parked_bulk(dci); }
            if let Some((fd, slot)) = self.stream_target(si) { self.discard_target_rx(fd, slot); }
            self.flush_stream_pending(si, sg, false); return;
        }
        let (ci, cg, sid, pending_idx, credit_idx, acct, pblks, pend_was_empty, was_open, was_preopen, had_over_credit, had_pend_held) = {
            let s = &mut self.streams[si as usize];
            let (was_open, was_preopen, empty) = (s.state == StreamState::Open, s.is_preopen(), s.pend_is_empty());
            let (had_over, had_held) = (s.has_flag(sflags::OVER_CREDIT), s.has_flag(sflags::PEND_HELD));
            s.state = StreamState::Draining;
            s.clear_flag(sflags::PACE_HELD | sflags::PACE_RELEASED | sflags::OVER_CREDIT);
            if let Some(r) = reason { s.close_reason = r; }
            let mut pend = s.take_pend();
            pend.clear(&mut self.pool);
            (
                s.conn_idx, s.conn_gen, s.sid,
                std::mem::replace(&mut s.pending_idx, NIL), std::mem::replace(&mut s.credit_idx, NIL),
                std::mem::replace(&mut s.acct, 0) as usize, std::mem::replace(&mut s.pend_blocks, 0) as usize,
                empty, was_open, was_preopen, had_over, had_held,
            )
        };

        if was_preopen { self.release_preopen_pend(ci, cg, pblks); }
        if acct > 0 || had_pend_held { self.pend_account(ci, si, 0, acct); } else { self.recheck_if_paused(ci, cg); }
        if had_over_credit && self.conn_alive(ci, cg) {
            self.conns[ci as usize].over_credit_cnt =
                self.conns[ci as usize].over_credit_cnt.saturating_sub(1);
        }
        self.release_dns_pending(si, pending_idx);
        self.release_credit(credit_idx);
        self.release_stream_socket(si, reason, pend_was_empty);

        if self.conn_alive(ci, cg) {
            self.stream_table.remove_if(ci, sid, si, sg);
            let (prev, next) = (
                self.streams[si as usize].prev_in_conn,
                self.streams[si as usize].next_in_conn,
            );
            if prev != NIL {
                self.streams[prev as usize].next_in_conn = next;
            } else if self.conns[ci as usize].streams_head == si {
                self.conns[ci as usize].streams_head = next;
            }
            if next != NIL {
                self.streams[next as usize].prev_in_conn = prev;
            }
            let c = &mut self.conns[ci as usize];
            c.stream_count = c.stream_count.saturating_sub(1);
            if self.streams[si as usize].park == Park::Parked {
                self.unlink_parked(ci, si);
            }
            if self.take_bulk_token(si) {
                self.pump_parked_bulk(ci);
            }
        } else {
            self.aux_clear(si, AUX_BULK_TOKEN | AUX_SMALL_SPLICE | AUX_UDP_BURST);
        }

        // Lean pinggate: a target-ended CLOSE of an opened stream waits for the client's PONG so a
        // native client consumes all its DATA first (the socket was already released above).
        let ws = self.conn_alive(ci, cg) && self.conns[ci as usize].state == ConnState::Ws;
        let reason = if was_cc { None } else { reason };
        if ws && reason.is_some() && self.conns[ci as usize].xflags & xflags::WSPROXY != 0 {
            self.free_stream_slot(si);
            return self.ws_fail(ci, if was_open { 1000 } else { 1011 }); // wsproxy: the target's end is the socket's
        }
        if ws && was_open && reason.is_some_and(|r| r != CLOSE_THROTTLED) && self.gate_hold(ci, si) {
            return;
        }
        self.free_stream_slot(si);
        if let (true, Some(r)) = (ws, reason) {
            let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[r]);
        }
    }

    /// Move a `Draining` stream to `CloseHeld` at the tail of the connection's CLOSE FIFO, covered by
    /// a PING issued after its last DATA. `false` = send the CLOSE now (browser, gate lost, caps).
    fn gate_hold(&mut self, ci: u32, si: u32) -> bool {
        let c = &mut self.conns[ci as usize];
        if c.has_flag(cflags::IS_BROWSER)
            || c.held_count >= GATE_PER_CONN
            || self.held_total >= GATE_PER_WORKER
        {
            return false;
        }
        let Some((covered, ping)) = c.seq.gate_hold(self.now_ms as u32, self.now_us as u32) else {
            return false;
        };
        let tail = std::mem::replace(&mut c.held_tail, si);
        if tail == NIL {
            c.held_head = si;
        } else {
            self.streams[tail as usize].next_aux = si;
        }
        c.held_count += 1;
        let (cg, need_track) = (c.gen, (c.xflags & xflags::IN_HELD_LIST) == 0);
        c.xflags |= xflags::IN_HELD_LIST;
        self.held_total += 1;
        let s = &mut self.streams[si as usize];
        (s.state, s.next_aux, s.held_seq, s.held_born_ms) = (StreamState::CloseHeld, NIL, covered, self.now_ms as u32);
        if need_track {
            if self.held_conns.len() >= GATE_PER_WORKER {
                let conns = &mut self.conns;
                self.held_conns.retain(|&(hci, hcg)| conns.get_mut(hci as usize).is_some_and(|hc| {
                    if hc.state == ConnState::Ws && hc.gen == hcg { if hc.held_count > 0 { return true; } hc.xflags &= !xflags::IN_HELD_LIST; }
                    false
                }));
            }
            self.held_conns.push((ci, cg));
        }
        if let Some(p) = ping {
            let _ = self.push_seq_ping(ci, p);
        }
        true
    }

    /// Release held CLOSEs in FIFO order while `due(stream)`; each is sent only if the conn is `Ws`.
    fn release_held(&mut self, ci: u32, due: impl Fn(&Stream) -> bool) {
        loop {
            let si = self.conns[ci as usize].held_head;
            if si == NIL || !due(&self.streams[si as usize]) {
                return;
            }
            let (sid, r) = self.held_unlink(ci, NIL, si);
            if self.conns[ci as usize].state == ConnState::Ws {
                let _ = self.push_wisp_ctrl(ci, PKT_CLOSE, sid, &[r]);
            }
        }
    }

    /// The client closed or reopened `sid`: its held CLOSE is moot (and must never hit a new stream).
    fn cancel_held(&mut self, ci: u32, sid: u32) {
        let (mut prev, mut cur) = (NIL, self.conns[ci as usize].held_head);
        while cur != NIL {
            if self.streams[cur as usize].sid == sid {
                self.held_unlink(ci, prev, cur);
                return;
            }
            prev = cur;
            cur = self.streams[cur as usize].next_aux;
        }
    }

    /// Unlink held stream `si` (after `prev`, or the head) and free its slot -> `(sid, reason)`.
    fn held_unlink(&mut self, ci: u32, prev: u32, si: u32) -> (u32, u8) {
        let nxt = self.streams[si as usize].next_aux;
        let c = &mut self.conns[ci as usize];
        if prev == NIL {
            c.held_head = nxt;
        } else {
            self.streams[prev as usize].next_aux = nxt;
        }
        if c.held_tail == si {
            c.held_tail = prev;
        }
        c.held_count -= 1;
        if c.held_count == 0 {
            c.seq.flags &= !seqflags::GATE_WAIT;
        }
        self.held_total -= 1;
        let out = (self.streams[si as usize].sid, self.streams[si as usize].close_reason);
        self.free_stream_slot(si);
        out
    }

    fn unlink_parked(&mut self, ci: u32, target_si: u32) {
        for is_bulk in [false, true] {
            let (head, tail) = if is_bulk {
                (self.conns[ci as usize].parked_bulk_head, self.conns[ci as usize].parked_bulk_tail)
            } else {
                (self.conns[ci as usize].parked_small_head, self.conns[ci as usize].parked_small_tail)
            };
            let (mut prev, mut cur) = (NIL, head);
            while cur != NIL {
                let nxt = self.streams[cur as usize].next_aux;
                if cur == target_si {
                    let c = &mut self.conns[ci as usize];
                    let (h_mut, t_mut) = if is_bulk {
                        (&mut c.parked_bulk_head, &mut c.parked_bulk_tail)
                    } else {
                        (&mut c.parked_small_head, &mut c.parked_small_tail)
                    };
                    if prev == NIL {
                        *h_mut = nxt;
                    } else {
                        self.streams[prev as usize].next_aux = nxt;
                    }
                    if cur == tail {
                        *t_mut = prev;
                    }
                    if is_bulk && c.parked_bulk_wait == cur {
                        c.parked_bulk_wait = prev; // waiters are a prefix: prev is a waiter or NIL
                    }
                    self.streams[cur as usize].next_aux = NIL;
                    return;
                }
                prev = cur;
                cur = nxt;
            }
        }
    }

    fn drop_client_streams(&mut self, ci: u32) {
        let mut head = std::mem::replace(&mut self.conns[ci as usize].streams_head, NIL);
        while head != NIL {
            let next = self.streams[head as usize].next_in_conn;
            let sg = self.streams[head as usize].gen;
            let sid = self.streams[head as usize].sid;
            self.stream_table.remove_if(ci, sid, head, sg);
            self.close_stream(head, sg, None);
            head = next;
        }
    }

    /// Strictly non-reentrant connection teardown: marks slot Free & bumps generation BEFORE
    /// releasing streams/fds so nested callbacks can never double-free or underflow counters.
    fn close_client(&mut self, ci: u32) {
        if self.conns[ci as usize].state == ConnState::Free {
            return;
        }
        if self.conns[ci as usize].state != ConnState::Pass
            && self.conns[ci as usize].has_flag(cflags::TLS)
            && (self.conns[ci as usize].tflags & tflags::ZC_ACTIVE) != 0
        {
            self.drain_zc_errqueue(ci);
        }
        let (fd, slot, http_slot, pass_idx, wan_idx, rate_slot, carry_blk, frag_blks, mut out, mut frag, writer, tls_taken) = {
            let c = &mut self.conns[ci as usize];
            let pass_idx = if c.state == ConnState::Pass { std::mem::replace(&mut c.tls_slot, NIL) } else { NIL };
            let ts = std::mem::replace(&mut c.tls_slot, NIL);
            if c.has_flag(cflags::TLS) && c.tflags & tflags::NOTIFIED == 0 && ts != NIL {
                if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
                    if u.tx.ct_tail.is_empty() && u.tx.zc.inflight.is_empty() {
                        let mut abuf = [0u8; 64];
                        if let Some(wire) = u.seal_alert(1, 0, &mut abuf) {
                            let _ = sock::send_flags(c.fd, &abuf[..wire], 0);
                        }
                    }
                }
            }
            let tls_taken = if ts != NIL {
                self.free_tls.push(ts);
                self.tls_sess[ts as usize].take()
            } else {
                None
            };
            let c = &mut self.conns[ci as usize];
            let res = (
                c.fd, c.slot, std::mem::replace(&mut c.http_slot, NIL), pass_idx,
                std::mem::replace(&mut c.seq.wan_idx, NIL), c.rate_slot.take(),
                std::mem::replace(&mut c.carry_blk, NIL_BLK), std::mem::replace(&mut c.frag_blocks, 0) as usize,
                std::mem::replace(&mut c.out, BlockChain::EMPTY), std::mem::replace(&mut c.frag, BlockChain::EMPTY),
                std::mem::replace(&mut c.writer, WriterState::Idle), tls_taken,
            );
            c.carry_len = 0; c.state = ConnState::Free; c.gen = c.gen.wrapping_add(1).max(1);
            res
        };
        if pass_idx != NIL { self.release_pass(pass_idx); }
        self.drop_client_streams(ci);
        self.release_held(ci, |_| true);
        slab_free(&mut self.conn_wan, &mut self.free_wan, wan_idx);
        out.clear(&mut self.pool); frag.clear(&mut self.pool);
        let mut zc_unacked = Vec::new();
        if let Some(Session::User(mut u)) = tls_taken {
            if u.rx.ct_small != NIL { self.free_small_carry.push(u.rx.ct_small); }
            if u.rx.ct_blk != NIL_BLK {
                self.pool.release(BlockId(u.rx.ct_blk));
                self.tls_ct_blocks = self.tls_ct_blocks.saturating_sub(1);
                self.pend_total = self.pend_total.saturating_sub(BLOCK_SIZE);
            }
            u.tx.ct_tail.clear(&mut self.pool);
            zc_unacked = std::mem::take(&mut u.tx.zc.inflight);
        }
        if frag_blks > 0 { self.pend_total = self.pend_total.saturating_sub(frag_blks * BLOCK_SIZE); }
        if carry_blk != NIL_BLK { self.pool.release(BlockId(carry_blk)); self.pend_total = self.pend_total.saturating_sub(BLOCK_SIZE); }
        self.resume_pend_paused_if_ready();
        if let WriterState::SpliceFrame { pipe, .. } = writer { self.engine.pipe_put(pipe, false); }
        self.release_http_scratch(http_slot);
        if !zc_unacked.is_empty() { sock::set_linger_abort(fd); }
        self.engine.close(fd, slot);
        if !zc_unacked.is_empty() {
            let n = zc_unacked.len();
            drop(zc_unacked);
            self.zc_live_slots = self.zc_live_slots.saturating_sub(n);
            self.zc_orphan_slots = self.zc_orphan_slots.saturating_add(n);
            self.zc_orphans.push_back((self.now_ms.saturating_add(ZC_ORPHAN_TTL_MS), n as u16));
            self.stats.add(st::ZC_ORPHANS, n as u64);
            debug_assert!(self.zc_live_slots + self.zc_orphan_slots <= self.zc_worker_cap);
        }
        self.limits.release_conn(rate_slot); self.limits.fd_release(1);
        self.live_conns = self.live_conns.saturating_sub(1);
        let gen = self.conns[ci as usize].gen;
        self.conns[ci as usize] = Conn::new_free(gen);
        self.free_conns.push(ci);
    }

    // ---- UDP Streams (`recvmmsg` + same-socket `sendmmsg`, opt-in `--udp-gso`) ----

    /// One DATA frame on a UDP stream = one datagram: whole in scratch -> staged (one range = one datagram,
    /// batched per stream with `sendmmsg`), split across reads -> reassembled in `conn.frag` (free while
    /// `!FRAG_ACTIVE`), larger than any datagram -> skipped unbuffered. No credit: UDP gets no CONTINUE.
    #[inline(never)]
    fn udp_data(&mut self, ci: u32, pos: &mut usize, end: usize, ids: (u32, u32, u32), len: usize, mask: [u8; 4]) -> bool {
        let (si, sg, sid) = ids;
        let take = len.min(end - *pos);
        let start = *pos;
        *pos += take;
        if len > UDP_MAX {
            if take < len {
                self.conns[ci as usize].cursor = ParseCursor::Skip { rem: (len - take) as u32 };
            }
            return take < len;
        }
        unmask_in_place(&mut self.scratch.as_mut_slice()[start..start + take], mask);
        if take == len {
            self.stats.add(st::UP_BYTES, len as u64);
            if len == 0 {
                self.udp_send(si, Src::Bytes(&[]));
            } else {
                self.stage_upload(si, sg, start, start + len);
            }
            return false;
        }
        self.clear_frag(ci);
        if !self.udp_frag(ci, si, start, start + take, false) {
            self.conns[ci as usize].cursor = ParseCursor::Skip { rem: (len - take) as u32 };
            return true;
        }
        self.conns[ci as usize].cursor = ParseCursor::InData {
            sid,
            stream_idx: si,
            stream_gen: sg,
            rem: (len - take) as u32,
            total_len: len as u32,
            mask: rot_mask(mask, take),
        };
        true
    }

    #[cold] #[inline(never)]
    fn udp_frag(&mut self, ci: u32, si: u32, a: usize, b: usize, last: bool) -> bool {
        if !self.push_frag_scratch(ci, a, b, None) {
            return false;
        }
        if !last {
            return true;
        }
        let d = self.conns[ci as usize].frag.to_vec(&self.pool); // cold: a datagram split across client reads
        self.clear_frag(ci);
        self.stats.add(st::UP_BYTES, d.len() as u64);
        self.udp_send(si, Src::Bytes(&d));
        true
    }

    fn udp_send(&mut self, si: u32, src: Src<'_>) {
        let bidx = self.streams[si as usize].up_bucket;
        if bidx != NO_BUCKET {
            let sg = self.streams[si as usize].gen;
            self.flush_bucket(bidx as usize);
            if !self.stream_alive(si, sg) { return; }
        }
        let dlen = src.get(&self.scratch).len();
        match self.streams[si as usize].state {
            StreamState::Open if dlen <= UDP_MAX => {
                let fd = self.udp_fds[si as usize];
                let data = src.get(&self.scratch);
                // An ICMP error left by an earlier datagram fails this send once: retry it (the stream lives on).
                if matches!(sock::send_flags(fd, data, 0), Err(e) if sock::udp_soft_error(&e)) {
                    let _ = sock::send_flags(fd, data, 0);
                }
            }
            // Datagrams sent while the name resolves wait as `[u16 len][bytes]` records (16 KiB per stream),
            // charged through `pend_account` so MEM_HARD and worker pend caps account for them.
            StreamState::Resolving if self.streams[si as usize].pend_len() + dlen + 2 <= 16 * 1024 => {
                let add = dlen + 2;
                let (ci, cg, sg) = { let s = &self.streams[si as usize]; (s.conn_idx, s.conn_gen, s.gen) };
                if !self.check_pend_caps_before_append(si, sg, add) {
                    return;
                }
                let hdr = (dlen as u16).to_le_bytes();
                let before = self.pool.live_blocks();
                let was_empty = self.streams[si as usize].pend_is_empty();
                let mut pend = self.streams[si as usize].pend();
                if pend.try_push_two(&mut self.pool, &hdr, src.get(&self.scratch)) {
                    let added = self.pool.live_blocks() - before;
                    self.streams[si as usize].set_pend(pend);
                    self.note_pend_added(si, was_empty, added);
                    let new_acct = self.streams[si as usize].pend_blocks as usize * BLOCK_SIZE;
                    let old_acct = std::mem::replace(&mut self.streams[si as usize].acct, new_acct as u32) as usize;
                    if new_acct != old_acct {
                        self.pend_account(ci, si, new_acct, old_acct);
                    }
                } else { self.recheck_if_paused(ci, cg); }
            }
            _ => {}
        }
    }

    fn udp_open(&mut self, si: u32, sg: u32, addr: SocketAddr) {
        if !self.acquire_stream_fd() { return self.close_stream(si, sg, Some(CLOSE_THROTTLED)); }
        let fd = match sock::udp_connect(addr) {
            Ok(fd) => fd,
            Err(e) => {
                self.limits.fd_release(1);
                return self.connect_failed(si, sg, sock::wisp_reason_from_io(&e));
            }
        };
        sock::enable_udp_gro(fd, addr.is_ipv4());
        if self.engine.register(fd, Slot::new(SlotKind::Udp, si, sg), Kind::Dgram).is_err() {
            sock::close_raw_fd(fd);
            self.limits.fd_release(1);
            return self.close_stream(si, sg, Some(CLOSE_THROTTLED));
        }
        let pi = std::mem::replace(&mut self.streams[si as usize].pending_idx, NIL);
        if pi != NIL {
            self.release_dns_pending(si, pi);
        }
        if self.udp_fds.len() <= si as usize {
            self.udp_fds.resize(si as usize + 1, -1);
        }
        self.udp_fds[si as usize] = fd;
        let (ci, cg) = (self.streams[si as usize].conn_idx, self.streams[si as usize].conn_gen);
        let old_acct = std::mem::replace(&mut self.streams[si as usize].acct, 0) as usize;
        let old_blks = std::mem::replace(&mut self.streams[si as usize].pend_blocks, 0) as usize;
        let queued = self.streams[si as usize].take_pend();
        self.release_preopen_pend(ci, cg, old_blks);
        if old_acct > 0 || self.streams[si as usize].has_flag(sflags::PEND_HELD) {
            self.pend_account(ci, si, 0, old_acct);
        }
        let s = &mut self.streams[si as usize];
        s.state = StreamState::Open;
        if addr.is_ipv4() {
            s.set_flag(sflags::IS_V4);
        }
        if self.cfg.use_udp_gso() {
            // `--udp-gso` segment cap: path MTU minus IP + UDP headers (u_pmax is unused on UDP streams).
            s.u_pmax = sock::udp_mtu(fd, addr.is_ipv4()).saturating_sub(if addr.is_ipv4() { 28 } else { 48 }) as u32;
        }
        if !queued.is_empty() {
            let q = queued.to_vec(&self.pool);
            let mut queued = queued;
            queued.clear(&mut self.pool);
            let mut off = 0;
            while off + 2 <= q.len() {
                let n = u16::from_le_bytes([q[off], q[off + 1]]) as usize;
                self.udp_send(si, Src::Bytes(&q[off + 2..off + 2 + n]));
                off += 2 + n;
            }
        }
    }

    /// Flush one staged bucket of datagrams: one `UDP_SEGMENT` send for a uniform burst under `--udp-gso`,
    /// else `sendmmsg`. `EAGAIN` drops the rest (as the kernel would); an oversized datagram is skipped.
    fn udp_flush(&mut self, si: u32, bidx: usize, len: usize) {
        match self.streams[si as usize].state {
            StreamState::Open => {}
            StreamState::Resolving => {
                let sg = self.streams[si as usize].gen;
                for k in 0..len {
                    let (a, b) = self.up_bufs[bidx].ranges[k];
                    self.udp_send(si, Src::Scratch(a as usize, b as usize));
                    if !self.stream_alive(si, sg) { return; }
                }
                return;
            }
            _ => return,
        }
        let fd = self.udp_fds[si as usize];
        let ranges = &self.up_bufs[bidx].ranges[..len];
        let mut k = 0usize;
        if self.cfg.use_udp_gso() && len > 1 && len <= 64 {
            let seg = ranges[0].1 - ranges[0].0;
            let last = ranges[len - 1].1 - ranges[len - 1].0;
            let total: u32 = ranges.iter().map(|r| r.1 - r.0).sum();
            let uniform = seg > 0 && last > 0 && last <= seg && ranges[..len - 1].iter().all(|r| r.1 - r.0 == seg);
            if uniform && seg <= self.streams[si as usize].u_pmax && total <= 65_000 {
                match sock::send_gso(fd, self.scratch.as_slice(), ranges, seg as u16) {
                    sock::GsoResult::Sent => return,
                    sock::GsoResult::Partial(n) => k = n.div_ceil(seg as usize).min(len),
                    sock::GsoResult::Unsupported => self.streams[si as usize].u_pmax = 0,
                    sock::GsoResult::Fallback => {}
                }
            }
        }
        let mut retried = false;
        while k < len {
            match sock::send_batch(fd, self.scratch.as_slice(), &self.up_bufs[bidx].ranges[k..len]) {
                Ok(0) => break,
                Ok(n) => k += n,
                Err(e) if sock::udp_soft_error(&e) && !retried => retried = true, // e.g. an earlier ICMP error
                Err(_) => k += 1,
            }
        }
    }

    fn flush_udp_out(&mut self, ci: u32, si: u32, sg: u32) -> bool {
        let c = &mut self.conns[ci as usize];
        if matches!(c.writer, WriterState::Idle) { c.writer = WriterState::Tail; }
        self.flush_client_out(ci) && self.stream_alive(si, sg)
    }

    /// Download: `recvmmsg` (with Linux `UDP_GRO` splitting) into scratch slots, then one WS frame per
    /// datagram into `out` (proactively flushed at half-cap; parked at `out_copy_cap` on stalled clients).
    fn udp_read(&mut self, si: u32, sg: u32) {
        let mut msgs = [sock::RecvMsg::default(); UDP_BATCH];
        let mut moved = 0usize;
        let half_cap = (self.cfg.out_copy_cap / 2).max(1);
        for _ in 0..BUDGET_READ {
            let s = &self.streams[si as usize];
            let (ci, cg, sid) = (s.conn_idx, s.conn_gen, s.sid);
            if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { return; }
            if self.user_tx_queued(ci) >= self.cfg.out_copy_cap { return self.park_stream(si, false); }
            let batch = if (self.aux_get(si) & AUX_UDP_BURST) != 0 { UDP_BATCH } else { 2 };
            let n = match sock::recv_batch(self.udp_fds[si as usize], self.scratch.as_mut_slice(), UDP_SLOT, &mut msgs[..batch]) {
                Ok(n) => n,
                Err(e) if sock::udp_soft_error(&e) => continue, // ICMP from an earlier datagram
                Err(_) => 0,
            };
            if n == batch || (n > 0 && msgs[0].gso > 0) { self.aux_set(si, AUX_UDP_BURST); } else if n <= 1 { self.aux_clear(si, AUX_UDP_BURST); }
            let (mut hit_cap, mut pool_full, mut tx_blocked) = (false, false, false);
            'batch: for (k, &m) in msgs[..n].iter().enumerate() {
                if m.trunc { continue; }
                let (len, base) = (m.len as usize, k * UDP_SLOT);
                let (step, mut off) = (udp_gro_step(len, m.gso), 0usize);
                loop {
                    let end = (off + step).min(len);
                    if self.user_tx_queued(ci) >= self.cfg.out_copy_cap {
                        if tx_blocked { hit_cap = true; break 'batch; } // drop rest of pulled batch (UDP semantics)
                        if !self.flush_udp_out(ci, si, sg) { return; }
                        if self.user_tx_queued(ci) >= self.cfg.out_copy_cap { hit_cap = true; break 'batch; }
                    }
                    let dlen = end - off;
                    let mut h = [0u8; 15];
                    let hl = write_ws_hdr((&mut h[..10]).try_into().unwrap(), OP_BIN, dlen + 5);
                    h[hl] = PKT_DATA;
                    h[hl + 1..hl + 5].copy_from_slice(&sid.to_le_bytes());
                    let mut out = self.conns[ci as usize].out;
                    let mut ok = out.try_push_two(&mut self.pool, &h[..hl + 5], &self.scratch.as_slice()[base + off..base + end]);
                    self.conns[ci as usize].out = out;
                    if !ok && !tx_blocked && self.user_tx_queued(ci) > 0 {
                        if !self.flush_udp_out(ci, si, sg) { return; }
                        let mut out = self.conns[ci as usize].out;
                        ok = out.try_push_two(&mut self.pool, &h[..hl + 5], &self.scratch.as_slice()[base + off..base + end]);
                        self.conns[ci as usize].out = out;
                    }
                    if !ok { pool_full = true; break 'batch; }
                    self.stats.add(st::DOWN_BYTES, dlen as u64);
                    moved += dlen.max(1024); // charge >= 1 KiB/frame so tiny-datagram GRO floods yield within 1024 frames
                    if !tx_blocked && self.user_tx_queued(ci) >= half_cap {
                        if !self.flush_udp_out(ci, si, sg) { return; }
                        if self.user_tx_queued(ci) >= half_cap { tx_blocked = true; }
                    }
                    off = end;
                    if off >= len { break; }
                }
            }
            if !self.conns[ci as usize].out.is_empty() {
                let c = &mut self.conns[ci as usize];
                if matches!(c.writer, WriterState::Idle) { c.writer = WriterState::Tail; }
                self.mark_dirty(ci);
            }
            if hit_cap || (pool_full && self.user_tx_queued(ci) > 0) { return self.park_stream(si, false); }
            if pool_full {
                self.streams[si as usize].park = Park::Parked;
                self.pool_waiters.push_back((si, sg));
                return;
            }
            if n < batch {
                self.engine.rearm(Slot::new(SlotKind::Udp, si, sg), Dir::In);
                return;
            }
            if moved >= UDP_TURN_BYTES { break; }
        }
        self.enqueue_stream_ready(si, sg);
    }

    // ---- Timers & Periodic Sweep ----

    #[cold] #[inline(never)]
    fn run_timers(&mut self) {
        self.expired_timers.clear();
        self.timers.drain_expired(self.now_ms, &mut self.expired_timers);
        for i in 0..self.expired_timers.len() {
            let entry = self.expired_timers[i];
            match entry.kind {
                TimerKind::DnsFlight => {
                    self.dns.on_timer(entry.idx, entry.gen, self.now_ms, &mut self.engine, &mut self.timers);
                    self.drain_dns_events();
                }
                TimerKind::SndRetry => self.on_snd_retry(entry.idx, entry.gen),
            }
        }
    }

    #[cold] #[inline(never)]
    fn run_periodic_sweep(&mut self) {
        self.tinfo_budget_rem = TINFO_BUDGET_PER_SWEEP;
        if !self.held_conns.is_empty() {
            let (now32, mut i) = (self.now_ms as u32, 0usize);
            while i < self.held_conns.len() {
                let (ci, cg) = self.held_conns[i];
                if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { self.held_conns.swap_remove(i); continue; }
                let held = self.conns[ci as usize].held_count;
                if held > 0 {
                    self.release_held(ci, |s| now32.wrapping_sub(s.held_born_ms) >= GATE_CAP_MS);
                    if !self.conn_alive(ci, cg) || self.conns[ci as usize].state != ConnState::Ws { self.held_conns.swap_remove(i); continue; }
                    if self.conns[ci as usize].held_count < held { self.conns[ci as usize].seq.flags |= seqflags::GATE_LOST; }
                }
                if self.conns[ci as usize].held_count == 0 {
                    self.conns[ci as usize].xflags &= !xflags::IN_HELD_LIST;
                    self.held_conns.swap_remove(i);
                } else { i += 1; }
            }
        }
        if self.pending_connects.len() > self.free_pending.len() {
            let len = self.pending_connects.len();
            let mut cur = self.sweep_pending_cur % len;
            for _ in 0..len.min(SWEEP_SCAN_CAP) {
                let idx = cur;
                cur = if cur + 1 == len { 0 } else { cur + 1 };
                let expired = self.pending_connects[idx].as_ref().filter(|pc| {
                    self.now_ms >= pc.deadline_ms
                        || pc.proxy.as_ref().is_some_and(|hs| self.now_ms >= hs.attempt_deadline_ms)
                }).map(|pc| (pc.stream_idx, pc.stream_gen));
                if let Some((si, sg)) = expired {
                    if self.stream_alive(si, sg) && self.streams[si as usize].state == StreamState::Connecting {
                        self.connect_failed(si, sg, CLOSE_TIMEOUT);
                    }
                }
            }
            self.sweep_pending_cur = cur;
        } else {
            self.sweep_pending_cur = 0;
        }
        if self.http_bufs.len() > self.free_http.len() {
            let len = self.http_bufs.len();
            let mut cur = self.sweep_http_cur % len;
            let count_tls = self.tls.is_some();
            for _ in 0..len.min(SWEEP_SCAN_CAP) {
                let idx = cur;
                cur += 1;
                if let Some((ci, cg, dl)) = self.http_bufs[idx].as_ref().filter(|h| h.conn_idx != NIL).map(|h| (h.conn_idx, h.conn_gen, h.deadline_ms)) {
                    if self.conn_alive(ci, cg) {
                        let st = self.conns[ci as usize].state;
                        if self.now_ms >= dl && matches!(st, ConnState::Http | ConnState::Tls | ConnState::SniPeek) {
                            self.stats.add(st::HS_TIMEOUT, 1);
                            if st == ConnState::Http && (self.conns[ci as usize].xflags & xflags::WAIT_PROXY) != 0 {
                                self.limits.note_pp_timeout();
                                let is_unix = (self.conns[ci as usize].xflags & xflags::IS_UNIX) != 0;
                                self.close_client_rst(ci, is_unix);
                            } else { self.close_client(ci); }
                        } else if count_tls && st == ConnState::Tls {
                            self.tls_hs_acc += 1;
                        }
                    }
                }
                if cur == len {
                    cur = 0;
                    self.tls_hs_count = self.tls_hs_acc;
                    self.tls_hs_acc = 0;
                }
            }
            self.sweep_http_cur = cur;
        } else {
            self.sweep_http_cur = 0;
            self.tls_hs_count = 0;
            self.tls_hs_acc = 0;
        }
        if self.pass_conns.len() > self.free_pass.len() {
            let len = self.pass_conns.len();
            let mut cur = self.sweep_pass_cur % len;
            for _ in 0..len.min(SWEEP_SCAN_CAP) {
                let idx = cur;
                cur = if cur + 1 == len { 0 } else { cur + 1 };
                if let Some((ci, cg)) = self.pass_conns[idx].as_ref()
                    .filter(|p| self.now_ms >= p.deadline_ms)
                    .map(|p| (p.conn_idx, p.conn_gen))
                {
                    if self.conn_alive(ci, cg) { self.close_client(ci); }
                }
            }
            self.sweep_pass_cur = cur;
        } else {
            self.sweep_pass_cur = 0;
        }
        if self.live_conns > 0 && !self.conns.is_empty() {
            let len = self.conns.len();
            let mut cur = self.sweep_conn_cur % len;
            let phase_mask: u32 = match len.div_ceil(SWEEP_SCAN_CAP) { 0..=1 => 7, 2 => 3, 3..=4 => 1, _ => 0 };
            let (now32, now_us32, stall_ms) = (self.now_ms as u32, self.now_us as u32, self.cfg.pend_stall_ms);
            for _ in 0..len.min(SWEEP_SCAN_CAP) {
                let pass = self.sweep_conn_pass;
                let ci = cur;
                cur += 1;
                if cur == len {
                    cur = 0;
                    self.sweep_conn_pass = self.sweep_conn_pass.wrapping_add(1);
                }
                let st = self.conns[ci].state;
                if st == ConnState::Closing {
                    if now32.wrapping_sub(self.conns[ci].close_deadline_ms) < 0x8000_0000 { self.close_client(ci as u32); }
                    continue;
                }
                if st != ConnState::Ws { continue; }
                if self.conns[ci].xflags & xflags::WAIT_INFO != 0 && now32.wrapping_sub(self.conns[ci].close_deadline_ms) < 0x8000_0000 {
                    self.wait_info_reject(ci as u32, false);
                    continue;
                }
                let (ci32, cg) = (ci as u32, self.conns[ci].gen);
                let pong_expired = {
                    let seq = &mut self.conns[ci].seq;
                    let late = seq.out_seq != 0 && (seq.flags & seqflags::HAS_OUT_AT) != 0
                        && (seq.flags & seqflags::PONG_EXPIRED_NOTIFIED) == 0 && now32.wrapping_sub(seq.out_at_ms) >= PONG_LATE_MS;
                    if late { seq.flags |= seqflags::PONG_EXPIRED_NOTIFIED; }
                    late
                };
                if pong_expired {
                    self.pong_streams.clear();
                    let mut sc = self.conns[ci].streams_head;
                    while sc != NIL { self.pong_streams.push((sc, self.streams[sc as usize].gen)); sc = self.streams[sc as usize].next_in_conn; }
                    for i in 0..self.pong_streams.len() {
                        if !self.conn_alive(ci32, cg) { break; }
                        let (si, sg) = self.pong_streams[i];
                        if self.stream_alive(si, sg) { self.streams[si as usize].next_grant_since = 0; }
                        self.maybe_grant_credit(si, sg);
                    }
                }
                if !self.conn_alive(ci32, cg) { continue; }
                if let Some(pseq) = self.conns[ci].seq.maybe_next_ping(now32, now_us32) { let _ = self.push_seq_ping(ci32, pseq); }
                if !self.conn_alive(ci32, cg) { continue; }
                let copy_half = self.cfg.out_copy_cap / 2;
                let c = &mut self.conns[ci];
                if c.parked_bulk_head == NIL && c.out.is_empty() && matches!(c.writer, WriterState::Idle) { c.clear_flag(cflags::DOWN_ACTIVE); }
                // The window ended and no target read came since to lift its pacing rate.
                let (fd, wi, now) = (self.conns[ci].fd, self.conns[ci].seq.wan_idx, self.now_ms);
                let w = (wi != NIL).then(|| self.conn_wan[wi as usize].as_mut()).flatten();
                if let Some(w) = w.filter(|w| w.pw_pace != 0 && !w.window_on(now)) { w.set_pace(fd, 0); }
                // 50 ms safety net: ensure a parked bulk queue on an idle writer can never strand.
                if self.conns[ci].has_flag(cflags::DOWN_ACTIVE) && (self.conns[ci].xflags & (xflags::SND_RETRY | xflags::IS_UNIX)) == 0 {
                    self.maybe_start_snd_retry(ci32);
                }
                if self.conns[ci].parked_bulk_head != NIL && self.window_room(ci32) > 0 {
                    if self.conns[ci].has_flag(cflags::SPLICE_OK) {
                        self.pump_parked_bulk(ci32);
                    } else if self.user_tx_queued(ci32) < copy_half {
                        self.release_parked_queue(ci32, true);
                    }
                }
                if self.conns[ci].has_flag(cflags::TLS) && self.sweep_user_rx(ci32, now32, stall_ms) {
                    continue;
                }
                if self.conns[ci].pend_bytes > 0 {
                    if (!self.conns[ci].frag.is_empty() || self.conns[ci].carry_blk != NIL_BLK)
                        && !Self::pause_exempt(&self.conns[ci], now32, stall_ms)
                        && now32.wrapping_sub(self.conns[ci].parse_since_ms) >= stall_ms
                    {
                        self.close_client(ci32);
                        continue;
                    }
                    let mut sc = self.conns[ci].streams_head;
                    while sc != NIL {
                        let nxt = self.streams[sc as usize].next_in_conn;
                        let s = &self.streams[sc as usize];
                        if s.state == StreamState::Open && !s.pend_is_empty() {
                            let elapsed = now32.wrapping_sub(s.last_pend_progress_ms);
                            let sg = s.gen;
                            // Defeat Linux sk_stream_write_space 1/3-SNDBUF EPOLLOUT hysteresis on slow targets:
                            // phase-staggered ~400 ms probe (with PROBE_MIN_DRAIN 4 KiB floor) + pre-kill probe.
                            if elapsed >= stall_ms || (elapsed >= 300 && ((pass ^ sc) & phase_mask) == 0) {
                                self.flush_stream_pending(sc, sg, true);
                                if !self.conn_alive(ci32, cg) {
                                    break;
                                }
                            }
                            if self.stream_alive(sc, sg) {
                                let s = &self.streams[sc as usize];
                                if !s.pend_is_empty() && now32.wrapping_sub(s.last_pend_progress_ms) >= stall_ms {
                                    self.close_stream(sc, sg, Some(CLOSE_THROTTLED));
                                }
                            }
                        }
                        sc = nxt;
                    }
                }
            }
            self.sweep_conn_cur = cur;
        } else {
            self.sweep_conn_cur = 0;
        }
        if !self.pool_waiters.is_empty() {
            let s = &self.streams;
            self.pool_waiters.retain(|&(si, sg)| {
                s.get(si as usize).is_some_and(|x| x.gen == sg && x.state == StreamState::Open && x.park == Park::Parked)
            });
        }
        if !self.pend_paused.is_empty() {
            let c = &self.conns;
            self.pend_paused.retain(|&(ci, cg)| c.get(ci as usize).is_some_and(|x| x.state != ConnState::Free && x.gen == cg && x.has_flag(cflags::MPAUSED)));
        }
        self.expire_zc_orphans();
        if self.mem_soft_active || self.limits.fd_under_pressure() {
            self.shed_idle_fds();
            if self.mem_soft_active {
                self.pool.shrink_idle(POOL_IDLE_FLOOR);
                self.evict_zc_idle();
            }
        } else {
            let sock_max = if self.engine.pool_len() > 0 { 32 } else { 0 };
            self.evict_pool_release(sock_max, self.now_ms.saturating_sub(self.cfg.recycle_idle_ms));
            if !self.zc_free.is_empty() && self.now_ms.saturating_sub(self.zc_last_use_ms) >= self.cfg.recycle_idle_ms {
                self.evict_zc_idle();
            }
        }
        if self.self_poll_valve && self.limits.memory_valve().budget_bytes() > 0 && self.now_ms.saturating_sub(self.last_mem_ms) >= 1_000 {
            self.last_mem_ms = self.now_ms;
            if let Some((prev, next)) = self.limits.memory_valve().sample_tick() {
                if next.soft != prev.soft || next.hard != prev.hard {
                    if next.soft { self.control.set_and_wake(ctrl::MEM_SOFT, &self.engine.waker()); } else { self.control.clear(ctrl::MEM_SOFT); }
                    if next.hard { self.control.set_and_wake(ctrl::MEM_HARD, &self.engine.waker()); } else { self.control.clear(ctrl::MEM_HARD); }
                    self.handle_control_word();
                }
            }
        }
        if self.drain_deadline_ms != 0 {
            self.drain_idle();
        }
        self.publish_stats();
    }

    /// Gauges and resolver counters for `/metrics` (50 ms sweep; plain stores, read by the housekeeping thread).
    fn publish_stats(&self) {
        let w = &self.stats;
        w.set(st::CONNS, self.live_conns as u64);
        w.set(st::STREAMS, (self.streams.len() - self.free_streams.len()) as u64);
        if self.tls.is_some() {
            w.set(st::TLS_HS, self.tls_hs_count as u64);
        }
        w.set(st::PEND, self.pend_total as u64);
        w.set(st::BLOCKS, self.pool.live_blocks() as u64);
        w.set(st::HELD, self.held_total as u64);
        w.set(st::POOLED, self.engine.pool_len() as u64);
        for (k, i) in [st::DNS_MISS, st::DNS_NEG, st::DNS_FAIL].into_iter().enumerate() {
            w.set(i, self.dns.stats[k]);
        }
    }

    // ---- M5 Pure-Userspace `ring 0.17.14` TLS: handshake, RX/TX data plane, alerts, key auth ----

    fn http_refuse(&mut self, ci: u32, resp: &[u8]) {
        self.stats.add(st::HTTP_ERR, 1);
        if self.conns[ci as usize].has_flag(cflags::TLS) {
            if self.push_client_bytes(ci, resp) && !self.flush_client_out(ci) {
                return;
            }
        } else {
            let _ = sock::send_flags(self.conns[ci as usize].fd, resp, 0);
        }
        self.close_client(ci);
    }

    fn new_challenge(&mut self, ci: u32) -> [u8; 64] {
        self.next_auth_nonce = self.next_auth_nonce.wrapping_add(1);
        let nonce = self.next_auth_nonce;
        if (ci as usize) >= self.auth_nonces.len() {
            self.auth_nonces.resize(ci as usize + 1, 0);
        }
        self.auth_nonces[ci as usize] = nonce;
        wisp::challenge(&self.key_secret, self.id as u32, nonce)
    }

    fn challenge_for(&self, ci: u32) -> [u8; 64] {
        let nonce = self.auth_nonces.get(ci as usize).copied().unwrap_or(0);
        wisp::challenge(&self.key_secret, self.id as u32, nonce)
    }

    fn queue_handshake(&mut self, ci: u32, cg: u32) {
        if self.conns[ci as usize].tflags & tflags::HS_QUEUED != 0 {
            return;
        }
        let cap = self.cfg.max_conns.max(1024);
        if self.deferred.len() >= cap {
            let conns = &self.conns;
            self.deferred.retain(|&DeferredItem::Handshake { conn_idx, conn_gen }| {
                conns.get(conn_idx as usize).is_some_and(|c| c.state == ConnState::Tls && c.gen == conn_gen)
            });
            if self.deferred.len() >= cap {
                return self.close_client(ci);
            }
        }
        self.conns[ci as usize].tflags |= tflags::HS_QUEUED;
        self.deferred.push(DeferredItem::Handshake { conn_idx: ci, conn_gen: cg });
    }

    /// One handshake step; readiness (edge-triggered) or `Yield` queues the next.
    #[cold] #[inline(never)]
    fn tls_step(&mut self, ci: u32) {
        let (fd, ts, cg, slot) = { let c = &self.conns[ci as usize]; (c.fd, c.tls_slot, c.gen, c.slot) };
        let Some(Some(Session::Hs(hs))) = self.tls_sess.get_mut(ts as usize) else { return self.close_client(ci) };
        match hs.drive(fd) {
            Drive::Wait => self.engine.rearm(slot, Dir::In),
            Drive::WaitOut => self.engine.rearm(slot, Dir::Out),
            Drive::Yield => self.queue_handshake(ci, cg),
            Drive::Close => self.close_client(ci),
            Drive::Fail => {
                self.stats.add(st::TLS_FAIL, 1);
                self.close_client(ci);
            }
            Drive::Done => self.tls_finish(ci),
        }
    }

    #[inline]
    fn tls_rx_account(&mut self, ci: u32, n: usize) {
        let ts = self.conns[ci as usize].tls_slot;
        if let Some(Some(s)) = self.tls_sess.get_mut(ts as usize) {
            s.rx_account(n);
        }
    }

    #[inline]
    fn tls_wants_write(&self, ci: u32) -> bool {
        let ts = self.conns[ci as usize].tls_slot;
        matches!(self.tls_sess.get(ts as usize), Some(Some(Session::Hs(hs))) if hs.wants_write())
    }

    /// Install pure-userspace `ring` keys (zero syscalls), feed any post-Finished ciphertext, then run HTTP.
    fn tls_finish(&mut self, ci: u32) {
        let (ts, cg) = { let c = &self.conns[ci as usize]; (c.tls_slot, c.gen) };
        let Some(Session::Hs(hs)) = self.tls_sess[ts as usize].take() else { return self.close_client(ci) };
        let d = match hs.finish() {
            Ok(d) => d,
            Err(e) => {
                self.stats.add(st::TLS_REC_ERR, 1);
                crate::log!(Level::Debug, "finalwisp: tls: session setup failed: {e}");
                return self.close_client(ci);
            }
        };
        self.stats.add(st::TLS_OK, 1);
        self.stats.add(st::TLS13, d.tls13 as u64);
        self.stats.add(st::TLS_RESUMED, d.resumed as u64);
        self.tls_sess[ts as usize] = Some(d.session);
        let hs = self.conns[ci as usize].http_slot;
        if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) {
            h.deadline_ms = self.now_ms + HTTP_TIMEOUT_MS;
        }
        let c = &mut self.conns[ci as usize];
        c.state = ConnState::Http;
        c.set_flag(cflags::TLS | cflags::READABLE);
        c.clear_flag(cflags::SPLICE_OK);
        // Any post-Finished ciphertext already read during the bulk handshake goes in first.
        if !d.leftover.is_empty() {
            self.user_tls_feed_leftover(ci, cg, &d.leftover);
            if !self.conn_alive(ci, cg) { return; }
        }
        // Data after the client's Finished may have arrived with an edge already consumed: read now.
        self.read_client(ci);
    }

    #[inline]
    fn tls_ct_block_cap(&self) -> usize {
        (self.pool.data_cap_blocks() / 4).max(4)
    }

    #[inline]
    fn tls_lowat_cap(&self) -> u16 {
        if self.cfg.mem_budget.is_some_and(|b| b > 0 && b < 128 * 1024 * 1024) { 8192 } else { 16645 }
    }

    #[inline]
    fn alloc_small_carry(&mut self, data: &[u8]) -> u32 {
        debug_assert!(data.len() <= tls::SMALL_CARRY_CAP);
        let idx = if let Some(i) = self.free_small_carry.pop() {
            i
        } else {
            self.tls_small_carry.push([0u8; tls::SMALL_CARRY_CAP]);
            self.tls_small_carry.len() as u32 - 1
        };
        self.tls_small_carry[idx as usize][..data.len()].copy_from_slice(data);
        idx
    }

    #[inline]
    fn user_tx_queued(&self, ci: u32) -> usize {
        let c = &self.conns[ci as usize];
        let mut q = c.out.len();
        if c.has_flag(cflags::TLS) && c.tls_slot != NIL {
            if let Some(Some(Session::User(u))) = self.tls_sess.get(c.tls_slot as usize) {
                q += u.tx.ct_tail.len();
            }
        }
        q
    }

    #[inline]
    fn set_user_rx_lowat(&mut self, ci: u32, want: u16) {
        let want = want.max(1);
        let (fd, ts) = { let c = &self.conns[ci as usize]; (c.fd, c.tls_slot) };
        if ts == NIL { return; }
        if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
            if u.rx.rcvlowat_val != want {
                let _ = sock::set_rcvlowat(fd, want as u32);
                u.rx.rcvlowat_val = want;
            }
        }
    }

    #[inline]
    fn reset_user_rx_lowat(&mut self, ci: u32) {
        if self.conns[ci as usize].has_flag(cflags::TLS) {
            self.set_user_rx_lowat(ci, 1);
        }
    }

    #[cold] #[inline(never)]
    fn send_user_fatal_alert(&mut self, ci: u32, code: u8) {
        let c = &mut self.conns[ci as usize];
        if (c.tflags & tflags::NOTIFIED) != 0 || c.has_flag(cflags::SHUT_WR) { return; } // nothing may follow close_notify
        c.tflags |= tflags::NOTIFIED;
        let (fd, ts) = (c.fd, c.tls_slot);
        if ts != NIL {
            if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
                if u.tx.ct_tail.is_empty() {
                    let mut abuf = [0u8; 64];
                    if let Some(wire) = u.seal_alert(2, code, &mut abuf) {
                        let _ = sock::send_flags(fd, &abuf[..wire], 0);
                    }
                }
            }
        }
    }

    #[cold] #[inline(never)]
    fn abort_user_tls_hdr(&mut self, ci: u32, alert: u8) {
        self.stats.add(st::TLS_REC_ERR, 1);
        self.send_user_fatal_alert(ci, alert);
        self.close_client(ci);
    }

    #[cold] #[inline(never)]
    fn park_user_rx_khold(&mut self, ci: u32, need: Option<u16>, lowat: u16) {
        let (ts, slot) = { let c = &self.conns[ci as usize]; (c.tls_slot, c.slot) };
        if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
            u.rx.kernel_hold = true;
            if let Some(n) = need { u.rx.ct_need = n; }
            if u.rx.ct_since_ms == 0 { u.rx.ct_since_ms = self.now_ms as u32; }
        }
        self.set_user_rx_lowat(ci, lowat);
        self.conns[ci as usize].clear_flag(cflags::READABLE);
        self.engine.rearm(slot, Dir::In);
    }

    #[inline]
    fn apply_partial_lowat(&mut self, ci: u32, closing: bool, missing: usize, lowat_cap: u16) {
        let ts = self.conns[ci as usize].tls_slot;
        let (pw, kh, cur) = match self.tls_sess.get(ts as usize) {
            Some(Some(Session::User(u))) => (u.rx.partial_wakeups, u.rx.kernel_hold, u.rx.rcvlowat_val),
            _ => return,
        };
        let target = missing.min(lowat_cap as usize).max(1) as u16;
        // Skip SO_RCVLOWAT churn on normal 2-chunk WAN arrivals or sub-4 KiB tails; keep an already-armed
        // lowat across consecutive partial records when `cur` sits in `[target/2, target]`.
        let want = if closing {
            1
        } else if kh {
            target
        } else if (pw >= 3 || cur > 1) && target >= 4096 {
            if cur > 1 && cur <= target && cur >= target / 2 { cur } else { target }
        } else {
            1
        };
        self.set_user_rx_lowat(ci, want);
    }

    /// Spill unsent ciphertext to `u.tx.ct_tail`; on pool failure mark `NOTIFIED` and close.
    #[cold] #[inline(never)]
    fn spill_user_ct_tail(&mut self, ci: u32, data: &[u8], ctrl: bool) -> bool {
        let (ts, slot) = { let c = &self.conns[ci as usize]; (c.tls_slot, c.slot) };
        let pushed = match self.tls_sess.get_mut(ts as usize) {
            Some(Some(Session::User(u))) => if ctrl {
                u.tx.ct_tail.try_push_slice_ctrl(&mut self.pool, data)
            } else {
                u.tx.ct_tail.try_push_slice(&mut self.pool, data)
            },
            _ => false,
        };
        if !pushed {
            self.conns[ci as usize].tflags |= tflags::NOTIFIED;
            self.close_client(ci);
            return false;
        }
        self.conns[ci as usize].writer = WriterState::Tail;
        self.engine.rearm(slot, Dir::Out);
        true
    }

    #[inline]
    fn pause_exempt(c: &Conn, now32: u32, stall_ms: u32) -> bool {
        c.has_flag(cflags::OPAUSED)
            || (c.has_flag(cflags::HPAUSED | cflags::MPAUSED) && now32.wrapping_sub(c.pause_since_ms) < stall_ms.saturating_mul(4))
    }

    /// 50 ms periodic sweep for TLS connections: check pressure-gated partial-record stall deadline.
    /// Returns `true` if connection was closed.
    #[cold] #[inline(never)]
    fn sweep_user_rx(&mut self, ci: u32, now32: u32, stall_ms: u32) -> bool {
        let ts = self.conns[ci as usize].tls_slot;
        if ts == NIL { return false; }
        let pressured = self.mem_hard_active || self.mem_soft_active || self.tls_ct_blocks >= self.tls_ct_block_cap() / 2;
        let paused = Self::pause_exempt(&self.conns[ci as usize], now32, stall_ms);
        let close_now = {
            let Some(Some(Session::User(u))) = self.tls_sess.get(ts as usize) else { return false };
            !paused
                && (u.rx.ct_have > 0 || u.rx.kernel_hold)
                && u.rx.ct_since_ms != 0
                && now32.wrapping_sub(u.rx.ct_since_ms) >= if pressured { stall_ms } else { TLS_PARTIAL_IDLE_MS }
        };
        if close_now {
            self.close_client(ci);
            return true;
        }
        false
    }

    #[cold] #[inline(never)]
    fn user_tls_feed_leftover(&mut self, ci: u32, cg: u32, leftover: &[u8]) {
        if leftover.is_empty() { return; }
        if leftover.len() > READ_CAP_TLS {
            self.close_client(ci);
            return;
        }
        let len = leftover.len();
        self.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + len]
            .copy_from_slice(&leftover[..len]);
        self.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + len);
    }

    /// Release any partial-record carry storage (`ct_small` / `ct_blk`) held by `ci` after copying it out.
    #[inline]
    fn release_user_ct_carry(&mut self, ci: u32, ct_small: u32, ct_blk: u32) {
        if ct_small != NIL {
            self.free_small_carry.push(ct_small);
        }
        if ct_blk != NIL_BLK {
            self.pool.release(BlockId(ct_blk));
            self.tls_ct_blocks = self.tls_ct_blocks.saturating_sub(1);
            self.aux_account(ci, 0, BLOCK_SIZE);
        }
    }

    /// Store or append a partial TLS ciphertext record (Tier A inline `<= 512 B`, Tier B/C `ct_blk`).
    /// Returns `false` if connection was closed.
    #[cold] #[inline(never)]
    fn store_user_ct_partial(
        &mut self,
        ci: u32,
        src_start: usize,
        src_len: usize,
        need: u16,
        append: bool,
    ) -> bool {
        let ts = self.conns[ci as usize].tls_slot;
        let (old_have, old_small, old_blk) = {
            let Some(Some(Session::User(u))) = self.tls_sess.get(ts as usize) else { return false };
            if append { (u.rx.ct_have as usize, u.rx.ct_small, u.rx.ct_blk) } else { (0, NIL, NIL_BLK) }
        };
        let new_have = old_have + src_len;
        let (ct_small, ct_blk, set_khold) = if new_have <= tls::SMALL_CARRY_CAP {
            let idx = if old_small != NIL {
                self.tls_small_carry[old_small as usize][old_have..new_have]
                    .copy_from_slice(&self.scratch.as_slice()[src_start..src_start + src_len]);
                old_small
            } else {
                let mut tmp = [0u8; tls::SMALL_CARRY_CAP];
                tmp[..src_len].copy_from_slice(&self.scratch.as_slice()[src_start..src_start + src_len]);
                self.alloc_small_carry(&tmp[..src_len])
            };
            (idx, NIL_BLK, false)
        } else {
            let over_cap = self.tls_ct_blocks >= self.tls_ct_block_cap() || self.mem_hard_active;
            if over_cap && old_blk == NIL_BLK {
                self.close_client(ci);
                return false;
            }
            let blk = if old_blk != NIL_BLK {
                BlockId(old_blk)
            } else {
                let Some(b) = self.pool.alloc() else {
                    self.close_client(ci);
                    return false;
                };
                if old_small != NIL {
                    let dst = &mut self.pool.get_mut(b).data[..old_have];
                    dst.copy_from_slice(&self.tls_small_carry[old_small as usize][..old_have]);
                    self.free_small_carry.push(old_small);
                }
                self.tls_ct_blocks += 1;
                self.aux_account(ci, BLOCK_SIZE, 0);
                b
            };
            {
                let src = &self.scratch.as_slice()[src_start..src_start + src_len];
                let b = self.pool.get_mut(blk);
                b.data[old_have..new_have].copy_from_slice(src);
                b.len = new_have as u32;
            }
            (NIL, blk.0, over_cap && sock::RCVLOWAT_SUPPORTED && E::SPLICE)
        };
        if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
            u.rx.ct_small = ct_small;
            u.rx.ct_blk = ct_blk;
            u.rx.ct_have = new_have as u16;
            u.rx.ct_need = need;
            if set_khold { u.rx.kernel_hold = true; }
            if u.rx.ct_since_ms == 0 { u.rx.ct_since_ms = self.now_ms as u32; }
            u.rx.partial_wakeups = u.rx.partial_wakeups.saturating_add(1);
        }
        true
    }

    /// Pure-userspace `ring` TLS RX read loop (`1536K` scratch + Tier A/B/C partial carry + `W4` over-credit clamp).
    #[inline(never)]
    fn user_tls_read_client(&mut self, ci: u32) {
        let cg = self.conns[ci as usize].gen;
        let mut read_budget = if self.cfg.turn_read_bytes > 0 { self.cfg.turn_read_bytes } else { READ_CAP_TLS };
        let l2_cap = TLS_RX_READ_CAP.min(READ_CAP_TLS);
        let max_iters = BUDGET_READ.max((read_budget / l2_cap).clamp(BUDGET_READ, 16));
        let mut read_so_far = 0usize;

        for _ in 0..max_iters {
            if !self.conn_alive(ci, cg) { return; }
            let c = &self.conns[ci as usize];
            if !c.has_flag(cflags::READABLE) { return; }
            let state = c.state;
            if state != ConnState::Closing && self.client_read_paused(ci, cg, true) {
                return;
            }
            read_budget = self.clamp_duplex_budget(ci, read_budget);
            if read_so_far >= read_budget { break; }

            let (fd, slot, ts, rdhup) = {
                let c = &self.conns[ci as usize];
                (c.fd, c.slot, c.tls_slot, c.has_flag(cflags::RDHUP))
            };
            let (ct_have, ct_need, ct_blk, proto, khold) = {
                let Some(Some(Session::User(u))) = self.tls_sess.get(ts as usize) else {
                    self.close_client(ci);
                    return;
                };
                (u.rx.ct_have as usize, u.rx.ct_need as usize, u.rx.ct_blk, u.rx.proto, u.rx.kernel_hold)
            };

            let under_pressure = self.tls_ct_blocks >= self.tls_ct_block_cap()
                || self.pool.live_blocks() >= self.pool.data_cap_blocks()
                || self.mem_hard_active;
            let lowat_cap = self.tls_lowat_cap();

            // Tier C kernel-hold fallback (Linux edge-triggered epoll + SO_RCVLOWAT only; PollEngine drains to Tier B/closes).
            let mut exact_ask: Option<usize> = None;
            if sock::RCVLOWAT_SUPPORTED && E::SPLICE && state != ConnState::Closing && (khold || under_pressure) {
                if ct_have == 0 {
                    let mut h5 = [0u8; 5];
                    match sock::recv_peek(fd, &mut h5) {
                        ReadOutcome::WouldBlock => { self.disarm_client_read(ci, slot); return; }
                        ReadOutcome::Eof | ReadOutcome::Err(_) => {
                            self.close_client(ci);
                            return;
                        }
                        ReadOutcome::Bytes(g) if g < 5 => {
                            if rdhup { self.close_client(ci); return; }
                            self.park_user_rx_khold(ci, None, 5);
                            return;
                        }
                        ReadOutcome::Bytes(_) => {
                            let wire_len = match tls::validate_rx_hdr(&h5, proto) {
                                Ok(l) => l,
                                Err(alert) => { self.abort_user_tls_hdr(ci, alert); return; }
                            };
                            let rec_len = 5 + wire_len;
                            if sock::fionread(fd).unwrap_or(0) < rec_len {
                                if rdhup { self.close_client(ci); return; }
                                self.park_user_rx_khold(ci, Some(rec_len as u16), (rec_len as u16).min(lowat_cap));
                                return;
                            }
                            exact_ask = Some(rec_len);
                        }
                    }
                } else if ct_have < 5 {
                    exact_ask = Some(5 - ct_have);
                } else {
                    let missing = ct_need.saturating_sub(ct_have).max(1);
                    if ct_blk == NIL_BLK && ct_need > tls::SMALL_CARRY_CAP && sock::fionread(fd).unwrap_or(0) < missing {
                        if rdhup { self.close_client(ci); return; }
                        self.park_user_rx_khold(ci, None, (missing as u16).min(lowat_cap));
                        return;
                    }
                    exact_ask = Some(missing);
                }
            }

            let ask = exact_ask.unwrap_or_else(|| match state {
                ConnState::Closing | ConnState::Http => 16384,
                _ => {
                    let mut a = READ_CAP_TLS.min(l2_cap).min(read_budget.saturating_sub(read_so_far).max(16384));
                    if self.conns[ci as usize].over_credit_cnt > 0 || self.pend_total > self.cfg.pend_worker_cap || self.mem_hard_active {
                        a = a.min(READ_OVER_CAP);
                    }
                    a
                }
            });

            debug_assert_eq!(self.up_n, 0);
            let outcome = {
                let dst = &mut self.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + ask];
                sock::read_into(fd, dst)
            };
            let n = match outcome {
                ReadOutcome::Bytes(n) => n,
                ReadOutcome::WouldBlock => { self.disarm_client_read(ci, slot); return; }
                ReadOutcome::Eof => {
                    if state == ConnState::Closing {
                        let c = &mut self.conns[ci as usize];
                        c.set_flag(cflags::RDHUP);
                        c.clear_flag(cflags::READABLE);
                        self.maybe_finish_user_closing(ci);
                    } else {
                        self.close_client(ci);
                    }
                    return;
                }
                ReadOutcome::Err(_) => {
                    self.close_client(ci);
                    return;
                }
            };
            read_so_far += n;
            let drained = exact_ask.is_none() && n < ask && !rdhup;
            if drained {
                self.disarm_client_read(ci, slot);
            }

            // Partial-record carry resolution: append newly arrived bytes while incomplete,
            // prepend `ct_have` ONCE into SCRATCH_HEADROOM_TLS - ct_have when the record completes.
            let (buf_start, buf_end) = if ct_have > 0 {
                let tot = ct_have + n;
                let mut need = ct_need;
                if ct_have < 5 {
                    if tot < 5 {
                        if !self.store_user_ct_partial(ci, SCRATCH_HEADROOM_TLS, n, 5, true) { return; }
                        self.apply_partial_lowat(ci, state == ConnState::Closing, 5 - tot, lowat_cap);
                        if drained { return; }
                        continue;
                    }
                    let mut h5 = [0u8; 5];
                    let small_idx = match self.tls_sess.get(ts as usize) {
                        Some(Some(Session::User(u))) => u.rx.ct_small,
                        _ => return,
                    };
                    h5[..ct_have].copy_from_slice(&self.tls_small_carry[small_idx as usize][..ct_have]);
                    h5[ct_have..5].copy_from_slice(&self.scratch.as_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + (5 - ct_have)]);
                    match tls::validate_rx_hdr(&h5, proto) {
                        Ok(wl) => need = 5 + wl,
                        Err(alert) => { self.abort_user_tls_hdr(ci, alert); return; }
                    }
                }
                if tot < need {
                    if !self.store_user_ct_partial(ci, SCRATCH_HEADROOM_TLS, n, need as u16, true) { return; }
                    self.apply_partial_lowat(ci, state == ConnState::Closing, need - tot, lowat_cap);
                    if drained { return; }
                    continue;
                }
                let (ct_small, ct_blk) = {
                    let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) else { return };
                    u.rx.ct_have = 0;
                    u.rx.ct_need = 0;
                    u.rx.ct_since_ms = 0;
                    u.rx.partial_wakeups = 0;
                    (std::mem::replace(&mut u.rx.ct_small, NIL), std::mem::replace(&mut u.rx.ct_blk, NIL_BLK))
                };
                let dst = &mut self.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS - ct_have..SCRATCH_HEADROOM_TLS];
                if ct_small != NIL {
                    dst.copy_from_slice(&self.tls_small_carry[ct_small as usize][..ct_have]);
                } else if ct_blk != NIL_BLK {
                    dst.copy_from_slice(&self.pool.get(BlockId(ct_blk)).data[..ct_have]);
                }
                self.release_user_ct_carry(ci, ct_small, ct_blk);
                (SCRATCH_HEADROOM_TLS - ct_have, SCRATCH_HEADROOM_TLS + n)
            } else {
                (SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + n)
            };

            self.cur_read_slack = if ask > READ_OVER_CAP { buf_end - buf_start } else { 0 };
            self.user_tls_process_buf(ci, cg, buf_start, buf_end);
            self.cur_read_slack = 0;
            if !self.conn_alive(ci, cg) { return; }

            // coal=1: flush CONTINUE/PING immediately for solo conns or before looping into another read.
            if !self.maybe_flush_ctrl_after_read(ci, drained, read_so_far, read_budget) {
                return;
            }
            if drained { return; }
        }
        self.requeue_client_if_readable(ci, cg);
    }

    #[inline]
    fn lift_ws_carry_to_tls_tail(&mut self, ci: u32) {
        if self.conns[ci as usize].state == ConnState::Ws && self.conns[ci as usize].carry_len > 0 {
            let cl = self.take_carry_into_scratch(ci);
            self.tls_ws_tail[..cl].copy_from_slice(&self.scratch.as_slice()[SCRATCH_HEADROOM - cl..SCRATCH_HEADROOM]);
            self.tls_ws_tail_len = cl as u16;
        }
    }

    #[inline]
    fn exit_tls_batch(&mut self, flush_staged: bool) {
        self.in_tls_batch = false;
        self.tls_ws_tail_len = 0;
        if flush_staged {
            self.flush_all_staged();
        } else {
            for b in 0..self.up_n {
                let (si, sg) = (self.up_bufs[b].stream_idx, self.up_bufs[b].stream_gen);
                self.up_bufs[b].len = 0;
                if self.stream_alive(si, sg) { self.streams[si as usize].up_bucket = NO_BUCKET; }
            }
            self.up_n = 0;
        }
    }

    /// Decrypt all complete TLS records in `scratch[buf_start..buf_end]` in place into L1d-hot WS unmask,
    /// handle TLS 1.3 `KeyUpdate`/`close_notify`, persist any trailing partial ciphertext, and enforce `SO_RCVLOWAT`.
    #[inline(never)]
    fn user_tls_process_buf(&mut self, ci: u32, cg: u32, buf_start: usize, mut buf_end: usize) {
        let ts = self.conns[ci as usize].tls_slot;
        let proto = match self.tls_sess.get(ts as usize) {
            Some(Some(Session::User(u))) => u.rx.proto,
            _ => { self.close_client(ci); return; }
        };
        self.tls_ws_tail_len = 0;
        self.lift_ws_carry_to_tls_tail(ci);
        self.in_tls_batch = true;
        self.ctrl_emitted = false;
        let mut pos = buf_start;
        let mut http_dirty = false;

        while pos + 5 <= buf_end {
            let h5: [u8; 5] = self.scratch.as_slice()[pos..pos + 5].try_into().unwrap();
            let wire_len = match tls::validate_rx_hdr(&h5, proto) {
                Ok(l) => l,
                Err(alert) => {
                    self.exit_tls_batch(true);
                    if self.conn_alive(ci, cg) { self.abort_user_tls_hdr(ci, alert); }
                    return;
                }
            };
            let rec_end = pos + 5 + wire_len;
            if rec_end > buf_end {
                break; // trailing incomplete TLS record
            }
            let dec = match self.tls_sess.get_mut(ts as usize) {
                Some(Some(Session::User(u))) => u.decrypt_record(&mut self.scratch.as_mut_slice()[pos..rec_end]),
                _ => { self.exit_tls_batch(false); self.close_client(ci); return; }
            };
            let rec_base = pos;
            pos = rec_end;

            match dec {
                tls::RxRecord::AppData { off, end } => {
                    let (plain_start, plain_end) = (rec_base + off, rec_base + end);
                    let plen = plain_end - plain_start;
                    if plen > 0 { self.tls_rx_account(ci, plen); }
                    match self.conns[ci as usize].state {
                        ConnState::Closing => {}
                        ConnState::Http => {
                            let hs = self.conns[ci as usize].http_slot;
                            let trigger = if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) {
                                let old_len = h.buf.len();
                                h.buf.extend_from_slice(&self.scratch.as_slice()[plain_start..plain_end]);
                                let scan_from = old_len.saturating_sub(3);
                                h.buf.len() >= 8192 || h.buf[scan_from..].windows(4).any(|w| w == b"\r\n\r\n")
                            } else {
                                true
                            };
                            if !trigger {
                                http_dirty = true;
                                continue;
                            }
                            http_dirty = false;
                            let rest = if pos < buf_end {
                                Some(self.scratch.as_slice()[pos..buf_end].to_vec())
                            } else {
                                None
                            };
                            self.in_tls_batch = false;
                            let _ = self.try_handle_http(ci);
                            if !self.conn_alive(ci, cg) {
                                self.tls_ws_tail_len = 0;
                                return;
                            }
                            // If try_handle_http upgraded to Ws and parked a partial trailing WS
                            // frame in c.carry_blk, lift it into tls_ws_tail before continuing.
                            self.lift_ws_carry_to_tls_tail(ci);
                            if let Some(r) = rest {
                                self.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + r.len()]
                                    .copy_from_slice(&r);
                                pos = SCRATCH_HEADROOM_TLS;
                                buf_end = SCRATCH_HEADROOM_TLS + r.len();
                            }
                            self.in_tls_batch = true;
                        }
                        ConnState::Ws => {
                            if plen == 0 { continue; }
                            let tl = self.tls_ws_tail_len as usize;
                            if tl > 0 {
                                self.scratch.as_mut_slice()[plain_start - tl..plain_start]
                                    .copy_from_slice(&self.tls_ws_tail[..tl]);
                                self.tls_ws_tail_len = 0;
                            }
                            self.process_ws_scratch(ci, plain_start - tl, plain_end);
                            if !self.conn_alive(ci, cg) {
                                self.exit_tls_batch(false);
                                return;
                            }
                        }
                        _ => break,
                    }
                }
                tls::RxRecord::KeyUpdate { owe } => {
                    self.stats.add(st::KU_RX, 1);
                    self.flush_all_staged();
                    self.finalize_new_connecting();
                    if !self.conn_alive(ci, cg) {
                        self.exit_tls_batch(false);
                        return;
                    }
                    if owe && (self.conns[ci as usize].tflags & tflags::NOTIFIED) == 0 && !self.conns[ci as usize].has_flag(cflags::SHUT_WR) {
                        self.conns[ci as usize].set_flag(cflags::OWED_CONTROL);
                        if !self.flush_user_tx(ci) || !self.conn_alive(ci, cg) {
                            self.exit_tls_batch(false);
                            return;
                        }
                    }
                }
                tls::RxRecord::CloseNotify => {
                    self.stats.add(st::NOTIFY_RX, 1);
                    self.exit_tls_batch(true);
                    self.finalize_new_connecting();
                    if !self.conn_alive(ci, cg) { return; }
                    if self.conns[ci as usize].state == ConnState::Closing {
                        self.reset_user_rx_lowat(ci);
                        let c = &mut self.conns[ci as usize];
                        c.set_flag(cflags::RDHUP);
                        c.clear_flag(cflags::READABLE);
                        self.maybe_finish_user_closing(ci);
                    } else {
                        self.close_client(ci);
                    }
                    return;
                }
                tls::RxRecord::Abort => {
                    self.exit_tls_batch(true);
                    if self.conn_alive(ci, cg) {
                        let c = &mut self.conns[ci as usize]; c.tflags |= tflags::NOTIFIED; c.clear_flag(cflags::OWED_CONTROL);
                        self.close_client(ci);
                    }
                    return;
                }
                tls::RxRecord::Fatal { alert } => {
                    self.exit_tls_batch(true);
                    self.stats.add(st::TLS_REC_ERR, 1);
                    if self.conn_alive(ci, cg) {
                        if let Some(code) = alert {
                            self.send_user_fatal_alert(ci, code);
                        }
                        self.close_client(ci);
                    }
                    return;
                }
            }
        }

        self.in_tls_batch = false;
        self.flush_all_staged();
        self.finalize_new_connecting();
        if !self.conn_alive(ci, cg) {
            self.tls_ws_tail_len = 0;
            return;
        }

        // Save trailing partial TLS ciphertext BEFORE persisting any WS carry into scratch[0..tl].
        let rem = buf_end - pos;
        let lowat_cap = self.tls_lowat_cap();
        let closing = self.conns[ci as usize].state == ConnState::Closing;
        if rem == 0 {
            if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
                u.rx.partial_wakeups = 0;
                u.rx.ct_since_ms = 0;
                u.rx.ct_need = 0;
                u.rx.kernel_hold = false;
            }
            self.set_user_rx_lowat(ci, 1);
        } else {
            let need = if rem >= 5 {
                let h5: [u8; 5] = self.scratch.as_slice()[pos..pos + 5].try_into().unwrap();
                match tls::validate_rx_hdr(&h5, proto) {
                    Ok(wl) => (5 + wl) as u16,
                    Err(alert) => {
                        self.tls_ws_tail_len = 0;
                        self.abort_user_tls_hdr(ci, alert);
                        return;
                    }
                }
            } else {
                5u16
            };
            if !self.store_user_ct_partial(ci, pos, rem, need, false) {
                self.tls_ws_tail_len = 0;
                return;
            }
            self.apply_partial_lowat(ci, closing, need as usize - rem, lowat_cap);
        }

        let tl = std::mem::replace(&mut self.tls_ws_tail_len, 0) as usize;
        if tl > 0 && self.conns[ci as usize].state == ConnState::Ws {
            self.scratch.as_mut_slice()[..tl].copy_from_slice(&self.tls_ws_tail[..tl]);
            if !self.store_carry_from_scratch(ci, 0, tl) {
                return;
            }
        }
        if http_dirty && self.conn_alive(ci, cg) && self.conns[ci as usize].state == ConnState::Http {
            let _ = self.try_handle_http(ci);
        }
    }

    #[inline]
    fn ensure_tls_tx_buf(&mut self) {
        let want = TLS_TX_SLOTS * tls::TLS_TX_SLOT_MAX;
        if self.tls_tx_buf.len() < want {
            self.tls_tx_buf.resize(want, 0);
        }
    }

    /// Send an already-sealed stack TLS ciphertext record (`Some(true)` = sent, `Some(false)` = spilled, `None` = closed).
    fn send_user_ct_wire(&mut self, ci: u32, fd: RawFd, wire: &[u8]) -> Option<bool> {
        match sock::send_flags(fd, wire, 0) {
            Ok(Some(n)) if n == wire.len() => Some(true),
            Ok(Some(0)) | Err(_) => {
                self.conns[ci as usize].tflags |= tflags::NOTIFIED;
                self.close_client(ci);
                None
            }
            res => {
                let sent = match res { Ok(Some(n)) => n, _ => 0 };
                if self.spill_user_ct_tail(ci, &wire[sent..], true) { Some(false) } else { None }
            }
        }
    }

    /// Seal and send an owed TLS 1.3 `KeyUpdate(0)`, rotating TX key immediately after.
    /// `Some(true)` = sent, `Some(false)` = spilled to `ct_tail` & rearmed, `None` = closed.
    #[cold] #[inline(never)]
    fn send_user_key_update(&mut self, ci: u32) -> Option<bool> {
        let (fd, ts, tf, shut) = { let c = &self.conns[ci as usize]; (c.fd, c.tls_slot, c.tflags, c.has_flag(cflags::SHUT_WR)) };
        if (tf & tflags::NOTIFIED) != 0 || shut { self.conns[ci as usize].clear_flag(cflags::OWED_CONTROL); return Some(true); }
        let mut ku_buf = [0u8; 64];
        let wire = match self.tls_sess.get_mut(ts as usize) {
            Some(Some(Session::User(u))) => match u.seal_and_rotate_tx_key_update(&mut ku_buf) {
                Ok(w) => w,
                Err(_) => { self.close_client(ci); return None; }
            },
            _ => { self.close_client(ci); return None; }
        };
        self.conns[ci as usize].clear_flag(cflags::OWED_CONTROL);
        self.stats.add(st::KU_TX, 1);
        self.send_user_ct_wire(ci, fd, &ku_buf[..wire])
    }

    /// Flush encrypted `ct_tail`, owed `KeyUpdate(0)`, and plaintext `c.out` through L2-hot
    /// contiguous TLS record slots using `ring 0.17.14` + plain `send()`.
    #[inline(never)]
    fn flush_user_tx(&mut self, ci: u32) -> bool {
        let (fd, cg, slot, ts) = { let c = &self.conns[ci as usize]; (c.fd, c.gen, c.slot, c.tls_slot) };
        if ts == NIL { self.close_client(ci); return false; }

        // 1. Drain any already-encrypted ciphertext tail first (strict FIFO wire order).
        let ct_blocked = {
            let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) else { self.close_client(ci); return false; };
            if !u.tx.ct_tail.is_empty() {
                match u.tx.ct_tail.writev_to(&mut self.pool, fd) {
                    Ok((_, wb)) => wb,
                    Err(_) => { self.conns[ci as usize].tflags |= tflags::NOTIFIED; self.close_client(ci); return false; }
                }
            } else { false }
        };
        if ct_blocked { self.engine.rearm(slot, Dir::Out); return true; }

        // 2. Owed TLS 1.3 KeyUpdate(0): suppressed once close_notify/SHUT_WR makes TX terminal.
        let tx_done = (self.conns[ci as usize].tflags & tflags::NOTIFIED) != 0 || self.conns[ci as usize].has_flag(cflags::SHUT_WR);
        if tx_done { self.conns[ci as usize].clear_flag(cflags::OWED_CONTROL); }
        else if self.conns[ci as usize].has_flag(cflags::OWED_CONTROL) {
            match self.send_user_key_update(ci) { Some(true) => {} Some(false) => return true, None => return false }
        }

        // 3. Encrypt pending plaintext `c.out` in L2-hot contiguous slots and send in 1 syscall per batch.
        if !tx_done && !self.conns[ci as usize].out.is_empty() {
            self.ensure_tls_tx_buf();
            let batch_slots = TLS_TX_SLOTS.min(8);
            while !self.conns[ci as usize].out.is_empty() {
                let (hdr_len, stride) = match self.tls_sess.get(ts as usize) {
                    Some(Some(Session::User(u))) => (u.tx.proto.tx_hdr_len(), u.tx.proto.tx_slot_stride()),
                    _ => { self.close_client(ci); return false; }
                };
                // Limit batch so any WouldBlock remainder can always spill safely into BlockPool.
                let free_blks = self.pool.cap_blocks().saturating_sub(self.pool.live_blocks());
                let max_spill_slots = (free_blks.saturating_add(1) * BLOCK_SIZE / stride).clamp(1, batch_slots);
                let mut total_wire = 0usize;
                let mut tx_rekey = false;
                let mut out = self.conns[ci as usize].out;
                for s in 0..max_spill_slots {
                    if out.is_empty() { break; }
                    let take = out.len().min(tls::TLS_MAX_PLAIN);
                    let base = s * stride;
                    out.copy_prefix(&self.pool, &mut self.tls_tx_buf[base + hdr_len..base + hdr_len + take]);
                    out.advance(&mut self.pool, take);
                    let wire = match self.tls_sess.get_mut(ts as usize) {
                        Some(Some(Session::User(u))) => match u.tx.seal_slot(tls::REC_APPDATA, &mut self.tls_tx_buf[base..base + stride], take) {
                            Some(w) => { tx_rekey |= u.tx.needs_tx_rekey(); w }
                            None => { self.conns[ci as usize].out = out; self.close_client(ci); return false; }
                        },
                        _ => { self.conns[ci as usize].out = out; self.close_client(ci); return false; }
                    };
                    total_wire = base + wire;
                    if tx_rekey { break; }
                }
                self.conns[ci as usize].out = out;
                if tx_rekey { self.conns[ci as usize].set_flag(cflags::OWED_CONTROL); }
                // Closing: the last record shares a segment with `close_notify` and the FIN (step 4).
                let last = self.conns[ci as usize].state == ConnState::Closing && out.is_empty() && !tx_rekey;
                match sock::send_flags(fd, &self.tls_tx_buf[..total_wire], if last { sock::MSG_MORE } else { 0 }) {
                    Ok(Some(n)) if n == total_wire => {
                        if tx_rekey {
                            match self.send_user_key_update(ci) { Some(true) => {} Some(false) => return true, None => return false }
                        }
                    }
                    Ok(Some(0)) | Err(_) => { self.conns[ci as usize].tflags |= tflags::NOTIFIED; self.close_client(ci); return false; }
                    res => {
                        let sent = match res { Ok(Some(n)) => n, _ => 0 };
                        let buf = std::mem::take(&mut self.tls_tx_buf);
                        let ok = self.spill_user_ct_tail(ci, &buf[sent..total_wire], true);
                        self.tls_tx_buf = buf;
                        if !ok { return false; }
                        break;
                    }
                }
            }
        }

        let queued = self.user_tx_queued(ci);
        if queued == 0 && !self.conns[ci as usize].has_flag(cflags::OWED_CONTROL) {
            let c = &mut self.conns[ci as usize];
            c.writer = WriterState::Idle; c.clear_flag(cflags::DIRTY);
        } else { self.conns[ci as usize].writer = WriterState::Tail; }

        // 4. Closing: encrypt + send `close_notify` directly into plain TCP send queue (no kTLS tick).
        let (state, shut_wr, rdhup, notified, opaused, has_small, has_bulk) = {
            let c = &self.conns[ci as usize];
            (c.state, c.has_flag(cflags::SHUT_WR), c.has_flag(cflags::RDHUP),
             (c.tflags & tflags::NOTIFIED) != 0, c.has_flag(cflags::OPAUSED),
             c.parked_small_head != NIL, c.parked_bulk_head != NIL)
        };
        if state == ConnState::Closing && queued == 0 {
            let mut notify_sent = notified;
            if !notify_sent {
                let mut abuf = [0u8; 64];
                let wire = match self.tls_sess.get_mut(ts as usize) { Some(Some(Session::User(u))) => u.seal_alert(1, 0, &mut abuf), _ => None };
                if let Some(wire) = wire {
                    let c = &mut self.conns[ci as usize]; c.tflags |= tflags::NOTIFIED; c.clear_flag(cflags::OWED_CONTROL);
                    match sock::send_flags(fd, &abuf[..wire], if shut_wr { 0 } else { sock::MSG_MORE }) {
                        Ok(Some(n)) if n == wire => notify_sent = true,
                        Ok(Some(0)) | Err(_) => { self.close_client(ci); return false; }
                        res => {
                            let sent = match res { Ok(Some(n)) => n, _ => 0 };
                            return self.spill_user_ct_tail(ci, &abuf[sent..wire], true);
                        }
                    }
                } else { self.close_client(ci); return false; }
            }
            if notify_sent {
                if !shut_wr { self.conns[ci as usize].set_flag(cflags::SHUT_WR); sock::shutdown_write(fd); }
                if rdhup && self.maybe_finish_user_closing(ci) { return false; }
            }
        }
        if opaused && queued <= self.cfg.out_ctrl_cap / 2 {
            self.conns[ci as usize].clear_flag(cflags::OPAUSED);
            if self.conns[ci as usize].has_flag(cflags::READABLE) { self.enqueue_client_ready(ci, cg); }
        }
        let copy_half = self.cfg.out_copy_cap / 2;
        if has_small && queued < copy_half { self.release_parked_queue(ci, false); }
        if has_bulk && queued < copy_half && self.window_room(ci) > 0 { self.release_parked_queue(ci, true); }
        self.conn_alive(ci, cg)
    }

    #[inline]
    /// The kernel reports a full send buffer writable only once a third of it is free, so an edge-driven writer keeps just
    /// 2/3 of it in flight. Where a WAN client's measured bandwidth-delay product (not a queue: slow start overshoots a
    /// deep buffer) fills the largest buffer autotuning gives, retry the blocked write on a timer to keep all of it busy.
    /// Not by `TcpInfo::app_limited`: the kernel sets it when everything queued is in flight below the congestion window, so
    /// for every connection the send buffer limits, the ones this is for. Callers skip those with nothing to send.
    fn maybe_start_snd_retry(&mut self, ci: u32) {
        let (fd, wi, wmem) = { let c = &self.conns[ci as usize]; (c.fd, c.seq.wan_idx, self.sndbuf_max) };
        let Some(q) = sock::outq_bytes(fd).filter(|&q| wmem >= SND_RETRY_WMEM && q >= wmem / 2) else { return };
        let off = (wi != NIL).then(|| self.conn_wan.get(wi as usize)).flatten().and_then(Option::as_ref).is_some_and(|w| w.throttled(self.now_ms) || (w.snd_left == 0 && w.snd_outq.abs_diff(q) < SND_RETRY_DRAIN));
        if off || self.tinfo_budget_rem == 0 || self.mem_soft_active { return; }
        self.tinfo_budget_rem -= 1;
        let bdp = sock::tcp_info(fd).filter(|t| t.min_rtt_us >= BBR_MIN_RTT_US).map_or(0, |t| t.delivery_rate.saturating_mul(t.min_rtt_us as u64) / 1_000_000);
        if bdp < q as u64 * 3 / 4 { return; }
        let wi = self.ensure_conn_wan(ci) as usize;
        let w = self.conn_wan[wi].as_mut().unwrap();
        (w.snd_left, w.snd_outq) = (SND_RETRIES, q);
        self.schedule_snd_retry(ci);
    }

    fn schedule_snd_retry(&mut self, ci: u32) {
        let c = &mut self.conns[ci as usize];
        c.xflags |= xflags::SND_RETRY;
        self.timers.schedule(self.now_ms + SND_RETRY_MS, TimerEntry { kind: TimerKind::SndRetry, idx: ci, gen: c.gen });
    }

    /// Ends when the queue drains, on memory pressure, with nothing to send, while the download window is on (the sweep
    /// starts it again after that), and (until it moves again) when it stops moving; a few bytes at a time do not count.
    fn on_snd_retry(&mut self, ci: u32, cg: u32) {
        if !self.conn_alive(ci, cg) { return; }
        let (fd, wi) = { let c = &mut self.conns[ci as usize]; c.xflags &= !xflags::SND_RETRY; (c.fd, c.seq.wan_idx) };
        if wi != NIL && self.conn_wan[wi as usize].is_some_and(|w| w.throttled(self.now_ms)) { return; }
        let q = sock::outq_bytes(fd).unwrap_or(0);
        let c = &self.conns[ci as usize];
        let idle = c.out.is_empty() && matches!(c.writer, WriterState::Idle) && c.parked_bulk_head == NIL;
        if idle || c.state != ConnState::Ws || self.mem_soft_active || q < self.sndbuf_max / 2 { return; }
        if !self.flush_client_out(ci) || !self.conn_alive(ci, cg) { return; }
        let Some(w) = (wi != NIL).then(|| self.conn_wan.get_mut(wi as usize)).flatten().and_then(Option::as_mut) else { return };
        w.snd_left = w.snd_left.saturating_sub(if w.snd_outq.saturating_sub(q) >= SND_RETRY_DRAIN { 1 } else { 8 });
        // The next one compares with the refilled queue, the test for a new round with what this one found.
        w.snd_outq = if w.snd_left > 0 { sock::outq_bytes(fd).unwrap_or(0) } else { q };
        if w.snd_left > 0 { self.schedule_snd_retry(ci); } else { self.maybe_start_snd_retry(ci); }
    }

    #[inline]
    fn zc_inflight_len(&self, ci: u32) -> usize {
        let c = &self.conns[ci as usize];
        if c.state == ConnState::Pass || !c.has_flag(cflags::TLS) || c.tls_slot == NIL { return 0; }
        match self.tls_sess.get(c.tls_slot as usize) { Some(Some(Session::User(u))) => u.tx.zc.inflight.len(), _ => 0 }
    }

    #[inline]
    fn expire_zc_orphans(&mut self) {
        while let Some(&(exp, cnt)) = self.zc_orphans.front() {
            if exp > self.now_ms { break; }
            self.zc_orphans.pop_front();
            self.zc_orphan_slots = self.zc_orphan_slots.saturating_sub(cnt as usize);
        }
    }

    fn evict_zc_idle(&mut self) {
        let n = self.zc_free.len();
        if n > 0 { self.zc_free.clear(); self.zc_live_slots = self.zc_live_slots.saturating_sub(n); }
    }

    #[inline]
    fn return_zc_buf(&mut self, zb: sock::ZcBuf) {
        if self.mem_soft_active || self.mem_hard_active {
            drop(zb); self.zc_live_slots = self.zc_live_slots.saturating_sub(1);
        } else { self.zc_free.push(zb); }
    }

    #[inline(never)]
    fn drain_zc_errqueue(&mut self, ci: u32) -> bool {
        let c = &self.conns[ci as usize];
        if c.state == ConnState::Pass || !c.has_flag(cflags::TLS) || (c.tflags & tflags::ZC_ACTIVE) == 0 || c.tls_slot == NIL { return false; }
        let (fd, ts, soft_or_hard) = (c.fd, c.tls_slot, self.mem_soft_active || self.mem_hard_active);
        let (tls_sess, zc_free, zc_live) = (&mut self.tls_sess, &mut self.zc_free, &mut self.zc_live_slots);
        let (mut got, mut copied_n, mut disable_zc) = (false, 0u64, false);
        let trunc = sock::recv_zc_errqueue(fd, |lo, hi, copied| {
            got = true;
            if let Some(Some(Session::User(u))) = tls_sess.get_mut(ts as usize) {
                let done = u.tx.zc.complete_range(lo, hi, |zb| {
                    if soft_or_hard { drop(zb); *zc_live = zc_live.saturating_sub(1); }
                    else { zc_free.push(zb); }
                });
                if copied { copied_n += done as u64; }
                disable_zc |= u.tx.zc.record_completion(copied, done, ZC_COPIED_LIMIT);
            }
        });
        if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) { u.tx.zc.sends_since_drain = 0; }
        if copied_n > 0 { self.stats.add(st::ZC_COPIED, copied_n); }
        if disable_zc || trunc { self.conns[ci as usize].tflags |= tflags::ZC_DISABLED; }
        got
    }

    fn maybe_finish_user_closing(&mut self, ci: u32) -> bool {
        let c = &self.conns[ci as usize];
        if c.state != ConnState::Closing || !c.has_flag(cflags::RDHUP) || !c.has_flag(cflags::SHUT_WR) || self.user_tx_queued(ci) != 0 { return false; }
        let (fd, zc) = (c.fd, (c.tflags & tflags::ZC_ACTIVE) != 0);
        if zc { self.drain_zc_errqueue(ci); if self.zc_inflight_len(ci) != 0 { return false; } }
        sock::drain_rx_trunc(fd);
        self.close_client(ci);
        true
    }

    fn try_take_zc_buf(&mut self, ci: u32, ts: u32) -> Option<sock::ZcBuf> {
        self.expire_zc_orphans();
        let drain = matches!(self.tls_sess.get(ts as usize), Some(Some(Session::User(u)))
            if !u.tx.zc.inflight.is_empty() && (self.zc_free.is_empty() || u.tx.zc.inflight.len() >= 2 || u.tx.zc.sends_since_drain >= 4));
        if drain { self.drain_zc_errqueue(ci); }
        if (self.conns[ci as usize].tflags & tflags::ZC_DISABLED) != 0 { return None; }
        let conn_cap = if self.live_conns > 4 { 2 } else { ZC_CONN_MAX_SLOTS };
        let blocked = !matches!(self.tls_sess.get(ts as usize), Some(Some(Session::User(u)))
            if u.tx.zc.inflight.len() < conn_cap
                && u.tx.zc.inflight.first().is_none_or(|e| self.now_ms.saturating_sub(e.sent_ms) < ZC_CONN_STALL_MS));
        if blocked { return None; }
        debug_assert!(self.zc_live_slots + self.zc_orphan_slots <= self.zc_worker_cap);
        if let Some(zb) = self.zc_free.pop() { return Some(zb); }
        if self.zc_live_slots + self.zc_orphan_slots >= self.zc_worker_cap { return None; }
        let zb = sock::ZcBuf::new().ok()?;
        self.zc_live_slots += 1;
        Some(zb)
    }

    #[inline]
    fn finish_user_tls_tx_full(&mut self, ci: u32, si: u32, sg: u32, q_base: u32, n: usize, tx_rekey: bool) -> Flow {
        let c = &mut self.conns[ci as usize];
        c.writer = if tx_rekey { WriterState::Tail } else { WriterState::Idle };
        c.aimd_quantum = aimd_next(q_base, true, n);
        let has_bulk = c.parked_bulk_head != NIL;
        if has_bulk && self.window_room(ci) > 0 {
            self.release_parked_queue(ci, true);
            if self.stream_alive(si, sg) { self.enqueue_stream_ready(si, sg); }
            return Flow::Stop;
        }
        if self.bulk_slice_over() && self.stream_alive(si, sg) { self.enqueue_stream_ready(si, sg); return Flow::Stop; }
        Flow::Next
    }

    fn send_user_tls_plain(&mut self, ids: (u32, u32, u32), cfd: RawFd, data: &[u8], q_base: u32, n: usize, tx_rekey: bool) -> Flow {
        let (ci, si, sg) = ids;
        match sock::send_flags(cfd, data, 0) {
            Ok(Some(sent)) if sent == data.len() => self.finish_user_tls_tx_full(ci, si, sg, q_base, n, tx_rekey),
            Ok(Some(0)) | Err(_) => { self.conns[ci as usize].tflags |= tflags::NOTIFIED; self.close_client(ci); Flow::Stop }
            res => {
                let sent = match res { Ok(Some(x)) => x, _ => 0 };
                if !self.spill_user_ct_tail(ci, &data[sent..], false) { return Flow::Stop; }
                self.conns[ci as usize].aimd_quantum = aimd_next(q_base, false, n);
                if self.stream_alive(si, sg) { self.park_stream(si, true); }
                Flow::Stop
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_and_seal_tls_buf(
        &mut self, buf: &mut [u8], ci: u32, si: u32, sg: u32, sid: u32,
        fd: RawFd, sock_slot: Slot, ts: u32, hdr_len: usize, stride: usize, want_slots: usize, ctrl_len: usize,
    ) -> Option<(usize, usize, usize, bool)> {
        let mut iovs = [(0usize, 0usize); TLS_TX_SLOTS];
        let slot0_cap = tls::TLS_MAX_PLAIN - ctrl_len - 15;
        iovs[0] = (hdr_len + ctrl_len + 15, slot0_cap);
        for (k, slot) in iovs[1..want_slots].iter_mut().enumerate() { *slot = ((k + 1) * stride + hdr_len, tls::TLS_MAX_PLAIN); }
        let n = match sock::readv_slots(fd, buf, &iovs[..want_slots]) {
            ReadOutcome::Bytes(n) => { self.stats.add(st::DOWN_BYTES, n as u64); n }
            ReadOutcome::WouldBlock => { self.streams[si as usize].clear_flag(sflags::URG); self.engine.rearm(sock_slot, Dir::In); return None; }
            ReadOutcome::Eof => { self.close_stream(si, sg, Some(CLOSE_VOLUNTARY)); return None; }
            ReadOutcome::Err(e) => { self.streams[si as usize].set_flag(sflags::HAD_ERROR); self.close_stream(si, sg, Some(sock::wisp_reason_from_io(&e))); return None; }
        };
        let mut hbuf = [0u8; 16];
        let wl = write_ws_hdr((&mut hbuf[..10]).try_into().unwrap(), OP_BIN, n + 5);
        hbuf[wl] = PKT_DATA;
        hbuf[wl + 1..wl + 5].copy_from_slice(&sid.to_le_bytes());
        let (hl, skip) = (wl + 5, 15 - (wl + 5));
        if ctrl_len > 0 {
            let mut out = self.conns[ci as usize].out;
            out.copy_prefix(&self.pool, &mut buf[hdr_len + skip..hdr_len + skip + ctrl_len]);
            out.advance(&mut self.pool, ctrl_len);
            self.conns[ci as usize].out = out;
            self.conns[ci as usize].clear_flag(cflags::DIRTY);
        }
        buf[hdr_len + skip + ctrl_len..hdr_len + ctrl_len + 15].copy_from_slice(&hbuf[..hl]);
        let (wire_end, tx_rekey) = {
            let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) else { self.close_client(ci); return None; };
            let n0 = n.min(slot0_cap);
            let Some(w0) = u.tx.seal_slot(tls::REC_APPDATA, &mut buf[skip..stride], ctrl_len + hl + n0) else { self.close_client(ci); return None; };
            let (mut end, mut rem, mut k) = (skip + w0, n - n0, 1usize);
            while rem > 0 {
                let (nk, base) = (rem.min(tls::TLS_MAX_PLAIN), k * stride);
                let Some(wk) = u.tx.seal_slot(tls::REC_APPDATA, &mut buf[base..base + stride], nk) else { self.close_client(ci); return None; };
                end = base + wk; rem -= nk; k += 1;
            }
            (end, u.tx.needs_tx_rekey())
        };
        if tx_rekey && (self.conns[ci as usize].tflags & tflags::NOTIFIED) == 0 && !self.conns[ci as usize].has_flag(cflags::SHUT_WR) { self.conns[ci as usize].set_flag(cflags::OWED_CONTROL); self.mark_dirty(ci); }
        self.conns[ci as usize].set_flag(cflags::DOWN_ACTIVE);
        self.window_count(ci, n, true);
        let s = &mut self.streams[si as usize];
        s.clear_flag(sflags::WROTE_SINCE_READ);
        s.set_flag(sflags::LANE_READ);
        if n < slot0_cap { // a full single-record frame (narrow download window) is not a trickle
            if (self.aux_get(si) & AUX_SMALL_SPLICE) != 0 { self.streams[si as usize].clear_flag(sflags::BULK); self.aux_clear(si, AUX_SMALL_SPLICE); }
            else { self.aux_set(si, AUX_SMALL_SPLICE); }
        } else { self.aux_clear(si, AUX_SMALL_SPLICE); }
        Some((n, skip, wire_end, tx_rekey))
    }

    /// Scatter `readv` target -> L2-hot contiguous 16 KiB TLS record slots -> `ring` encrypt -> `MSG_ZEROCOPY` or plain `send()`.
    #[inline(never)]
    fn user_tls_tx_target(&mut self, si: u32, sg: u32, fd: RawFd, sock_slot: Slot) -> Flow {
        let (ci, sid) = (self.streams[si as usize].conn_idx, self.streams[si as usize].sid);
        let (cfd, ts) = { let c = &self.conns[ci as usize]; (c.fd, c.tls_slot) };
        if ts == NIL { return Flow::Copy; }
        let (ct_tail_empty, proto) = match self.tls_sess.get(ts as usize) {
            Some(Some(Session::User(u))) => (u.tx.ct_tail.is_empty(), u.tx.proto),
            _ => return Flow::Copy,
        };
        let need_flush = !ct_tail_empty || self.conns[ci as usize].has_flag(cflags::OWED_CONTROL) || self.conns[ci as usize].out.len() > 4096;
        if need_flush && (!self.flush_user_tx(ci) || !self.stream_alive(si, sg)) { return Flow::Stop; }
        let ct_tail_still = matches!(self.tls_sess.get(ts as usize), Some(Some(Session::User(u))) if !u.tx.ct_tail.is_empty());
        if ct_tail_still || self.conns[ci as usize].has_flag(cflags::OWED_CONTROL) || self.conns[ci as usize].out.len() > 4096 {
            self.park_stream(si, true); return Flow::Stop;
        }
        let (hdr_len, stride) = (proto.tx_hdr_len(), proto.tx_slot_stride());
        let c = &self.conns[ci as usize];
        let q_base = frame_quantum(c.aimd_quantum, c.stream_count > 1, TLS_TX_SLOTS * tls::TLS_MAX_PLAIN).min(self.window_room(ci).clamp(16 * 1024, 1 << 30) as u32);
        let (data_cap, live) = (self.pool.data_cap_blocks(), self.pool.live_blocks());
        let cap_slots = (data_cap.saturating_sub(live + data_cap / 4) * BLOCK_SIZE) / stride;
        if cap_slots == 0 {
            self.streams[si as usize].park = Park::Parked;
            self.pool_waiters.push_back((si, sg));
            return Flow::Stop;
        }
        let pressure_max = if live >= data_cap / 2 { (self.cfg.out_copy_cap / stride).max(1) } else { TLS_TX_SLOTS };
        let want_slots = (q_base as usize / tls::TLS_MAX_PLAIN).clamp(1, TLS_TX_SLOTS).min(cap_slots).min(pressure_max);
        let (ctrl_len, c_unix, c_zc_off) = {
            let c = &self.conns[ci as usize];
            (c.out.len(), (c.xflags & xflags::IS_UNIX) != 0, (c.tflags & tflags::ZC_DISABLED) != 0)
        };
        let zc_buf = if E::ZEROCOPY && self.zc_worker_cap > 0 && !self.mem_soft_active && !self.mem_hard_active
            && want_slots >= 2 && !c_unix && !c_zc_off && self.now_ms >= self.zc_enobufs_until_ms
        { self.try_take_zc_buf(ci, ts) } else { None };

        if let Some(mut zb) = zc_buf {
            let Some((n, skip, wire_end, tx_rekey)) = self.fill_and_seal_tls_buf(
                zb.as_mut_slice(), ci, si, sg, sid, fd, sock_slot, ts, hdr_len, stride, want_slots, ctrl_len,
            ) else { self.return_zc_buf(zb); return Flow::Stop; };
            let total_wire = wire_end - skip;
            if total_wire >= ZC_MIN_WIRE {
                let mut zc_ok = (self.conns[ci as usize].tflags & tflags::ZC_ACTIVE) != 0;
                if !zc_ok {
                    if sock::set_zerocopy(cfd).is_ok() { self.conns[ci as usize].tflags |= tflags::ZC_ACTIVE; zc_ok = true; }
                    else { self.conns[ci as usize].tflags |= tflags::ZC_DISABLED; }
                }
                if zc_ok {
                    match sock::send_zc(cfd, &zb.as_slice()[skip..wire_end]) {
                        sock::ZcSend::Sent(sent) => {
                            self.zc_enobufs_streak = 0; self.zc_last_use_ms = self.now_ms;
                            self.stats.add(st::ZC_SENDS, 1);
                            let pushed = if let Some(Some(Session::User(u))) = self.tls_sess.get_mut(ts as usize) {
                                let ok = sent == total_wire || u.tx.ct_tail.try_push_slice(&mut self.pool, &zb.as_slice()[skip + sent..wire_end]);
                                let id = u.tx.zc.next_id;
                                u.tx.zc.next_id = id.wrapping_add(1);
                                u.tx.zc.sends_since_drain = u.tx.zc.sends_since_drain.saturating_add(1);
                                u.tx.zc.inflight.push(tls::ZcInflight { id, sent_ms: self.now_ms, buf: zb });
                                ok
                            } else { drop(zb); self.zc_live_slots = self.zc_live_slots.saturating_sub(1); false };
                            if sent == total_wire && pushed { return self.finish_user_tls_tx_full(ci, si, sg, q_base, n, tx_rekey); }
                            if !pushed { self.conns[ci as usize].tflags |= tflags::NOTIFIED; self.close_client(ci); return Flow::Stop; }
                            let slot = self.conns[ci as usize].slot;
                            self.conns[ci as usize].writer = WriterState::Tail;
                            self.engine.rearm(slot, Dir::Out);
                            self.conns[ci as usize].aimd_quantum = aimd_next(q_base, false, n);
                            if self.stream_alive(si, sg) { self.park_stream(si, true); }
                            return Flow::Stop;
                        }
                        sock::ZcSend::WouldBlock => {
                            let ok = self.spill_user_ct_tail(ci, &zb.as_slice()[skip..wire_end], false);
                            self.return_zc_buf(zb);
                            if !ok { return Flow::Stop; }
                            self.conns[ci as usize].aimd_quantum = aimd_next(q_base, false, n);
                            if self.stream_alive(si, sg) { self.park_stream(si, true); }
                            return Flow::Stop;
                        }
                        sock::ZcSend::NoBufs => {
                            self.stats.add(st::ZC_ENOBUFS, 1);
                            self.zc_enobufs_streak = self.zc_enobufs_streak.saturating_add(1);
                            if self.zc_enobufs_streak >= 2 { self.zc_enobufs_until_ms = self.now_ms.saturating_add(ZC_ENOBUFS_COOLDOWN_MS); }
                            self.drain_zc_errqueue(ci);
                        }
                        sock::ZcSend::ZeroOrErr => {
                            self.return_zc_buf(zb);
                            let c = &mut self.conns[ci as usize]; c.tflags |= tflags::NOTIFIED; c.clear_flag(cflags::OWED_CONTROL);
                            self.close_client(ci);
                            return Flow::Stop;
                        }
                    }
                }
            }
            let flow = self.send_user_tls_plain((ci, si, sg), cfd, &zb.as_slice()[skip..wire_end], q_base, n, tx_rekey);
            self.return_zc_buf(zb);
            return flow;
        }

        self.ensure_tls_tx_buf();
        let mut tmp = std::mem::take(&mut self.tls_tx_buf);
        let filled = self.fill_and_seal_tls_buf(&mut tmp, ci, si, sg, sid, fd, sock_slot, ts, hdr_len, stride, want_slots, ctrl_len);
        let flow = match filled {
            Some((n, skip, wire_end, tx_rekey)) => self.send_user_tls_plain((ci, si, sg), cfd, &tmp[skip..wire_end], q_base, n, tx_rekey),
            None => Flow::Stop,
        };
        self.tls_tx_buf = tmp;
        flow
    }

    /// Zero-spin pre-TLS SNI/ALPN peek (`ConnState::SniPeek`): matches loaded cert SAN/CN (and under
    /// `--sni-alpn-split`, absent ALPN or strictly `["http/1.1"]`) -> pure-userspace TLS;
    /// non-matching SNI, `NoSni`, or forwarded ALPN (`h2`/`acme-tls/1`/other) -> `--sni-passthrough` + PROXY v2;
    /// `NotTls` -> close cleanly.
    #[cold] #[inline(never)]
    fn try_handle_sni(&mut self, ci: u32) {
        let (fd, slot, cg, rdhup, hs) = { let c = &self.conns[ci as usize]; (c.fd, c.slot, c.gen, c.has_flag(cflags::RDHUP), c.http_slot) };
        let mut held = self.http_bufs.get(hs as usize).and_then(Option::as_ref).map_or(0, |h| {
            let n = h.buf.len().min(sni::MAX_SNI_PEEK);
            self.scratch.as_mut_slice()[..n].copy_from_slice(&h.buf[..n]);
            n
        });
        let mut host = [0u8; 255];
        let matched = loop {
            let got = match sock::recv_peek(fd, &mut self.scratch.as_mut_slice()[held..sni::MAX_SNI_PEEK]) {
                ReadOutcome::Bytes(n) => n,
                ReadOutcome::WouldBlock if !rdhup => { self.disarm_client_read(ci, slot); return; }
                _ => return self.close_client(ci),
            };
            let tot = held + got;
            match sni::parse_client_hello_sni(&self.scratch.as_slice()[..tot], &mut host) {
                sni::SniParse::NeedMore if rdhup || tot >= sni::MAX_SNI_PEEK => return self.close_client(ci),
                sni::SniParse::NeedMore => {
                    if !sock::recv_discard(fd, got) { return self.close_client(ci); }
                    if let Some(Some(h)) = self.http_bufs.get_mut(hs as usize) { h.buf.extend_from_slice(&self.scratch.as_slice()[held..tot]); }
                    held = tot;
                }
                sni::SniParse::NotTls => return self.close_client(ci),
                sni::SniParse::Host { len, alpn } => break (!self.cfg.sni_alpn_split || alpn.is_wisp_local())
                    && std::str::from_utf8(&host[..len]).ok().is_some_and(|s| self.tls.as_ref().is_some_and(|t| t.matches_sni(s))),
                sni::SniParse::NoSni { .. } => break false,
            }
        };
        if !matched { return self.start_passthrough(ci); }
        let prefix = self.http_bufs.get_mut(hs as usize).and_then(Option::as_mut).map(|h| { h.deadline_ms = self.now_ms + HTTP_TIMEOUT_MS; std::mem::take(&mut h.buf) }).unwrap_or_default();
        self.begin_tls_handshake(ci, cg, &prefix);
    }

    #[cold] #[inline(never)]
    fn start_passthrough(&mut self, ci: u32) {
        if self.mem_hard_active || self.drain_deadline_ms != 0 { return self.close_client(ci); }
        let Some(target) = self.cfg.sni_passthrough.clone() else { return self.close_client(ci) };
        if !self.try_fd_acquire_evict(true) { return self.close_client(ci); }
        let dialed = match &target {
            SniTarget::Tcp(sa) => sock::new_tcp_socket(if sa.is_ipv4() { Family::V4 } else { Family::V6 }).and_then(|fd| {
                sock::connect_nonblocking(fd, *sa).map(|ok| (fd, ok)).inspect_err(|_| sock::close_raw_fd(fd))
            }),
            SniTarget::Unix(p) => sock::connect_unix_nonblocking(p),
        };
        let Ok((bfd, connected)) = dialed else { self.limits.fd_release(1); return self.close_client(ci); };
        self.pass_gen = self.pass_gen.wrapping_add(1).max(1);
        let pgen = self.pass_gen;
        let pi = self.free_pass.pop().unwrap_or_else(|| { self.pass_conns.push(None); self.pass_conns.len() as u32 - 1 });
        let bslot = Slot::new(SlotKind::Pass, pi, pgen);
        if self.engine.register(bfd, bslot, Kind::Stream).is_err() {
            sock::close_raw_fd(bfd); self.free_pass.push(pi); self.limits.fd_release(1);
            return self.close_client(ci);
        }
        let (cfd, cg, id, hs) = { let c = &mut self.conns[ci as usize]; (c.fd, c.gen, c.identity, std::mem::replace(&mut c.http_slot, NIL)) };
        let mut hdr = [0u8; 52];
        let hl = proxyproto::encode_v2((!id.is_unix_peer()).then(|| (id.ip(), id.port)), sock::getsockname(cfd).ok().map(|a| (a.ip(), a.port())), &mut hdr);
        let held = self.http_bufs.get_mut(hs as usize).and_then(Option::as_mut).map(|h| std::mem::take(&mut h.buf)).unwrap_or_default();
        self.release_http_scratch(hs);
        let mut pre = Vec::with_capacity(hl + held.len());
        pre.extend_from_slice(&hdr[..hl]); pre.extend_from_slice(&held);
        let deadline_ms = self.now_ms + if connected { PASS_IDLE_MS } else { self.cfg.connect_timeout_ms };
        self.pass_conns[pi as usize] = Some(PassConn {
            gen: pgen, conn_idx: ci, conn_gen: cg, bfd, bslot, connecting: !connected,
            deadline_ms, idle_ms: deadline_ms, c2b_stall_ms: 0, b2c_stall_ms: 0, pre, pre_off: 0,
            c2b: BlockChain::EMPTY, b2c: BlockChain::EMPTY, c2b_pipe: None, b2c_pipe: None, flags: 0,
        });
        let c = &mut self.conns[ci as usize];
        (c.state, c.tls_slot) = (ConnState::Pass, pi);
        if connected { self.pump_pass_conn(ci); } else { self.engine.rearm(bslot, Dir::Out); }
    }

    fn on_pass_event(&mut self, slot: Slot, ev: Ev) {
        let (pi, pg) = (slot.idx(), slot.gen());
        let Some((ci, cg, bfd, connecting)) = self.pass_conns.get(pi as usize).and_then(Option::as_ref)
            .filter(|p| p.gen == pg).map(|p| (p.conn_idx, p.conn_gen, p.bfd, p.connecting)) else { return };
        if !self.conn_alive(ci, cg) { return; }
        if connecting {
            if ev.has(Ev::ERR) { return self.close_client(ci); }
            match check_connect_event::<E>(bfd, ev) {
                None => return,
                Some(Err(_)) => return self.close_client(ci),
                Some(Ok(())) => {}
            }
            if let Some(p) = self.pass_conns[pi as usize].as_mut() {
                p.connecting = false;
                p.idle_ms = self.now_ms + PASS_IDLE_MS;
                p.deadline_ms = p.idle_ms;
            }
        }
        self.pump_pass_conn(ci);
    }

    fn pump_pass_conn(&mut self, ci: u32) {
        let (cfd, cslot, cg, pi) = {
            let c = &self.conns[ci as usize];
            if c.state != ConnState::Pass || c.tls_slot == NIL { return; }
            (c.fd, c.slot, c.gen, c.tls_slot)
        };
        let Some(mut p) = self.pass_conns[pi as usize].take() else { return };
        if p.connecting { self.pass_conns[pi as usize] = Some(p); return; }
        let mut no_sp = (p.flags & P_NO_SPLICE) != 0 || !E::SPLICE || !self.cfg.splice;
        let (mut c_eof, mut b_shut, mut b_eof, mut c_shut) = (
            (p.flags & P_C_EOF) != 0, (p.flags & P_B_SHUT) != 0,
            (p.flags & P_B_EOF) != 0, (p.flags & P_C_SHUT) != 0,
        );
        let (mut f1, mut c2b_moved, mut b2c_moved) = (PassFlow::Done, false, false);
        let pass_blk_cap = (self.pool.data_cap_blocks() / 4).max(4);
        while p.pre_off < p.pre.len() {
            match sock::send_flags(p.bfd, &p.pre[p.pre_off..], 0) {
                Ok(Some(0)) | Err(_) => { f1 = PassFlow::Close; break; }
                Ok(Some(n)) => { p.pre_off += n; c2b_moved = true; }
                Ok(None) => { self.engine.rearm(p.bslot, Dir::Out); break; }
            }
        }
        let mut ctx = PassCtx {
            engine: &mut self.engine, pool: &mut self.pool, scratch: &mut self.scratch,
            pass_blocks: &mut self.pass_blocks, pass_blk_cap,
        };
        if f1 != PassFlow::Close && p.pre_off >= p.pre.len() {
            if !p.pre.is_empty() { p.pre = Vec::new(); p.pre_off = 0; }
            f1 = ctx.pump_dir((cfd, cslot), (p.bfd, p.bslot), &mut PassDir {
                chain: &mut p.c2b, pipe: &mut p.c2b_pipe, src_eof: &mut c_eof,
                dst_shut: &mut b_shut, no_splice: &mut no_sp, moved: &mut c2b_moved,
            });
        }
        // Even when the backend reset the connection or takes no more bytes: what it sent before that is still readable.
        let f2 = ctx.pump_dir((p.bfd, p.bslot), (cfd, cslot), &mut PassDir {
            chain: &mut p.b2c, pipe: &mut p.b2c_pipe, src_eof: &mut b_eof,
            dst_shut: &mut c_shut, no_splice: &mut no_sp, moved: &mut b2c_moved,
        });
        let idle_lim = if c_shut || b_shut { PASS_HALF_MS } else { PASS_IDLE_MS };
        p.idle_ms = if c2b_moved || b2c_moved { self.now_ms + idle_lim } else { p.idle_ms.min(self.now_ms + idle_lim) };
        let c2b_blk = p.c2b_pipe.is_some() || !p.c2b.is_empty() || p.pre_off < p.pre.len();
        let b2c_blk = p.b2c_pipe.is_some() || !p.b2c.is_empty();
        p.c2b_stall_ms = if !c2b_blk { 0 } else if c2b_moved || p.c2b_stall_ms == 0 { self.now_ms + PASS_STALL_MS } else { p.c2b_stall_ms };
        p.b2c_stall_ms = if !b2c_blk { 0 } else if b2c_moved || p.b2c_stall_ms == 0 { self.now_ms + PASS_STALL_MS } else { p.b2c_stall_ms };
        p.deadline_ms = [p.idle_ms, p.c2b_stall_ms, p.b2c_stall_ms].into_iter().filter(|&t| t != 0).min().unwrap_or(p.idle_ms);
        p.flags = (u8::from(c_eof) * P_C_EOF) | (u8::from(b_eof) * P_B_EOF) | (u8::from(c_shut) * P_C_SHUT) | (u8::from(b_shut) * P_B_SHUT) | (u8::from(no_sp) * P_NO_SPLICE);
        self.pass_conns[pi as usize] = Some(p);
        let c2b_dead = f1 == PassFlow::Close && f2 != PassFlow::More && !b2c_blk;
        if c2b_dead || f2 == PassFlow::Close || (c_shut && b_shut) { self.close_client(ci); }
        else if f1 == PassFlow::More || f2 == PassFlow::More { self.enqueue_client_ready(ci, cg); }
    }

    fn release_pass(&mut self, pi: u32) {
        if let Some(mut p) = self.pass_conns.get_mut(pi as usize).and_then(Option::take) {
            if let Some((pipe, _)) = p.c2b_pipe.take() { self.engine.pipe_put(pipe, false); }
            if let Some((pipe, _)) = p.b2c_pipe.take() { self.engine.pipe_put(pipe, false); }
            let before = self.pool.live_blocks();
            p.c2b.clear(&mut self.pool); p.b2c.clear(&mut self.pool);
            self.pass_blocks = self.pass_blocks.saturating_sub(before - self.pool.live_blocks());
            self.engine.close(p.bfd, p.bslot);
            self.limits.fd_release(1);
            self.free_pass.push(pi);
        }
    }
}

/// Inspect a nonblocking connect event: `None` = still pending, `Some(Ok(()))` = connected, `Some(Err(reason))` = Wisp close code.
#[inline]
fn check_connect_event<E: Engine>(fd: RawFd, ev: Ev) -> Option<Result<(), u8>> {
    if !ev.has(Ev::OUT | Ev::ERR | Ev::HUP) { return None; }
    if !E::CLEAN_CONNECT_OUT || ev.has(Ev::ERR | Ev::HUP) {
        let err = sock::get_so_error(fd);
        if err != 0 { return Some(Err(sock::wisp_reason_from_errno(err))); }
    }
    Some(if ev.has(Ev::OUT) { Ok(()) } else { Err(CLOSE_NETWORK) })
}

struct PassCtx<'a, E: Engine> {
    engine: &'a mut E,
    pool: &'a mut BlockPool,
    scratch: &'a mut ScratchArena,
    pass_blocks: &'a mut usize,
    pass_blk_cap: usize,
}

struct PassDir<'a> {
    chain: &'a mut BlockChain,
    pipe: &'a mut Option<(Pipe, u32)>,
    src_eof: &'a mut bool,
    dst_shut: &'a mut bool,
    no_splice: &'a mut bool,
    moved: &'a mut bool,
}

#[inline]
fn pass_try_push(pool: &mut BlockPool, pass_blocks: &mut usize, cap: usize, chain: &mut BlockChain, src: &[u8]) -> bool {
    let need = chain.extra_blocks_needed(pool, src.len());
    if *pass_blocks + need > cap { return false; }
    let before = pool.live_blocks();
    if !chain.try_push_slice(pool, src) { return false; }
    *pass_blocks += pool.live_blocks() - before;
    true
}

impl<E: Engine> PassCtx<'_, E> {
    #[inline]
    fn try_push_scratch(&mut self, chain: &mut BlockChain, start: usize, end: usize) -> bool {
        pass_try_push(self.pool, self.pass_blocks, self.pass_blk_cap, chain, &self.scratch.as_slice()[start..end])
    }

    fn drain_pipe(&mut self, dst: (RawFd, Slot), pipe: Pipe, mut rem: u32, d: &mut PassDir<'_>) -> Option<bool> {
        let (dfd, dslot) = dst;
        while rem > 0 {
            match sock::splice_from_pipe(pipe.rfd(), dfd, rem as usize) {
                Ok(Some(0)) => { self.engine.pipe_put(pipe, false); return None; }
                Ok(Some(n)) => { rem -= n as u32; *d.moved = true; }
                Ok(None) => { *d.pipe = Some((pipe, rem)); self.engine.rearm(dslot, Dir::Out); return Some(false); }
                Err(e) if sock::splice_unsupported(&e) => {
                    *d.no_splice = true;
                    while rem > 0 {
                        let ask = (rem as usize).min(65_536);
                        match sock::read_pipe(pipe.rfd(), &mut self.scratch.as_mut_slice()[..ask]) {
                            ReadOutcome::Bytes(r) if self.try_push_scratch(d.chain, 0, r) => { rem -= r as u32; }
                            _ => { self.engine.pipe_put(pipe, false); return None; }
                        }
                    }
                    self.engine.pipe_put(pipe, true);
                    return Some(true);
                }
                Err(_) => { self.engine.pipe_put(pipe, false); return None; }
            }
        }
        self.engine.pipe_put(pipe, true);
        Some(true)
    }

    fn pump_dir(&mut self, src: (RawFd, Slot), dst: (RawFd, Slot), d: &mut PassDir<'_>) -> PassFlow {
        let ((sfd, sslot), (dfd, dslot)) = (src, dst);
        if let Some((pipe, rem)) = d.pipe.take() {
            match self.drain_pipe(dst, pipe, rem, d) {
                None => return PassFlow::Close,
                Some(false) => return PassFlow::Done,
                Some(true) => {}
            }
        }
        if !d.chain.is_empty() {
            let before = self.pool.live_blocks();
            let res = d.chain.writev_to(self.pool, dfd);
            *self.pass_blocks = self.pass_blocks.saturating_sub(before - self.pool.live_blocks());
            match res {
                Ok((n, wb)) => {
                    if n > 0 { *d.moved = true; }
                    if wb { self.engine.rearm(dslot, Dir::Out); return PassFlow::Done; }
                }
                Err(_) => return PassFlow::Close,
            }
        }
        for _ in 0..BUDGET_READ {
            if *d.src_eof { break; }
            if !*d.no_splice {
                if let Some(pipe) = self.engine.pipe_get() {
                    match sock::splice_to_pipe(sfd, pipe.wfd(), PASS_SPLICE_QUANTUM) {
                        ReadOutcome::Bytes(n) => match self.drain_pipe(dst, pipe, n as u32, d) {
                            None => return PassFlow::Close,
                            Some(false) => return PassFlow::Done,
                            Some(true) if d.chain.is_empty() => continue,
                            Some(true) => return PassFlow::More,
                        },
                        ReadOutcome::WouldBlock => {
                            self.engine.pipe_put(pipe, true);
                            if sock::at_mark(sfd) { *d.no_splice = true; }
                            else { self.engine.rearm(sslot, Dir::In); return PassFlow::Done; }
                        }
                        ReadOutcome::Eof => { self.engine.pipe_put(pipe, true); if !sock::at_mark(sfd) { *d.src_eof = true; break; } *d.no_splice = true; }
                        ReadOutcome::Err(e) if sock::splice_unsupported(&e) => { self.engine.pipe_put(pipe, true); *d.no_splice = true; }
                        ReadOutcome::Err(_) => { self.engine.pipe_put(pipe, true); return PassFlow::Close; }
                    }
                }
            }
            let ask = PASS_BUF_CAP.saturating_sub(d.chain.len()).min(65_536);
            if ask == 0 { self.engine.rearm(dslot, Dir::Out); return PassFlow::Done; }
            match sock::read_into(sfd, &mut self.scratch.as_mut_slice()[..ask]) {
                ReadOutcome::Bytes(n) => match sock::send_flags(dfd, &self.scratch.as_slice()[..n], 0) {
                    Ok(Some(w)) if w == n => { *d.moved = true; continue; }
                    Ok(Some(0)) | Err(_) => return PassFlow::Close,
                    res => {
                        let w = match res { Ok(Some(w)) => { *d.moved = true; w } _ => 0 };
                        if !self.try_push_scratch(d.chain, w, n) { return PassFlow::Close; }
                        self.engine.rearm(dslot, Dir::Out);
                        return PassFlow::Done;
                    }
                },
                ReadOutcome::WouldBlock => { self.engine.rearm(sslot, Dir::In); return PassFlow::Done; }
                ReadOutcome::Eof => { *d.src_eof = true; break; }
                ReadOutcome::Err(_) => return PassFlow::Close,
            }
        }
        if *d.src_eof { if !*d.dst_shut { sock::shutdown_write(dfd); *d.dst_shut = true; } PassFlow::Done } else { PassFlow::More }
    }
}

#[inline]
fn udp_gro_step(len: usize, gso: u16) -> usize {
    if gso > 0 && (gso as usize) < len { gso as usize } else { len }
}

#[cfg(test)]
mod tls_unit_tests {
    use super::*;
    use crate::io::test_engine::TestEngine;

    pub(super) fn test_worker() -> (Worker<TestEngine>, RawFd) {
        let cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        (w, lfd)
    }

    pub(super) fn attach_user_tls_conn(w: &mut Worker<TestEngine>, state: ConnState) -> (u32, u32, RawFd, tls::UserTx) {
        let (c_srv, c_peer) = TestEngine::socketpair().unwrap();
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
        let (ci, cg) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(c_srv, slot, Kind::Stream).unwrap();
        let (sess, cli_tx) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
        let ts = w.tls_sess.len() as u32;
        w.tls_sess.push(Some(Session::User(Box::new(sess))));
        let hs = if state == ConnState::Http {
            let idx = w.http_bufs.len() as u32;
            w.http_bufs.push(Some(HttpScratch { conn_idx: ci, conn_gen: cg, buf: Vec::new(), deadline_ms: 60_000 }));
            idx
        } else {
            NIL
        };
        let c = &mut w.conns[ci as usize];
        c.fd = c_srv;
        c.slot = slot;
        c.state = state;
        c.tls_slot = ts;
        c.http_slot = hs;
        c.flags = cflags::TLS | cflags::READABLE;
        c.tflags = 0;
        c.set_client_identity(ClientIdentity::from_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 40000 + ci as u16));
        w.live_conns += 1;
        (ci, cg, c_peer, cli_tx)
    }

    pub(super) fn seal_rec13(tx: &mut tls::UserTx, payload: &[u8]) -> Vec<u8> {
        let mut slot = vec![0u8; tx.proto.tx_slot_stride()];
        let hdr = tx.proto.tx_hdr_len();
        slot[hdr..hdr + payload.len()].copy_from_slice(payload);
        let n = tx.seal_slot(tls::REC_APPDATA, &mut slot, payload.len()).unwrap();
        slot.truncate(n);
        slot
    }

    /// Nothing follows the last record: no second alert, and none after `close_notify` or the FIN.
    #[test]
    fn fatal_alert_is_never_sent_after_the_end() {
        for (notified, shut, sent) in [(false, false, true), (true, false, false), (false, true, false)] {
            let (mut w, lfd) = test_worker();
            let (ci, _, peer, _) = attach_user_tls_conn(&mut w, ConnState::Ws);
            if notified { w.conns[ci as usize].tflags |= tflags::NOTIFIED; }
            if shut { w.conns[ci as usize].set_flag(cflags::SHUT_WR); }
            let mut rx = [0u8; 512];
            for (call, want) in [(1, sent), (2, false)] {
                w.send_user_fatal_alert(ci, 20);
                assert_eq!(matches!(sock::read_into(peer, &mut rx), ReadOutcome::Bytes(1..)), want, "notified {notified}, shut {shut}, call {call}");
            }
            w.shutdown_all();
            for fd in [peer, lfd] { sock::close_raw_fd(fd); }
        }
    }

    #[test]
    fn user_tls_closing_sends_close_notify_shut_wr_and_rekeys() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, peer, mut _cli_tx) = attach_user_tls_conn(&mut w, ConnState::Ws);

        // 1. ws_fail enters Closing, sends encrypted WS close + close_notify + SHUT_WR, lingers until RDHUP.
        w.ws_fail(ci, 1000);
        assert!(w.conn_alive(ci, cg));
        assert_eq!(w.conns[ci as usize].state, ConnState::Closing);
        assert_ne!(w.conns[ci as usize].tflags & tflags::NOTIFIED, 0);
        assert!(w.conns[ci as usize].has_flag(cflags::SHUT_WR));
        let mut rx = [0u8; 512];
        let got = match sock::read_into(peer, &mut rx) {
            ReadOutcome::Bytes(n) => n,
            other => panic!("expected encrypted records on peer, got {other:?}"),
        };
        assert!(got > 20);
        // Peer EOF arrives -> read_client closes cleanly.
        sock::shutdown_write(peer);
        w.conns[ci as usize].set_flag(cflags::READABLE);
        w.read_client(ci);
        assert!(!w.conn_alive(ci, cg));
        assert_eq!(w.pool.live_blocks(), 0);
        sock::close_raw_fd(peer);

        // 2. Crossing needs_tx_rekey() inside flush_user_tx invokes send_user_key_update immediately
        //    (never leaves OWED_CONTROL stranded after clearing DIRTY; mock session without key schedule closes).
        let (ci2, cg2, peer2, _) = attach_user_tls_conn(&mut w, ConnState::Ws);
        let ts2 = w.conns[ci2 as usize].tls_slot;
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts2 as usize) {
            u.tx.tx_left = (1 << 20) + 1;
        }
        assert!(w.push_client_bytes(ci2, b"ping"));
        assert!(!w.flush_client_out(ci2), "tx_rekey must run immediately after send inside flush_user_tx");
        assert!(!w.conn_alive(ci2, cg2));
        assert_eq!(w.pool.live_blocks(), 0);
        sock::close_raw_fd(peer2);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn est_io_inline_ws_read_paces_handshakes_and_skips_spurious_tls_out() {
        let (mut w, lfd) = test_worker();
        let (ws_srv, ws_peer) = TestEngine::socketpair().unwrap();
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
        let (wci, wcg) = w.alloc_conn();
        let wslot = Slot::new(SlotKind::Client, wci, wcg);
        w.engine.register(ws_srv, wslot, Kind::Stream).unwrap();
        { let c = &mut w.conns[wci as usize]; c.fd = ws_srv; c.slot = wslot; c.state = ConnState::Ws; }
        w.live_conns += 1;

        let mut tls_peers = Vec::new();
        for _ in 0..5 {
            let (s, p) = TestEngine::socketpair().unwrap();
            tls_peers.push(p);
            assert!(w.limits.fd_acquire(1));
            let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
            let (ci, cg) = w.alloc_conn();
            let sl = Slot::new(SlotKind::Client, ci, cg);
            w.engine.register(s, sl, Kind::Stream).unwrap();
            { let c = &mut w.conns[ci as usize]; c.fd = s; c.slot = sl; c.state = ConnState::Tls; }
            w.live_conns += 1;
            // Spurious Ev::OUT while !wants_write() must not queue a handshake.
            assert!(!w.on_client_event(sl, Ev(Ev::OUT)));
            assert_eq!(w.conns[ci as usize].tflags & tflags::HS_QUEUED, 0);
            w.queue_handshake(ci, cg);
        }
        assert_eq!(w.deferred.len(), 5);

        // Inline Phase 1 Ws client read (ready_clients stays empty) must cap Phase 5 at 1 handshake.
        w.engine.push_scripted(vec![Ready { slot: wslot, ev: Ev(Ev::IN) }]);
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.deferred.len(), 4, "inline Phase 1 Ws read must enforce hs_pace = 1");

        // Idle turn with no established I/O runs up to 4 handshakes.
        w.engine.push_scripted(vec![]);
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.deferred.len(), 0, "idle turn without established I/O must allow hs_pace = 4");

        sock::close_raw_fd(ws_peer);
        for p in tls_peers { sock::close_raw_fd(p); }
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn pass_backend_reset_still_delivers_its_reply() {
        use std::io::{Read, Write};
        use std::os::fd::IntoRawFd;
        // The backend answers early and closes with request bytes unread, so an RST follows its reply. `upload`: the
        // client is still sending, so the write towards the dead backend fails before the reply is read.
        for (upload, no_splice) in [(false, 0), (false, P_NO_SPLICE), (true, 0), (true, P_NO_SPLICE)] {
            let (mut w, lfd) = test_worker();
            let pair = || { let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let a = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap(); (a, l.accept().unwrap().0) };
            let ((mut cli, c_srv), (mut b_srv, mut backend)) = (pair(), pair());
            b_srv.write_all(b"request the backend never reads").unwrap();
            std::thread::sleep(Duration::from_millis(20));
            backend.write_all(b"413 too large").unwrap();
            drop(backend);
            if upload { cli.write_all(b"more body").unwrap(); }
            std::thread::sleep(Duration::from_millis(20));
            for s in [&c_srv, &b_srv] { s.set_nonblocking(true).unwrap(); }
            let (cfd, bfd) = (c_srv.into_raw_fd(), b_srv.into_raw_fd());
            assert!(w.limits.fd_acquire(2));
            let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
            let (ci, cg) = w.alloc_conn();
            let (cslot, bslot) = (Slot::new(SlotKind::Client, ci, cg), Slot::new(SlotKind::Pass, 0, 1));
            w.engine.register(cfd, cslot, Kind::Stream).unwrap();
            w.engine.register(bfd, bslot, Kind::Stream).unwrap();
            { let c = &mut w.conns[ci as usize]; c.fd = cfd; c.slot = cslot; c.state = ConnState::Pass; c.tls_slot = 0; }
            w.live_conns = 1;
            w.pass_conns.push(Some(PassConn {
                gen: 1, conn_idx: ci, conn_gen: cg, bfd, bslot, connecting: false, deadline_ms: PASS_IDLE_MS, idle_ms: PASS_IDLE_MS,
                c2b_stall_ms: 0, b2c_stall_ms: 0, pre: Vec::new(), pre_off: 0, c2b: BlockChain::EMPTY, b2c: BlockChain::EMPTY,
                c2b_pipe: None, b2c_pipe: None, flags: no_splice,
            }));
            w.on_pass_event(bslot, Ev(Ev::IN | Ev::ERR | Ev::HUP | Ev::RDHUP));
            assert!(!w.conn_alive(ci, cg), "nothing left to deliver: closed");
            let mut got = [0u8; 13];
            cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            cli.read_exact(&mut got).unwrap_or_else(|e| panic!("upload {upload} no_splice {no_splice}: {e}"));
            assert_eq!(&got, b"413 too large");
            assert_eq!(w.pool.live_blocks(), 0);
            sock::close_raw_fd(lfd);
        }
    }

    #[test]
    fn pass_directional_stall_block_cap_and_drain_idle() {
        let (mut w, lfd) = test_worker();
        let (c_srv, c_peer) = TestEngine::socketpair().unwrap();
        let (b_srv, b_peer) = TestEngine::socketpair().unwrap();
        assert!(w.limits.fd_acquire(2));
        let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
        let (ci, cg) = w.alloc_conn();
        let cslot = Slot::new(SlotKind::Client, ci, cg);
        let bslot = Slot::new(SlotKind::Pass, 0, 1);
        w.engine.register(c_srv, cslot, Kind::Stream).unwrap();
        w.engine.register(b_srv, bslot, Kind::Stream).unwrap();
        { let c = &mut w.conns[ci as usize]; c.fd = c_srv; c.slot = cslot; c.state = ConnState::Pass; c.tls_slot = 0; }
        w.live_conns = 1;

        // 1. Cap passthrough block pool consumption so it cannot starve Wisp data blocks.
        let mut c2b = BlockChain::EMPTY;
        let cap = 4usize;
        let chunk = vec![0xab; 32 * 1024];
        for _ in 0..cap { assert!(pass_try_push(&mut w.pool, &mut w.pass_blocks, cap, &mut c2b, &chunk)); }
        assert_eq!(w.pass_blocks, cap);
        assert!(!pass_try_push(&mut w.pool, &mut w.pass_blocks, cap, &mut c2b, &chunk), "must enforce pass block cap");

        // 2. Directional stall deadline: stalled c2b (`pre` blocked or copy chain) cannot be extended by b2c progress.
        w.now_ms = 1_000;
        w.pass_conns.push(Some(PassConn {
            gen: 1, conn_idx: ci, conn_gen: cg, bfd: b_srv, bslot, connecting: false,
            deadline_ms: 1_000 + PASS_IDLE_MS, idle_ms: 1_000 + PASS_IDLE_MS, c2b_stall_ms: 0, b2c_stall_ms: 0,
            pre: vec![1; 16], pre_off: 0, c2b, b2c: BlockChain::EMPTY, c2b_pipe: None, b2c_pipe: None, flags: P_NO_SPLICE,
        }));
        // Fill backend socket send buffer so c2b cannot write, then trickle 1 byte on b2c.
        let fill = vec![0u8; 64 * 1024];
        while matches!(sock::send_flags(b_srv, &fill, 0), Ok(Some(n)) if n > 0) {}
        w.pump_pass_conn(ci);
        let p = w.pass_conns[0].as_ref().unwrap();
        assert_eq!(p.c2b_stall_ms, 1_000 + PASS_STALL_MS);
        assert_eq!(p.deadline_ms, 1_000 + PASS_STALL_MS);
        w.now_ms = 10_000;
        assert_eq!(sock::send_flags(b_peer, b"x", 0).unwrap(), Some(1));
        w.pump_pass_conn(ci);
        let p = w.pass_conns[0].as_ref().unwrap();
        assert_eq!(p.c2b_stall_ms, 1_000 + PASS_STALL_MS, "b2c trickle must not extend stalled c2b deadline");
        assert_eq!(p.deadline_ms, 1_000 + PASS_STALL_MS);

        // 3. Active PassConn clamped to <= 5 s during drain_idle; idle PassConn closed immediately.
        w.drain_deadline_ms = w.now_ms + 30_000;
        w.drain_idle();
        assert!(w.conn_alive(ci, cg) && !w.drain_ready);
        assert!(w.pass_conns[0].as_ref().unwrap().deadline_ms <= w.now_ms + 5_000);

        {
            let p = w.pass_conns[0].as_mut().unwrap();
            p.pre.clear(); p.pre_off = 0;
            let before = w.pool.live_blocks();
            p.c2b.clear(&mut w.pool);
            w.pass_blocks = w.pass_blocks.saturating_sub(before - w.pool.live_blocks());
        }
        assert_eq!(w.pass_blocks, 0);
        w.drain_idle();
        assert!(!w.conn_alive(ci, cg), "idle PassConn must close immediately on drain_idle");
        assert!(w.drain_ready, "drain_ready must become true once idle PassConn closes");

        sock::close_raw_fd(c_peer);
        sock::close_raw_fd(b_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn expb_t1_http_upgrade_plus_ws_carry_in_one_batch_no_leak() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, peer, mut cli_tx) = attach_user_tls_conn(&mut w, ConnState::Http);

        // Record A: complete HTTP upgrade + 1-byte partial WS PING header (0x89).
        let mut rec_a_plain = b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n".to_vec();
        rec_a_plain.push(0x89); // FIN | OP_PING
        // Record B: rest of masked PING ("hi") + 1-byte partial next PING (0x89).
        let rec_b_plain: &[u8] = &[0x82, 0, 0, 0, 0, b'h', b'i', 0x89];
        // Record C: rest of second masked PING ("ok").
        let rec_c_plain: &[u8] = &[0x82, 0, 0, 0, 0, b'o', b'k'];

        let mut batch = seal_rec13(&mut cli_tx, &rec_a_plain);
        batch.extend_from_slice(&seal_rec13(&mut cli_tx, rec_b_plain));
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + batch.len()].copy_from_slice(&batch);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + batch.len());

        assert!(w.conn_alive(ci, cg));
        assert_eq!(w.conns[ci as usize].state, ConnState::Ws);
        assert_eq!(w.conns[ci as usize].carry_len, 1);
        assert_ne!(w.conns[ci as usize].carry_blk, NIL_BLK);
        assert_eq!(w.pend_total, BLOCK_SIZE, "exactly 1 carry block charged, zero leak");

        // Feed Record C to complete the second split PING and clear carry_blk.
        let rec_c = seal_rec13(&mut cli_tx, rec_c_plain);
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + rec_c.len()].copy_from_slice(&rec_c);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + rec_c.len());
        assert!(w.conn_alive(ci, cg));
        assert_eq!(w.conns[ci as usize].carry_len, 0);
        assert_eq!(w.conns[ci as usize].carry_blk, NIL_BLK);
        assert_eq!(w.pend_total, 0);

        w.close_client(ci);
        assert_eq!(w.pool.live_blocks(), 0, "all blocks released after close");
        assert_eq!(w.pend_total, 0);
        sock::close_raw_fd(peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn expb_t2_300_small_records_burst_never_closes_honest_session() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, peer, mut cli_tx) = attach_user_tls_conn(&mut w, ConnState::Ws);
        let pong_frame: &[u8] = &[0x8a, 0x80, 0, 0, 0, 0];
        let mut batch = Vec::new();
        for _ in 0..300 {
            batch.extend_from_slice(&seal_rec13(&mut cli_tx, pong_frame));
        }
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + batch.len()].copy_from_slice(&batch);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + batch.len());
        assert!(w.conn_alive(ci, cg), "300 small records must not close honest session");
        w.now_ms = 100;
        w.run_periodic_sweep();
        w.now_ms = 200;
        w.run_periodic_sweep();
        assert!(w.conn_alive(ci, cg), "periodic sweeps must not close honest bursty session");
        w.close_client(ci);
        assert_eq!(w.pool.live_blocks(), 0);
        sock::close_raw_fd(peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn expb_t3_eight_same_ip_uploaders_never_enter_kernel_hold() {
        let (mut w, lfd) = test_worker();
        let mut conns = Vec::new();
        for _ in 0..8 {
            conns.push(attach_user_tls_conn(&mut w, ConnState::Ws));
        }
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + 1024].fill(0x17);
        for &(ci, _, _, _) in &conns {
            assert!(w.store_user_ct_partial(ci, SCRATCH_HEADROOM_TLS, 1024, 16_406, false));
            let ts = w.conns[ci as usize].tls_slot;
            let kh = match w.tls_sess[ts as usize].as_ref() {
                Some(Session::User(u)) => u.rx.kernel_hold,
                _ => panic!("expected User session"),
            };
            assert!(!kh, "same-IP NAT uploaders must not be forced into kernel_hold");
        }
        assert_eq!(w.tls_ct_blocks, 8);
        for (ci, _, peer, _) in conns {
            w.close_client(ci);
            sock::close_raw_fd(peer);
        }
        assert_eq!(w.tls_ct_blocks, 0);
        assert_eq!(w.pool.live_blocks(), 0);
        assert_eq!(w.pend_total, 0);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn wss_w4_hpaused_exempts_tls_partial_record_sweep() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, peer, _cli_tx) = attach_user_tls_conn(&mut w, ConnState::Ws);
        w.now_ms = 1_000;
        w.mem_soft_active = true;
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + 1024].fill(0x17);
        assert!(w.store_user_ct_partial(ci, SCRATCH_HEADROOM_TLS, 1024, 16_406, false));
        // Under HPAUSED, sweep_user_rx exempts past stall_ms while < 4 * stall_ms.
        w.set_hpaused(ci);
        w.now_ms = 1_000 + w.cfg.pend_stall_ms as u64 + 1_000;
        assert!(!w.sweep_user_rx(ci, w.now_ms as u32, w.cfg.pend_stall_ms));
        assert!(w.conn_alive(ci, cg));
        // OPAUSED remains exempt even past 4 * stall_ms and TLS_PARTIAL_IDLE_MS.
        w.conns[ci as usize].set_flag(cflags::OPAUSED);
        w.now_ms = 70_000;
        assert!(!w.sweep_user_rx(ci, w.now_ms as u32, w.cfg.pend_stall_ms));
        assert!(w.conn_alive(ci, cg));
        // Without OPAUSED, stale HPAUSED (>= 4 * stall_ms) no longer exempts and is reaped cleanly.
        w.conns[ci as usize].clear_flag(cflags::OPAUSED);
        assert!(w.sweep_user_rx(ci, w.now_ms as u32, w.cfg.pend_stall_ms));
        assert!(!w.conn_alive(ci, cg));
        assert_eq!(w.tls_ct_blocks, 0);
        assert_eq!(w.pool.live_blocks(), 0);
        sock::close_raw_fd(peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn opus_m1_poll_engine_partial_tls_record_never_spins() {
        let cfg = Arc::new(Config { workers: 1, allow_loopback: true, ..Default::default() });
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = crate::io::poll::PollEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, cfg, limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        let attach_poll_tls = |w: &mut Worker<crate::io::poll::PollEngine>| -> (u32, u32, RawFd) {
            let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
            a.set_nonblocking(true).unwrap();
            b.set_nonblocking(true).unwrap();
            let (fd, peer) = (std::os::unix::io::IntoRawFd::into_raw_fd(a), std::os::unix::io::IntoRawFd::into_raw_fd(b));
            let (ci, cg) = w.alloc_conn();
            let slot = Slot::new(SlotKind::Client, ci, cg);
            w.engine.register(fd, slot, Kind::Stream).unwrap();
            let (sess, _cli_tx) = tls::UserSession::new_test_tls13(&[0x55u8; 16], [0x66u8; 12]);
            let ts = w.alloc_tls(Session::User(Box::new(sess)));
            let c = &mut w.conns[ci as usize];
            c.fd = fd;
            c.slot = slot;
            c.state = ConnState::Ws;
            c.tls_slot = ts;
            c.set_flag(cflags::TLS | cflags::READABLE);
            w.live_conns += 1;
            (ci, cg, peer)
        };

        // 1. Unpressured partial 16 KiB TLS 1.3 record (1024 B sent): drains to Tier B, PollEngine sees 0 spin.
        let (ci1, cg1, peer1) = attach_poll_tls(&mut w);
        let mut partial = vec![0xabu8; 1024];
        partial[..5].copy_from_slice(&[tls::REC_APPDATA, 3, 3, 0x40, 0x11]); // 16,401 B record
        let _ = sock::send_flags(peer1, &partial, 0);
        w.read_client(ci1);
        assert!(w.conn_alive(ci1, cg1));
        let mut evs = Vec::new();
        w.engine.poll(Some(Duration::from_millis(5)), &mut evs).unwrap();
        assert!(!evs.iter().any(|r| r.ev.has(Ev::IN)), "PollEngine must not spin IN on partial TLS record: {evs:?}");
        evs.clear();
        w.engine.poll(Some(Duration::from_millis(5)), &mut evs).unwrap();
        assert!(evs.is_empty(), "PollEngine must be completely quiet after partial TLS record: {evs:?}");

        // 2. Under memory pressure (mem_hard_active), PollEngine skips Tier C kernel-hold and fails closed cleanly.
        let (ci2, cg2, peer2) = attach_poll_tls(&mut w);
        w.mem_hard_active = true;
        let _ = sock::send_flags(peer2, &partial, 0);
        w.read_client(ci2);
        assert!(!w.conn_alive(ci2, cg2), "PollEngine under pressure must close instead of spinning in Tier C");
        evs.clear();
        w.engine.poll(Some(Duration::from_millis(5)), &mut evs).unwrap();
        assert!(evs.is_empty());

        w.close_client(ci1);
        assert_eq!(w.tls_ct_blocks, 0);
        assert_eq!(w.pool.live_blocks(), 0);
        sock::close_raw_fd(peer1);
        sock::close_raw_fd(peer2);
        sock::close_raw_fd(lfd);
    }
}

/// Operator hints and warnings printed after the banner.
fn startup_hints(cfg: &Config, prep: &PreparedLimits) -> Vec<(Level, String)> {
    let mut v = Vec::new();
    if !cfg.policy.block_smtp {
        v.push((Level::Info, "hint: mail ports 25, 465 and 587 are open to clients. Fix: --block-smtp (part of --preset public).".into()));
    }
    if cfg.real_ip_header != "x-forwarded-for" && cfg.trusted_proxies.is_empty() && cfg.listen_unix.is_none() {
        v.push((Level::Warn, "warning: --real-ip-header is ignored without --trusted-proxy or --listen-unix".into()));
    }
    if cfg.proxy_protocol_from.iter().any(|c| c.is_wildcard()) {
        v.push((Level::Warn, "warning: --proxy-protocol-from has a wildcard CIDR (0.0.0.0/0 or ::/0); restrict it to your load balancer CIDRs".into()));
    }
    if let Some(ref w) = cfg.config_secret_warn {
        v.push((Level::Warn, format!("warning: {w}")));
    }
    if let Some(ref u) = cfg.upstream {
        if let Ok(up) = upstream::parse_url(u) {
            if up.has_creds {
                if cfg.upstream_from_cli {
                    v.push((Level::Warn, "warning: --upstream credentials on the command line can be read by other local users (/proc/PID/cmdline). Put `upstream ...` in a 0600 --config file.".into()));
                }
                v.push((Level::Warn, "warning: --upstream sends the proxy credentials in clear text (HTTP Basic / SOCKS RFC 1929).".into()));
            }
        }
    }
    let nf = &prep.nofile;
    if nf.after_soft < 4096 {
        let fix = if cfg.no_nofile_raise && nf.after_hard >= 4096 {
            format!("start without --no-nofile-raise (the hard limit is {})", nf.after_hard)
        } else {
            "LimitNOFILE=65536 (or ulimit -n 65536)".into()
        };
        let msg = format!("warning: open-file limit {}: only {} usable fds. Fix: {fix}.", nf.after_soft, prep.fd_budget.usable);
        v.push((Level::Warn, msg));
    }
    v
}

const fn tcp_cc_missing_bbr_level(cc: TcpCc) -> Option<Level> {
    match cc { TcpCc::Bbr => Some(Level::Warn), TcpCc::AutoBbr => Some(Level::Info), TcpCc::System => None }
}

#[derive(Default)]
pub struct ServerExtras {
    pub tls: Option<Arc<TlsServer>>,
    pub metrics: Option<std::net::TcpListener>,
}

/// Bind a single shared TCP listener (and optional Unix listener) and run `cfg.workers` workers.
#[cfg(test)]
pub fn run_server_prepared<E, F>(cfg: Config, prep: PreparedLimits, stop: Arc<AtomicBool>, make_engine: F) -> io::Result<()>
where
    E: Engine + Send + 'static,
    F: FnMut(usize) -> io::Result<E>,
{
    run_server_ext(cfg, prep, stop, make_engine, ServerExtras::default())
}

/// Bind TCP (and optional Unix) listeners and run `cfg.workers` workers with TLS, metrics, and upstream proxy.
/// Worker 0 runs on the calling thread; the housekeeping thread (`fw-hk`) spawns only when needed.
pub fn run_server_ext<E, F>(
    cfg: Config,
    prep: PreparedLimits,
    stop: Arc<AtomicBool>,
    mut make_engine: F,
    extras: ServerExtras,
) -> io::Result<()>
where
    E: Engine + Send + 'static,
    F: FnMut(usize) -> io::Result<E>,
{
    sock::ignore_sigpipe();
    if !cfg.disable_udp && !cfg.policy.disable_udp && cfg.upstream.is_none() {
        sock::init_udp_gro(cfg.policy.ipv6_targets);
    }
    let n_workers = cfg.workers.max(1);
    let upstream_arc: Option<Arc<Upstream>> = match &cfg.upstream {
        Some(url) => {
            let up = upstream::parse_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let ips = upstream::resolve(&up.host, up.port).map_err(io::Error::other)?;
            up.addrs.publish(Ok(ips), 0);
            Some(Arc::new(up))
        }
        None => None,
    };
    let unix_mode = cfg.unix_mode.unwrap_or(0o660);
    let unix_listen = match &cfg.listen_unix {
        Some(p) => Some(sock::listen_unix(std::path::Path::new(p), unix_mode).map_err(|e| io::Error::new(e.kind(), format!("--listen-unix {p}: {e}")))?),
        None => None,
    };
    struct CloseFds(Vec<RawFd>);
    impl Drop for CloseFds { fn drop(&mut self) { for &f in &self.0 { sock::close_raw_fd(f); } } }
    let use_rp = cfg.use_reuseport();
    if use_rp && cfg.reuseport == crate::config::ReusePort::Auto && cfg.listen.port() != 0 {
        sock::check_port_available(cfg.listen)?;
    }
    let want_bbr = cfg.tcp_cc == TcpCc::Bbr && sock::bbr_available();
    let mut lfds = CloseFds(Vec::with_capacity(if use_rp { n_workers } else { 1 }));
    let (lfd, bound) = sock::bind_tcp_listener_opts(cfg.listen, 4096, use_rp, want_bbr)?;
    lfds.0.push(lfd);
    if use_rp {
        for _ in 1..n_workers {
            lfds.0.push(sock::bind_tcp_listener_opts(bound, 4096, true, want_bbr)?.0);
        }
    }
    let (cap_line, nofile_warn, hints, limits, cfg) = (
        prep.capabilities_line(&cfg, bound), prep.nofile.warn.clone(), startup_hints(&cfg, &prep), prep.limits, Arc::new(cfg),
    );
    let (mut engines, mut wakers, mut controls) = (Vec::with_capacity(n_workers), Vec::with_capacity(n_workers), Vec::with_capacity(n_workers));
    for wid in 0..n_workers {
        let eng = make_engine(wid)?;
        wakers.push(eng.waker()); engines.push(eng); controls.push(Arc::new(WorkerControl::new()));
    }
    let accept = Arc::new(AcceptCoordinator::new_with_start(wakers.clone(), cfg.accept_watchdog_ms, limits.start_instant()).with_controls(controls.clone()));
    let unix_pair = unix_listen.as_ref().map(|u| (u.fd(), Arc::new(AcceptCoordinator::new_with_start(wakers.clone(), cfg.accept_watchdog_ms, limits.start_instant()))));
    let stats: Vec<Arc<WorkerStats>> = (0..n_workers).map(|_| Arc::default()).collect();

    let scheme = if extras.tls.is_some() { "wss" } else { "ws" };
    crate::startup_log!(Level::Info, "finalwisp listening on {scheme}://{bound}/");
    if let Some(ref u) = unix_listen {
        crate::startup_log!(Level::Info, "listening on unix:{} (mode {:03o})", u.path().display(), unix_mode);
    }
    let rp_tag = if use_rp { " (SO_REUSEPORT)" } else { "" };
    crate::startup_log!(Level::Info, "  threads       {n_workers}{rp_tag}\n  preset        {}", if cfg.public_preset { "public" } else { "none" });
    if let Some(t) = &extras.tls {
        crate::startup_log!(Level::Info, "{}", t.banner);
        let zr = resolve_zc_for::<E>(&cfg, &limits);
        crate::startup_log!(Level::Info, "  tls-tx-zc     {} (mode={}, slots={}/w)", if zr.enabled { "on" } else { "off" }, cfg.tls_tx_zerocopy.as_str(), zr.worker_slots);
        if let Some(w) = zr.warn { crate::startup_log!(Level::Warn, "finalwisp: warning: {w}"); }
    }
    if let Some(a) = extras.metrics.as_ref().and_then(|l| l.local_addr().ok()) {
        crate::startup_log!(Level::Info, "  metrics       http://{a}/metrics");
        if !a.ip().is_loopback() {
            crate::startup_log!(Level::Warn, "warning: --metrics-listen {a} is not a loopback address and /metrics has no auth");
        }
    }
    let splice = if cfg.splice { "splice on" } else { "splice off" };
    crate::startup_log!(Level::Debug, "finalwisp: start: {n_workers} threads, upload credit v2, credit pace, {splice}");
    if let Some(lvl) = tcp_cc_missing_bbr_level(cfg.tcp_cc).filter(|_| !sock::bbr_available()) {
        crate::startup_log!(lvl, "finalwisp: --tcp-cc {}: tcp_bbr unavailable (not loaded or disallowed); keeping system default. Fix: modprobe tcp_bbr on the host (persist via /etc/modules-load.d)", cfg.tcp_cc.as_str());
    }
    crate::startup_log!(Level::Debug, "finalwisp: {cap_line}");
    crate::startup_log!(Level::Debug, "finalwisp: {}", ResolverConf::load(&cfg.dns_servers, cfg.dns_pool).describe());
    if let Some(w) = nofile_warn { crate::startup_log!(Level::Warn, "finalwisp: warning: {w}"); }
    for (lvl, h) in hints { crate::startup_log!(lvl, "finalwisp: {h}"); }

    let up_signal = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let up_refresh = match &upstream_arc {
        Some(up) => upstream::spawn_refresh(up, limits.start_instant(), Arc::clone(&stop), Arc::clone(&up_signal))?,
        None => None,
    };
    let valve_mt = n_workers > 1 && limits.memory_valve().budget_bytes() > 0;
    let hk_stop = Arc::new(AtomicBool::new(false));
    let hk_handle = if valve_mt || extras.metrics.is_some() || cfg.metrics_interval_s > 0 || extras.tls.is_some() {
        let hk = crate::metrics::Hk::new(stats.clone(), Arc::clone(&limits), extras.tls.clone(), upstream_arc.clone(), extras.metrics, cfg.metrics_interval_s);
        let (hk_lim, hk_ctrls, hk_wakers, hk_stop) = (Arc::clone(&limits), controls.clone(), wakers.clone(), Arc::clone(&hk_stop));
        Some(std::thread::Builder::new().name("fw-hk".to_string()).spawn(move || {
            crate::metrics::run(hk, &hk_stop, || {
                if hk_lim.memory_valve().budget_bytes() == 0 { return; }
                let Some((prev, next)) = hk_lim.memory_valve().sample_tick() else { return };
                if next.soft == prev.soft && next.hard == prev.hard { return; }
                for (c, w) in hk_ctrls.iter().zip(hk_wakers.iter()) {
                    if next.soft { c.set_and_wake(ctrl::MEM_SOFT, w); } else { c.clear(ctrl::MEM_SOFT); }
                    if next.hard { c.set_and_wake(ctrl::MEM_HARD, w); } else {
                        c.clear(ctrl::MEM_HARD);
                        if prev.hard {
                            w.wake();
                        }
                    }
                }
            })
        })?)
    } else { None };

    let mut eng_iter = engines.into_iter().enumerate();
    let (_, eng0) = eng_iter.next().expect("n_workers >= 1");
    let mut handles = Vec::with_capacity(n_workers - 1);
    let mut first_err = None;
    for (wid, eng) in eng_iter {
        let w_lfd = if use_rp { lfds.0[wid] } else { lfd };
        let (w_cfg, w_lim, w_ctrl, w_acc, w_stop, w_unix, w_up) = (
            Arc::clone(&cfg), Arc::clone(&limits), Arc::clone(&controls[wid]), Arc::clone(&accept),
            Arc::clone(&stop), unix_pair.as_ref().map(|(fd, a)| (*fd, Arc::clone(a))), upstream_arc.clone(),
        );
        let (w_tls, w_stats) = (extras.tls.clone(), Arc::clone(&stats[wid]));
        match std::thread::Builder::new().name(format!("fw-w{wid}")).spawn(move || {
            let (acc_err, stop_err) = (Arc::clone(&w_acc), Arc::clone(&w_stop));
            let r = Worker::new(wid, eng, w_cfg, w_lim, w_ctrl, w_acc, w_stop, w_lfd)
                .and_then(|w| { let mut w = w.with_extras(w_tls, w_stats); w.attach_m5b(w_unix, w_up)?; w.run() });
            if let Err(ref e) = r {
                crate::log!(Level::Error, "finalwisp: worker {wid} failed: {e}");
                acc_err.mark_dead(wid);
                stop_err.store(true, Ordering::Relaxed);
                acc_err.wake_all();
            }
            r
        }) {
            Ok(h) => handles.push(h),
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                accept.wake_all();
                first_err = Some(e);
                break;
            }
        }
    }

    if first_err.is_none() {
        let w0_res = Worker::new(0, eng0, Arc::clone(&cfg), Arc::clone(&limits), Arc::clone(&controls[0]), Arc::clone(&accept), Arc::clone(&stop), lfd)
            .and_then(|w| {
                let mut w = w.with_extras(extras.tls.clone(), Arc::clone(&stats[0]));
                w.self_poll_valve = hk_handle.is_none();
                w.attach_m5b(unix_pair.as_ref().map(|(fd, a)| (*fd, Arc::clone(a))), upstream_arc.clone())?;
                w.run()
            });
        if let Err(e) = w0_res {
            stop.store(true, Ordering::Relaxed);
            accept.wake_all();
            first_err = Some(e);
        }
    }
    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) if first_err.is_none() => first_err = Some(e),
            Err(_) if first_err.is_none() => first_err = Some(io::Error::other("worker panicked")),
            _ => {}
        }
    }
    // Release listeners and Unix lock before background teardown; detach up_refresh so a stuck DNS lookup
    // cannot hold process exit.
    drop(unix_listen);
    drop(lfds);
    if let Ok(mut done) = up_signal.0.lock() { *done = true; up_signal.1.notify_all(); }
    drop(up_refresh);
    // After the workers: the final metrics line sees every count.
    hk_stop.store(true, Ordering::Relaxed);
    if let Some(h) = hk_handle { let _ = h.join(); }
    if sock::stop_signals().0 == 1 && first_err.is_none() {
        crate::log!(Level::Info, "no connection left, exiting");
    }
    match first_err { Some(e) => Err(e), None => Ok(()) }
}

/// Bind a single shared TCP listener and spawn `cfg.workers` threads running `Worker<E>`.
#[cfg(test)]
pub fn run_server<E, F>(mut cfg: Config, stop: Arc<AtomicBool>, make_engine: F) -> io::Result<()>
where
    E: Engine + Send + 'static,
    F: FnMut(usize) -> io::Result<E>,
{
    let prep = Limits::prepare(&mut cfg)?;
    run_server_prepared(cfg, prep, stop, make_engine)
}

#[cfg(test)]
mod park_tests {
    use super::*;
    use super::tls_unit_tests::{attach_user_tls_conn, seal_rec13, test_worker};
    use crate::config::ReusePort;
    use crate::io::test_engine::TestEngine;
    use crate::io::Target;

    #[test]
    fn p5_park_released_holds_credit_until_read_succeeds_without_repark() {
        let cfg = Config {
            workers: 1,
            splice: false,
            allow_loopback: true,
            out_copy_cap: 16 * 1024,
            initial_credit: 16,
            ..Default::default()
        };
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let cfg = Arc::new(cfg);
        let eng = TestEngine::new().unwrap();
        let waker = eng.waker();
        let accept = Arc::new(AcceptCoordinator::new(vec![waker], 10));
        let ctrl = Arc::new(WorkerControl::new());
        let stop = Arc::new(AtomicBool::new(false));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, cfg, limits, ctrl, accept, stop, lfd).unwrap();

        let (cli_srv, cli_peer) = TestEngine::socketpair().unwrap();
        let (tgt_srv, tgt_peer) = TestEngine::socketpair().unwrap();
        assert!(w.limits.fd_acquire(2));
        let _ = w.limits.admit_accept_ex("127.0.0.1:1234".parse().unwrap(), false, false).unwrap();
        let (ci, cg) = w.alloc_conn();
        let cslot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(cli_srv, cslot, Kind::Stream).unwrap();
        {
            let c = &mut w.conns[ci as usize];
            c.fd = cli_srv;
            c.slot = cslot;
            c.state = ConnState::Ws;
        }
        let (si, sg) = w.open_stream(ci, 1, STREAM_TCP, 80).unwrap();
        let sidx = 0u32;
        w.sock_slots.resize_with(1, SockSlot::empty);
        let tslot = Slot::new(SlotKind::Target, sidx, 1);
        w.engine.register(tgt_srv, tslot, Kind::Stream).unwrap();
        w.sock_slots[sidx as usize].slot = tslot;
        w.sock_slots[sidx as usize].owner = SockOwner::Stream { stream_idx: si, stream_gen: sg };
        w.sock_slots[sidx as usize].target = Some(Target::new(tgt_srv, tslot, false, None));
        {
            let s = &mut w.streams[si as usize];
            s.state = StreamState::Open;
            s.sock_idx = sidx;
            s.u_recv = 8;
            s.since = 8;
            s.credit = 16;
            s.allow = 16;
        }

        // 1. Parked stream holds upload CONTINUE (sets PACE_HELD, emits nothing).
        w.park_stream(si, false);
        assert_eq!(w.streams[si as usize].park, Park::Parked);
        w.maybe_grant_credit(si, sg);
        assert!(w.streams[si as usize].has_flag(sflags::PACE_HELD));
        assert_eq!(w.conns[ci as usize].out.len(), 0);
        assert_eq!(w.streams[si as usize].since, 8);

        // 2. Unparking while c.out is at out_copy_cap enters Park::Released; a credit check while
        //    Released must still hold, and Phase 2 read_target re-parks it with 0 CONTINUE emitted.
        let fill = vec![0xaa; 16 * 1024];
        let mut out = w.conns[ci as usize].out;
        assert!(out.try_push_slice(&mut w.pool, &fill));
        w.conns[ci as usize].out = out;
        w.release_parked_queue(ci, false);
        assert_eq!(w.streams[si as usize].park, Park::Released);
        assert!(w.streams[si as usize].has_flag(sflags::PACE_HELD));
        assert!(!w.streams[si as usize].has_flag(sflags::PACE_RELEASED));
        w.maybe_grant_credit(si, sg);
        assert_eq!(w.conns[ci as usize].out.len(), 16 * 1024, "must not grant while Released");
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.streams[si as usize].park, Park::Parked, "re-parked on full c.out");
        assert!(w.streams[si as usize].has_flag(sflags::PACE_HELD), "PACE_HELD preserved on re-park");
        assert!(!w.streams[si as usize].has_flag(sflags::PACE_RELEASED));
        assert_eq!(w.conns[ci as usize].out.len(), 16 * 1024, "no CONTINUE pushed on re-park");
        assert_eq!(w.streams[si as usize].since, 8);

        // 3. Drain c.out, release, and step: read_target hits EAGAIN (stays Run), PACE_HELD clears,
        //    CONTINUE is emitted (since resets to 0), and PACE_RELEASED is cleared after re-decision.
        let mut out = w.conns[ci as usize].out;
        out.clear(&mut w.pool);
        w.conns[ci as usize].out = out;
        w.conns[ci as usize].writer = WriterState::Idle;
        w.release_parked_queue(ci, false);
        assert_eq!(w.streams[si as usize].park, Park::Released);
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.streams[si as usize].park, Park::Run);
        assert!(!w.streams[si as usize].has_flag(sflags::PACE_HELD));
        assert!(!w.streams[si as usize].has_flag(sflags::PACE_RELEASED));
        assert_eq!(w.streams[si as usize].since, 0, "held CONTINUE must be granted once unparked read succeeds");

        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(tgt_peer);
        sock::close_raw_fd(lfd);
    }

    fn make_test_worker(out_copy_cap: usize) -> (Worker<TestEngine>, RawFd) {
        let cfg = Config {
            workers: 1,
            splice: true,
            allow_loopback: true,
            out_copy_cap,
            initial_credit: 16,
            ..Default::default()
        };
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let cfg = Arc::new(cfg);
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let w = Worker::new(0, eng, cfg, limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        (w, lfd)
    }

    fn attach_ws_conn(w: &mut Worker<TestEngine>, splice_ok: bool) -> (u32, u32, RawFd) {
        let (cli_srv, cli_peer) = TestEngine::socketpair().unwrap();
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept_ex("127.0.0.1:1234".parse().unwrap(), false, false).unwrap();
        let (ci, cg) = w.alloc_conn();
        let cslot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(cli_srv, cslot, Kind::Stream).unwrap();
        let c = &mut w.conns[ci as usize];
        c.fd = cli_srv;
        c.slot = cslot;
        c.state = ConnState::Ws;
        w.live_conns += 1;
        if splice_ok {
            c.set_flag(cflags::SPLICE_OK);
        }
        (ci, cg, cli_peer)
    }

    fn attach_bulk_stream(w: &mut Worker<TestEngine>, ci: u32, sid: u32) -> (u32, u32, RawFd) {
        attach_target(w, ci, sid, TestEngine::socketpair().unwrap())
    }

    fn attach_target(w: &mut Worker<TestEngine>, ci: u32, sid: u32, (tgt_srv, tgt_peer): (RawFd, RawFd)) -> (u32, u32, RawFd) {
        assert!(w.limits.fd_acquire(1));
        let (si, sg) = w.open_stream(ci, sid, STREAM_TCP, 80).unwrap();
        let sidx = w.sock_slots.len() as u32;
        w.sock_slots.push(SockSlot::empty());
        let tslot = Slot::new(SlotKind::Target, sidx, 1);
        w.engine.register(tgt_srv, tslot, Kind::Stream).unwrap();
        w.sock_slots[sidx as usize].slot = tslot;
        w.sock_slots[sidx as usize].owner = SockOwner::Stream { stream_idx: si, stream_gen: sg };
        w.sock_slots[sidx as usize].target = Some(Target::new(tgt_srv, tslot, false, None));
        let s = &mut w.streams[si as usize];
        s.state = StreamState::Open;
        s.sock_idx = sidx;
        s.set_flag(sflags::BULK);
        (si, sg, tgt_peer)
    }

    #[test]
    fn wall_a_tail_eagain_does_not_livelock_parked_bulk() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, true);
        let (s1, _, t1_peer) = attach_bulk_stream(&mut w, ci, 1);
        let (s2, _, t2_peer) = attach_bulk_stream(&mut w, ci, 2);

        // Fill the client socket send buffer so the next Tail writev hits EAGAIN.
        let cli_fd = w.conns[ci as usize].fd;
        let fill = [0x41u8; 16 * 1024];
        while matches!(sock::send_flags(cli_fd, &fill, 0), Ok(Some(n)) if n > 0) {}

        // Queue a small Tail (< out_copy_cap / 2) and park 2 bulk waiters.
        let mut out = w.conns[ci as usize].out;
        assert!(out.try_push_slice(&mut w.pool, &[0x82, 0x05, 0x02, 1, 0, 0, 0]));
        w.conns[ci as usize].out = out;
        w.conns[ci as usize].writer = WriterState::Tail;
        w.park_stream(s1, true);
        w.park_stream(s2, true);

        // P0 fix: flush_client_out hits EAGAIN on Tail and MUST return early without waking parked_bulk.
        assert!(w.flush_client_out(ci));
        assert!(matches!(w.conns[ci as usize].writer, WriterState::Tail));
        assert!(w.ready_streams.is_empty(), "Tail EAGAIN must not wake parked_bulk waiters");
        assert_eq!(w.streams[s1 as usize].park, Park::Parked);
        assert_eq!(w.streams[s2 as usize].park, Park::Parked);
        assert_eq!(w.conns[ci as usize].xflags & xflags::BULK_INFLIGHT, 0);

        sock::close_raw_fd(t1_peer);
        sock::close_raw_fd(t2_peer);
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn young_response_keeps_small_lane_on_wan_mux_only() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, true);
        let (s1, _, t1_peer) = attach_bulk_stream(&mut w, ci, 1);
        let (s2, sg2, t2_peer) = attach_bulk_stream(&mut w, ci, 2);
        let slot2 = w.sock_slots[w.streams[s2 as usize].sock_idx as usize].slot;
        // One full read plus a short one, delivered as a readiness event; then the client drains everything.
        let step = |w: &mut Worker<TestEngine>| {
            assert!(matches!(sock::send_flags(t2_peer, &[0x55; 40 * 1024], 0), Ok(Some(40_960))));
            w.on_target_event(slot2, Ev(Ev::IN));
            w.flush_dirty();
            let mut sink = [0u8; 64 * 1024];
            while matches!(sock::read_into(cli_peer, &mut sink), ReadOutcome::Bytes(_)) {}
            assert!(w.stream_alive(s2, sg2) && w.streams[s2 as usize].park == Park::Run);
            (w.streams[s2 as usize].has_flag(sflags::BULK), w.streams[s2 as usize].flags >> 29)
        };

        // LAN / loopback leg: the first full read makes the stream bulk, exactly as before.
        w.streams[s2 as usize].clear_flag(sflags::BULK);
        assert_eq!(step(&mut w), (true, 0));

        // WAN leg: seven full reads stay in the small lane, the eighth joins the bulk lane.
        w.conns[ci as usize].xflags |= xflags::WAN_LEG;
        w.streams[s2 as usize].clear_flag(sflags::BULK);
        for k in 1..=7 { assert_eq!(step(&mut w), (false, k)); }
        assert_eq!(step(&mut w), (true, 7));

        // A client write to the drained stream is a new request: its response is young again, bulk or part-way there.
        w.streams[s2 as usize].set_flag(sflags::WROTE_SINCE_READ);
        assert_eq!(step(&mut w), (false, 1));
        assert_eq!(step(&mut w), (false, 2));
        w.streams[s2 as usize].set_flag(sflags::WROTE_SINCE_READ);
        assert_eq!(step(&mut w), (false, 1));

        // A stream that still waits for its turn is not drained: a write (HTTP/2 WINDOW_UPDATE) must not renew it.
        w.streams[s2 as usize].set_flag(sflags::BULK | sflags::WROTE_SINCE_READ | sflags::IN_READY);
        assert!(step(&mut w).0);
        w.streams[s2 as usize].clear_flag(sflags::IN_READY);

        // Alone on the connection there is nothing to jump ahead of.
        w.streams[s2 as usize].flags &= !(sflags::BULK | sflags::YOUNG_MAX);
        let sg1 = w.streams[s1 as usize].gen;
        w.close_stream(s1, sg1, None);
        assert_eq!(step(&mut w), (true, 0));

        for fd in [t1_peer, t2_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn download_window_follows_pongs() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let (ci, cg, cli_peer) = attach_ws_conn(&mut w, true);
        let (s1, sg1, t1_peer) = attach_bulk_stream(&mut w, ci, 1);
        let (s2, sg2, t2_peer) = attach_bulk_stream(&mut w, ci, 2);
        let slot1 = w.sock_slots[w.streams[s1 as usize].sock_idx as usize].slot;
        let wi = w.ensure_conn_wan(ci) as usize;
        w.conns[ci as usize].xflags |= xflags::BEHIND_PROXY;
        let at = set_clock;
        // Everything the client received since the last call, and the payload of a PING at its end.
        let recv = |w: &mut Worker<TestEngine>| {
            w.flush_dirty();
            let (mut all, mut buf) = (Vec::new(), [0u8; 64 * 1024]);
            while let ReadOutcome::Bytes(n) = sock::read_into(cli_peer, &mut buf) { all.extend_from_slice(&buf[..n]); }
            let at = all.len().saturating_sub(2 + WINDOW_PING);
            let ping = all.get(at..at + 2) == Some(&[0x89, WINDOW_PING as u8][..]);
            (all.len(), if ping { all[at + 2..].to_vec() } else { Vec::new() })
        };
        // Sends `n` bytes, marks the position, and returns the PING payload.
        let send = |w: &mut Worker<TestEngine>, n: usize| {
            w.window_count(ci, n, true);
            assert!(w.window_mark(ci, true));
            recv(w).1
        };
        let pong = |w: &mut Worker<TestEngine>, p: &[u8]| w.handle_ws_control(ci, OP_PONG, p, false);

        // An empty path takes 50 ms; no window before data was confirmed.
        at(&mut w, 10_000);
        let p = send(&mut w, 0);
        assert_eq!(p.len(), WINDOW_PING);
        at(&mut w, 10_050);
        pong(&mut w, &p);
        assert_eq!(w.conn_wan[wi].as_ref().unwrap().pw_min_us, 50_000);
        assert_eq!(w.window_room(ci), usize::MAX);
        assert!((w.conns[ci as usize].xflags & xflags::WAN_LEG) != 0, "a PONG shows a WAN leg behind any proxy");

        // 100 KB in 100 ms = 1 MB/s; not yet known as a fast link: one round trip + 10 ms + the floor.
        let p = send(&mut w, 100_000);
        at(&mut w, 10_150);
        pong(&mut w, &p);
        let win = 60_000 + WINDOW_MIN as usize;
        assert_eq!(w.window_room(ci), win);
        assert!(send(&mut w, 1_000).is_empty(), "one PING per quarter window");
        // The first 250 ms sample above WINDOW_SLOW: two windows for one second, then windows of two round trips.
        let p = send(&mut w, 449_000);
        at(&mut w, 10_600);
        pong(&mut w, &p);
        assert_eq!(w.window_room(ci), 2 * win);

        // Bulk waits unread while the window is full: not on data, not in the sweep; the PONG lets it go.
        at(&mut w, 11_500);
        let p = send(&mut w, win);
        at(&mut w, 11_601);
        assert_eq!(w.window_room(ci), 0);
        assert!(matches!(sock::send_flags(t1_peer, &[0x55; 20_000], 0), Ok(Some(20_000))));
        w.on_target_event(slot1, Ev(Ev::IN));
        run_ready(&mut w);
        w.conns[ci as usize].set_flag(cflags::DOWN_ACTIVE);
        w.run_periodic_sweep();
        assert_eq!((w.streams[s1 as usize].park, recv(&mut w).0), (Park::Parked, 0));
        at(&mut w, 11_650);
        pong(&mut w, &p);
        assert!(w.window_room(ci) > 0 && w.window_room(ci) <= win);
        assert_eq!((w.streams[s1 as usize].park, w.ready_streams.pop_front()), (Park::Released, Some((s1, sg1))));
        w.streams[s1 as usize].clear_flag(sflags::IN_READY);
        w.streams[s1 as usize].park = Park::Run;
        w.read_target(s1, sg1);
        assert!(recv(&mut w).0 > 20_000);

        // Positions no PING of ours could have change nothing, even signed.
        let state = |w: &Worker<TestEngine>| { let c = w.conn_wan[wi].as_ref().unwrap(); (c.pw_acked, c.pw_win, c.pw_ms, c.pw_min_us) };
        let before = state(&w);
        for (pos, base) in [(u64::MAX, 0), (before.0 + (1 << 40), 0), (0, 0), (before.0, u64::MAX)] {
            let mut f = p.clone();
            f[2..10].copy_from_slice(&pos.to_le_bytes());
            f[10..18].copy_from_slice(&base.to_le_bytes());
            sign(&w, ci, &mut f);
            pong(&mut w, &f);
            assert_eq!(state(&w), before);
        }

        // A client that answers only the latest PING still confirms the sequencer PING before it.
        let now = w.now_ms;
        let seq = w.conns[ci as usize].seq.issue_ping(now as u32, w.now_us as u32);
        assert!(w.push_seq_ping(ci, seq));
        let p = send(&mut w, win);
        at(&mut w, now + 60);
        pong(&mut w, &p);
        assert!(w.conn_alive(ci, cg) && w.conns[ci as usize].seq.out_seq == 0);
        assert!(w.window_room(ci) > 2 * win);

        // No PONG for 2 s, or no reply beside the downloads for 30 s: no window.
        w.window_count(ci, 8 * win, true);
        assert_eq!(w.window_room(ci), 0);
        at(&mut w, now + 900);
        assert!(w.window_mark(ci, false));
        at(&mut w, now + 60 + 2_000);
        assert_eq!(w.window_room(ci), usize::MAX);
        w.conn_wan[wi].as_mut().unwrap().pw_ms = w.now_ms;
        assert_eq!(w.window_room(ci), 16 * 1024, "full, and bulk waited longer than `pw_wait`: one frame");
        let t = w.now_ms;
        w.conn_wan[wi].as_mut().unwrap().pw_req_ms = t;
        at(&mut w, t + WINDOW_HOLD_MS);
        w.conn_wan[wi].as_mut().unwrap().pw_ms = w.now_ms;
        assert_eq!(w.window_room(ci), usize::MAX);
        w.conn_wan[wi].as_mut().unwrap().pw_req_ms = w.now_ms;

        // Three busy samples in a row under 3/4 of the reference rate: someone else owns the queue, off for 30 s.
        w.conn_wan[wi].as_mut().unwrap().pw_ref = 1_000_000;
        let mut p = p;
        for k in 0..3 {
            assert!(w.window_room(ci) <= 16 * 1024, "sample {k}");
            let (base, t) = (state(&w).0, w.now_ms + 260);
            p[2..10].copy_from_slice(&(base + 50_000).to_le_bytes());
            p[10..18].copy_from_slice(&base.to_le_bytes());
            p[18..22].copy_from_slice(&(w.now_us as u32).to_le_bytes());
            sign(&w, ci, &mut p);
            at(&mut w, t);
            pong(&mut w, &p);
        }
        assert_eq!(w.conn_wan[wi].as_ref().unwrap().pw_off_ms, w.now_ms + 30_000);
        assert_eq!(w.window_room(ci), usize::MAX);

        // After an idle spell the round trip is measured anew; until then two windows stay open for 1 s, not longer.
        let t = w.now_ms + 60_000;
        at(&mut w, t);
        w.conn_wan[wi].as_mut().unwrap().pw_req_ms = t;
        assert!(w.window_mark(ci, false));
        assert_eq!(recv(&mut w).1.len(), WINDOW_PING);
        assert!(send(&mut w, 1_000).is_empty());
        let c = w.conn_wan[wi].as_ref().unwrap();
        assert_eq!((c.pw_min_us, c.pw_open_ms), (u32::MAX, t + 1_000));

        // LAN or loopback: the window is far beyond anything in flight.
        *w.conn_wan[wi].as_mut().unwrap() = ConnWan::default();
        for _ in 0..3 {
            let (p, t) = (send(&mut w, 100_000), w.now_ms + 1);
            at(&mut w, t);
            pong(&mut w, &p);
        }
        assert!(w.window_room(ci) > 1 << 30);

        w.close_stream(s1, sg1, None);
        w.close_stream(s2, sg2, None);
        for fd in [t1_peer, t2_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// Makes `p` a PING that `w` sent to `ci` at the time it carries.
    fn sign(w: &Worker<TestEngine>, ci: u32, p: &mut [u8]) {
        let age = (w.now_us as u32).wrapping_sub(u32::from_le_bytes(p[18..22].try_into().unwrap()));
        let tag = w.marker_tag(ci, w.now_us - age as u64, p);
        p[32..].copy_from_slice(&tag);
    }

    /// The payload of a PONG that confirms everything up to `pos` (`base` = confirmed when its PING left, `ms` ago).
    fn pong_for(w: &Worker<TestEngine>, ci: u32, pos: u64, base: u64, ms: u64) -> Vec<u8> {
        let mut p = vec![0u8; WINDOW_PING];
        p[..2].copy_from_slice(b"fp");
        p[2..10].copy_from_slice(&pos.to_le_bytes());
        p[10..18].copy_from_slice(&base.to_le_bytes());
        p[18..22].copy_from_slice(&((w.now_us - ms * 1_000) as u32).to_le_bytes());
        p[22..24].copy_from_slice(&PING_TAG);
        sign(w, ci, &mut p);
        p
    }

    /// Moves the worker's start too: a `refresh_clock` inside a bulk slice then reads the same time, plus microseconds.
    fn set_clock(w: &mut Worker<TestEngine>, ms: u64) {
        (w.now_ms, w.now_us) = (ms, ms * 1_000);
        w.start = Instant::now() - Duration::from_millis(ms);
    }

    /// A connection behind a proxy with two bulk streams and a measured window: 50 ms round trip, 1 MB/s, all confirmed.
    fn windowed_conn(w: &mut Worker<TestEngine>) -> (u32, RawFd, [(u32, u32, RawFd); 2]) {
        let (ci, _, cli) = attach_ws_conn(w, true);
        let t = [attach_bulk_stream(w, ci, 1), attach_bulk_stream(w, ci, 2)];
        w.conns[ci as usize].xflags |= xflags::BEHIND_PROXY;
        let t0 = w.now_ms;
        w.ensure_conn_wan(ci);
        w.window_count(ci, 0, true);
        assert!(w.window_mark(ci, true)); // a reply beside the downloads
        set_clock(w, t0 + 50);
        let p = pong_for(w, ci, 0, 0, 50);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        w.window_count(ci, 100_000, true);
        assert!(w.window_mark(ci, false));
        set_clock(w, t0 + 150);
        let p = pong_for(w, ci, 100_000, 0, 100);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert_eq!(w.window_room(ci), 60_000 + WINDOW_MIN as usize);
        (ci, cli, t)
    }

    /// Visits what is in the ready queue now, as a bulk round does.
    fn run_ready(w: &mut Worker<TestEngine>) {
        for _ in 0..w.ready_streams.len() {
            let Some((si, sg)) = w.ready_streams.pop_front() else { break };
            if !w.stream_alive(si, sg) { continue; }
            w.streams[si as usize].clear_flag(sflags::IN_READY);
            w.run_ready_stream(si, sg);
        }
    }

    /// One worker turn's ready queue, then everything the client got: bytes in all, payload bytes of streams 1 and 2.
    fn turn(w: &mut Worker<TestEngine>, cli: RawFd) -> (usize, [usize; 2]) {
        run_ready(w);
        w.flush_dirty();
        let (mut all, mut buf) = (Vec::new(), vec![0u8; 256 * 1024]);
        while let ReadOutcome::Bytes(n) = sock::read_into(cli, &mut buf) { all.extend_from_slice(&buf[..n]); }
        let (mut at, mut got) = (0, [0; 2]);
        while at + 2 <= all.len() {
            let (h, n) = match all[at + 1] {
                126 => (4, u16::from_be_bytes([all[at + 2], all[at + 3]]) as usize),
                127 => (10, u64::from_be_bytes(all[at + 2..at + 10].try_into().unwrap()) as usize),
                n => (2, n as usize),
            };
            if all[at] == 0x80 | OP_BIN && all[at + h] == PKT_DATA && (1..=2).contains(&all[at + h + 1]) { got[all[at + h + 1] as usize - 1] += n - 5; }
            at += h + n;
        }
        (all.len(), got)
    }

    /// PINGs keep the confirmed position of the last PONG. After a second without one, the data since then took that second,
    /// not the last PING's round trip: the window must not grow tenfold.
    #[test]
    fn pongs_after_a_silent_second_do_not_inflate_the_window() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        turn(&mut w, cli);
        let mut buf = [0u8; 4096];
        let mut pings = Vec::new();
        for k in 0..20u64 { // 1 MB/s, a PING every 50 ms, no PONG
            set_clock(&mut w, 10_150 + 50 * k);
            w.window_count(ci, 50_000, true);
            assert!(w.window_mark(ci, true));
            w.flush_dirty();
            let ReadOutcome::Bytes(n) = sock::read_into(cli, &mut buf) else { panic!("no PING {k}") };
            pings.push(buf[n - WINDOW_PING..n].to_vec());
        }
        // The last three PONGs arrive after all, one round trip after their PINGs.
        for (k, p) in pings.iter().enumerate().skip(17) {
            set_clock(&mut w, 10_150 + 50 * (k as u64 + 2));
            w.handle_ws_control(ci, OP_PONG, p, false);
            let win = w.conn_wan[wi].as_ref().unwrap().pw_win;
            assert!((WINDOW_MIN..2 * 92_768).contains(&win), "PONG {k}: window {win}");
        }
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Lost PONGs: the window lets go after 2 s and stays off, however often the connection goes idle and resumes, until a
    /// PONG confirms new data. A late PONG for an old position or a repeated one does not count.
    #[test]
    fn lost_pongs_switch_the_window_off_until_one_confirms_new_data() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        let slot = w.sock_slots[w.streams[t[0].0 as usize].sock_idx as usize].slot;
        // From here on no PING is answered. The window fills, then holds bulk for at most 2 s.
        w.window_count(ci, 200_000, true);
        assert!(w.window_mark(ci, false));
        assert_eq!(w.window_room(ci), 0);
        for cycle in 0..4 {
            let now = w.now_ms + 2_500; // idle for longer than 2 s each time
            set_clock(&mut w, now);
            for frame in 0..12 {
                assert!(matches!(sock::send_flags(t[0].2, &[0x55; 32 * 1024], 0), Ok(Some(32_768))));
                w.on_target_event(slot, Ev(Ev::IN));
                let got = turn(&mut w, cli).1[0];
                assert_eq!((got, w.streams[t[0].0 as usize].park), (32_768, Park::Run), "cycle {cycle} frame {frame}");
                assert_eq!(w.window_room(ci), usize::MAX);
                assert!(w.window_mark(ci, true)); // a sibling's reply
            }
        }
        // The old confirmed position again: still off. New data confirmed: on, with what is really unconfirmed.
        let (acked, mark, sent) = { let c = w.conn_wan[wi].as_ref().unwrap(); (c.pw_acked, c.pw_mark, c.pw_sent) };
        assert!(acked < mark && mark <= sent);
        let p = pong_for(&w, ci, acked, acked, 60);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert_eq!(w.window_room(ci), usize::MAX);
        let p = pong_for(&w, ci, mark, acked, 60);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert!(w.window_room(ci) < usize::MAX);
        assert_eq!(w.conn_wan[wi].as_ref().unwrap().pw_ms, w.now_ms);
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Small streams keep the shared window full for 10 s while their PONGs keep it fresh, or no PONG comes for a while:
    /// both parked bulk streams still get a frame at a bounded interval, and no more than a fraction of the link.
    #[test]
    fn parked_bulk_progresses_beside_sustained_small_traffic() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        let (mut got, mut last, mut gap) = ([0usize; 2], [w.now_ms; 2], 0);
        let start = w.now_ms;
        for k in 1..=1_000u64 {
            set_clock(&mut w, start + 10 * k);
            // 10 KB per 10 ms (the whole link) of small frames, 400 KB of them always unconfirmed: over any window here.
            w.window_count(ci, if k == 1 { 400_000 } else { 10_000 }, false);
            assert!(w.window_mark(ci, false));
            let c = w.conn_wan[wi].as_ref().unwrap();
            let (acked, pos, age) = (c.pw_acked, c.pw_sent - 400_000, (w.now_ms - c.pw_ms).saturating_sub(50) as u32 * 1_000);
            assert!(c.window_on(w.now_ms) && c.pw_sent - c.pw_acked >= 2 * c.pw_win, "turn {k}: window {}", c.pw_win);
            if pos > acked && !(300..340).contains(&k) {
                let mut p = pong_for(&w, ci, pos, acked.min(pos.saturating_sub(50_000)), 50);
                p[28..32].copy_from_slice(&age.to_le_bytes());
                sign(&w, ci, &mut p);
                w.handle_ws_control(ci, OP_PONG, &p, false);
            }
            for x in &t { while matches!(sock::send_flags(x.2, &[0x55; 16 * 1024], 0), Ok(Some(n)) if n > 0) {} }
            if k == 1 { for x in &t { w.enqueue_stream_ready(x.0, x.1); } }
            w.conns[ci as usize].set_flag(cflags::DOWN_ACTIVE);
            if k % 5 == 0 { w.run_periodic_sweep(); }
            let n = turn(&mut w, cli).1;
            for i in 0..2 {
                got[i] += n[i];
                if n[i] > 0 { gap = gap.max(w.now_ms - last[i]); last[i] = w.now_ms; }
            }
        }
        assert!(gap <= 600 && w.now_ms - last[0].min(last[1]) <= 600, "longest wait {gap} ms");
        assert!(got[0].min(got[1]) >= 200_000, "both move: {got:?}");
        assert!(got[0] + got[1] <= 2_000_000, "small streams keep most of the link: {got:?}");
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// The worker's clock starts at 0. Plain downloads, one stream or several, have no window and send no PINGs, in the first
    /// second as at any later time; the first reply beside a running download starts both.
    #[test]
    fn plain_downloads_have_no_window_and_no_pings_from_clock_zero() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let (ci, _, cli) = attach_ws_conn(&mut w, true);
        let (s1, _, t1) = attach_bulk_stream(&mut w, ci, 1);
        w.conns[ci as usize].xflags |= xflags::WAN_LEG;
        let slot = |w: &Worker<TestEngine>, si: u32| w.sock_slots[w.streams[si as usize].sock_idx as usize].slot;
        let feed = |w: &mut Worker<TestEngine>, si: u32, fd: RawFd, n: usize| {
            assert!(matches!(sock::send_flags(fd, &[0x55; 32 * 1024][..n], 0), Ok(Some(k)) if k == n));
            let sl = slot(w, si);
            w.on_target_event(sl, Ev(Ev::IN));
            turn(w, cli).0
        };
        // A full copy-path read takes 32,759 bytes, so 32 KiB make two frames with 9 + 7 bytes of headers.
        for ms in [0, 1, 500, 999, 1_000, 5_000] {
            set_clock(&mut w, ms);
            for _ in 0..4 { assert_eq!(feed(&mut w, s1, t1, 32 * 1024), 32 * 1024 + 16, "frames only, no PING, at {ms} ms"); }
            assert_eq!((w.conns[ci as usize].seq.wan_idx, w.window_room(ci)), (NIL, usize::MAX));
            // Even with a window left over from elsewhere: `pw_req_ms` 0 means never, not a reply at time 0.
            assert!(!ConnWan { pw_win: 1, pw_ms: ms, ..Default::default() }.window_on(ms));
        }
        let (s2, _, t2) = attach_bulk_stream(&mut w, ci, 2);
        for ms in [0, 999, 6_000, 60_000] {
            set_clock(&mut w, ms);
            for (s, t) in [(s1, t1), (s2, t2)] { assert_eq!(feed(&mut w, s, t, 32 * 1024), 32 * 1024 + 16, "two downloads at {ms} ms"); }
            assert_eq!(w.window_room(ci), usize::MAX);
        }
        // Stream 2 answers a request: a PING. Its next bytes without a request: none until a quarter window was sent.
        w.streams[s2 as usize].flags &= !(sflags::BULK | sflags::YOUNG_MAX);
        assert_eq!(feed(&mut w, s2, t2, 100), 107);
        w.streams[s2 as usize].set_flag(sflags::WROTE_SINCE_READ);
        assert_eq!(feed(&mut w, s2, t2, 100), 107 + 2 + WINDOW_PING);
        assert_eq!(feed(&mut w, s2, t2, 100), 107);
        for fd in [t1, t2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Behind a proxy a download starts alone, then a page opens beside it. The round trip comes from the one PING on the
    /// empty path at the start: later PINGs wait in the proxy's queue and would make the window as deep as that queue.
    #[test]
    fn window_behind_a_proxy_uses_the_round_trip_from_before_the_download() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 0);
        let (ci, _, cli) = attach_ws_conn(&mut w, true);
        let (_, _, t1) = attach_bulk_stream(&mut w, ci, 1);
        w.mark_behind_proxy(ci, true);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        assert!(w.window_mark(ci, false));
        assert_eq!(turn(&mut w, cli).0, 2 + WINDOW_PING, "one PING before the first byte");
        set_clock(&mut w, 50);
        w.window_count(ci, 20_000, true);
        assert!(w.window_mark(ci, true)); // a reply while that PING is still out does not void its PONG
        assert_eq!(turn(&mut w, cli).0, 2 + WINDOW_PING);
        set_clock(&mut w, 350);
        let p = pong_for(&w, ci, 0, 0, 50);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        let c = w.conn_wan[wi].as_ref().unwrap();
        assert_eq!((c.pw_min_us, c.pw_ref), (50_000, 0), "and it is no rate sample: it confirms less than the sample's start");
        let p = pong_for(&w, ci, 20_000, 0, 300);
        w.handle_ws_control(ci, OP_PONG, &p, false); // the second PING's, through the queue
        w.conn_wan[wi].as_mut().unwrap().pw_req_ms = 0;
        for k in 1..=100 { // 10 s at 1 MB/s, alone
            set_clock(&mut w, 350 + 100 * k);
            assert!(w.window_mark(ci, false));
            w.window_count(ci, 100_000, true);
        }
        assert_eq!((turn(&mut w, cli).0, w.window_room(ci)), (0, usize::MAX), "none during the download");
        // A page: its PINGs take a second through the queue. The window is one empty round trip of data, not a second of it.
        let (_, _, t2) = attach_bulk_stream(&mut w, ci, 2);
        assert!(w.window_mark(ci, true));
        let base = w.conn_wan[wi].as_ref().unwrap().pw_mark;
        w.window_count(ci, 1_000_000, true);
        assert!(w.window_mark(ci, false));
        set_clock(&mut w, 11_350);
        let p = pong_for(&w, ci, base + 1_000_000, base, 1_000);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        let c = w.conn_wan[wi].as_ref().unwrap();
        assert_eq!((c.pw_min_us, c.pw_win), (50_000, 60_000 + WINDOW_MIN));
        for fd in [t1, t2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// While the window is on, the kernel spreads its data over one empty-path round trip; without replies or PONGs, no cap.
    #[test]
    fn window_paces_the_socket_only_while_it_is_on() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        let pace = |w: &Worker<TestEngine>| w.conn_wan[wi].as_ref().unwrap().pw_pace;
        assert!(w.window_mark(ci, false));
        let win = 60_000 + WINDOW_MIN;
        assert_eq!(pace(&w), win * 20); // one window per 50 ms
        w.conn_wan[wi].as_mut().unwrap().pw_win = win + win / 16;
        assert!(w.window_mark(ci, false));
        assert_eq!(pace(&w), win * 20, "small changes cost no system call");
        w.conn_wan[wi].as_mut().unwrap().pw_win = win * 2;
        assert!(w.window_mark(ci, false));
        assert_eq!(pace(&w), win * 40);
        let now = w.now_ms + WINDOW_HOLD_MS;
        set_clock(&mut w, now);
        assert!(w.window_mark(ci, false));
        assert_eq!(pace(&w), 0);
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// The rate goes when the window ends, also when no target read follows, and while the round trip is being measured anew.
    /// What the kernel refused is not taken as set.
    #[test]
    fn pacing_rate_never_outlives_the_window() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let (fd, wi) = (w.conns[ci as usize].fd, w.conns[ci as usize].seq.wan_idx as usize);
        let paced = |w: &Worker<TestEngine>| {
            #[cfg(target_os = "linux")]
            {
                let (mut v, mut n) = (0u32, 4);
                assert_eq!(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE, (&mut v as *mut u32).cast(), &mut n) }, 0);
                assert_eq!(v != u32::MAX, w.conn_wan[wi].unwrap().pw_pace != 0, "the kernel's rate {v}");
            }
            w.conn_wan[wi].unwrap().pw_pace != 0
        };
        assert!(w.window_mark(ci, false) && paced(&w));
        let w0 = w.conn_wan[wi].unwrap();
        for (end, what) in [(2_000, "no PONG for 2 s"), (WINDOW_HOLD_MS, "no reply for 30 s")] {
            *w.conn_wan[wi].as_mut().unwrap() = w0;
            sock::set_max_pacing_rate(fd, w0.pw_pace).unwrap();
            let t0 = w0.pw_ms;
            set_clock(&mut w, t0 + 1_000);
            w.run_periodic_sweep();
            assert!(paced(&w), "the window is on");
            if end > 2_000 { w.conn_wan[wi].as_mut().unwrap().pw_ms = t0 + end; }
            set_clock(&mut w, t0 + end);
            w.run_periodic_sweep();
            assert!(!paced(&w), "{what}, and no target read since");
        }
        // Idle for 2 s beside a fresh reply: the next marker measures the round trip anew, with no rate until it is known.
        *w.conn_wan[wi].as_mut().unwrap() = ConnWan { pw_min_us: u32::MAX, ..w0 };
        sock::set_max_pacing_rate(fd, w0.pw_pace).unwrap();
        set_clock(&mut w, w0.pw_ms + 10);
        assert!(w.window_mark(ci, true) && w.conn_wan[wi].unwrap().shared(w.now_ms) && !paced(&w));
        let c = w.conn_wan[wi].as_mut().unwrap();
        #[cfg(target_os = "linux")]
        { c.set_pace(-1, 5_000); assert_eq!(c.pw_pace, 0, "refused"); }
        c.set_pace(fd, 5_000);
        assert_eq!(c.pw_pace, 5_000);
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Only the PONG of a PING this connection was sent moves the window, and only once.
    #[test]
    fn forged_and_replayed_window_pongs_are_ignored() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let (other, _, cli2) = attach_ws_conn(&mut w, true);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        let state = |w: &Worker<TestEngine>| (format!("{:?}", w.conn_wan[wi]), w.conns[ci as usize].xflags, w.conns[ci as usize].seq.out_seq);
        let last_ping = |w: &mut Worker<TestEngine>| {
            w.flush_dirty();
            let mut buf = [0u8; 4096];
            let ReadOutcome::Bytes(n) = sock::read_into(cli, &mut buf) else { panic!("no PING") };
            buf[n - WINDOW_PING..n].to_vec()
        };
        last_ping(&mut w);
        w.window_count(ci, 50_000, true);
        assert!(w.window_mark(ci, true));
        let seq = w.conns[ci as usize].seq.issue_ping(w.now_ms as u32, w.now_us as u32);
        assert!(w.push_seq_ping(ci, seq));
        w.flush_dirty();
        let _ = sock::read_into(cli, &mut [0u8; 4096]);
        w.window_count(ci, 50_000, true);
        assert!(w.window_mark(ci, true));
        let real = last_ping(&mut w);
        // Everything that would show: a leg to flag, a smaller round trip, a new window, the sequencer's PING.
        w.conns[ci as usize].xflags &= !xflags::WAN_LEG;
        w.conn_wan[wi].as_mut().unwrap().pw_min_us = u32::MAX;
        let now = w.now_ms + 60;
        set_clock(&mut w, now);
        let before = state(&w);
        let mut forged: Vec<Vec<u8>> = (2..WINDOW_PING).map(|i| { let mut f = real.clone(); f[i] ^= 1; f }).collect();
        forged.push(real[..32].to_vec()); // the unsigned form
        let mut f = real.clone();
        f[32..].fill(0);
        forged.push(f);
        let mut f = real.clone();
        sign(&w, other, &mut f); // another connection's
        forged.push(f);
        for (i, f) in forged.iter().enumerate() {
            w.handle_ws_control(ci, OP_PONG, f, false);
            assert_eq!(state(&w), before, "forgery {i}");
        }
        w.handle_ws_control(ci, OP_PONG, &real, false);
        let taken = state(&w);
        assert_ne!(taken, before);
        assert!((taken.1 & xflags::WAN_LEG) != 0 && taken.2 == 0 && w.conn_wan[wi].unwrap().pw_min_us == 60_000);
        // The same PONG again, now, later, and when its 32-bit clock has come round.
        for later in [0, 700, 1 << 22] {
            w.conns[ci as usize].xflags &= !xflags::WAN_LEG;
            w.conn_wan[wi].as_mut().unwrap().pw_min_us = u32::MAX;
            set_clock(&mut w, now + later);
            let before = state(&w);
            w.handle_ws_control(ci, OP_PONG, &real, false);
            assert_eq!(state(&w), before, "replay after {later} ms");
        }
        w.now_us = real_issue(&real, w.now_us) + (1 << 32) + 5_000;
        w.now_ms = w.now_us / 1_000;
        let before = state(&w);
        assert!(!w.window_pong(ci, &real), "71 minutes later it looks 5 ms old, and is not");
        assert_eq!(state(&w), before);
        for fd in [t[0].2, t[1].2, cli, cli2, lfd] { sock::close_raw_fd(fd); }
    }

    /// The latest time not after `now_us` with the 32-bit clock that PING `p` carries.
    fn real_issue(p: &[u8], now_us: u64) -> u64 { now_us - (now_us as u32).wrapping_sub(u32::from_le_bytes(p[18..22].try_into().unwrap())) as u64 }

    /// A client that answers no PING gets one a second after 2 s, not one per 16 KiB; the first PONG ends that. An idle
    /// connection that resumes is not taken for one.
    #[test]
    fn withheld_pongs_slow_the_markers_down() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        turn(&mut w, cli);
        // `n` target reads of a quarter window each in `ms`, beside replies all the time: how many PINGs left?
        let pings = |w: &mut Worker<TestEngine>, n: u64, ms: u64| {
            let t0 = w.now_ms;
            (1..=n).map(|k| {
                set_clock(w, t0 + ms * k / n);
                w.window_count(ci, w.conn_wan[wi].unwrap().pw_win as usize / 4, true);
                assert!(w.window_mark(ci, true));
                turn(w, cli).0 / (2 + WINDOW_PING)
            }).sum::<usize>()
        };
        let answer = |w: &mut Worker<TestEngine>| {
            let c = w.conn_wan[wi].unwrap();
            let p = pong_for(w, ci, c.pw_mark, c.pw_acked, 50);
            w.handle_ws_control(ci, OP_PONG, &p, false);
        };
        assert_eq!(pings(&mut w, 100, 1_900), 100, "a marker every quarter window");
        pings(&mut w, 10, 200);
        assert!((4..=6).contains(&pings(&mut w, 5_000, 5_000)), "one a second");
        assert!(w.conn_wan[wi].unwrap().shared(w.now_ms), "replies keep the window wanted");
        answer(&mut w);
        assert_eq!(pings(&mut w, 10, 500), 10, "a PONG came: every quarter window again");
        answer(&mut w); // all confirmed, then idle for 5 s
        let now = w.now_ms + 5_000;
        set_clock(&mut w, now);
        assert_eq!(pings(&mut w, 10, 500), 10, "idle is not silent");
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Bytes for a stream its client just wrote to are a new response, young again, but not behind a full window: a client
    /// that writes a byte per read would carry a whole download past it.
    #[test]
    fn a_full_window_makes_no_stream_young_again() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        turn(&mut w, cli);
        assert_ne!(w.conns[ci as usize].xflags & xflags::WAN_LEG, 0);
        let (s1, slot) = (t[0].0, w.sock_slots[w.streams[t[0].0 as usize].sock_idx as usize].slot);
        w.streams[s1 as usize].set_flag(sflags::BULK | sflags::YOUNG_MAX);
        // One target batch after one client byte: what does the client get?
        let write_and_read = |w: &mut Worker<TestEngine>| {
            w.streams[s1 as usize].set_flag(sflags::WROTE_SINCE_READ);
            assert!(matches!(sock::send_flags(t[0].2, &[0x55; 4_000], 0), Ok(Some(4_000))));
            w.on_target_event(slot, Ev(Ev::IN));
            let young = !w.streams[s1 as usize].has_flag(sflags::BULK);
            (young, turn(w, cli).1[0])
        };
        assert_eq!(write_and_read(&mut w), (true, 4_000), "room in the window: young");
        w.streams[s1 as usize].set_flag(sflags::BULK | sflags::YOUNG_MAX);
        w.window_count(ci, 300_000, true);
        assert!(w.window_mark(ci, true));
        turn(&mut w, cli);
        assert_eq!(w.window_room(ci), 0);
        for k in 0..20 { assert_eq!(write_and_read(&mut w), (false, 0), "write {k}"); }
        let c = w.conn_wan[w.conns[ci as usize].seq.wan_idx as usize].unwrap();
        let now = w.now_ms + 50;
        set_clock(&mut w, now);
        let p = pong_for(&w, ci, c.pw_mark, c.pw_acked, 50);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert!(turn(&mut w, cli).1[0] > 0, "it waited for the PONG");
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// One slow handshake marked a direct loopback client as a WAN leg: its TCP corrects that before the first PING, and a
    /// late PONG does not bring the window back. Needs `TCP_INFO`, so Linux only.
    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_round_trip_clears_a_false_wan_flag() {
        use std::{io::{Read, Write}, os::fd::AsRawFd};
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cl = std::net::TcpStream::connect(ln.local_addr().unwrap()).unwrap();
        let mut sv = ln.accept().unwrap().0;
        // The kernel's minimum needs one exchange that no busy test host delays by 2 ms; bounded, so it can never hang.
        for _ in 0..2_000 {
            if sock::min_rtt_us(sv.as_raw_fd()).is_some_and(|r| r < WAN_MIN_RTT_US) { break; }
            sv.write_all(&[1]).unwrap();
            cl.read_exact(&mut [0]).unwrap();
        }
        assert!(sock::min_rtt_us(sv.as_raw_fd()).is_some_and(|r| r < WAN_MIN_RTT_US), "no loopback round trip under 2 ms in 2000");
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, _, cli) = attach_ws_conn(&mut w, true);
        let (_, _, t1) = attach_bulk_stream(&mut w, ci, 1);
        let (_, _, t2) = attach_bulk_stream(&mut w, ci, 2);
        let fd = std::mem::replace(&mut w.conns[ci as usize].fd, sv.as_raw_fd());
        w.maybe_init_wan_cc(ci, false, false);
        assert_eq!(w.conns[ci as usize].xflags & xflags::WAN_LEG, 0, "the upgrade reads the same round trip");
        w.conns[ci as usize].xflags |= xflags::WAN_LEG;
        let wi = w.ensure_conn_wan(ci) as usize;
        *w.conn_wan[wi].as_mut().unwrap() = ConnWan { pw_win: 1, pw_req_ms: w.now_ms, pw_ms: w.now_ms, pw_mark: 50_000, pw_pace: 7, pw_min_us: 50_000, ..Default::default() };
        w.window_count(ci, 100_000, true);
        w.conn_wan[wi].as_mut().unwrap().pw_wait = 100;
        assert_eq!(w.window_room(ci), 0);
        assert!(w.window_mark(ci, false));
        assert_eq!((w.conns[ci as usize].xflags & xflags::WAN_LEG, w.window_room(ci)), (0, usize::MAX));
        assert_eq!(w.conn_wan[wi].as_ref().unwrap().pw_pace, 0, "and lifts the kernel's cap");
        let p = pong_for(&w, ci, 50_000, 0, 1);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert_eq!(w.window_room(ci), usize::MAX);
        w.conns[ci as usize].fd = fd;
        for fd in [t1, t2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn wall_a_bulk_baton_eagain_head_close_and_pace_held() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, true);
        let (s1, sg1, t1_peer) = attach_bulk_stream(&mut w, ci, 1);
        let (s2, sg2, t2_peer) = attach_bulk_stream(&mut w, ci, 2);
        let (s3, sg3, t3_peer) = attach_bulk_stream(&mut w, ci, 3);

        // S2 holds upload credit (PACE_HELD) and has target bytes ready; S1 has no data (hits EAGAIN).
        {
            let s = &mut w.streams[s2 as usize];
            s.u_recv = 8;
            s.since = 8;
            s.credit = 16;
            s.allow = 16;
        }
        w.park_stream(s1, true);
        w.park_stream(s2, true);
        w.park_stream(s3, true);
        w.maybe_grant_credit(s2, sg2);
        assert!(w.streams[s2 as usize].has_flag(sflags::PACE_HELD));
        assert_eq!(w.conns[ci as usize].parked_bulk_wait, s3);

        // 1. K=1 release: only S1 wakes with baton; S2 & S3 remain Parked.
        assert!(w.pump_parked_bulk(ci));
        assert_eq!(w.streams[s1 as usize].park, Park::Released);
        assert_eq!(w.streams[s2 as usize].park, Park::Parked);
        assert_eq!(w.streams[s3 as usize].park, Park::Parked);
        assert_ne!(w.conns[ci as usize].xflags & xflags::BULK_INFLIGHT, 0);
        assert_ne!(w.aux_get(s1) & AUX_BULK_TOKEN, 0);
        assert!(!w.pump_parked_bulk(ci), "second pump while baton in-flight must be a no-op");

        // Write target bytes on S2: S1 hits EAGAIN and hands baton to S2 in the same bulk round (it may pause
        // between them) with no new kernel edge; S2 reads, flushes to cli_peer, and releases PACE_HELD.
        assert_eq!(sock::send_flags(t2_peer, b"baton-ok", 0).unwrap(), Some(8));
        for _ in 0..3 {
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
        }
        assert_eq!(w.streams[s1 as usize].park, Park::Run);
        assert_eq!(w.streams[s2 as usize].park, Park::Run);
        assert!(!w.streams[s2 as usize].has_flag(sflags::PACE_HELD), "S2 cleared PACE_HELD after unparked read");
        assert_eq!(w.streams[s2 as usize].since, 0, "S2 granted held CONTINUE");
        let mut rx = [0u8; 256];
        let got = match sock::read_into(cli_peer, &mut rx) {
            ReadOutcome::Bytes(n) => n,
            other => panic!("expected S2 bytes on cli_peer, got {other:?}"),
        };
        assert!(rx[..got].windows(8).any(|win| win == b"baton-ok"), "missing S2 payload after EAGAIN baton handoff");

        // 2. parked_bulk_wait FIFO fairness + head close before Phase 2:
        //    S2 just sent a frame (LANE_READ set), S3 did not -> parking S2 then S3 places unserved S3
        //    ahead of S2. Pumping wakes S3; closing S3 before Phase 2 must hand baton immediately to S2.
        let _ = sg1;
        w.ready_streams.clear();
        w.conns[ci as usize].xflags &= !xflags::BULK_INFLIGHT;
        w.aux_clear(s3, AUX_BULK_TOKEN);
        w.streams[s3 as usize].park = Park::Run;
        w.streams[s1 as usize].park = Park::Run;
        w.streams[s2 as usize].park = Park::Run;
        w.conns[ci as usize].parked_bulk_head = NIL;
        w.conns[ci as usize].parked_bulk_tail = NIL;
        w.conns[ci as usize].parked_bulk_wait = NIL;
        w.park_stream(s2, true);
        w.park_stream(s3, true);
        assert_eq!(w.conns[ci as usize].parked_bulk_head, s3, "unserved S3 must queue ahead of served S2");
        assert_eq!(w.conns[ci as usize].parked_bulk_wait, s3);
        assert!(w.pump_parked_bulk(ci));
        assert_eq!(w.streams[s3 as usize].park, Park::Released);
        assert_eq!(w.streams[s2 as usize].park, Park::Parked);
        assert_eq!(w.conns[ci as usize].parked_bulk_wait, NIL, "popping parked_bulk_wait clears sentinel");
        // Close S3 while it holds the baton in ready_streams.
        w.close_stream(s3, sg3, None);
        assert_eq!(w.streams[s2 as usize].park, Park::Released, "closing baton holder must wake S2 immediately");
        assert_ne!(w.aux_get(s2) & AUX_BULK_TOKEN, 0);
        assert_ne!(w.conns[ci as usize].xflags & xflags::BULK_INFLIGHT, 0);

        sock::close_raw_fd(t1_peer);
        sock::close_raw_fd(t2_peer);
        sock::close_raw_fd(t3_peer);
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    /// Uploads must not overtake an unfinished round (that filled the kernel buffers: echo-10x10 p99 39 -> 636 ms),
    /// and a small reply that arrives in between waits for neither.
    #[test]
    fn bulk_round_resumes_before_new_uploads_and_small_frames_go_first() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (up, ug, up_peer) = attach_ws_conn(&mut w, false);
        w.conns[up as usize].xflags |= xflags::BULK_UP;
        let (s1, g1, t1_peer) = attach_bulk_stream(&mut w, up, 1);
        let (s2, g2, t2_peer) = attach_bulk_stream(&mut w, up, 2);
        let (rr, _, rr_peer) = attach_ws_conn(&mut w, false);
        let (s3, _, t3_peer) = attach_bulk_stream(&mut w, rr, 1);
        w.streams[s3 as usize].clear_flag(sflags::BULK);
        assert_eq!(sock::send_flags(t3_peer, b"pong", 0).unwrap(), Some(4));

        w.enqueue_stream_ready(s1, g1);
        w.enqueue_stream_ready(s2, g2);
        w.round_down = 2; // paused after its clients
        let (uslot, tslot) = (w.conns[up as usize].slot, w.sock_slots[w.streams[s3 as usize].sock_idx as usize].slot);
        w.engine.push_scripted(vec![Ready { slot: uslot, ev: Ev(Ev::IN) }, Ready { slot: tslot, ev: Ev(Ev::IN) }]);
        w.step(Some(Duration::ZERO)).unwrap();
        let mut rx = [0u8; 64];
        assert!(matches!(sock::read_into(rr_peer, &mut rx), ReadOutcome::Bytes(n) if rx[..n].ends_with(b"pong")), "small reply waited for bulk");
        assert!(w.conns[up as usize].has_flag(cflags::IN_READY), "bulk upload read before the paused round finished");
        while w.round_down > 0 {
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
        }
        assert!(!w.streams[s1 as usize].has_flag(sflags::IN_READY) && !w.streams[s2 as usize].has_flag(sflags::IN_READY));
        assert_eq!(w.ready_clients.front(), Some(&(up, ug)), "the upload runs in the next round");
        w.engine.push_scripted(vec![]);
        w.step(Some(Duration::ZERO)).unwrap();
        assert!(w.ready_clients.is_empty() && !w.conns[up as usize].has_flag(cflags::IN_READY));

        for fd in [t1_peer, t2_peer, t3_peer, up_peer, rr_peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// A datagram beside an unfinished bulk round leaves in the turn its event arrives; a TLS handshake waits for the
    /// round to end (one step per round, as before turns became slices), then runs.
    #[test]
    fn udp_overtakes_a_bulk_round_and_handshakes_wait_for_it() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (up, ug, up_peer) = attach_ws_conn(&mut w, false);
        let (s1, g1, t1_peer) = attach_bulk_stream(&mut w, up, 1);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, false);
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx_addr = tx.local_addr().unwrap();
        let (si, sg) = w.open_stream(ci, 7, STREAM_UDP, tx_addr.port()).unwrap();
        w.udp_open(si, sg, tx_addr);
        tx.send_to(b"game", sock::getsockname(w.udp_fds[si as usize]).unwrap()).unwrap();
        assert!(sock::poll_in(w.udp_fds[si as usize], 500));
        let (hs, hg, hs_peer) = attach_ws_conn(&mut w, false);
        w.conns[hs as usize].state = ConnState::Tls;
        w.queue_handshake(hs, hg);

        // Stale entries make the round long enough to pause at least once (each costs a clock read).
        for _ in 0..50_000 { w.ready_streams.push_back((s1, g1.wrapping_add(1))); }
        w.enqueue_client_ready(up, ug);
        (w.round_up, w.round_down) = (1, 50_000);
        w.engine.push_scripted(vec![Ready { slot: Slot::new(SlotKind::Udp, si, sg), ev: Ev(Ev::IN) }]);
        w.step(Some(Duration::ZERO)).unwrap();
        let mut rx = [0u8; 64];
        assert!(matches!(sock::read_into(cli_peer, &mut rx), ReadOutcome::Bytes(n) if rx[..n].ends_with(b"game")), "datagram waited for bulk");
        assert!(w.round_down > 0, "the round must span slices for this test");
        while w.round_down > 0 {
            assert_eq!(w.deferred.len(), 1, "handshake ran inside a round");
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
        }
        assert!(w.deferred.is_empty(), "the round is over");

        for fd in [up_peer, t1_peer, cli_peer, hs_peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// UDP readiness that keeps arriving while the stream already waits in the queue must not queue it again: each copy
    /// would lengthen the bulk round, until uploads and handshakes never get their turn.
    #[test]
    fn repeated_udp_readiness_queues_a_stream_once() {
        let (mut w, lfd) = make_test_worker(4 * 1024 * 1024);
        let (up, ug, up_peer) = attach_ws_conn(&mut w, false);
        let (s1, g1, t1_peer) = attach_bulk_stream(&mut w, up, 1);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, false);
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx_addr = tx.local_addr().unwrap();
        let (si, sg) = w.open_stream(ci, 7, STREAM_UDP, tx_addr.port()).unwrap();
        w.udp_open(si, sg, tx_addr);
        let ufd = w.udp_fds[si as usize];
        tx.connect(sock::getsockname(ufd).unwrap()).unwrap();
        let (hs, hg, hs_peer) = attach_ws_conn(&mut w, false);
        w.conns[hs as usize].state = ConnState::Tls;
        w.queue_handshake(hs, hg);

        // A round paused long before its end (stale entries, each costs a clock read), then a flood on the UDP stream.
        for _ in 0..200_000 { w.ready_streams.push_back((s1, g1.wrapping_add(1))); }
        w.round_down = 200_000;
        w.enqueue_client_ready(up, ug);
        let udp_ev = || vec![Ready { slot: Slot::new(SlotKind::Udp, si, sg), ev: Ev(Ev::IN) }];
        let queued = |w: &Worker<TestEngine>| w.ready_streams.iter().filter(|&&e| e == (si, sg)).count();
        let mut continued = 0;
        for _ in 0..6 {
            for _ in 0..2 * BUDGET_READ * UDP_BATCH { let _ = tx.send(b"x"); } // more than one visit reads
            assert!(sock::poll_in(ufd, 500));
            w.engine.push_scripted(udp_ev());
            w.step(Some(Duration::ZERO)).unwrap();
            assert!(queued(&w) <= 1, "{} entries for one stream", queued(&w));
            assert_eq!(queued(&w) == 1, w.streams[si as usize].has_flag(sflags::IN_READY));
            continued += queued(&w);
            let mut rx = [0u8; 65536];
            while matches!(sock::read_into(cli_peer, &mut rx), ReadOutcome::Bytes(_)) {}
        }
        assert!(continued >= 2 && w.round_down > 0, "the test needs visits that leave datagrams behind, inside one round");
        // The rest of the round runs, then the upload's turn and the handshake.
        for _ in 0..200_000 {
            let mut rx = [0u8; 65536];
            while matches!(sock::read_into(cli_peer, &mut rx), ReadOutcome::Bytes(_)) {}
            if w.deferred.is_empty() && !w.conns[up as usize].has_flag(cflags::IN_READY) && queued(&w) == 0 { break; }
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
            assert!(queued(&w) <= 1, "{} entries for one stream during drain", queued(&w));
        }
        assert!(w.deferred.is_empty() && !w.conns[up as usize].has_flag(cflags::IN_READY), "bulk or handshake starved");
        assert_eq!(queued(&w), 0);
        for fd in [up_peer, t1_peer, cli_peer, hs_peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// The SNI-passthrough copy fallback drains a pipe, which `read_into` (`recv`) cannot read.
    #[test]
    fn pipes_need_read_pipe() {
        let (r, mut w) = std::io::pipe().unwrap();
        std::io::Write::write_all(&mut w, b"abc").unwrap();
        let (fd, mut b) = (std::os::fd::AsRawFd::as_raw_fd(&r), [0u8; 8]);
        assert!(matches!(sock::read_into(fd, &mut b), ReadOutcome::Err(e) if e.raw_os_error() == Some(libc::ENOTSOCK)));
        assert!(matches!(sock::read_pipe(fd, &mut b), ReadOutcome::Bytes(3)) && b.starts_with(b"abc"));
    }

    /// A round visits what was ready and follows at most `BUDGET_READ` lane handoffs, then the next upload gets its turn.
    #[test]
    fn bulk_round_bounds_lane_handoffs() {
        for (extra, both) in [(1, true), (0, false)] {
            let (mut w, lfd) = make_test_worker(64 * 1024);
            let (ci, cg, cli_peer) = attach_ws_conn(&mut w, false);
            let (s1, _, t1_peer) = attach_bulk_stream(&mut w, ci, 1);
            let (s2, _, t2_peer) = attach_bulk_stream(&mut w, ci, 2);
            w.conns[ci as usize].set_flag(cflags::SPLICE_OK);
            w.park_stream(s1, true);
            w.park_stream(s2, true);
            assert!(w.pump_parked_bulk(ci), "S1 holds the lane, S2 waits for it");
            w.enqueue_client_ready(ci, cg);
            (w.round_down, w.round_extra) = (1, extra);
            while w.round_down > 0 {
                w.engine.push_scripted(vec![]);
                w.step(Some(Duration::ZERO)).unwrap();
            }
            assert_eq!(w.streams[s1 as usize].park, Park::Run);
            assert_eq!(w.streams[s2 as usize].park == Park::Run, both, "{extra} handoffs left");
            assert!(w.conns[ci as usize].has_flag(cflags::IN_READY), "the upload waits for the next round");
            for fd in [cli_peer, t1_peer, t2_peer, lfd] { sock::close_raw_fd(fd); }
        }
    }

    /// A lane handoff to a stream that is queued already adds no visit: a round never counts more than is queued, and none
    /// is left on empty queues, where TLS handshakes would wait for it for ever.
    #[test]
    fn bulk_round_counts_only_queued_visits() {
        const STALE: usize = 200_000; // void entries behind the two streams: many slices, so the round pauses in between
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (ci, _, cli) = attach_ws_conn(&mut w, false);
        let (s1, _, t1) = attach_bulk_stream(&mut w, ci, 1);
        let (s2, g2, t2) = attach_bulk_stream(&mut w, ci, 2);
        w.conns[ci as usize].set_flag(cflags::SPLICE_OK);
        w.park_stream(s1, true);
        w.park_stream(s2, true);
        assert!(w.pump_parked_bulk(ci), "S1 gets the lane and an entry");
        assert!(w.enqueue_stream_ready(s2, g2) && !w.enqueue_stream_ready(s2, g2), "S2's target has data: queued once");
        w.ready_streams.extend((0..STALE).map(|_| (s1, u32::MAX)));
        let mut paused = 0;
        while !w.ready_streams.is_empty() {
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
            assert!(w.round_down <= w.ready_streams.len(), "{} visits for {} entries", w.round_down, w.ready_streams.len());
            paused += usize::from(w.round_down > 0);
        }
        assert!(paused > 0, "one slice ran {STALE} entries");
        assert_eq!((w.streams[s2 as usize].park, w.round_up, w.round_down), (Park::Run, 0, 0));

        // The slice ended with the round's last entry, and the count says one more: the handshake runs all the same.
        for left in [(0, 1), (1, 0)] {
            let (hs, hg, tls, _) = super::tls_unit_tests::attach_user_tls_conn(&mut w, ConnState::Tls);
            w.queue_handshake(hs, hg);
            assert!(!w.deferred.is_empty());
            (w.round_up, w.round_down) = left;
            w.engine.push_scripted(vec![]);
            w.step(Some(Duration::ZERO)).unwrap();
            assert!(w.deferred.is_empty() && w.round_up + w.round_down == 0, "{left:?}");
            sock::close_raw_fd(tls);
        }
        w.shutdown_all();
        for fd in [cli, t1, t2, lfd] { sock::close_raw_fd(fd); }
    }

    /// Bulk runs in 100 us slices only while small frames come in: a poll per 100 us costs a slow core 9% per MiB.
    #[test]
    fn bulk_slice_is_short_only_beside_small_frames() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (rr, _, rr_peer) = attach_ws_conn(&mut w, false);
        let (up, ug, up_peer) = attach_ws_conn(&mut w, false);
        // One turn with a readable `ci` beside queued bulk: how long after the turn's start its slice may last.
        let turn = |w: &mut Worker<TestEngine>, ci: u32| {
            w.conns[up as usize].xflags |= xflags::BULK_UP;
            w.enqueue_client_ready(up, ug);
            w.engine.push_scripted(vec![Ready { slot: w.conns[ci as usize].slot, ev: Ev(Ev::IN) }]);
            w.refresh_clock();
            let t = w.now_us;
            w.step(Some(Duration::ZERO)).unwrap();
            w.bulk_end_us - t
        };
        std::thread::sleep(Duration::from_micros(SMALL_IDLE_US));
        assert!(turn(&mut w, up) >= BULK_SLICE_IDLE_US, "bulk alone gets a long slice");
        assert_eq!(w.small_us, 0, "a bulk read is no small frame");
        assert!((0..50).any(|_| turn(&mut w, rr) < BULK_SLICE_IDLE_US), "small frames come in: short slices"); // any: the host may preempt us
        assert!(w.small_us > 0);
        for fd in [rr_peer, up_peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// Which bulk uploads queue for the bulk slice: all but those of a plain connection that also downloads.
    #[test]
    fn bulk_uploads_queue_except_on_plain_two_way_connections() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        for (tls, down, queued) in [(false, false, true), (true, false, true), (true, true, true), (false, true, false)] {
            let (ci, _, peer) = attach_ws_conn(&mut w, false);
            w.conns[ci as usize].xflags |= xflags::BULK_UP;
            if tls { w.conns[ci as usize].set_flag(cflags::TLS); }
            if down { w.conns[ci as usize].set_flag(cflags::DOWN_ACTIVE); }
            w.on_client_event(w.conns[ci as usize].slot, Ev(Ev::IN));
            assert_eq!(w.conns[ci as usize].has_flag(cflags::IN_READY), queued, "tls {tls}, downloads {down}");
            sock::close_raw_fd(peer);
        }
        sock::close_raw_fd(lfd);
    }

    /// The 10 ms retry writes queued client data without a writable edge, and stops when the send queue drains or memory is short.
    #[test]
    fn snd_retry_flushes_without_an_edge_and_stops() {
        for mem_soft in [false, true] {
            let (mut w, lfd) = make_test_worker(64 * 1024);
            let (ci, cg, peer) = attach_ws_conn(&mut w, false);
            let fd = w.conns[ci as usize].fd;
            while matches!(sock::send_flags(fd, &[7u8; 4096], 0), Ok(Some(_))) {}
            let full = sock::outq_bytes(fd).unwrap();
            w.sndbuf_max = full / 2; // the retry runs while at least half of this is queued
            let mut out = w.conns[ci as usize].out;
            assert!(out.try_push_slice(&mut w.pool, &[9u8; 1000]));
            w.conns[ci as usize].out = out;
            w.conns[ci as usize].writer = WriterState::Tail;
            let wi = w.ensure_conn_wan(ci) as usize;
            w.conn_wan[wi].as_mut().unwrap().snd_left = SND_RETRIES;
            w.refresh_clock();
            w.schedule_snd_retry(ci);
            let mut rx = [0u8; 32 * 1024];
            let _ = sock::read_into(peer, &mut rx); // the client reads a little: room in the socket, still a long queue
            if mem_soft { w.control.set_and_wake(ctrl::MEM_SOFT, &w.engine.waker()); }
            let step = |w: &mut Worker<TestEngine>| {
                std::thread::sleep(Duration::from_millis(SND_RETRY_MS + 1));
                w.engine.push_scripted(vec![]);
                w.step(Some(Duration::ZERO)).unwrap();
            };
            step(&mut w);
            assert_eq!(w.conns[ci as usize].out.is_empty(), !mem_soft, "no edge came: only the retry can have written");
            assert_eq!((w.conns[ci as usize].xflags & xflags::SND_RETRY) != 0, !mem_soft, "retries go on while much is queued");
            while matches!(sock::read_into(peer, &mut rx), ReadOutcome::Bytes(_)) {}
            step(&mut w);
            assert_eq!(w.conns[ci as usize].xflags & xflags::SND_RETRY, 0, "drained");
            assert!(w.conn_alive(ci, cg));
            for fd in [peer, lfd] { sock::close_raw_fd(fd); }
        }
    }

    /// Queues all that a large send buffer takes. Returns a `sndbuf_max` for which the retry runs: at least half is queued.
    fn fill_sndbuf(fd: RawFd) -> u32 {
        let n: libc::c_int = 1024 * 1024; // the kernel caps it at `wmem_max`, 208 KiB (doubled) or more
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&n as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t); }
        while matches!(sock::send_flags(fd, &[7u8; 4096], 0), Ok(Some(_))) {}
        let full = sock::outq_bytes(fd).unwrap();
        assert!(full >= SND_RETRY_WMEM * 3 / 4, "{full} B queued");
        full.max(SND_RETRY_WMEM)
    }

    /// The retry gives up on a client that drains a few bytes at a time and one with nothing to send, and never starts where
    /// the largest send buffer is small.
    #[test]
    fn snd_retry_needs_data_a_large_buffer_and_real_drain() {
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (ci, cg, peer) = attach_ws_conn(&mut w, false);
        let fd = w.conns[ci as usize].fd;
        w.sndbuf_max = fill_sndbuf(fd);
        let wi = w.ensure_conn_wan(ci) as usize;
        w.refresh_clock();
        let mut out = w.conns[ci as usize].out;
        assert!(out.try_push_slice(&mut w.pool, &[9u8; 64 * 1024]));
        w.conns[ci as usize].out = out;
        w.conns[ci as usize].writer = WriterState::Tail;
        // Starts from a queue `drained` bytes deeper than it is now: what does this retry cost, and is there a next one?
        let retry = |w: &mut Worker<TestEngine>, drained: u32| {
            let q = sock::outq_bytes(fd).unwrap();
            let c = w.conn_wan[wi].as_mut().unwrap();
            (c.snd_left, c.snd_outq) = (SND_RETRIES, q + drained);
            w.conns[ci as usize].xflags &= !xflags::SND_RETRY;
            w.on_snd_retry(ci, cg);
            let c = w.conn_wan[wi].unwrap();
            if c.snd_left < SND_RETRIES { assert_eq!(Some(c.snd_outq), sock::outq_bytes(fd), "the next one compares with the refilled queue"); }
            (SND_RETRIES - c.snd_left, (w.conns[ci as usize].xflags & xflags::SND_RETRY) != 0)
        };
        for (drained, cost) in [(0, 8), (1, 8), (SND_RETRY_DRAIN - 1, 8), (SND_RETRY_DRAIN, 1), (100_000, 1)] {
            assert_eq!(retry(&mut w, drained), (cost, true), "{drained} B drained");
        }
        // Out of retries, and the queue moved by a byte since: no new round, not even a look at TCP_INFO.
        let q = sock::outq_bytes(fd).unwrap();
        for (left, was, max, looked) in [(0, q + 1, w.sndbuf_max, false), (0, q + SND_RETRY_DRAIN, w.sndbuf_max, true), (9, q, SND_RETRY_WMEM - 1, false)] {
            let c = w.conn_wan[wi].as_mut().unwrap();
            (c.snd_left, c.snd_outq) = (left, was);
            (w.tinfo_budget_rem, w.sndbuf_max) = (1, max);
            w.maybe_start_snd_retry(ci);
            assert_eq!(w.tinfo_budget_rem == 0, looked, "left {left}, queue {was} -> {q}, largest buffer {max}");
        }
        // All written: the kernel's queue is still long, but there is nothing to add.
        w.sndbuf_max = SND_RETRY_WMEM;
        let mut out = std::mem::replace(&mut w.conns[ci as usize].out, BlockChain::EMPTY);
        out.clear(&mut w.pool);
        w.conns[ci as usize].writer = WriterState::Idle;
        assert_eq!(retry(&mut w, 100_000), (0, false));
        for fd in [peer, lfd] { sock::close_raw_fd(fd); }
    }

    /// The 10 ms retry stands aside while the PONG window, or the pacing rate it left in force, decides how much is queued:
    /// it neither starts nor, with its timer already running, writes. It comes back once both are gone.
    #[test]
    fn snd_retry_yields_to_the_pong_window() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, t) = windowed_conn(&mut w);
        w.flush_dirty();
        let (cg, fd, wi) = { let c = &w.conns[ci as usize]; (c.gen, c.fd, c.seq.wan_idx as usize) };
        w.sndbuf_max = fill_sndbuf(fd);
        let mut out = w.conns[ci as usize].out;
        assert!(out.try_push_slice(&mut w.pool, &[9u8; 1000]));
        w.conns[ci as usize].out = out;
        w.conns[ci as usize].writer = WriterState::Tail;
        let _ = sock::read_into(cli, &mut [0u8; 32 * 1024]); // room in the socket, still a long queue
        // Did the sweep's check get as far as TCP_INFO, did a due timer write, is it armed again?
        let retry = |w: &mut Worker<TestEngine>| {
            w.conn_wan[wi].as_mut().unwrap().snd_left = SND_RETRIES;
            w.tinfo_budget_rem = 1;
            w.maybe_start_snd_retry(ci);
            let (looked, queued) = (w.tinfo_budget_rem == 0, w.conns[ci as usize].out.len());
            w.schedule_snd_retry(ci);
            w.on_snd_retry(ci, cg);
            (looked, w.conns[ci as usize].out.len() < queued, (w.conns[ci as usize].xflags & xflags::SND_RETRY) != 0)
        };
        let state = |w: &Worker<TestEngine>| { let c = w.conn_wan[wi].unwrap(); (c.window_on(w.now_ms), c.pw_pace != 0) };

        assert_eq!((state(&w), retry(&mut w)), ((true, false), (false, false, false)), "window alone");
        assert!(w.window_mark(ci, true));
        assert_eq!((state(&w), retry(&mut w)), ((true, true), (false, false, false)), "window and rate");
        let t0 = w.now_ms;
        set_clock(&mut w, t0 + 2_000); // no PONG for 2 s: the window is off, its rate stays until the next target read
        assert_eq!((state(&w), retry(&mut w)), ((false, true), (false, false, false)), "rate alone");
        set_clock(&mut w, t0 + WINDOW_HOLD_MS); // a plain download again
        assert!(w.window_mark(ci, false));
        assert_eq!((state(&w), retry(&mut w)), ((false, false), (true, true, true)), "neither");
        assert!(w.conns[ci as usize].out.is_empty() && w.conn_alive(ci, cg));
        // A WAN client that never shared its link has no window at all.
        *w.conn_wan[wi].as_mut().unwrap() = ConnWan::default();
        w.conns[ci as usize].xflags |= xflags::WAN_LEG;
        assert!(retry(&mut w).0, "plain WAN download");
        for fd in [t[0].2, t[1].2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// A stream the client closed drains its upload beside a download under a full window: it gives the bulk turn on, is
    /// not read again, leaves the window alone, and neither its old queue entry nor its end lets the download past it.
    #[test]
    fn client_closed_upload_drains_beside_the_window_and_the_bulk_round() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        set_clock(&mut w, 10_000);
        let (ci, cli, [(s1, g1, t1), (s2, g2, t2)]) = windowed_conn(&mut w);
        let wi = w.conns[ci as usize].seq.wan_idx as usize;
        let slot = |w: &Worker<TestEngine>, si: u32| w.sock_slots[w.streams[si as usize].sock_idx as usize].slot;
        let (slot1, slot2) = (slot(&w, s1), slot(&w, s2));
        turn(&mut w, cli);

        // S1 has an upload its target does not take yet, holds the bulk turn and is queued; S2 waits for the turn.
        let fd1 = w.sock_slots[w.streams[s1 as usize].sock_idx as usize].target.as_ref().unwrap().fd();
        while matches!(sock::send_flags(fd1, &[0xaa; 4096], 0), Ok(Some(_))) {}
        let before = w.pool.live_blocks();
        let mut pend = w.streams[s1 as usize].pend();
        assert!(pend.try_push_slice(&mut w.pool, &[0x55; 20_000]));
        let blocks = w.pool.live_blocks() - before;
        w.streams[s1 as usize].set_pend(pend);
        (w.streams[s1 as usize].pend_blocks, w.streams[s1 as usize].acct) = (blocks as u16, (blocks * BLOCK_SIZE) as u32);
        w.pend_account(ci, s1, blocks * BLOCK_SIZE, 0);
        w.park_stream(s1, true);
        w.park_stream(s2, true);
        assert!(w.pump_parked_bulk(ci));
        assert_ne!(w.aux_get(s1) & AUX_BULK_TOKEN, 0);

        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 1, 0, 0, 0, 0x02]);
        assert!(w.stream_alive(s1, g1) && w.streams[s1 as usize].has_flag(sflags::CLIENT_CLOSED));
        assert_eq!((w.aux_get(s1) & AUX_BULK_TOKEN, w.aux_get(s2) & AUX_BULK_TOKEN), (0, AUX_BULK_TOKEN), "the turn passes on");
        let both = [(s1, g1), (s2, g2)];
        assert_eq!(w.ready_streams, both);

        // S1's target answers. On this WAN link that would make an open stream young again, and a reply for the window.
        w.streams[s1 as usize].set_flag(sflags::WROTE_SINCE_READ);
        let (flags, wan) = (w.streams[s1 as usize].flags, format!("{:?}", w.conn_wan[wi]));
        assert_ne!(w.conns[ci as usize].xflags & xflags::WAN_LEG, 0);
        for _ in 0..3 {
            assert!(matches!(sock::send_flags(t1, &[0x66; 5_000], 0), Ok(Some(5_000))));
            w.on_target_event(slot1, Ev(Ev::IN));
        }
        assert_eq!((w.streams[s1 as usize].flags, format!("{:?}", w.conn_wan[wi])), (flags, wan));
        assert_eq!(w.ready_streams, both, "never queued twice");
        assert!(matches!(sock::send_flags(t2, &[0x77; 2_000], 0), Ok(Some(2_000))));
        assert_eq!(turn(&mut w, cli).1, [0, 2_000], "S1's entry is void, S2 downloads");
        // The same with no entry left in the queue: that is where an open stream would be young again.
        let (flags, wan) = (w.streams[s1 as usize].flags, format!("{:?}", w.conn_wan[wi]));
        assert_eq!(flags & (sflags::IN_READY | sflags::BULK), sflags::BULK);
        assert!(matches!(sock::send_flags(t1, &[0x66; 5_000], 0), Ok(Some(5_000))));
        w.on_target_event(slot1, Ev(Ev::IN));
        assert_eq!((w.streams[s1 as usize].flags, format!("{:?}", w.conn_wan[wi])), (flags, wan));
        assert_eq!((w.ready_streams.len(), turn(&mut w, cli).0), (0, 0));

        // The window fills while S2 has the bulk turn: S2 waits for a PONG, and the turn does not come straight back to it.
        w.park_stream(s2, true);
        assert!(w.pump_parked_bulk(ci));
        let win = w.conn_wan[wi].unwrap().pw_win as usize;
        w.window_count(ci, 2 * win, true);
        assert_eq!(w.window_room(ci), 0);
        assert!(w.window_mark(ci, false));
        w.flush_dirty(); // the PING is out: only the window can hold the turn back
        assert!(matches!(w.conns[ci as usize].writer, WriterState::Idle));
        assert!(matches!(sock::send_flags(t2, &[0x77; 3_000], 0), Ok(Some(3_000))));
        assert_eq!((turn(&mut w, cli).1, w.streams[s2 as usize].park, w.ready_streams.len()), ([0, 0], Park::Parked, 0));
        w.on_target_event(slot2, Ev(Ev::IN));
        assert_eq!((turn(&mut w, cli).1, w.streams[s2 as usize].park, w.ready_streams.len()), ([0, 0], Park::Parked, 0));
        // S1's end does not let S2 through.
        let (mut up, mut buf) = (Vec::new(), [0u8; 64 * 1024]);
        while w.stream_alive(s1, g1) {
            let n = up.len();
            while let ReadOutcome::Bytes(n) = sock::read_into(t1, &mut buf) { up.extend_from_slice(&buf[..n]); }
            assert!(up.len() > n, "the upload stopped");
            w.on_target_event(slot1, Ev(Ev::OUT));
        }
        while let ReadOutcome::Bytes(n) = sock::read_into(t1, &mut buf) { up.extend_from_slice(&buf[..n]); }
        assert!(up.ends_with(&[0x55; 20_000]) && !up[..up.len() - 20_000].contains(&0x55));
        let c = &w.conns[ci as usize];
        assert_eq!((c.stream_count, c.pend_bytes, c.parked_bulk_head, w.streams[s2 as usize].park), (1, 0, s2, Park::Parked));
        assert!(w.ready_streams.is_empty());
        assert_eq!(turn(&mut w, cli).0, 0, "no CLOSE for a stream the client closed");

        let (now, sent) = (w.now_ms, w.conn_wan[wi].unwrap().pw_sent);
        w.conn_wan[wi].as_mut().unwrap().pw_mark = sent; // as if a PING had left with the last byte
        set_clock(&mut w, now + 50);
        let p = pong_for(&w, ci, sent, sent, 50);
        w.handle_ws_control(ci, OP_PONG, &p, false);
        assert_eq!(w.ready_streams, [(s2, g2)], "the PONG releases S2, once");
        assert_eq!(turn(&mut w, cli).1, [0, 3_000]);
        for fd in [t1, t2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Two branches that each take "the next free bit" merge without a conflict: no two flags of a word may share one.
    #[test]
    fn flag_words_have_no_shared_bits() {
        let mut words = 0;
        for src in [include_str!("conn.rs"), include_str!("stream.rs")] {
            for module in src.split("\npub mod ").skip(1) {
                let (name, body) = module.split_once(" {\n").unwrap();
                let mut used = 0u32;
                for l in body.split("\n}").next().unwrap().lines() {
                    let Some((flag, bits)) = l.trim().strip_prefix("pub const ").and_then(|l| l.split_once(": u")) else { continue };
                    let Some((n, sh)) = bits.split_once(" = ").and_then(|(_, v)| v.split(';').next()?.split_once(" << ")) else { continue };
                    if flag == "YOUNG_ONE" { continue; } // the unit of the YOUNG_MAX counter
                    let mask = n.parse::<u32>().unwrap() << sh.parse::<u32>().unwrap();
                    assert_eq!(used & mask, 0, "{name}::{flag} shares a bit");
                    used |= mask;
                }
                words += (used != 0) as u32;
            }
        }
        assert_eq!(words, 5, "tflags, xflags, cflags, seqflags, sflags");
        assert_eq!(sflags::YOUNG_ONE | (sflags::YOUNG_ONE << 1) | (sflags::YOUNG_ONE << 2), sflags::YOUNG_MAX);
        assert_eq!(sflags::YOUNG_MAX.leading_zeros(), 0, "the counter is compared as a number: it needs the top bits");
    }

    #[test]
    fn shared_listener_checks_queue_before_accept() {
        for (workers, checked) in [(2, false), (3, false), (4, true), (8, true)] { shared_listener_accepts(workers, checked); }
    }

    fn shared_listener_accepts(workers: usize, checked: bool) {
        let (lfd, bound) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        assert!(!sock::accept_pending(lfd), "empty queue");
        assert!(sock::accept_pending(i32::MAX), "a poll that cannot answer must let accept4 decide");
        let cfg = Config { workers, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 64));
        let (eng0, eng1) = (TestEngine::new().unwrap(), TestEngine::new().unwrap());
        let wakers = (0..workers).map(|i| if i == 0 { eng0.waker() } else { eng1.waker() }).collect();
        let accept = Arc::new(AcceptCoordinator::new(wakers, 10));
        let mut w0 = Worker::new(0, eng0, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), Arc::clone(&accept), Arc::new(AtomicBool::new(false)), lfd).unwrap();
        w0.refresh_clock();
        assert_eq!((w0.accept_checked(false), w0.accept_checked(true)), (checked, checked), "{workers} workers");
        // Empty: no error, the turn is kept, and the listener is armed for the event (no lost wakeup).
        let (ep, holder) = accept.current_turn();
        assert_eq!(holder, 0);
        assert_eq!(w0.accept_batch_on(false, 8), (0, false));
        w0.try_accept_on(false, ep);
        assert_eq!((accept.current_turn(), w0.armed_accept_epoch), ((ep, 0), ep));
        // Two queued connections: batches take both and stop at the empty queue without an error.
        let mut clients: Vec<_> = (0..2).map(|_| std::net::TcpStream::connect(bound).unwrap()).collect();
        for c in &mut clients { std::io::Write::write_all(c, b"X").unwrap(); } // satisfies TCP_DEFER_ACCEPT
        let end = Instant::now() + Duration::from_secs(2);
        let mut got = 0;
        while got < 2 && Instant::now() < end {
            let (n, err) = w0.accept_batch_on(false, 8);
            assert!(!err);
            got += n;
        }
        assert_eq!((got, w0.live_conns()), (2, 2));
        assert!(!sock::accept_pending(lfd));
        drop(w0);
        sock::close_raw_fd(lfd);
    }

    /// No fd left while another worker holds idle ones: accept does not wait for it and refuses nobody, the client stays in
    /// the backlog and gets in once that worker has closed them. With nothing idle anywhere it is refused at once.
    #[test]
    fn accept_leaves_clients_in_the_backlog_while_fds_are_purged() {
        let (lfd, bound) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        let cfg = Config { workers: 2, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 4));
        let (eng0, eng1) = (TestEngine::new().unwrap(), TestEngine::new().unwrap());
        let ctrls: Vec<_> = (0..2).map(|_| Arc::new(WorkerControl::new())).collect();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng0.waker(), eng1.waker()], 10).with_controls(ctrls.clone()));
        let mut w = Worker::new(0, eng0, Arc::new(cfg), Arc::clone(&limits), ctrls[0].clone(), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        w.refresh_clock();
        assert!(limits.fd_acquire(4));
        limits.fd_gate().note_pooled(); // one of them is an idle socket of worker 1
        let connect = || {
            let mut c = std::net::TcpStream::connect(bound).unwrap();
            std::io::Write::write_all(&mut c, b"X").unwrap(); // satisfies TCP_DEFER_ACCEPT
            assert!(sock::poll_in(lfd, 2_000));
            c
        };
        let c1 = connect();
        for _ in 0..3 { assert_eq!(w.accept_batch_on(false, 8), (0, true)); }
        assert_ne!(ctrls[1].load() & ctrl::FD_PRESSURE, 0, "worker 1 was asked");
        assert!(sock::accept_pending(lfd) && limits.fd_gate().refusals()[0] == 0, "nobody is refused");
        assert!(!w.try_fd_acquire_evict(false)); // the last fd went between the look and the accept
        assert_eq!(w.fd_no_wait_ms, 0, "a wait that ran out would show here");
        ctrls[1].clear(ctrl::FD_PRESSURE);
        limits.fd_release(1);
        assert_eq!(w.accept_batch_on(false, 1), (1, false));
        assert_eq!((limits.live_fds(), limits.fd_gate().refusals()[0]), (4, 0));
        let c2 = connect();
        assert_eq!(w.accept_batch_on(false, 8), (0, true));
        assert_eq!((sock::accept_pending(lfd), limits.fd_gate().refusals()[0]), (false, 1));
        assert!(FD_PURGE_WAIT <= Duration::from_millis(4));
        drop((c1, c2, w));
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_reuseport_fd_exhaust_backs_off_no_spin() {
        let cfg = Config { workers: 2, reuseport: crate::config::ReusePort::On, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 0)); // force fd_acquire(1) == false
        let eng0 = TestEngine::new().unwrap();
        let eng1 = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng0.waker(), eng1.waker()], 10));
        let (lfd, bound) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        let mut w0 = Worker::new(0, eng0, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        // Queue a pending connection (write 1 byte to satisfy Linux TCP_DEFER_ACCEPT) so try_accept_on hits fd_acquire(1) failure.
        let mut _c = std::net::TcpStream::connect(bound).unwrap();
        let _ = std::io::Write::write_all(&mut _c, b"X");
        assert!(sock::poll_in(lfd, 500), "listener did not become readable");
        w0.refresh_clock();
        w0.try_accept_on(false, 1);
        assert_eq!(w0.armed_accept_epoch, 0, "failed own-TCP accept leaves listener unarmed");
        assert!(w0.own_accept_retry_ms >= w0.now_ms + 50, "must set 50 ms retry backoff");
        // Extend the deadline past any CI scheduler jitter while still proving step(25 ms) sleeps instead of spinning.
        w0.own_accept_retry_ms = w0.now_ms + 5_000;
        // Verify worker 0 does NOT spin poll(Duration::ZERO) while unarmed during backoff.
        let t0 = Instant::now();
        w0.step(Some(Duration::from_millis(25))).unwrap();
        assert!(t0.elapsed() >= Duration::from_millis(15), "worker 0 spun with zero timeout: {:?}", t0.elapsed());
        assert_eq!(w0.armed_accept_epoch, 0, "must not retry accept before backoff expires");
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn r1_stream_pend_flag_and_lossless_credit_bound() {
        let mut pool = BlockPool::new(16);
        let mut s = Stream::new_free(1);
        assert!(s.pend_is_empty() && s.pend_len() == 0);
        let mut chain = s.pend();
        assert!(chain.try_push_slice(&mut pool, b"hello"));
        s.set_pend(chain);
        assert!(!s.pend_is_empty() && s.pend_len() == 5);
        let mut taken = s.take_pend();
        assert!(s.pend_is_empty() && s.pend_len() == 0 && taken.len() == 5);
        taken.clear(&mut pool);
        // Lossless u32 u_bound_rem via Worker::begin_data_packet: 70,000 packets must not truncate or bump `viol`.
        let cfg = Config { initial_credit: 70_000, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (si, sg) = w.alloc_stream();
        w.streams[si as usize].state = StreamState::Open;
        w.streams[si as usize].u_bound_rem = 70_000;
        for _ in 0..70_000 {
            w.begin_data_packet(si, sg, 64);
        }
        assert_eq!(w.streams[si as usize].u_bound_rem, 0);
        assert_eq!(w.streams[si as usize].credit_idx, NIL, "no violation should lazily allocate CreditStream");
        w.begin_data_packet(si, sg, 64); // 70,001st packet triggers violation
        let cidx = w.streams[si as usize].credit_idx;
        assert_ne!(cidx, NIL);
        assert_eq!(w.credits[cidx as usize].viol, 1);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn r1_parse_fast_data_hdr_and_stream_table_get_or_nil() {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let sid = 0xdead_beefu32;
        let sid_le = sid.to_le_bytes();
        // 11 B exact (hl=6, plen=5, 0-byte payload)
        let f11 = [
            0x80 | OP_BIN, 0x85, mask[0], mask[1], mask[2], mask[3],
            PKT_DATA ^ mask[0], sid_le[0] ^ mask[1], sid_le[1] ^ mask[2], sid_le[2] ^ mask[3], sid_le[3] ^ mask[0],
        ];
        assert_eq!(parse_fast_data_hdr(&f11), Some((11, 0, sid, [mask[1], mask[2], mask[3], mask[0]])));
        assert_eq!(parse_fast_data_hdr(&f11[..10]), None);
        // 12 B with hl=6, plen=6 (valid 11-12 B frame at buffer tail must hit fast path)
        let mut f12 = [0u8; 12];
        f12[..11].copy_from_slice(&f11);
        f12[1] = 0x86;
        assert_eq!(parse_fast_data_hdr(&f12), Some((11, 1, sid, [mask[1], mask[2], mask[3], mask[0]])));
        // 126-form (hl=8): <13 B returns None, non-minimal plen < 126 returns None, plen=126 returns Some
        let mut f13 = [0u8; 13];
        f13[0] = 0x80 | OP_BIN;
        f13[1] = 0xfe;
        f13[2..4].copy_from_slice(&126u16.to_be_bytes());
        f13[4..8].copy_from_slice(&mask);
        f13[8] = PKT_DATA ^ mask[0];
        for k in 0..4 { f13[9 + k] = sid_le[k] ^ mask[(k + 1) & 3]; }
        assert_eq!(parse_fast_data_hdr(&f13[..12]), None);
        assert_eq!(parse_fast_data_hdr(&f13), Some((13, 121, sid, [mask[1], mask[2], mask[3], mask[0]])));
        for non_min in [4u16, 5, 125] {
            f13[2..4].copy_from_slice(&non_min.to_be_bytes());
            assert_eq!(parse_fast_data_hdr(&f13), None);
        }
        // 127-form (0xff) falls through to slow path
        f13[1] = 0xff;
        assert_eq!(parse_fast_data_hdr(&f13), None);

        // StreamTable::get_or_nil hit/miss/rehash
        let mut tbl = StreamTable::with_capacity(16);
        assert_eq!(tbl.get_or_nil(0, 1), (NIL, 0));
        for i in 0..64u32 {
            assert_eq!(tbl.insert(i % 4, i, i + 100, i + 1), None);
        }
        for i in 0..64u32 {
            assert_eq!(tbl.get_or_nil(i % 4, i), (i + 100, i + 1));
        }
        assert_eq!(tbl.get_or_nil(9, 999), (NIL, 0));
    }

    #[test]
    fn t3_connecting_1b_flood_cannot_exhaust_block_pool_or_starve_honest_streams() {
        let _ = sock::raise_nofile();
        let cfg = Config {
            workers: 1, splice: true, allow_loopback: true, out_copy_cap: 64 * 1024,
            initial_credit: 16, ..Default::default()
        };
        let limits = Arc::new(Limits::new(&cfg, 4096));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        assert_eq!(w.pool.data_cap_blocks(), 4032);
        let mut peer_fds = Vec::new();
        let syn_drop: SocketAddr = "192.0.2.1:443".parse().unwrap();
        // Attach a real nonblocking TCP target socket in StreamState::Connecting + PendingConnect (with FALLBACK so
        // bytes spill into `pend` exactly like an in-progress connect to a SYN-dropping host).
        let open_connecting = |w: &mut Worker<TestEngine>, ci: u32, sid: u32| -> (u32, u32) {
            let (si, sg) = w.open_stream(ci, sid, STREAM_TCP, 443).unwrap();
            assert!(w.limits.fd_acquire(1));
            let t = w.engine.target_open(Family::V4, None).unwrap();
            let _ = w.install_stream_target(si, sg, t, Family::V4);
            let dl = w.now_ms + w.cfg.connect_timeout_ms;
            let mut pc = PendingConnect::single(si, sg, syn_drop, dl);
            let _ = pc.next_addr();
            let pi = w.alloc_pending(pc);
            w.streams[si as usize].pending_idx = pi;
            w.streams[si as usize].set_flag(sflags::FALLBACK);
            (si, sg)
        };

        // 1a. Honest browser page burst: 40 FALLBACK streams with immediate DATA all survive via soft HPAUSED,
        // and HPAUSED clears automatically once enough streams promote to Open (preopen_pend_blocks <= 24).
        let (c_burst, _, p_burst) = attach_ws_conn(&mut w, false);
        peer_fds.push(p_burst);
        let mut burst_streams = Vec::new();
        for sid in 1u32..=40 {
            let (si, sg) = open_connecting(&mut w, c_burst, sid);
            w.write_stream_direct(si, sg, b"clienthello");
            assert!(w.stream_alive(si, sg), "browser burst stream {sid}/40 must survive soft pre-Open cap");
            burst_streams.push((si, sg));
        }
        assert!(w.conns[c_burst as usize].has_flag(cflags::HPAUSED), "conn > 32 pre-Open blocks must soft-pause");
        assert_eq!(w.conns[c_burst as usize].preopen_pend_blocks, 40);
        for &(si, _) in &burst_streams[..16] { w.promote_connected(si); }
        assert_eq!(w.conns[c_burst as usize].preopen_pend_blocks, 24);
        assert!(!w.conns[c_burst as usize].has_flag(cflags::HPAUSED), "HPAUSED must clear once pre-Open drops to 24");
        w.close_client(c_burst);

        // 1b. Legitimate early upload > 32 KiB (64 KiB = 2 blocks) on a single pre-Open stream survives cleanly.
        let (c_early, _, p_early) = attach_ws_conn(&mut w, false);
        peer_fds.push(p_early);
        let (s_early, sg_early) = open_connecting(&mut w, c_early, 1);
        w.write_stream_direct(s_early, sg_early, &vec![b'a'; 64 * 1024]);
        assert!(w.stream_alive(s_early, sg_early), "64 KiB early upload on pre-Open stream must survive");
        assert_eq!(w.streams[s_early as usize].pend_blocks, 2);
        assert_eq!(w.conns[c_early as usize].preopen_pend_blocks, 2);
        w.close_client(c_early);

        // 1c. Single connection hard-caps at 2 * PREOPEN_CONN_MAX_BLOCKS (64 blocks = 2 MiB); 65th closes 0x49.
        let (c0, _, p0) = attach_ws_conn(&mut w, false);
        peer_fds.push(p0);
        let mut alive_c0 = 0usize;
        for sid in 1u32..=80 {
            let (si, sg) = open_connecting(&mut w, c0, sid);
            w.write_stream_direct(si, sg, b"x");
            if w.stream_alive(si, sg) { alive_c0 += 1; }
        }
        let conn_hard = 2 * PREOPEN_CONN_MAX_BLOCKS;
        assert_eq!(alive_c0, conn_hard, "single conn pre-Open hard cap must be {conn_hard} blocks");
        assert_eq!(w.conns[c0 as usize].preopen_pend_blocks as usize, conn_hard);
        assert_eq!(w.conns[c0 as usize].pend_bytes as usize, conn_hard * BLOCK_SIZE);
        assert_eq!(w.pend_total, conn_hard * BLOCK_SIZE);

        // 2. Multi-conn 4,032 x 1 B flood across attacker conns cannot exhaust BlockPool or pause honest conns.
        let mut attackers = vec![c0];
        let mut total_attempted = 80usize;
        for _ in 0..128 {
            let (ci, _, p) = attach_ws_conn(&mut w, false);
            peer_fds.push(p);
            attackers.push(ci);
            for sid in 1u32..=32 {
                let (si, sg) = open_connecting(&mut w, ci, sid);
                w.write_stream_direct(si, sg, b"x");
                total_attempted += 1;
            }
        }
        assert!(total_attempted >= 4032);
        let expected_worker_cap = (w.pool.data_cap_blocks() / 4).min(w.cfg.pend_worker_cap / (4 * BLOCK_SIZE));
        assert_eq!(w.preopen_pend_blocks, expected_worker_cap, "worker pre-Open blocks capped at {expected_worker_cap}");
        assert!(w.pool.live_blocks() < w.pool.data_cap_blocks() / 2, "BlockPool must retain >50% free capacity");
        assert_eq!(w.pend_total, expected_worker_cap * BLOCK_SIZE, "Stream::acct must charge 32 KiB per pinned block");
        assert!(w.pend_total < w.cfg.pend_worker_cap, "pre-Open flood must stay below pend_worker_cap");

        // 3. Honest Open stream still allocates and drains pend with zero starvation.
        let (c_honest, _, p_honest) = attach_ws_conn(&mut w, false);
        let (s_honest, sg_honest, t_honest) = attach_bulk_stream(&mut w, c_honest, 1);
        peer_fds.extend([p_honest, t_honest]);
        let tfd = w.stream_target(s_honest).unwrap().0;
        let fill = [0x42u8; 16 * 1024];
        while matches!(sock::send_flags(tfd, &fill, 0), Ok(Some(n)) if n > 0) {}
        let honest_payload = vec![0x77u8; 64 * 1024];
        w.write_stream_direct(s_honest, sg_honest, &honest_payload);
        assert!(w.stream_alive(s_honest, sg_honest), "honest stream must NOT be starved by Connecting flood");
        assert_eq!(w.streams[s_honest as usize].pend_blocks, 2);
        let mut sink = [0u8; 65536];
        while !w.streams[s_honest as usize].pend_is_empty() {
            while matches!(sock::read_into(t_honest, &mut sink), ReadOutcome::Bytes(_)) {}
            w.flush_stream_pending(s_honest, sg_honest, false);
        }
        assert_eq!(w.streams[s_honest as usize].pend_blocks, 0);
        assert_eq!(w.streams[s_honest as usize].acct, 0);
        w.close_client(c_honest);

        // 4. promote_connected transfers pre-Open pend_blocks cleanly out of preopen_pend_blocks.
        let (c_prom, _, p_prom) = attach_ws_conn(&mut w, false);
        peer_fds.push(p_prom);
        w.close_client(attackers.remove(0)); // close c0 (64 blocks) to free room below worker_preopen_cap
        let (s_prom, sg_prom) = open_connecting(&mut w, c_prom, 1);
        let pre_before = w.preopen_pend_blocks;
        w.write_stream_direct(s_prom, sg_prom, b"z");
        assert_eq!(w.preopen_pend_blocks, pre_before + 1);
        assert_eq!(w.conns[c_prom as usize].preopen_pend_blocks, 1);
        w.promote_connected(s_prom);
        assert_eq!(w.preopen_pend_blocks, pre_before, "promote_connected must release worker preopen count");
        assert_eq!(w.conns[c_prom as usize].preopen_pend_blocks, 0, "promote_connected must release conn preopen count");
        assert_eq!(w.streams[s_prom as usize].pend_blocks, 1, "pend block remains accounted until drained");
        w.close_client(c_prom);

        // 5. Slow Connecting streams survive pend_stall_ms (5 s) and are reaped cleanly at connect_timeout_ms (10 s).
        w.now_ms += w.cfg.pend_stall_ms as u64 + 100;
        w.run_periodic_sweep();
        assert_eq!(w.preopen_pend_blocks, pre_before, "Connecting streams must NOT be prematurely killed at pend_stall_ms");
        w.now_ms += w.cfg.connect_timeout_ms;
        w.run_periodic_sweep();
        assert_eq!(w.preopen_pend_blocks, 0, "expired Connecting pend must be reaped at connect_timeout_ms");
        assert_eq!(w.pend_total, 0);
        for ci in attackers { w.close_client(ci); }
        assert_eq!(w.pool.live_blocks(), 0, "zero leaked BlockPool blocks");

        for fd in peer_fds { sock::close_raw_fd(fd); }
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn w4_over_credit_latch_hpaused_carry_exempt_and_drain_floor() {
        let mut cfg = Config { workers: 1, allow_loopback: true, public_preset: true, ..Default::default() };
        cfg.pend_worker_cap = 2 * 1024 * 1024;
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (ci, cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si, sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);

        // 1. Pre-fill 1.5 MiB (48 blocks) legal in-credit backlog, then trip OVER_CREDIT with an unclamped scratch read.
        let chunk = vec![0x5au8; 512 * 1024];
        for _ in 0..3 {
            let mut pend = w.streams[si as usize].pend();
            assert!(pend.try_push_slice(&mut w.pool, &chunk));
            w.streams[si as usize].set_pend(pend);
        }
        w.streams[si as usize].pend_blocks = 48;
        w.streams[si as usize].acct = 3 * 512 * 1024;
        w.pend_account(ci, si, 3 * 512 * 1024, 0);
        assert_eq!(w.conns[ci as usize].over_credit_cnt, 0);
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED));

        w.streams[si as usize].since = 129;
        w.streams[si as usize].allow = 128;
        w.cur_read_slack = 1024 * 1024;
        assert!(w.check_pend_caps_before_append(si, sg, 512 * 1024), "latch turn must absorb in-hand scratch");
        w.cur_read_slack = 0;
        assert!(w.streams[si as usize].has_flag(sflags::OVER_CREDIT));
        assert_eq!(w.conns[ci as usize].over_credit_cnt, 1);
        assert!(w.conns[ci as usize].has_flag(cflags::HPAUSED));
        assert_eq!(w.streams[si as usize].pend_at_latch, 3 * 512 * 1024);

        // Account the appended bytes -> PEND_HELD owns over_streams = 1.
        let mut pend = w.streams[si as usize].pend();
        assert!(pend.try_push_slice(&mut w.pool, &chunk));
        w.streams[si as usize].set_pend(pend);
        w.streams[si as usize].pend_blocks = 64;
        w.streams[si as usize].acct = 4 * 512 * 1024;
        w.pend_account(ci, si, 4 * 512 * 1024, 3 * 512 * 1024);
        assert!(w.streams[si as usize].has_flag(sflags::PEND_HELD));
        assert_eq!(w.conns[ci as usize].over_streams, 1);

        // 2. HPAUSED carry-sweep exemption: partial WS header in carry must NOT kill connection at 5 s.
        w.now_ms = 1_000;
        w.streams[si as usize].last_pend_progress_ms = 1_000;
        assert!(w.store_carry_from_scratch(ci, 0, 4));
        w.now_ms = 7_000;
        w.streams[si as usize].last_pend_progress_ms = 6_500;
        w.run_periodic_sweep();
        assert!(w.conn_alive(ci, cg), "HPAUSED connection with carry must not be killed by carry sweep");

        // 3. Ratchet down to <= l_over (128 KiB) clears PEND_HELD and HPAUSED; close_stream cleans counters.
        let mut pend = w.streams[si as usize].pend();
        pend.advance(&mut w.pool, 4 * 512 * 1024 - 96 * 1024);
        w.streams[si as usize].set_pend(pend);
        w.streams[si as usize].pend_blocks = 3;
        w.after_stream_write(si, sg);
        assert_eq!(w.streams[si as usize].pend_at_latch, 96 * 1024);
        assert!(!w.streams[si as usize].has_flag(sflags::PEND_HELD));
        assert_eq!(w.conns[ci as usize].over_streams, 0);
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED));
        // Post-latch hostile burst above max(pend_at_latch, h_over) + BIG_FRAME + READ_OVER_CAP kills with 0x49.
        assert!(!w.check_pend_caps_before_append(si, sg, 1024 * 1024));
        assert_eq!(w.conns[ci as usize].over_credit_cnt, 0);
        assert_eq!(w.conns[ci as usize].over_streams, 0);

        sock::close_raw_fd(tgt_peer);
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn w4_sweep_probe_floor_and_contested_drain_floor() {
        let mut cfg = Config { workers: 1, allow_loopback: true, public_preset: true, ..Default::default() };
        cfg.pend_worker_cap = 2 * 1024 * 1024;
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);

        // Helper: cap Unix socketpair SNDBUF small, fill to EAGAIN, and stage 128 KiB (4 blocks) in `pend`.
        let prep_stalled = |w: &mut Worker<TestEngine>, sid: u32, over: bool| -> (u32, u32, RawFd) {
            let (si, sg, peer) = attach_bulk_stream(w, ci, sid);
            let sidx = w.streams[si as usize].sock_idx;
            let fd = w.sock_slots[sidx as usize].target.as_ref().unwrap().fd();
            let small: libc::c_int = 8192;
            unsafe {
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&small as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            }
            let z = [0x11u8; 4096];
            while matches!(sock::send_flags(fd, &z, 0), Ok(Some(n)) if n > 0) {}
            let mut pend = w.streams[si as usize].pend();
            assert!(pend.try_push_slice(&mut w.pool, &vec![0x22u8; 128 * 1024]));
            w.streams[si as usize].set_pend(pend);
            w.streams[si as usize].pend_blocks = 4;
            w.streams[si as usize].acct = 128 * 1024;
            w.streams[si as usize].last_pend_progress_ms = w.now_ms as u32;
            w.streams[si as usize].pend_drained_win = 0;
            if over {
                w.latch_over_credit(ci, si);
            }
            w.pend_account(ci, si, 128 * 1024, 0);
            (si, sg, peer)
        };

        // 1. Uncontested sweep probe: 0 B/s tarpit dies at +5 s; slow target draining >= 4 KiB survives.
        w.now_ms = 1_000;
        let (s_tarpit, g_tarpit, p_tarpit) = prep_stalled(&mut w, 10, true);
        let (s_slow, g_slow, p_slow) = prep_stalled(&mut w, 11, true);
        let mut drain_buf = [0u8; 16384];
        let mut drained_slow = 0usize;
        while drained_slow < 16384 {
            match sock::read_into(p_slow, &mut drain_buf) {
                ReadOutcome::Bytes(n) if n > 0 => drained_slow += n,
                _ => break,
            }
        }
        assert!(drained_slow >= 8192);
        w.now_ms = 6_100;
        w.run_periodic_sweep();
        assert!(!w.stream_alive(s_tarpit, g_tarpit), "0 B/s tarpit must be killed by sweep probe at stall_ms");
        assert!(w.stream_alive(s_slow, g_slow), "slow target draining >= PROBE_MIN_DRAIN must survive via sweep probe");
        assert_eq!(w.streams[s_slow as usize].last_pend_progress_ms, 6_100);
        w.close_stream(s_slow, g_slow, None);

        // 2. Contested drain floor under --public (pend_total > pend_worker_cap / 2):
        w.now_ms = 10_000;
        let (s_over_lo, g_over_lo, p_over_lo) = prep_stalled(&mut w, 12, true);
        let (s_over_hi, g_over_hi, p_over_hi) = prep_stalled(&mut w, 13, true);
        let (s_inc_lo, g_inc_lo, p_inc_lo) = prep_stalled(&mut w, 14, false);
        w.pend_total = w.cfg.pend_worker_cap / 2 + 256 * 1024;
        let mut tiny = [0u8; 4096];
        let _ = sock::read_into(p_over_lo, &mut tiny);
        let _ = sock::read_into(p_inc_lo, &mut tiny);
        w.now_ms = 12_000;
        w.flush_stream_pending(s_over_lo, g_over_lo, true);
        w.flush_stream_pending(s_inc_lo, g_inc_lo, true);
        assert_eq!(w.streams[s_over_lo as usize].last_pend_progress_ms, 10_000, "over-credit < 40 KiB must not reset progress");
        assert_eq!(w.streams[s_inc_lo as usize].last_pend_progress_ms, 10_000, "in-credit < 20 KiB must not reset progress");
        let mut step_buf = [0u8; 12288];
        for _ in 0..5 {
            let _ = sock::read_into(p_over_hi, &mut step_buf);
            w.flush_stream_pending(s_over_hi, g_over_hi, true);
        }
        assert!(!w.streams[s_over_hi as usize].pend_is_empty());
        assert_eq!(w.streams[s_over_hi as usize].last_pend_progress_ms, 12_000, "over-credit >= 40 KiB must reset progress");
        w.now_ms = 15_100;
        w.run_periodic_sweep();
        assert!(!w.stream_alive(s_over_lo, g_over_lo), "contested over-credit below 40 KiB/5s must be killed");
        assert!(!w.stream_alive(s_inc_lo, g_inc_lo), "contested in-credit below 20 KiB/5s must be killed");
        assert!(w.stream_alive(s_over_hi, g_over_hi), "contested over-credit above 40 KiB/5s must survive");

        w.close_client(ci);
        for fd in [p_tarpit, p_slow, p_over_lo, p_over_hi, p_inc_lo, cli_peer, lfd] {
            sock::close_raw_fd(fd);
        }
    }

    #[test]
    fn w2_tinfo_budget_cap_conn_wan_lifecycle_proxy_latch_and_u32_wrap() {
        let cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        let limits = Arc::new(Limits::new(&cfg, 2048));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        // 1. Config-pinned BEHIND_PROXY (trusted proxy) + ConnWan free on close_client.
        let (ci1, _cg1, cli1) = attach_ws_conn(&mut w, false);
        w.maybe_init_wan_cc(ci1, false, true);
        assert_ne!(w.conns[ci1 as usize].xflags & xflags::BEHIND_PROXY, 0);
        assert_eq!(w.stats.get(st::BEHIND_PROXY), 1);
        let wi1 = w.conns[ci1 as usize].seq.wan_idx;
        assert_ne!(wi1, NIL);
        w.now_ms = 500;
        w.credit_on_pong(ci1, 1, 500, true);
        assert_ne!(w.conns[ci1 as usize].xflags & xflags::BEHIND_PROXY, 0);
        w.close_client(ci1);
        assert_eq!(w.conns[ci1 as usize].seq.wan_idx, NIL);
        assert!(w.free_wan.contains(&wi1), "ConnWan slab index must be returned to free_wan on close_client");
        sock::close_raw_fd(cli1);

        // 2. Direct 80 ms WAN client on 500 ms bloated FIFO must NEVER latch BEHIND_PROXY or inflate r_c_min.
        let (ci2, _cg2, cli2) = attach_ws_conn(&mut w, false);
        let wi2 = w.ensure_conn_wan(ci2);
        w.conn_wan[wi2 as usize].as_mut().unwrap().tcpi_min_rtt = 80_000;
        w.conn_wan[wi2 as usize].as_mut().unwrap().last_tcpi_ms = 1;
        w.now_ms = 200;
        for seq in 1..=5u32 {
            w.now_ms += 100;
            w.credit_on_pong(ci2, seq, 580_000, true);
        }
        assert_eq!(w.conns[ci2 as usize].xflags & xflags::BEHIND_PROXY, 0, "direct WAN client must not latch BEHIND_PROXY under FIFO bloat");
        assert_eq!(w.stats.get(st::BEHIND_PROXY), 1);
        assert_eq!(w.conn_r_c_min(ci2), 80_000, "direct WAN r_c_min must stay at kernel tcpi_min_rtt");
        w.close_client(ci2);
        sock::close_raw_fd(cli2);

        // 3. Unconfigured < 2 ms local proxy latches after 3 clean PONGs and unlatches when RTT drops.
        let (ci3, _cg3, cli3) = attach_ws_conn(&mut w, false);
        let wi3 = w.ensure_conn_wan(ci3);
        w.conn_wan[wi3 as usize].as_mut().unwrap().tcpi_min_rtt = 100;
        w.conn_wan[wi3 as usize].as_mut().unwrap().last_tcpi_ms = 1;
        w.now_ms = 100;
        w.credit_on_pong(ci3, 1, 80_000, true);
        w.credit_on_pong(ci3, 2, 80_000, true);
        assert_eq!(w.conns[ci3 as usize].xflags & xflags::BEHIND_PROXY, 0, "must require 3 clean PONGs");
        w.credit_on_pong(ci3, 3, 80_000, true);
        assert_ne!(w.conns[ci3 as usize].xflags & xflags::BEHIND_PROXY, 0, "must latch on 3rd clean PONG");
        assert_eq!(w.stats.get(st::BEHIND_PROXY), 2);
        assert_eq!(w.conn_r_c_min(ci3), 80_000);
        w.now_ms = 12_000;
        w.conn_wan[wi3 as usize].as_mut().unwrap().last_tcpi_ms = 12_000;
        w.credit_on_pong(ci3, 4, 200, true);
        assert_eq!(w.conns[ci3 as usize].xflags & xflags::BEHIND_PROXY, 0, "heuristic BEHIND_PROXY must unlatch when RTT drops");
        w.close_client(ci3);
        sock::close_raw_fd(cli3);

        // 4. TINFO budget ceiling (<= 100/sweep) + u32 wraparound across 49.7 days (u32::MAX + 1000).
        let (ci4, _cg4, cli4) = attach_ws_conn(&mut w, false);
        w.mark_behind_proxy(ci4, true);
        let wi4 = w.conns[ci4 as usize].seq.wan_idx;
        w.conn_wan[wi4 as usize].as_mut().unwrap().ws_min_cur = 50_000;
        w.conn_wan[wi4 as usize].as_mut().unwrap().last_tcpi_ms = 1;
        let mut peers = Vec::new();
        for sid in 1..=140u32 {
            let (si, _sg, peer) = attach_bulk_stream(&mut w, ci4, sid);
            w.streams[si as usize].u_recv = 10;
            w.streams[si as usize].u_bytes = 10 * 16384;
            peers.push(peer);
        }
        w.tinfo_budget_rem = TINFO_BUDGET_PER_SWEEP;
        w.now_ms = (u32::MAX as u64) + 1_000;
        w.conn_wan[wi4 as usize].as_mut().unwrap().last_tcpi_ms = (w.now_ms as u32).max(1);
        let t0 = w.stats.get(st::TINFO_TARGET);
        w.credit_on_pong(ci4, 1, 50_000, true);
        let t1 = w.stats.get(st::TINFO_TARGET);
        assert_eq!(t1 - t0, TINFO_BUDGET_PER_SWEEP as u64, "target TCP_INFO must cap at exactly 100 per sweep");
        assert_eq!(w.tinfo_budget_rem, 0);
        w.now_ms += 100;
        w.credit_on_pong(ci4, 2, 50_000, true);
        assert_eq!(w.stats.get(st::TINFO_TARGET), t1);
        w.run_periodic_sweep();
        assert_eq!(w.tinfo_budget_rem, TINFO_BUDGET_PER_SWEEP);
        let first_si = w.conns[ci4 as usize].streams_head;
        let first_cidx = w.streams[first_si as usize].credit_idx;
        let mark_ms = w.credits[first_cidx as usize].last_tinfo_ms;
        assert_ne!(mark_ms, 0);
        w.now_ms = (u32::MAX as u64) + 1_010;
        assert!((w.now_ms as u32).wrapping_sub(mark_ms) < 50, "u32 wrapping_sub must preserve 50 ms cooldown past 49.7 days");

        // 5. P1f: 139 idle previously-active streams + 1 continuing oldest uploader (sid 1 at tail of streams_head).
        let mut oldest_si = NIL;
        let mut cur = w.conns[ci4 as usize].streams_head;
        while cur != NIL {
            if w.streams[cur as usize].sid == 1 { oldest_si = cur; }
            let cidx = w.streams[cur as usize].credit_idx;
            if cidx != NIL { w.credits[cidx as usize].mark_recv = w.streams[cur as usize].u_recv; }
            cur = w.streams[cur as usize].next_in_conn;
        }
        assert_ne!(oldest_si, NIL);
        // Push an unretired credit epoch on the newest idle stream (first_si) to verify idle epoch retirement stays intact.
        w.credits[first_cidx as usize].pushed(3, 64);
        assert_eq!(w.credits[first_cidx as usize].nue, 1);
        // Advance only the oldest stream (sid 1) so it is the lone active uploader.
        w.streams[oldest_si as usize].u_recv += 4;
        w.streams[oldest_si as usize].u_bytes += 4 * 16384;
        w.now_ms = (u32::MAX as u64) + 1_200;
        w.conn_wan[wi4 as usize].as_mut().unwrap().last_tcpi_ms = (w.now_ms as u32).max(1);
        let t_before = w.stats.get(st::TINFO_TARGET);
        w.credit_on_pong(ci4, 3, 50_000, true);
        assert_eq!(w.stats.get(st::TINFO_TARGET) - t_before, 1, "only the 1 active uploader must consume TCP_INFO budget");
        let oldest_cidx = w.streams[oldest_si as usize].credit_idx;
        assert_eq!(w.credits[oldest_cidx as usize].last_tinfo_ms, (w.now_ms as u32).max(1), "oldest active stream must receive TCP_INFO sample");
        assert_eq!(w.credits[first_cidx as usize].nue, 0, "idle stream credit epoch must still retire on PONG");

        w.close_client(ci4);
        for p in peers { sock::close_raw_fd(p); }
        sock::close_raw_fd(cli4);
        sock::close_raw_fd(lfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_gate_splice_yield_paces_duplex_not_pure_download() {
        let cfg = Config {
            workers: 1,
            splice: true,
            allow_loopback: true,
            out_copy_cap: 64 * 1024,
            initial_credit: 128,
            ..Default::default()
        };
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let cfg = Arc::new(cfg);
        let eng = crate::io::epoll::EpollEngine::new(crate::io::sock::PipeBudget::with_max(4)).unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, cfg, limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        let (cli_srv, cli_peer) = tcp_pair();
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept_ex("127.0.0.1:1234".parse().unwrap(), false, false).unwrap();
        let (ci, cg) = w.alloc_conn();
        let cslot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(cli_srv, cslot, Kind::Stream).unwrap();
        {
            let c = &mut w.conns[ci as usize];
            c.fd = cli_srv;
            c.slot = cslot;
            c.state = ConnState::Ws;
            c.set_flag(cflags::SPLICE_OK);
        }
        w.live_conns += 1;

        let attach_tcp_bulk = |w: &mut Worker<crate::io::epoll::EpollEngine>, sid: u32| -> (u32, u32, RawFd) {
            let (tgt_srv, tgt_peer) = tcp_pair();
            assert!(w.limits.fd_acquire(1));
            let (si, sg) = w.open_stream(ci, sid, STREAM_TCP, 80).unwrap();
            let sidx = w.sock_slots.len() as u32;
            w.sock_slots.push(SockSlot::empty());
            let tslot = Slot::new(SlotKind::Target, sidx, 1);
            w.engine.register(tgt_srv, tslot, Kind::Stream).unwrap();
            w.sock_slots[sidx as usize].slot = tslot;
            w.sock_slots[sidx as usize].owner = SockOwner::Stream { stream_idx: si, stream_gen: sg };
            w.sock_slots[sidx as usize].target = Some(Target::new(tgt_srv, tslot, false, None));
            let s = &mut w.streams[si as usize];
            s.state = StreamState::Open;
            s.sock_idx = sidx;
            s.set_flag(sflags::BULK);
            (si, sg, tgt_peer)
        };
        let (s_dup, sg_dup, t_dup) = attach_tcp_bulk(&mut w, 1);
        let (s_dl, sg_dl, t_dl) = attach_tcp_bulk(&mut w, 2);
        let (s_sib, _, t_sib) = attach_tcp_bulk(&mut w, 3);
        let mut drain = [0u8; 8192];

        // Case A: ONLY PACE_HELD set (`since = 1 < DUPLEX_PARK_SINCE_CAP`, credit = 128) with sibling S3 parked.
        // Proves PACE_HELD alone re-parks on sibling_waiting without needing the `since` branch.
        {
            let s = &mut w.streams[s_dup as usize];
            s.u_recv = 64;
            s.since = 64;
            s.credit = 128;
            s.allow = 128;
        }
        w.park_stream(s_dup, true);
        w.park_stream(s_sib, true);
        w.maybe_grant_credit(s_dup, sg_dup);
        assert!(w.streams[s_dup as usize].has_flag(sflags::PACE_HELD));
        w.streams[s_dup as usize].since = 1; // isolate PACE_HELD branch (< DUPLEX_PARK_SINCE_CAP)
        assert!(w.pump_parked_bulk(ci));
        assert_eq!(w.streams[s_dup as usize].park, Park::Released);

        assert_eq!(sock::send_flags(t_dup, &[0x42u8; 4096], 0).unwrap(), Some(4096));
        let s1_fd = w.sock_slots[w.streams[s_dup as usize].sock_idx as usize].target.as_ref().unwrap().fd();
        assert!(sock::poll_in(s1_fd, 500));
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.streams[s_dup as usize].park, Park::Parked, "PACE_HELD alone must re-park on sibling_waiting");
        assert!(w.streams[s_dup as usize].has_flag(sflags::PACE_HELD), "PACE_HELD must stay held while sibling waits");
        // Restore since = 64, drain client, and step until target hits EAGAIN: PACE_HELD clears and grants CONTINUE.
        w.streams[s_dup as usize].since = 64;
        while matches!(sock::read_into(cli_peer, &mut drain), ReadOutcome::Bytes(n) if n > 0) {}
        w.step(Some(Duration::ZERO)).unwrap();
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.streams[s_dup as usize].park, Park::Run);
        assert!(!w.streams[s_dup as usize].has_flag(sflags::PACE_HELD), "PACE_HELD must clear once target drains");
        assert_eq!(w.streams[s_dup as usize].since, 0, "held CONTINUE must be granted after drain");

        // Case B: Quiet GET / pure download (`since = 0` and `since = DUPLEX_PARK_SINCE_CAP - 1 = 31`, `!PACE_HELD`)
        // at credit = 128 MUST stay Park::Run and enqueue onto ready_streams.
        let s2_sock = w.streams[s_dl as usize].sock_idx;
        let t2 = w.sock_slots[s2_sock as usize].target.as_ref().unwrap();
        let (fd2, slot2) = (t2.fd(), t2.slot());
        for quiet_since in [0u32, DUPLEX_PARK_SINCE_CAP - 1] {
            while matches!(sock::read_into(cli_peer, &mut drain), ReadOutcome::Bytes(n) if n > 0) {}
            w.ready_streams.clear();
            w.conns[ci as usize].xflags &= !xflags::BULK_INFLIGHT;
            w.streams[s_dl as usize].park = Park::Run;
            w.streams[s_dl as usize].clear_flag(sflags::PACE_HELD | sflags::IN_READY);
            w.streams[s_dl as usize].since = quiet_since;
            w.streams[s_dl as usize].credit = 128;
            w.streams[s_sib as usize].park = Park::Run;
            w.streams[s_sib as usize].clear_flag(sflags::IN_READY);
            w.park_stream(s_sib, true);
            assert_eq!(sock::send_flags(t_dl, &[0x55u8; 4096], 0).unwrap(), Some(4096));
            assert!(sock::poll_in(fd2, 500));
            let flow = w.splice_target(s_dl, sg_dl, fd2, slot2);
            assert!(matches!(flow, Flow::Stop));
            assert_eq!(w.streams[s_dl as usize].park, Park::Run, "since={quiet_since} must stay Park::Run");
            assert!(w.ready_streams.iter().any(|&(idx, g)| idx == s_dl && g == sg_dl));
        }

        // Case C: Active uploader (`since = DUPLEX_PARK_SINCE_CAP = 32`, `!PACE_HELD`) at credit = 128
        // MUST park onto parked_bulk on sibling_waiting.
        while matches!(sock::read_into(cli_peer, &mut drain), ReadOutcome::Bytes(n) if n > 0) {}
        w.ready_streams.clear();
        w.conns[ci as usize].xflags &= !xflags::BULK_INFLIGHT;
        w.streams[s_dl as usize].park = Park::Run;
        w.streams[s_dl as usize].clear_flag(sflags::PACE_HELD | sflags::IN_READY);
        w.streams[s_dl as usize].since = DUPLEX_PARK_SINCE_CAP;
        w.streams[s_dl as usize].credit = 128;
        w.streams[s_sib as usize].park = Park::Run;
        w.streams[s_sib as usize].clear_flag(sflags::IN_READY);
        w.park_stream(s_sib, true);
        assert_eq!(sock::send_flags(t_dl, &[0x66u8; 4096], 0).unwrap(), Some(4096));
        assert!(sock::poll_in(fd2, 500));
        let flow = w.splice_target(s_dl, sg_dl, fd2, slot2);
        assert!(matches!(flow, Flow::Stop));
        assert_eq!(w.streams[s_dl as usize].park, Park::Parked, "since=32 must park on sibling_waiting");

        // RTT- and concurrency-gated plain bulk TCP_NOTSENT_LOWAT: bounded 512K on solo/LAN, 64K on multiplexed WAN.
        assert_eq!(plain_bulk_lowat(64 * 1024, None, false), 512 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(20_000), false), 512 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, None, true), 64 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(0), true), 64 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(150), true), 512 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(WAN_MIN_RTT_US - 1), true), 512 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(WAN_MIN_RTT_US), true), 64 * 1024);
        assert_eq!(plain_bulk_lowat(64 * 1024, Some(20_000), true), 64 * 1024);

        sock::close_raw_fd(t_dup);
        sock::close_raw_fd(t_dl);
        sock::close_raw_fd(t_sib);
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn release_gate_http_upgrade_coalesces_v2_and_stack_seals_tls() {
        let req_v1 = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let req_v2 = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: wisp-v2\r\n\r\n";

        // 1. wss:// Wisp v2 upgrade <= 1024 B: sealed in 1 TLS record on the stack with 0 BlockPool blocks used.
        let (mut w, lfd) = make_test_worker(64 * 1024);
        let (ci, _, cli_peer, _) = super::tls_unit_tests::attach_user_tls_conn(&mut w, ConnState::Http);
        let hs = w.conns[ci as usize].http_slot;
        w.http_bufs[hs as usize].as_mut().unwrap().buf.extend_from_slice(req_v2);
        let blk_before = w.pool.live_blocks();
        assert!(w.try_handle_http(ci));
        assert_eq!(w.conns[ci as usize].state, ConnState::Ws);
        assert_eq!(w.pool.live_blocks(), blk_before, "stack-sealed upgrade must allocate 0 BlockPool blocks");
        assert!(w.tls_tx_buf.is_empty(), "stack-sealed upgrade must not allocate tls_tx_buf");
        let mut wire = [0u8; 2048];
        let got = match sock::read_into(cli_peer, &mut wire) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
        assert_eq!(wire[0], tls::REC_APPDATA);
        let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert_eq!(got, 5 + rec_len, "101 + INFO must coalesce into a single TLS record");
        let (mut dec, _) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
        let plain = match dec.decrypt_record(&mut wire[..got]) {
            tls::RxRecord::AppData { off, end } => &wire[off..end],
            other => panic!("unexpected decrypt outcome: {other:?}"),
        };
        assert!(plain.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(plain.ends_with(&w.info), "decrypted record must contain coalesced Wisp v2 INFO");
        sock::close_raw_fd(cli_peer);

        // 2. wss:// Wisp v2 with huge MOTD (> 1024 B): cleanly falls back without truncating INFO.
        let big_motd = "M".repeat(1200);
        let cfg_big = Config { workers: 1, allow_loopback: true, motd: Some(big_motd.clone()), ..Default::default() };
        let lim_big = Arc::new(Limits::new(&cfg_big, 1024));
        let eng_big = TestEngine::new().unwrap();
        let acc_big = Arc::new(AcceptCoordinator::new(vec![eng_big.waker()], 10));
        let (lfd2, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w2 = Worker::new(0, eng_big, Arc::new(cfg_big), lim_big, Arc::new(WorkerControl::new()), acc_big, Arc::new(AtomicBool::new(false)), lfd2).unwrap();
        let (ci2, _, cli_peer2, _) = super::tls_unit_tests::attach_user_tls_conn(&mut w2, ConnState::Http);
        let hs2 = w2.conns[ci2 as usize].http_slot;
        w2.http_bufs[hs2 as usize].as_mut().unwrap().buf.extend_from_slice(req_v2);
        assert!(w2.try_handle_http(ci2));
        let mut wire2 = [0u8; 4096];
        let got2 = match sock::read_into(cli_peer2, &mut wire2) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
        let (mut dec2, _) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
        let plain2 = match dec2.decrypt_record(&mut wire2[..got2]) {
            tls::RxRecord::AppData { off, end } => &wire2[off..end],
            other => panic!("unexpected decrypt outcome: {other:?}"),
        };
        assert!(plain2.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(plain2.ends_with(&w2.info), "large MOTD fallback must preserve full INFO");
        assert!(plain2.len() > 1300);

        // 3. wss:// Wisp v2 with ed25519 key auth (`info_ch > 0`): exact challenge offset on stack path,
        //    0 BlockPool alloc, shared `self.info` unmutated, distinct challenges across connections.
        let cfg_auth = Config {
            workers: 1,
            allow_loopback: true,
            cert_auth_keys: vec![([0x11u8; 32], [0x22u8; 32])],
            ..Default::default()
        };
        let lim_auth = Arc::new(Limits::new(&cfg_auth, 1024));
        let eng_auth = TestEngine::new().unwrap();
        let acc_auth = Arc::new(AcceptCoordinator::new(vec![eng_auth.waker()], 10));
        let (lfd3, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w3 = Worker::new(0, eng_auth, Arc::new(cfg_auth), lim_auth, Arc::new(WorkerControl::new()), acc_auth, Arc::new(AtomicBool::new(false)), lfd3).unwrap();
        assert!(w3.info_ch > 0, "cert_auth_keys must enable key-auth challenge offset");
        let info_template = w3.info.clone();
        let (ci_a, _, peer_a, _) = super::tls_unit_tests::attach_user_tls_conn(&mut w3, ConnState::Http);
        let hs_a = w3.conns[ci_a as usize].http_slot;
        w3.http_bufs[hs_a as usize].as_mut().unwrap().buf.extend_from_slice(req_v2);
        let blk_a = w3.pool.live_blocks();
        assert!(w3.try_handle_http(ci_a));
        assert_eq!(w3.pool.live_blocks(), blk_a, "key-auth stack seal must allocate 0 BlockPool blocks");
        assert_eq!(w3.info, info_template, "stack path must not mutate shared worker INFO template");
        let mut wire_a = [0u8; 2048];
        let got_a = match sock::read_into(peer_a, &mut wire_a) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
        let (mut dec_a, _) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
        let plain_a = match dec_a.decrypt_record(&mut wire_a[..got_a]) {
            tls::RxRecord::AppData { off, end } => &wire_a[off..end],
            other => panic!("unexpected decrypt outcome: {other:?}"),
        };
        assert!(plain_a.starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        let info_start = plain_a.len() - w3.info.len();
        let got_ch_a = &plain_a[info_start + w3.info_ch..info_start + w3.info_ch + 64];
        assert_eq!(got_ch_a, &w3.challenge_for(ci_a)[..], "coalesced TLS INFO must carry exact per-conn challenge");
        assert_ne!(got_ch_a, &info_template[w3.info_ch..w3.info_ch + 64]);

        // 4. wss:// stack-seal partial send / EAGAIN spills ciphertext into ct_tail and delivers intact on flush.
        let (ci_b, _, peer_b, _) = super::tls_unit_tests::attach_user_tls_conn(&mut w3, ConnState::Http);
        let hs_b = w3.conns[ci_b as usize].http_slot;
        w3.http_bufs[hs_b as usize].as_mut().unwrap().buf.extend_from_slice(req_v2);
        let srv_b = w3.conns[ci_b as usize].fd;
        let fill = [0x99u8; 16 * 1024];
        let mut filled = 0usize;
        while let Ok(Some(n)) = sock::send_flags(srv_b, &fill, 0) {
            if n == 0 { break; }
            filled += n;
        }
        assert!(w3.try_handle_http(ci_b));
        assert_eq!(w3.conns[ci_b as usize].state, ConnState::Ws, "EAGAIN spill must keep connection alive");
        assert!(matches!(w3.conns[ci_b as usize].writer, WriterState::Tail));
        // Drain pre-filled junk bytes, then flush spilled TLS upgrade ciphertext and verify exact challenge.
        let mut junk = [0u8; 16 * 1024];
        let mut drained = 0usize;
        while drained < filled {
            let want = (filled - drained).min(junk.len());
            match sock::read_into(peer_b, &mut junk[..want]) {
                ReadOutcome::Bytes(n) if n > 0 => drained += n,
                other => panic!("failed draining pre-fill: {other:?}"),
            }
        }
        assert!(w3.flush_user_tx(ci_b));
        assert!(matches!(w3.conns[ci_b as usize].writer, WriterState::Idle));
        let mut wire_b = [0u8; 2048];
        let got_b = match sock::read_into(peer_b, &mut wire_b) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
        let (mut dec_b, _) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
        let plain_b = match dec_b.decrypt_record(&mut wire_b[..got_b]) {
            tls::RxRecord::AppData { off, end } => &wire_b[off..end],
            other => panic!("unexpected decrypt outcome: {other:?}"),
        };
        let info_start_b = plain_b.len() - w3.info.len();
        let got_ch_b = &plain_b[info_start_b + w3.info_ch..info_start_b + w3.info_ch + 64];
        assert_eq!(got_ch_b, &w3.challenge_for(ci_b)[..]);
        assert_ne!(got_ch_b, got_ch_a, "distinct connections must receive distinct challenges");

        // 5. Plaintext ws:// v1 upgrade coalesces 101 + CONTINUE in 1 send with 0 BlockPool blocks.
        let (ci3, _, cli_peer3) = attach_ws_conn(&mut w, false);
        w.conns[ci3 as usize].state = ConnState::Http;
        let hs3 = w.http_bufs.len() as u32;
        w.http_bufs.push(Some(HttpScratch { conn_idx: ci3, conn_gen: w.conns[ci3 as usize].gen, buf: req_v1.to_vec(), deadline_ms: 60_000 }));
        w.conns[ci3 as usize].http_slot = hs3;
        assert!(w.try_handle_http(ci3));
        let mut pbuf = [0u8; 512];
        let pgot = match sock::read_into(cli_peer3, &mut pbuf) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
        assert!(pbuf[..pgot].starts_with(b"HTTP/1.1 101 Switching Protocols\r\n"));
        assert!(pgot > 135, "plaintext v1 upgrade must coalesce 101 + CONTINUE");

        sock::close_raw_fd(peer_a);
        sock::close_raw_fd(peer_b);
        sock::close_raw_fd(cli_peer2);
        sock::close_raw_fd(cli_peer3);
        sock::close_raw_fd(lfd3);
        sock::close_raw_fd(lfd2);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn s5a_udp_gro_split_and_try_push_two_atomicity() {
        let split = |len: usize, gso: u16| -> Vec<(usize, usize)> {
            let step = udp_gro_step(len, gso);
            let mut out = Vec::new();
            let mut off = 0usize;
            loop {
                let end = (off + step).min(len);
                out.push((off, end));
                off = end;
                if off >= len { break; }
            }
            out
        };
        assert_eq!(split(3600, 1200), vec![(0, 1200), (1200, 2400), (2400, 3600)]);
        assert_eq!(split(3000, 1200), vec![(0, 1200), (1200, 2400), (2400, 3000)]);
        assert_eq!(split(3000, 0), vec![(0, 3000)]);
        assert_eq!(split(800, 1200), vec![(0, 800)]);
        assert_eq!(split(0, 0), vec![(0, 0)]);
        assert_eq!(split(0, 1200), vec![(0, 0)]);

        // BlockChain::try_push_two must be all-or-nothing when data_cap_blocks is exceeded.
        let mut pool = BlockPool::new(1);
        let mut chain = crate::core::blocks::BlockChain::EMPTY;
        let fill = vec![0x11u8; BLOCK_SIZE - 16];
        assert!(chain.try_push_slice(&mut pool, &fill));
        let before_len = chain.len();
        // Header (9 B) fits in tail (16 B free), but header + body (1200 B) needs a 2nd block -> must fail atomically.
        assert!(!chain.try_push_two(&mut pool, &[0x22u8; 9], &[0x33u8; 1200]));
        assert_eq!(chain.len(), before_len, "failed try_push_two must not leave partial header bytes");
        // Fits within remaining 16 B -> succeeds completely.
        assert!(chain.try_push_two(&mut pool, &[0x22u8; 9], &[0x44u8; 7]));
        assert_eq!(chain.len(), BLOCK_SIZE);
        // Empty payload with 0 free fails cleanly without partial write.
        assert!(!chain.try_push_two(&mut pool, &[0x55u8; 7], &[]));
        assert_eq!(chain.len(), BLOCK_SIZE);
        chain.clear(&mut pool);
        assert_eq!(pool.live_blocks(), 0);
    }

    #[test]
    fn s5a_opus_t1_udp_pool_full_parks_and_wakes_without_stranding() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let (ci, _, cli_peer) = attach_ws_conn(&mut w, false);
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx_addr = tx.local_addr().unwrap();
        let (si, sg) = w.open_stream(ci, 7, STREAM_UDP, tx_addr.port()).unwrap();
        w.udp_open(si, sg, tx_addr);
        let rx_addr = sock::getsockname(w.udp_fds[si as usize]).unwrap();
        tx.connect(rx_addr).unwrap();

        // Exhaust all data blocks (as if sibling connections filled the pool; ci has 0 queued bytes).
        let mut hog = Vec::new();
        while let Some(b) = w.pool.alloc() { hog.push(b); }
        assert_eq!(w.user_tx_queued(ci), 0);

        // Queue 20 datagrams (> UDP_BATCH=16) so 4 remain in kernel rcvbuf when batch 1 hits pool_full.
        for i in 0u32..20 {
            tx.send(&i.to_le_bytes()).unwrap();
        }
        std::thread::sleep(Duration::from_millis(10));
        w.udp_read(si, sg);
        assert_eq!(w.streams[si as usize].park, Park::Parked, "T1: must park when pool_full with empty out");
        assert!(w.pool_waiters.iter().any(|&x| x == (si, sg)), "T1: must enqueue on pool_waiters");

        // Free sibling blocks and step WITHOUT injecting any new EPOLLIN event.
        for b in hog { w.pool.release(b); }
        w.wake_pool_waiters();
        w.step(Some(Duration::ZERO)).unwrap();
        assert_eq!(w.streams[si as usize].park, Park::Run, "T1: must unpark once pool frees");
        let mut wire = [0u8; 512];
        let got = match sock::read_into(cli_peer, &mut wire) {
            ReadOutcome::Bytes(n) => n,
            other => panic!("T1: remaining kernel-queued datagrams were stranded: {other:?}"),
        };
        assert!(got >= 4 * (2 + 5 + 4), "T1: expected remaining 4 datagrams delivered, got {got} bytes");

        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn s6a_tcp_cc_missing_bbr_log_level_and_udp_gso_latch() {
        assert_eq!(tcp_cc_missing_bbr_level(TcpCc::AutoBbr), Some(Level::Info));
        assert_eq!(tcp_cc_missing_bbr_level(TcpCc::Bbr), Some(Level::Warn));
        assert_eq!(tcp_cc_missing_bbr_level(TcpCc::System), None);

        #[cfg(target_os = "linux")]
        {
            let (mut w, lfd) = make_test_worker(128 * 1024);
            let (ci, _, cli_peer) = attach_ws_conn(&mut w, false);

            // 1. Unsupported kernel error (IPv4 UDP with SO_NO_CHECK=1 -> kernel rejects UDP_SEGMENT
            //    with EIO/EINVAL) must latch u_pmax = 0 and still deliver every datagram via send_batch.
            let rx_u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_u.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let (si, sg) = w.open_stream(ci, 9, STREAM_UDP, rx_u.local_addr().unwrap().port()).unwrap();
            w.udp_open(si, sg, rx_u.local_addr().unwrap());
            assert!(w.streams[si as usize].u_pmax > 0);
            let on: libc::c_int = 1;
            assert_eq!(
                unsafe { libc::setsockopt(w.udp_fds[si as usize], libc::SOL_SOCKET, libc::SO_NO_CHECK, &on as *const _ as *const libc::c_void, 4) },
                0
            );
            w.scratch.as_mut_slice()[..200].fill(0x5a);
            w.up_bufs[0].ranges[0] = (0, 100);
            w.up_bufs[0].ranges[1] = (100, 200);
            w.udp_flush(si, 0, 2);
            assert_eq!(w.streams[si as usize].u_pmax, 0, "GsoResult::Unsupported must latch u_pmax = 0");
            let mut got = [0u8; 256];
            assert_eq!(rx_u.recv(&mut got).unwrap(), 100);
            assert_eq!(rx_u.recv(&mut got).unwrap(), 100);
            // Second flush goes straight to send_batch with u_pmax == 0.
            w.udp_flush(si, 0, 2);
            assert_eq!(rx_u.recv(&mut got).unwrap(), 100);
            assert_eq!(rx_u.recv(&mut got).unwrap(), 100);

            // 2. Empty datagrams ([0, 0]) and trailing empty datagram ([100, 100, 0]) must bypass GSO
            //    so zero-length datagrams are never silently dropped.
            let rx_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            rx_udp.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
            let (si2, sg2) = w.open_stream(ci, 10, STREAM_UDP, rx_udp.local_addr().unwrap().port()).unwrap();
            w.udp_open(si2, sg2, rx_udp.local_addr().unwrap());
            let prev_pmax = w.streams[si2 as usize].u_pmax;
            assert!(prev_pmax > 0);
            w.up_bufs[0].ranges[0] = (0, 0);
            w.up_bufs[0].ranges[1] = (0, 0);
            w.udp_flush(si2, 0, 2);
            assert_eq!(rx_udp.recv(&mut got).unwrap(), 0);
            assert_eq!(rx_udp.recv(&mut got).unwrap(), 0);
            w.up_bufs[0].ranges[0] = (0, 100);
            w.up_bufs[0].ranges[1] = (100, 200);
            w.up_bufs[0].ranges[2] = (200, 200);
            w.udp_flush(si2, 0, 3);
            assert_eq!(rx_udp.recv(&mut got).unwrap(), 100);
            assert_eq!(rx_udp.recv(&mut got).unwrap(), 100);
            assert_eq!(rx_udp.recv(&mut got).unwrap(), 0);
            assert_eq!(w.streams[si2 as usize].u_pmax, prev_pmax);

            sock::close_raw_fd(cli_peer);
            sock::close_raw_fd(lfd);
        }
    }

    #[test]
    fn s6b_poll_engine_and_pass_conn_zc_safety() {
        // 1. PollEngine::ZEROCOPY is strictly false even with --tls-tx-zerocopy on.
        const { assert!(!crate::io::poll::PollEngine::ZEROCOPY); assert!(!TestEngine::ZEROCOPY); }
        let cfg = Arc::new(Config { tls_tx_zerocopy: TlsTxZc::On, ..Default::default() });
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let eng = crate::io::poll::PollEngine::new().unwrap();
        let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let w = Worker::new(0, eng, cfg.clone(), Arc::new(Limits::new(&cfg, 1024)), Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        assert_eq!(w.zc_worker_cap, 0, "PollEngine must never enable ZC");
        drop(w);
        sock::close_raw_fd(lfd);

        // 2. ConnState::Pass aliasing c.tls_slot on Ev::ERR must close cleanly without touching tls_sess.
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let (fd_a, fd_b) = TestEngine::socketpair().unwrap();
        let (ci, cg) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(fd_a, slot, Kind::Stream).unwrap();
        w.conns[ci as usize].fd = fd_a;
        w.conns[ci as usize].slot = slot;
        w.conns[ci as usize].state = ConnState::Pass;
        w.conns[ci as usize].tls_slot = 9999; // intentionally out-of-bounds for tls_sess
        w.conns[ci as usize].tflags = tflags::ZC_ACTIVE; // even if bit were somehow set, Pass guard blocks ZC
        w.live_conns += 1;
        assert!(!w.on_client_event(slot, Ev(Ev::ERR)));
        assert!(!w.conn_alive(ci, cg));
        sock::close_raw_fd(fd_b);
        sock::close_raw_fd(lfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s6b_epoll_zc_copied_mem_hard_and_orphan_cap_ttl() {
        if !sock::probe_so_zerocopy() { return; }
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let cfg = Arc::new(Config { tls_tx_zerocopy: TlsTxZc::On, ..Default::default() });
        let lim = Arc::new(Limits::new(&cfg, 1024));
        let eng = crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(4)).unwrap();
        let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let mut w = Worker::new(0, eng, cfg.clone(), lim, Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        w.zc_worker_cap = 4; // explicit small worker cap for deterministic orphan/cap checks
        w.bulk_end_us = u64::MAX; // direct sends below never yield: these streams have no socket slot for a later turn
        assert_eq!(w.zc_live_slots, 0, "idle worker must allocate 0 ZC buffers");

        let attach_tcp_tls = |w: &mut Worker<crate::io::epoll::EpollEngine>| -> (u32, u32, std::net::TcpStream) {
            let ls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let cli_peer = std::net::TcpStream::connect(ls.local_addr().unwrap()).unwrap();
            let (srv, _) = ls.accept().unwrap();
            srv.set_nonblocking(true).unwrap();
            cli_peer.set_nonblocking(true).unwrap();
            let fd = std::os::fd::IntoRawFd::into_raw_fd(srv);
            let (ci, cg) = w.alloc_conn();
            let slot = Slot::new(SlotKind::Client, ci, cg);
            w.engine.register(fd, slot, Kind::Stream).unwrap();
            let (sess, _) = tls::UserSession::new_test_tls13(&[0x42; 16], [0x11; 12]);
            let ts = w.alloc_tls(Session::User(Box::new(sess)));
            let c = &mut w.conns[ci as usize];
            c.fd = fd; c.slot = slot; c.state = ConnState::Ws; c.tls_slot = ts;
            c.set_flag(cflags::TLS | cflags::READABLE);
            w.live_conns += 1;
            (ci, cg, cli_peer)
        };

        // 1. Loopback ZC download: 1 transient COPIED keeps ZC alive (hysteresis); ZC_COPIED_LIMIT consecutive COPIEDs disable ZC.
        let (ci, cg, mut cli_peer) = attach_tcp_tls(&mut w);
        let (si, sg) = w.open_stream(ci, 1, STREAM_TCP, 80).unwrap();
        let (t_srv, t_cli) = TestEngine::socketpair().unwrap();
        let t_slot = Slot::new(SlotKind::Target, si, sg);
        w.streams[si as usize].state = StreamState::Open;
        w.streams[si as usize].set_flag(sflags::BULK);
        let payload = vec![0x77u8; 96 * 1024];
        let mut sink = [0u8; 32768];
        let mut drain_step = |w: &mut Worker<crate::io::epoll::EpollEngine>, peer: &mut std::net::TcpStream, want_copied: u64| {
            for _ in 0..40 {
                while matches!(std::io::Read::read(peer, &mut sink), Ok(n) if n > 0) {}
                let _ = w.step(Some(Duration::from_millis(5)));
                if w.stats.get(st::ZC_COPIED) >= want_copied && w.zc_inflight_len(ci) == 0 { break; }
            }
        };
        // Verify ZcTx streak resets cleanly on non-copied completions before hitting ZC_COPIED_LIMIT.
        let mut zt = tls::ZcTx::default();
        assert!(!zt.record_completion(true, 1, ZC_COPIED_LIMIT));
        assert!(!zt.record_completion(true, 2, ZC_COPIED_LIMIT));
        assert!(!zt.record_completion(false, 1, ZC_COPIED_LIMIT));
        assert_eq!(zt.copied_streak, 0, "clean ZC completion must reset copied_streak");
        assert!(!zt.record_completion(true, 3, ZC_COPIED_LIMIT));
        assert!(zt.record_completion(true, 1, ZC_COPIED_LIMIT), "4 consecutive copied completions must disable ZC");
        let _ = sock::send_flags(t_cli, &payload, 0);
        let _ = w.user_tls_tx_target(si, sg, t_srv, t_slot);
        let zc_sends_1 = w.stats.get(st::ZC_SENDS);
        if zc_sends_1 > 0 {
            drain_step(&mut w, &mut cli_peer, 1);
            assert!(w.conn_alive(ci, cg), "non-fatal ZC Ev::ERR must never close the connection");
            assert_eq!(w.conns[ci as usize].tflags & tflags::ZC_DISABLED, 0, "1 transient COPIED must not kill ZC");
            for k in 2..=ZC_COPIED_LIMIT as u64 {
                let _ = sock::send_flags(t_cli, &payload, 0);
                let _ = w.user_tls_tx_target(si, sg, t_srv, t_slot);
                drain_step(&mut w, &mut cli_peer, k);
            }
            assert_ne!(w.conns[ci as usize].tflags & tflags::ZC_DISABLED, 0, "4 consecutive COPIEDs must auto-disable ZC");
            assert!(w.stats.get(st::ZC_COPIED) >= 1, "at least one copied errqueue notification must be counted");
            assert_eq!(w.zc_inflight_len(ci), 0, "completed slots must be reclaimed");
            let zc_before_plain = w.stats.get(st::ZC_SENDS);
            let _ = sock::send_flags(t_cli, &payload, 0);
            let _ = w.user_tls_tx_target(si, sg, t_srv, t_slot);
            assert_eq!(w.stats.get(st::ZC_SENDS), zc_before_plain, "disabled conn must use plain send");
        }
        sock::close_raw_fd(t_srv);
        sock::close_raw_fd(t_cli);

        // 2. MEM_SOFT evicts idle zc_free buffers AND forces user_tls_tx_target onto plain send.
        w.evict_zc_idle();
        assert_eq!(w.zc_live_slots, 0);
        let zb = sock::ZcBuf::new().unwrap();
        w.zc_live_slots += 1;
        w.zc_free.push(zb);
        w.mem_soft_active = true;
        w.evict_zc_idle();
        assert_eq!((w.zc_free.len(), w.zc_live_slots), (0, 0), "MEM_SOFT must drop idle ZC buffers");
        let (ci_s, _, _peer_s) = attach_tcp_tls(&mut w);
        let (si_s, sg_s) = w.open_stream(ci_s, 1, STREAM_TCP, 80).unwrap();
        let (ts_srv, ts_cli) = TestEngine::socketpair().unwrap();
        let ts_slot = Slot::new(SlotKind::Target, si_s, sg_s);
        w.streams[si_s as usize].state = StreamState::Open;
        w.streams[si_s as usize].set_flag(sflags::BULK);
        let zc_before_soft = w.stats.get(st::ZC_SENDS);
        let _ = sock::send_flags(ts_cli, &payload, 0);
        let _ = w.user_tls_tx_target(si_s, sg_s, ts_srv, ts_slot);
        assert_eq!(w.stats.get(st::ZC_SENDS), zc_before_soft, "MEM_SOFT must take plain path without ZC send");
        assert_eq!(w.zc_live_slots, 0, "MEM_SOFT must allocate 0 new ZC slots");
        sock::close_raw_fd(ts_srv);
        sock::close_raw_fd(ts_cli);
        w.close_client(ci_s);
        w.mem_soft_active = false;
        w.close_client(ci);
        drop(cli_peer);

        // 3. Graceful two-way FIN Closing + Ev(ERR|HUP|IN|RDHUP|OUT) with SO_ERROR==0 waits for ZC ACK, no RST.
        let (ci_g, cg_g, peer_g) = attach_tcp_tls(&mut w);
        let ts_g = w.conns[ci_g as usize].tls_slot;
        let slot_g = w.conns[ci_g as usize].slot;
        let fd_g = w.conns[ci_g as usize].fd;
        w.conns[ci_g as usize].state = ConnState::Closing;
        w.conns[ci_g as usize].set_flag(cflags::SHUT_WR | cflags::RDHUP);
        w.conns[ci_g as usize].tflags |= tflags::ZC_ACTIVE | tflags::NOTIFIED;
        let _ = peer_g.shutdown(std::net::Shutdown::Write);
        sock::shutdown_write(fd_g);
        let bg = sock::ZcBuf::new().unwrap();
        w.zc_live_slots += 1;
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts_g as usize) {
            u.tx.zc.inflight.push(tls::ZcInflight { id: 0, sent_ms: w.now_ms, buf: bg });
        }
        let orphans_before = w.stats.get(st::ZC_ORPHANS);
        let _ = w.on_client_event(slot_g, Ev(Ev::ERR | Ev::HUP | Ev::IN | Ev::RDHUP | Ev::OUT));
        assert!(w.conn_alive(ci_g, cg_g), "graceful HUP with SO_ERROR==0 must wait for inflight ZC");
        assert_eq!(w.stats.get(st::ZC_ORPHANS), orphans_before, "graceful HUP must not RST/orphan inflight ZC");
        // Now simulate ZC ACK draining the last inflight buffer; subsequent ERR|HUP finishes closing cleanly.
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts_g as usize) {
            u.tx.zc.complete_range(0, 0, |zb| { w.zc_free.push(zb); });
        }
        let _ = w.on_client_event(slot_g, Ev(Ev::ERR | Ev::HUP));
        assert!(!w.conn_alive(ci_g, cg_g), "Closing conn must finish cleanly once ZC inflight drains");
        assert_eq!(w.stats.get(st::ZC_ORPHANS), orphans_before, "clean completion must record 0 orphans");
        w.evict_zc_idle();
        drop(peer_g);

        // 4. Abrupt close with in-flight ZC slots: SO_LINGER+munmap + orphan cap + TTL expiry.
        let (ci2, _, _peer2) = attach_tcp_tls(&mut w);
        let ts2 = w.conns[ci2 as usize].tls_slot;
        w.conns[ci2 as usize].tflags |= tflags::ZC_ACTIVE;
        for id in 0..4u32 {
            let b = sock::ZcBuf::new().unwrap();
            w.zc_live_slots += 1;
            if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts2 as usize) {
                u.tx.zc.inflight.push(tls::ZcInflight { id, sent_ms: w.now_ms, buf: b });
            }
        }
        w.close_client(ci2);
        assert_eq!(w.zc_live_slots, 0, "all unacked slots must be unmapped on abrupt close");
        assert_eq!(w.zc_orphan_slots, 4, "orphan budget must charge all 4 unacked slots");
        assert_eq!(w.stats.get(st::ZC_ORPHANS), 4);
        // Orphan cap filled (4 / 4): a new conn cannot allocate any ZC slot until TTL expires!
        let (ci3, _, _peer3) = attach_tcp_tls(&mut w);
        let ts3 = w.conns[ci3 as usize].tls_slot;
        assert!(w.try_take_zc_buf(ci3, ts3).is_none(), "orphan cap must block new ZC slots until TTL expires");
        w.now_ms += ZC_ORPHAN_TTL_MS;
        w.expire_zc_orphans();
        assert_eq!(w.zc_orphan_slots, 0, "orphan slots must release after TTL");
        let zb_ok = w.try_take_zc_buf(ci3, ts3).expect("ZC slot available again after TTL");
        w.return_zc_buf(zb_ok);
        w.close_client(ci3);
        w.shutdown_all();
        assert_eq!(w.zc_live_slots, 0);
        sock::close_raw_fd(lfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t3_zc_copied_counts_per_send_across_coalesced_range() {
        if !sock::probe_so_zerocopy() { return; }
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let cfg = Arc::new(Config { tls_tx_zerocopy: TlsTxZc::On, ..Default::default() });
        let lim = Arc::new(Limits::new(&cfg, 1024));
        let eng = crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(4)).unwrap();
        let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let mut w = Worker::new(0, eng, cfg.clone(), lim, Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        w.zc_worker_cap = 8;

        let ls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cli_peer = std::net::TcpStream::connect(ls.local_addr().unwrap()).unwrap();
        let (srv, _) = ls.accept().unwrap();
        srv.set_nonblocking(true).unwrap();
        cli_peer.set_nonblocking(true).unwrap();
        let fd = std::os::fd::IntoRawFd::into_raw_fd(srv);
        sock::set_zerocopy(fd).unwrap();
        let (ci, _) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, 1);
        w.engine.register(fd, slot, Kind::Stream).unwrap();
        let (sess, _) = tls::UserSession::new_test_tls13(&[0x42; 16], [0x11; 12]);
        let ts = w.alloc_tls(Session::User(Box::new(sess)));
        let c = &mut w.conns[ci as usize];
        c.fd = fd; c.slot = slot; c.state = ConnState::Ws; c.tls_slot = ts;
        c.set_flag(cflags::TLS | cflags::READABLE);
        c.tflags |= tflags::ZC_ACTIVE;
        w.live_conns += 1;

        // Issue 3 back-to-back loopback MSG_ZEROCOPY sends before draining MSG_ERRQUEUE so Linux
        // coalesces their SO_EE_CODE_ZEROCOPY_COPIED completions into one [0..=2] range (on kernels
        // that do not coalesce, each cmsg carries done==1 and the sum still verifies exact 3 == sent).
        let mut sent = 0u64;
        for _ in 0..3 {
            let mut zb = sock::ZcBuf::new().unwrap();
            zb.as_mut_slice()[..4096].fill(0x55);
            if let sock::ZcSend::Sent(n) = sock::send_zc(fd, &zb.as_slice()[..4096]) {
                assert_eq!(n, 4096);
                if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) {
                    let id = u.tx.zc.next_id;
                    u.tx.zc.next_id = id.wrapping_add(1);
                    u.tx.zc.inflight.push(tls::ZcInflight { id, sent_ms: w.now_ms, buf: zb });
                    w.zc_live_slots += 1;
                    sent += 1;
                }
            }
        }
        assert_eq!(sent, 3);
        let mut sink = [0u8; 16384];
        for _ in 0..40 {
            while matches!(std::io::Read::read(&mut cli_peer, &mut sink), Ok(n) if n > 0) {}
            w.drain_zc_errqueue(ci);
            if w.zc_inflight_len(ci) == 0 { break; }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(w.zc_inflight_len(ci), 0, "all 3 ZC buffers must be reclaimed");
        assert_eq!(w.stats.get(st::ZC_COPIED), 3, "ZC_COPIED must count per-send done (3), not 1 per cmsg");
        w.shutdown_all();
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn default_motd_and_server_header_wire() {
        let ver_tag = format!("finalwisp/{}", crate::config::VERSION);
        let want_srv = format!("\r\nServer: {ver_tag}\r\n");
        let req_v2 = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: wisp-v2\r\n\r\n";
        let req_get = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let req_bad = b"POST / HTTP/1.1\r\nHost: x\r\n\r\n";
        let run_one = |cfg: Config, req: &[u8]| -> Vec<u8> {
            let lim = Arc::new(Limits::new(&cfg, 1024));
            let eng = TestEngine::new().unwrap();
            let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
            let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
            let mut w = Worker::new(0, eng, Arc::new(cfg), lim, Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();
            let (ci, _, cli) = attach_ws_conn(&mut w, false);
            w.conns[ci as usize].state = ConnState::Http;
            let hs = w.http_bufs.len() as u32;
            w.http_bufs.push(Some(HttpScratch { conn_idx: ci, conn_gen: w.conns[ci as usize].gen, buf: req.to_vec(), deadline_ms: 60_000 }));
            w.conns[ci as usize].http_slot = hs;
            assert!(w.try_handle_http(ci));
            let mut buf = [0u8; 1024];
            let n = match sock::read_into(cli, &mut buf) { ReadOutcome::Bytes(n) => n, other => panic!("{other:?}") };
            sock::close_raw_fd(cli);
            w.shutdown_all();
            sock::close_raw_fd(lfd);
            buf[..n].to_vec()
        };

        // Default config: 101 has Server header + INFO carries default finalwisp/<ver> MOTD; 200 & 400 carry Server header.
        let r101 = run_one(Config { workers: 1, ..Default::default() }, req_v2);
        let hdr_end = r101.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdr = std::str::from_utf8(&r101[..hdr_end + 2]).unwrap();
        assert!(hdr.starts_with("HTTP/1.1 101 ") && hdr.contains(&want_srv), "{hdr}");
        let ws_body = &r101[hdr_end + 6..]; // 2-byte WS binary frame header for <126 B payload
        assert_eq!(ws_body, wisp::build_info(true, false, false, Some(&ver_tag)).0.as_slice());

        let r200 = String::from_utf8(run_one(Config { workers: 1, ..Default::default() }, req_get)).unwrap();
        let body200 = format!("{ver_tag}: this is a Wisp server\n");
        assert!(r200.starts_with("HTTP/1.1 200 OK\r\n") && r200.contains(&want_srv));
        assert!(r200.contains("Content-Type: text/plain\r\n"));
        assert!(r200.contains(&format!("Content-Length: {}\r\n", body200.len())) && r200.ends_with(&body200), "{r200}");

        let r400 = String::from_utf8(run_one(Config { workers: 1, ..Default::default() }, req_bad)).unwrap();
        assert!(r400.starts_with("HTTP/1.1 400 ") && r400.contains(&want_srv), "{r400}");

        // Disabled overrides: --no-motd + --no-server-header omit both.
        let off = || Config { workers: 1, motd: None, server_header: false, ..Default::default() };
        let r101_off = run_one(off(), req_v2);
        let end_off = r101_off.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        assert!(!std::str::from_utf8(&r101_off[..end_off]).unwrap().contains("Server:"));
        assert_eq!(&r101_off[end_off + 6..], wisp::build_info(true, false, false, None).0.as_slice());
        let r200_off = String::from_utf8(run_one(off(), req_get)).unwrap();
        assert!(!r200_off.contains("Server:") && r200_off.ends_with("finalwisp: this is a Wisp server\n"), "{r200_off}");
        let r400_off = String::from_utf8(run_one(off(), req_bad)).unwrap();
        assert!(!r400_off.contains("Server:"), "{r400_off}");
    }

    #[test]
    fn t3_worker_listener_bbr_inheritance_and_fallback() {
        let bbr = sock::bbr_available();
        let make = |cc: TcpCc, lfd: RawFd| {
            let cfg = Config { workers: 1, tcp_cc: cc, ..Default::default() };
            let lim = Arc::new(Limits::new(&cfg, 1024));
            let eng = TestEngine::new().unwrap();
            let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
            Worker::new(0, eng, Arc::new(cfg), lim, Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap()
        };

        // 1. AutoBbr and System never enable listener_bbr even when BBR is available in kernel.
        let (l_plain, _) = sock::bind_tcp_listener_opts("127.0.0.1:0".parse().unwrap(), 4, false, false).unwrap();
        let (l_bbr, _) = sock::bind_tcp_listener_opts("127.0.0.1:0".parse().unwrap(), 4, false, bbr).unwrap();
        let w_auto = make(TcpCc::AutoBbr, l_bbr);
        assert!(!w_auto.listener_bbr, "AutoBbr must not treat listener as unconditionally BBR");
        let w_sys = make(TcpCc::System, l_bbr);
        assert!(!w_sys.listener_bbr && !w_sys.bbr_enabled);

        // 2. TcpCc::Bbr on a BBR listener sets listener_bbr = true and increments BBR_SET without per-accept setsockopt;
        //    Unix connections never bump BBR_SET.
        let mut w_inh = make(TcpCc::Bbr, l_bbr);
        assert_eq!(w_inh.listener_bbr, bbr);
        if bbr {
            let (ci_tcp, _, cli_tcp) = attach_ws_conn(&mut w_inh, false);
            w_inh.maybe_init_wan_cc(ci_tcp, true, false);
            assert_eq!(w_inh.stats.get(st::BBR_SET), 1);
            let (ci_ux, _, cli_ux) = attach_ws_conn(&mut w_inh, false);
            w_inh.conns[ci_ux as usize].xflags |= xflags::IS_UNIX;
            w_inh.maybe_init_wan_cc(ci_ux, false, false);
            assert_eq!(w_inh.stats.get(st::BBR_SET), 1, "Unix connections must not count BBR_SET");
            sock::close_raw_fd(cli_tcp);
            sock::close_raw_fd(cli_ux);
        }

        // 3. Fallback: TcpCc::Bbr with a plain non-BBR listener keeps listener_bbr = false (unless system default is bbr).
        let w_fb = make(TcpCc::Bbr, l_plain);
        assert_eq!(w_fb.listener_bbr, bbr && sock::listener_inherits_bbr(l_plain));
        drop((w_auto, w_sys, w_inh, w_fb));
        sock::close_raw_fd(l_bbr);
        sock::close_raw_fd(l_plain);
    }

    /// Every fd is taken and some of them sit idle in another worker's pool: a stream gets one of those instead of 0x49.
    /// A worker that never answers costs one bounded wait, not one per stream.
    #[cfg(target_os = "linux")]
    #[test]
    fn last_fds_come_from_other_workers_idle_pools() {
        let cfg = Arc::new(Config { workers: 2, allow_loopback: true, ..Default::default() });
        let lim = Arc::new(Limits::new(&cfg, 32));
        let mut engs: Vec<_> = (0..2).map(|_| crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(2)).unwrap()).collect();
        let ctrls: Vec<_> = (0..2).map(|_| Arc::new(WorkerControl::new())).collect();
        let acc = Arc::new(AcceptCoordinator::new(engs.iter().map(|e| e.waker()).collect(), 10).with_controls(ctrls.clone()));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let ls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = match ls.local_addr().unwrap() { SocketAddr::V4(v4) => (*v4.ip(), v4.port()), _ => unreachable!() };
        let new = |id: usize, eng| Worker::new(id, eng, cfg.clone(), lim.clone(), ctrls[id].clone(), acc.clone(), Arc::new(AtomicBool::new(false)), lfd).unwrap();
        // Six idle pooled sockets (the first release of a destination is only remembered).
        let fill = |w: &mut Worker<crate::io::epoll::EpollEngine>| {
            let held: Vec<_> = (0..7).map(|_| {
                let t = w.engine.target_open(Family::V4, Some(dst)).unwrap();
                let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(dst));
                (t, ls.accept().unwrap().0)
            }).collect();
            for (t, _peer) in held { w.engine.target_release(t, Release::Recycle); }
            w.engine.pool_evict(w.engine.pool_len() - 6, u64::MAX);
            assert_eq!(w.engine.pool_len(), 6);
            assert!(lim.fd_acquire(6));
            lim.fd_gate().note_pooled();
        };
        let ((tx, rx), (go, wait)) = (std::sync::mpsc::channel(), std::sync::mpsc::channel());
        let (e1, e0) = (engs.pop().unwrap(), engs.pop().unwrap());
        let mut w0 = new(0, e0);
        std::thread::scope(|s| {
            s.spawn(|| {
                let (mut w1, tx, wait) = (new(1, e1), tx, wait);
                fill(&mut w1);
                tx.send(()).unwrap();
                let end = Instant::now() + Duration::from_secs(5); // a failure must not hang the scope
                while w1.engine.pool_len() > 0 && Instant::now() < end { w1.step(Some(Duration::from_millis(50))).unwrap(); }
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                fill(&mut w1);
                tx.send(()).unwrap();
                let _ = wait.recv_timeout(Duration::from_secs(5)); // "stuck": it runs no turn until the end
            });
            rx.recv().unwrap();
            assert!(lim.fd_acquire(32 - 6), "live streams hold all the rest");
            let end = Instant::now() + Duration::from_secs(5);
            for _ in 0..6 { // a busy test host may run worker 1 later than a stream waits
                while !w0.try_fd_acquire_evict(true) { assert!(Instant::now() < end, "refused while another worker held idle sockets"); }
            }
            w0.fd_no_wait_ms = 0;
            assert_eq!(lim.live_fds(), 32);
            assert!(!w0.acquire_stream_fd(), "nothing idle is left");
            assert_eq!(lim.fd_gate().refusals()[1], 1);

            lim.fd_release(6);
            go.send(()).unwrap();
            rx.recv().unwrap();
            let t0 = Instant::now();
            assert!(!w0.acquire_stream_fd(), "worker 1 is stuck");
            assert!(t0.elapsed() >= FD_PURGE_WAIT);
            let t0 = Instant::now();
            for _ in 0..100 { assert!(!w0.acquire_stream_fd()); }
            assert!(t0.elapsed() < FD_PURGE_WAIT * 25, "waited for a stuck worker each time: {:?}", t0.elapsed());
            go.send(()).unwrap();
        });
        lim.fd_release(32 - 6);
        drop(w0);
        assert_eq!(lim.live_fds(), 0);
        sock::close_raw_fd(lfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t1_fd_pressure_evicts_idle_pool_on_sweep() {
        use std::io::{Read, Write};
        // usable=16 with fd_admission=true -> admit_high=14, admit_low=13.
        let cfg = Arc::new(Config { workers: 1, fd_admission: true, ..Default::default() });
        let lim = Arc::new(Limits::new(&cfg, 16));
        let eng = crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(2)).unwrap();
        let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let mut w = Worker::new(0, eng, cfg, lim.clone(), Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        // Establish and recycle 2 target sockets against the same endpoint (probation + 2 pooled).
        let ls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dst = match ls.local_addr().unwrap() { SocketAddr::V4(v4) => (*v4.ip(), v4.port()), _ => unreachable!() };
        let mut accepted = Vec::new();
        for _ in 0..3 {
            assert!(lim.fd_acquire(1));
            let t = w.engine.target_open(Family::V4, Some(dst)).unwrap();
            let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from((dst.0, dst.1)));
            let (mut srv, _) = ls.accept().unwrap();
            let mut b = [0u8; 4];
            let _ = sock::send_flags(t.fd(), b"hi", 0);
            srv.read_exact(&mut b[..2]).unwrap();
            srv.write_all(b"ok").unwrap();
            let mut r = [0u8; 4];
            for _ in 0..20 {
                if matches!(sock::read_into(t.fd(), &mut r), ReadOutcome::Bytes(2)) { break; }
                std::thread::sleep(Duration::from_millis(2));
            }
            let rel = w.engine.target_release(t, Release::Recycle);
            if !matches!(rel, Released::Pooled) { lim.fd_release(1); }
            accepted.push(srv);
        }
        let mut evs = Vec::new();
        w.engine.poll(Some(Duration::ZERO), &mut evs).unwrap();
        let pooled = w.engine.pool_len();
        assert!(pooled >= 2, "expected >=2 pooled target sockets, got {pooled}");
        let held_other = 14usize.saturating_sub(lim.live_fds());
        assert!(lim.fd_acquire(held_other), "acquire up to admit_high=14");
        assert!(lim.fd_admission_paused(), "admission must be paused at 14/16");
        assert!(lim.fd_under_pressure());

        // 50 ms periodic sweep must evict idle pooled sockets, releasing permits and unpausing admission.
        w.now_ms += SWEEP_INTERVAL_MS;
        w.run_periodic_sweep();
        assert_eq!(w.engine.pool_len(), 0, "idle target pool must be evicted under FdGate pressure");
        assert_eq!(lim.live_fds(), held_other, "evicted pool permits must be released back to FdGate");
        assert!(!lim.fd_admission_paused(), "evicting idle pool must drop live_fds below admit_low and unpause admission");

        // Under pressure a finished stream's socket closes and gives its fd back at once instead of joining the pool;
        // without pressure the same release pools it.
        for pressure in [true, false] {
            let extra = pressure as usize; // 12 held + this socket (+ 1) against admit_low = 13
            if !pressure { lim.fd_release(1); }
            assert!(lim.fd_acquire(1));
            assert_eq!(lim.fd_under_pressure(), pressure);
            let t = w.engine.target_open(Family::V4, Some(dst)).unwrap();
            let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(dst));
            accepted.push(ls.accept().unwrap().0);
            let (si, sg) = w.alloc_stream();
            w.install_stream_target(si, sg, t, Family::V4);
            w.streams[si as usize].set_flag(sflags::HAS_WRITTEN);
            assert!(w.streams[si as usize].recycle_eligible());
            w.release_stream_socket(si, None, true);
            assert_eq!((w.engine.pool_len(), lim.live_fds()), (1 - extra, 12));
        }
        // Memory pressure alone does the same.
        w.mem_soft_active = true;
        w.shed_idle_fds();
        assert_eq!((w.engine.pool_len(), lim.live_fds(), lim.fd_under_pressure()), (0, 11, false));
        assert!(lim.fd_acquire(1));
        let t = w.engine.target_open(Family::V4, Some(dst)).unwrap();
        let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(dst));
        accepted.push(ls.accept().unwrap().0);
        let (si, sg) = w.alloc_stream();
        w.install_stream_target(si, sg, t, Family::V4);
        w.streams[si as usize].set_flag(sflags::HAS_WRITTEN);
        w.release_stream_socket(si, None, true);
        assert_eq!((w.engine.pool_len(), lim.live_fds()), (0, 11));
        assert!(lim.fd_acquire(2));

        lim.fd_release(held_other);
        drop(accepted);
        w.shutdown_all();
        sock::close_raw_fd(lfd);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t1_wss_rcvlowat_hysteresis_and_clean_reset() {
        let (mut w, lfd) = make_test_worker(128 * 1024);
        let ls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _cli_peer = std::net::TcpStream::connect(ls.local_addr().unwrap()).unwrap();
        let (srv, _) = ls.accept().unwrap();
        srv.set_nonblocking(true).unwrap();
        let fd = std::os::fd::IntoRawFd::into_raw_fd(srv);
        let (ci, cg) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(fd, slot, Kind::Stream).unwrap();
        let (sess, mut cli_tx) = tls::UserSession::new_test_tls13(&[0x33; 16], [0x22; 12]);
        let ts = w.alloc_tls(Session::User(Box::new(sess)));
        let c = &mut w.conns[ci as usize];
        c.fd = fd; c.slot = slot; c.state = ConnState::Ws; c.tls_slot = ts;
        c.set_flag(cflags::TLS | cflags::READABLE);
        w.live_conns += 1;

        let cur_lowat = |w: &Worker<TestEngine>| match w.tls_sess.get(ts as usize) {
            Some(Some(Session::User(u))) => u.rx.rcvlowat_val,
            _ => 0,
        };
        // 1. Normal 2-chunk WAN partial split (pw=2) or sub-4 KiB tail (pw=3, missing=3000) keeps SO_RCVLOWAT at 1.
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) { u.rx.partial_wakeups = 2; }
        w.apply_partial_lowat(ci, false, 10_000, 16_645);
        assert_eq!(cur_lowat(&w), 1, "pw=2 must not churn SO_RCVLOWAT on normal 2-chunk WAN reads");
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) { u.rx.partial_wakeups = 3; }
        w.apply_partial_lowat(ci, false, 3_000, 16_645);
        assert_eq!(cur_lowat(&w), 1, "sub-4 KiB remainder must not churn SO_RCVLOWAT");

        // 2. Trickle / multi-segment partial (pw=3, missing=12_000) arms SO_RCVLOWAT=12_000;
        //    next partial record with missing=14_000 in [cur, 2*cur] reuses 12_000 without setsockopt churn.
        w.apply_partial_lowat(ci, false, 12_000, 16_645);
        assert_eq!(cur_lowat(&w), 12_000);
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) { u.rx.partial_wakeups = 1; }
        w.apply_partial_lowat(ci, false, 14_000, 16_645);
        assert_eq!(cur_lowat(&w), 12_000, "consecutive partial in hysteresis band must keep SO_RCVLOWAT");

        // 3. Record-aligned completion (rem==0) resets cleanly to 1 so tiny Wisp PONG/interactive frames never stall.
        let mut rec = vec![0u8; tls::TLS_TX_SLOT_MAX];
        let plain_len = 10_000usize;
        let hdr = [0x82u8, 0xfe, ((plain_len - 8) >> 8) as u8, ((plain_len - 8) & 0xff) as u8, 0, 0, 0, 0];
        rec[5..5 + 8].copy_from_slice(&hdr);
        rec[5 + 8] = PKT_DATA;
        let wlen = cli_tx.seal_slot(tls::REC_APPDATA, &mut rec, plain_len).unwrap();
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + wlen].copy_from_slice(&rec[..wlen]);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + wlen);
        assert_eq!(cur_lowat(&w), 1, "rem==0 must reset SO_RCVLOWAT to 1 so PONG/interactive frames wake immediately");

        // 4. Tier C kernel_hold (under memory pressure) still arms exact target immediately even below 4 KiB.
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) { u.rx.kernel_hold = true; u.rx.partial_wakeups = 1; }
        w.apply_partial_lowat(ci, false, 2_000, 16_645);
        assert_eq!(cur_lowat(&w), 2_000, "Tier C kernel_hold must still arm exact lowat immediately");
        w.apply_partial_lowat(ci, true, 2_000, 16_645);
        assert_eq!(cur_lowat(&w), 1, "Closing must always reset SO_RCVLOWAT to 1");

        w.shutdown_all();
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn b1_slow_client_target_rcvbuf_bounds_and_ttl() {
        assert_eq!(slow_target_rcvbuf_for_rate(0), None);
        assert_eq!(slow_target_rcvbuf_for_rate(125_000), Some(256 * 1024));
        assert_eq!(slow_target_rcvbuf_for_rate(600_000), Some(300_000));
        assert_eq!(slow_target_rcvbuf_for_rate(849_999), Some(424_999));
        assert_eq!(slow_target_rcvbuf_for_rate(850_000), None);
        assert_eq!(slow_target_rcvbuf_for_rate(125_000_000), None);

        // Verify ConnWan rate cache, Unix/!DOWN_ACTIVE bypass, small-budget precedence, and 10 s TTL expiry.
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let cfg = Config { workers: 1, ..Default::default() };
        let lim = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let acc = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let mut w = Worker::new(0, eng, Arc::new(cfg), lim, Arc::new(WorkerControl::new()), acc, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (ci, _, cli) = attach_ws_conn(&mut w, false);
        w.now_ms = 1_000;
        assert_eq!(w.slow_client_target_rcvbuf(ci), None, "no DOWN_ACTIVE yet");

        w.conns[ci as usize].set_flag(cflags::DOWN_ACTIVE);
        let wi = w.ensure_conn_wan(ci);
        {
            let cw = w.conn_wan[wi as usize].as_mut().unwrap();
            cw.client_rate = 125_000;
            cw.client_rate_ms = 1_000;
            cw.client_rate_set_ms = 1_000;
        }
        assert_eq!(w.slow_client_target_rcvbuf(ci), Some(256 * 1024));
        w.conns[ci as usize].xflags |= xflags::IS_UNIX;
        assert_eq!(w.slow_client_target_rcvbuf(ci), None, "Unix peers skip TCP delivery_rate");
        w.conns[ci as usize].xflags &= !xflags::IS_UNIX;
        // After > 10 s without a fresh non-app-limited sample, cached slow rate expires cleanly.
        w.now_ms = 12_000;
        assert_eq!(w.slow_client_target_rcvbuf(ci), None);
        assert_eq!(w.conn_wan[wi as usize].as_ref().unwrap().client_rate, 0);
        drop(w);
        sock::close_raw_fd(cli);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f2_stale_paused_carry_closed_after_4x_stall_resumes_peers() {
        let mut cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        cfg.pend_worker_cap = BLOCK_SIZE;
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        let (ci_a, cg_a, peer_a) = attach_ws_conn(&mut w, false);
        let (ci_b, cg_b, peer_b) = attach_ws_conn(&mut w, false);
        w.now_ms = 1_000;
        assert!(w.store_carry_from_scratch(ci_a, 0, 4));
        w.set_mpaused(ci_a, cg_a);
        w.set_mpaused(ci_b, cg_b);
        assert_eq!(w.pend_total, BLOCK_SIZE);

        // Before 4 * stall_ms: paused carry connection is still protected.
        w.now_ms = 1_000 + (w.cfg.pend_stall_ms as u64) * 3;
        w.run_periodic_sweep();
        assert!(w.conn_alive(ci_a, cg_a), "paused carry conn must survive < 4*stall_ms");
        assert!(w.conns[ci_b as usize].has_flag(cflags::MPAUSED));

        // At 4 * stall_ms: stale paused carry conn is closed, releasing pend_total and resuming peer B.
        w.now_ms = 1_000 + (w.cfg.pend_stall_ms as u64) * 4;
        w.run_periodic_sweep();
        assert!(!w.conn_alive(ci_a, cg_a), "stale paused carry conn must close at 4*stall_ms");
        assert_eq!(w.pend_total, 0);
        assert!(w.conn_alive(ci_b, cg_b));
        assert!(!w.conns[ci_b as usize].has_flag(cflags::MPAUSED), "healthy peer must resume after stale carry conn closes");

        w.shutdown_all();
        sock::close_raw_fd(peer_a);
        sock::close_raw_fd(peer_b);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f3_no_permanent_hpaused_on_rejected_or_failed_append() {
        let mut cfg = Config { workers: 1, allow_loopback: true, public_preset: true, ..Default::default() };
        cfg.pend_stream_cap = 2 * BLOCK_SIZE;
        cfg.pend_conn_cap = 2 * BLOCK_SIZE;
        cfg.pend_worker_cap = 2 * BLOCK_SIZE;
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        let (ci, cg, cli_peer) = attach_ws_conn(&mut w, false);

        // 1. check_pend_caps_before_append rejects on later worker hard cap -> must NEVER set HPAUSED.
        let (si1, sg1, tgt1) = attach_bulk_stream(&mut w, ci, 1);
        w.streams[si1 as usize].since = 129;
        w.streams[si1 as usize].allow = 128;
        w.pend_total = w.cfg.pend_worker_cap + PAUSE_SLACK;
        assert!(!w.check_pend_caps_before_append(si1, sg1, 2 * BLOCK_SIZE));
        assert!(!w.stream_alive(si1, sg1));
        assert!(w.conn_alive(ci, cg));
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED | cflags::MPAUSED), "rejected append must not leave HPAUSED/MPAUSED");
        w.pend_total = 0;

        // 2. store_pend with !ok while paused must recheck and clear HPAUSED.
        let (si2, sg2, tgt2) = attach_bulk_stream(&mut w, ci, 2);
        w.set_hpaused(ci);
        assert!(!w.store_pend(si2, sg2, crate::core::blocks::BlockChain::EMPTY, false, 0, None));
        assert!(!w.stream_alive(si2, sg2));
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED), "store_pend(!ok) must clear stale HPAUSED");

        // 3. close_stream with acct == 0 while HPAUSED must recheck and clear HPAUSED.
        let (si3, sg3, tgt3) = attach_bulk_stream(&mut w, ci, 3);
        w.set_hpaused(ci);
        w.close_stream(si3, sg3, Some(CLOSE_THROTTLED));
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED), "close_stream(acct==0) must clear stale HPAUSED");

        // 4. udp_send on pool-full try_push_slice failure must recheck and clear HPAUSED.
        let (si4, _sg4) = w.open_stream(ci, 4, STREAM_UDP, 53).unwrap();
        let mut held_blocks = Vec::new();
        while let Some(b) = w.pool.alloc() { held_blocks.push(b); }
        w.set_hpaused(ci);
        w.udp_send(si4, Src::Bytes(&[0x42; 64]));
        assert!(!w.conns[ci as usize].has_flag(cflags::HPAUSED), "udp_send(!try_push_slice) must clear stale HPAUSED");
        for b in held_blocks { w.pool.release(b); }

        w.shutdown_all();
        for fd in [tgt1, tgt2, tgt3, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn t1_f4_tls_partial_cap_enforced_and_short_header_completes_in_ct_small() {
        let (mut w, lfd) = test_worker();
        w.pool = BlockPool::new(crate::core::blocks::CTRL_RESERVE_BLOCKS * 2 + 16);
        let cap = w.tls_ct_block_cap();
        assert_eq!(cap, 20);
        let mut conns = Vec::new();
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + 1024].fill(0x17);
        for _ in 0..cap {
            let c = attach_user_tls_conn(&mut w, ConnState::Ws);
            assert!(w.store_user_ct_partial(c.0, SCRATCH_HEADROOM_TLS, 1024, 16_406, false));
            conns.push(c);
        }
        assert_eq!(w.tls_ct_blocks, cap);

        // 1. Next connection exceeding tls_ct_block_cap MUST close unconditionally (never bypass cap).
        let (ci_over, cg_over, peer_over, _) = attach_user_tls_conn(&mut w, ConnState::Ws);
        assert!(!w.store_user_ct_partial(ci_over, SCRATCH_HEADROOM_TLS, 1024, 16_406, false));
        assert!(!w.conn_alive(ci_over, cg_over));
        assert_eq!(w.tls_ct_blocks, cap);
        sock::close_raw_fd(peer_over);

        for (ci, _, peer, _) in conns { w.close_client(ci); sock::close_raw_fd(peer); }
        assert_eq!(w.tls_ct_blocks, 0);

        // 2. When data_cap_blocks is full, store_user_ct_partial must NOT drain CTRL_RESERVE_BLOCKS.
        let mut held = Vec::new();
        while let Some(b) = w.pool.alloc() { held.push(b); }
        let live_before = w.pool.live_blocks();
        let (ci_ctrl, cg_ctrl, peer_ctrl, _) = attach_user_tls_conn(&mut w, ConnState::Ws);
        assert!(!w.store_user_ct_partial(ci_ctrl, SCRATCH_HEADROOM_TLS, 1024, 16_406, false));
        assert!(!w.conn_alive(ci_ctrl, cg_ctrl));
        assert_eq!(w.pool.live_blocks(), live_before, "CTRL_RESERVE_BLOCKS must remain untouched");
        sock::close_raw_fd(peer_ctrl);
        for b in held { w.pool.release(b); }

        // 3. Linux EpollEngine (E::SPLICE == true): under pressure with 0 < ct_have < 5,
        //    user_tls_read_client reads exact (5 - ct_have) into ct_small, then parks cleanly
        //    in Tier C without allocating a ct_blk or killing the connection.
        #[cfg(target_os = "linux")]
        {
            let ecfg = Arc::new(Config { workers: 1, allow_loopback: true, ..Default::default() });
            let elim = Arc::new(Limits::new(&ecfg, 1024));
            let eeng = crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(2)).unwrap();
            let eacc = Arc::new(AcceptCoordinator::new(vec![eeng.waker()], 10));
            let (elfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
            let mut ew = Worker::new(0, eeng, ecfg, elim, Arc::new(WorkerControl::new()), eacc, Arc::new(AtomicBool::new(false)), elfd).unwrap();
            let (c_srv, peer) = TestEngine::socketpair().unwrap();
            assert!(ew.limits.fd_acquire(1));
            let _ = ew.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
            let (ci, cg) = ew.alloc_conn();
            let slot = Slot::new(SlotKind::Client, ci, cg);
            ew.engine.register(c_srv, slot, Kind::Stream).unwrap();
            let (sess, mut cli_tx) = tls::UserSession::new_test_tls13(&[0x5au8; 16], [0xa5u8; 12]);
            let ts = ew.tls_sess.len() as u32;
            ew.tls_sess.push(Some(Session::User(Box::new(sess))));
            {
                let c = &mut ew.conns[ci as usize];
                c.fd = c_srv;
                c.slot = slot;
                c.state = ConnState::Ws;
                c.tls_slot = ts;
                c.flags = cflags::TLS | cflags::READABLE;
            }
            ew.live_conns += 1;

            let mut plain = vec![0x82u8, 0xfe, 0x07, 0xf8, 0, 0, 0, 0, PKT_DATA, 0xe7, 0x03, 0, 0]; // masked OP_BIN Wisp DATA (2040 B, unknown sid 999)
            plain.resize(2048, 0);
            let rec = seal_rec13(&mut cli_tx, &plain);
            assert!(rec.len() > 2048);
            assert_eq!(sock::send_flags(peer, &rec[..2], 0).unwrap(), Some(2));
            ew.conns[ci as usize].set_flag(cflags::READABLE);
            ew.user_tls_read_client(ci);
            assert!(ew.conn_alive(ci, cg));
            match ew.tls_sess[ts as usize].as_ref() {
                Some(Session::User(u)) => { assert_eq!(u.rx.ct_have, 2); assert_eq!(u.rx.ct_blk, NIL_BLK); }
                _ => panic!("expected User session"),
            }
            ew.mem_hard_active = true;
            assert_eq!(sock::send_flags(peer, &rec[2..705], 0).unwrap(), Some(703));
            ew.conns[ci as usize].set_flag(cflags::READABLE);
            ew.user_tls_read_client(ci);
            assert!(ew.conn_alive(ci, cg), "short header under pressure must complete in ct_small and enter Tier C");
            assert_eq!(ew.tls_ct_blocks, 0, "must not allocate Tier B ct_blk under pressure");
            match ew.tls_sess[ts as usize].as_ref() {
                Some(Session::User(u)) => {
                    assert_eq!(u.rx.ct_have, 5);
                    assert_eq!(u.rx.ct_blk, NIL_BLK);
                    assert!(u.rx.kernel_hold);
                }
                _ => panic!("expected User session"),
            }
            // Delivering the rest completes and decrypts cleanly.
            assert_eq!(sock::send_flags(peer, &rec[705..], 0).unwrap(), Some(rec.len() - 705));
            ew.conns[ci as usize].set_flag(cflags::READABLE);
            ew.user_tls_read_client(ci);
            assert!(ew.conn_alive(ci, cg));
            assert_eq!(ew.conns[ci as usize].state, ConnState::Ws);
            match ew.tls_sess[ts as usize].as_ref() {
                Some(Session::User(u)) => assert_eq!(u.rx.ct_have, 0),
                _ => panic!("expected User session"),
            }
            // 4. Regression: ct_have=2 before pressure, then small 100 B record + 16 KiB record
            //    + 3 KiB trailing partial record under pressure must stay alive with tls_ct_blocks == 0.
            let mut small_plain = vec![0x8au8, 0x80 | 80, 0, 0, 0, 0];
            small_plain.resize(86, 0);
            let small_rec = seal_rec13(&mut cli_tx, &small_plain);
            assert!(small_rec.len() <= tls::SMALL_CARRY_CAP);
            let mut big_plain = vec![0x82u8, 0xfe, 0x3f, 0xf0, 0, 0, 0, 0, PKT_DATA, 0xe7, 0x03, 0, 0];
            big_plain.resize(0x3ff0 + 8, 0);
            let big_rec = seal_rec13(&mut cli_tx, &big_plain);
            let next_rec = seal_rec13(&mut cli_tx, &big_plain);
            ew.mem_hard_active = false;
            assert_eq!(sock::send_flags(peer, &small_rec[..2], 0).unwrap(), Some(2));
            ew.conns[ci as usize].set_flag(cflags::READABLE);
            ew.user_tls_read_client(ci);
            assert!(ew.conn_alive(ci, cg));
            assert_eq!(ew.conns[ci as usize].state, ConnState::Ws);
            ew.mem_hard_active = true;
            let mut burst = Vec::new();
            burst.extend_from_slice(&small_rec[2..]);
            burst.extend_from_slice(&big_rec);
            burst.extend_from_slice(&next_rec[..3072]);
            let mut off = 0;
            while off < burst.len() {
                off += sock::send_flags(peer, &burst[off..], 0).unwrap().unwrap();
            }
            ew.conns[ci as usize].set_flag(cflags::READABLE);
            ew.user_tls_read_client(ci);
            assert!(ew.conn_alive(ci, cg), "exact_ask for ct_have>=5 must not over-read trailing partial record");
            assert_eq!(ew.conns[ci as usize].state, ConnState::Ws);
            assert_eq!(ew.tls_ct_blocks, 0, "must keep tls_ct_blocks == 0 under pressure");
            ew.shutdown_all();
            sock::close_raw_fd(peer);
            sock::close_raw_fd(elfd);
        }

        w.shutdown_all();
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f5_multi_ip_upstream_proxy_failover_past_tcp_connect() {
        let (proxy_lfd, proxy_sa) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let (mut w, lfd) = test_worker();
        let up = Arc::new(upstream::parse_url(&format!("socks5://127.0.0.1:{}", proxy_sa.port())).unwrap());
        let p_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        up.addrs.publish(Ok(vec![p_ip, p_ip]), 1);
        w.attach_m5b(None, Some(up)).unwrap();

        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si, sg) = w.open_stream(ci, 1, STREAM_TCP, 80).unwrap();
        w.now_ms = 1_000;
        let mut pc = PendingConnect::resolving(si, sg, 80, (NIL, 0));
        pc.push("198.51.100.1:80".parse().unwrap());
        pc.push("198.51.100.2:80".parse().unwrap());
        pc.deadline_ms = 11_000;
        let pa = w.proxy_list();
        pc.proxy = Some(Box::new(ProxyHs::new(None, pa)));
        w.streams[si as usize].pending_idx = w.alloc_pending(pc);
        w.upstream_dial_proxy(si, sg);
        assert!(w.stream_alive(si, sg));

        // Simulate stream past TcpConnect (e.g., waiting on SOCKS5 reply) timing out before overall deadline.
        let pi = w.streams[si as usize].pending_idx as usize;
        w.pending_connects[pi].as_mut().unwrap().proxy.as_mut().unwrap().step = ProxyStep::SocksReply;
        w.now_ms = 3_000;
        w.connect_failed(si, sg, CLOSE_TIMEOUT);
        assert!(w.stream_alive(si, sg), "must fail over to second proxy IP before advancing target or closing");
        let pi = w.streams[si as usize].pending_idx as usize;
        let pc_ref = w.pending_connects[pi].as_ref().unwrap();
        assert_eq!(pc_ref.proxy.as_ref().unwrap().proxy_idx, 1, "proxy_idx must advance first");
        assert_eq!(pc_ref.addr_next, 0, "target addr_next must not advance while proxy IPs remain");

        // Target-side refusal from a live proxy (proxy_side=false) must advance target addr first,
        // NOT retry every proxy IP for a dead target.
        let pi = w.streams[si as usize].pending_idx as usize;
        {
            let pc_mut = w.pending_connects[pi].as_mut().unwrap();
            pc_mut.proxy.as_mut().unwrap().proxy_idx = 0;
            pc_mut.proxy.as_mut().unwrap().step = ProxyStep::SocksReply;
        }
        w.upstream_fail(si, sg, CLOSE_UNREACH, true, false);
        assert!(w.stream_alive(si, sg), "target-side retryable refusal must advance target addr");
        let pi = w.streams[si as usize].pending_idx as usize;
        let pc_ref = w.pending_connects[pi].as_ref().unwrap();
        assert_eq!(pc_ref.addr_next, 1, "target addr_next must advance before proxy_idx on target-side refusal");
        assert_eq!(pc_ref.proxy.as_ref().unwrap().proxy_idx, 0);

        // Hostname target (name=Some) with target-side refusal (proxy_side=false) closes immediately
        // instead of retrying other proxy IPs.
        let (si2, sg2) = w.open_stream(ci, 2, STREAM_TCP, 80).unwrap();
        let mut pc2 = PendingConnect::resolving(si2, sg2, 80, (NIL, 0));
        pc2.deadline_ms = 11_000;
        let pa2 = w.proxy_list();
        pc2.proxy = Some(Box::new(ProxyHs::new(Some("closed.example".into()), pa2)));
        w.streams[si2 as usize].pending_idx = w.alloc_pending(pc2);
        w.upstream_dial_proxy(si2, sg2);
        let pi2 = w.streams[si2 as usize].pending_idx as usize;
        w.pending_connects[pi2].as_mut().unwrap().proxy.as_mut().unwrap().step = ProxyStep::SocksReply;
        w.upstream_fail(si2, sg2, crate::proto::wisp::CLOSE_REFUSED, true, false);
        assert!(!w.stream_alive(si2, sg2), "hostname target refusal must close instead of retrying remaining proxies");

        w.shutdown_all();
        sock::close_raw_fd(proxy_lfd);
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f6_accept_refusal_sets_backoff_under_mem_hard_and_fd_pause() {
        use std::io::Write;
        // 1. Shared listener (non-reuseport): MEM_HARD refusal marks worker EMFILE and returns hit_err=true.
        let cfg = Arc::new(Config { workers: 1, reuseport: ReusePort::Off, fd_admission: true, allow_loopback: true, ..Default::default() });
        let limits = Arc::new(Limits::new(&cfg, 16));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, lsa) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let ctrl = Arc::new(WorkerControl::new());
        let mut w = Worker::new(0, eng, cfg, limits, Arc::clone(&ctrl), Arc::clone(&accept), Arc::new(AtomicBool::new(false)), lfd).unwrap();

        ctrl.set_and_wake(ctrl::MEM_HARD, &w.engine.waker());
        let mut c1 = std::net::TcpStream::connect(lsa).unwrap();
        c1.write_all(b"x").unwrap();
        w.try_accept_on(false, 1);
        assert_eq!(w.stats.get(st::REFUSED_MEM), 1);
        assert_eq!(w.armed_accept_epoch, 0);
        assert!(!accept.is_healthy(0), "shared listener must mark_emfile on MEM_HARD refusal");

        // 2. Shared listener: fd_admission_paused refusal also returns (_, true) and backs off.
        ctrl.clear(ctrl::MEM_HARD);
        let mut held_fds = 0usize;
        while !w.limits.fd_admission_paused() && w.limits.fd_acquire(1) { held_fds += 1; }
        assert!(w.limits.fd_admission_paused());
        let mut c2 = std::net::TcpStream::connect(lsa).unwrap();
        c2.write_all(b"x").unwrap();
        let (acc_n, hit) = w.accept_batch_on(false, 4);
        assert_eq!((acc_n, hit), (0, true));
        assert!(!accept.is_healthy(0));
        if held_fds > 0 { w.limits.fd_release(held_fds); }
        w.shutdown_all();
        sock::close_raw_fd(lfd);

        // 3. Reuseport listener: MEM_HARD refusal sets own_accept_retry_ms backoff.
        let cfg2 = Arc::new(Config { workers: 2, reuseport: ReusePort::On, allow_loopback: true, ..Default::default() });
        let limits2 = Arc::new(Limits::new(&cfg2, 64));
        let eng2 = TestEngine::new().unwrap();
        let accept2 = Arc::new(AcceptCoordinator::new(vec![eng2.waker()], 10));
        let (lfd2, lsa2) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let ctrl2 = Arc::new(WorkerControl::new());
        let mut w2 = Worker::new(0, eng2, cfg2, limits2, Arc::clone(&ctrl2), accept2, Arc::new(AtomicBool::new(false)), lfd2).unwrap();
        ctrl2.set_and_wake(ctrl::MEM_HARD, &w2.engine.waker());
        w2.now_ms = 1_000;
        let mut c3 = std::net::TcpStream::connect(lsa2).unwrap();
        c3.write_all(b"x").unwrap();
        w2.try_accept_on(false, 1);
        assert_eq!(w2.stats.get(st::REFUSED_MEM), 1);
        assert_eq!(w2.own_accept_retry_ms, 1_050, "reuseport listener must back off 50 ms on MEM_HARD refusal");
        w2.shutdown_all();
        sock::close_raw_fd(lfd2);
    }

    #[test]
    fn t1_f7_periodic_sweep_prunes_dead_pool_waiters_and_pend_paused() {
        let (mut w, lfd) = test_worker();
        let (ci_live, cg_live, p_live) = attach_ws_conn(&mut w, false);
        let (ci_unp, cg_unp, p_unp) = attach_ws_conn(&mut w, false);
        let (ci_dead, cg_dead, p_dead) = attach_ws_conn(&mut w, false);
        let (si_live, sg_live, t_live) = attach_bulk_stream(&mut w, ci_live, 1);
        let (si_run, sg_run, t_run) = attach_bulk_stream(&mut w, ci_live, 3);
        let (si_dead, sg_dead, t_dead) = attach_bulk_stream(&mut w, ci_live, 2);

        w.close_stream(si_dead, sg_dead, None);
        w.close_client(ci_dead);
        w.set_mpaused(ci_live, cg_live);
        w.pend_paused.push((ci_unp, cg_unp));
        w.pend_paused.push((ci_dead, cg_dead));
        w.streams[si_live as usize].park = Park::Parked;
        w.pool_waiters.push_back((si_live, sg_live));
        w.pool_waiters.push_back((si_run, sg_run));
        w.pool_waiters.push_back((si_dead, sg_dead));
        w.pool_waiters.push_back((si_live, sg_live.wrapping_add(1)));

        // Sustain full pool + over pend_worker_cap so normal wake/resume paths cannot drain queues.
        let mut held = Vec::new();
        while let Some(b) = w.pool.alloc() { held.push(b); }
        w.pend_total = w.cfg.pend_worker_cap + BLOCK_SIZE;

        w.run_periodic_sweep();
        assert_eq!(w.pool_waiters.len(), 1);
        assert_eq!(w.pool_waiters[0], (si_live, sg_live));
        assert_eq!(w.pend_paused, vec![(ci_live, cg_live)]);

        for b in held { w.pool.release(b); }
        w.pend_total = 0;
        w.shutdown_all();
        for fd in [t_live, t_run, t_dead, p_live, p_unp, p_dead, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn t1_f8_udp_direct_send_flushes_staged_bucket_first() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let rx_sa = rx.local_addr().unwrap();

        let (si, sg) = w.open_stream(ci, 1, STREAM_UDP, rx_sa.port()).unwrap();
        w.udp_open(si, sg, rx_sa);
        assert_eq!(w.streams[si as usize].state, StreamState::Open);

        // Stage "FIRST", then direct-send "" (len==0); stage "THIRD", then direct-send "FOURTH".
        w.scratch.as_mut_slice()[..5].copy_from_slice(b"FIRST");
        w.stage_upload(si, sg, 0, 5);
        assert_ne!(w.streams[si as usize].up_bucket, NO_BUCKET);
        w.udp_send(si, Src::Bytes(&[]));
        w.scratch.as_mut_slice()[8..13].copy_from_slice(b"THIRD");
        w.stage_upload(si, sg, 8, 13);
        w.udp_send(si, Src::Bytes(b"FOURTH"));
        w.flush_all_staged();

        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok(n) = rx.recv(&mut buf) { got.push(buf[..n].to_vec()); }
        assert_eq!(got, vec![b"FIRST".to_vec(), b"".to_vec(), b"THIRD".to_vec(), b"FOURTH".to_vec()]);

        w.shutdown_all();
        sock::close_raw_fd(cli_peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f9_exit_tls_batch_false_clears_up_n() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si, sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);
        w.scratch.as_mut_slice()[..4].copy_from_slice(b"abcd");
        w.stage_upload(si, sg, 0, 4);
        assert_eq!(w.up_n, 1);
        assert_eq!(w.up_bufs[0].len, 1);
        w.exit_tls_batch(false);
        assert_eq!(w.up_n, 0);
        assert_eq!(w.up_bufs[0].len, 0);
        assert_eq!(w.streams[si as usize].up_bucket, NO_BUCKET);

        w.shutdown_all();
        for fd in [tgt_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn t1_f10_behind_proxy_persists_during_active_lan_upload() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        // Non-loopback LAN proxy peer (192.168.1.50).
        w.conns[ci as usize].set_client_identity(ClientIdentity::from_socket_addr("192.168.1.50:44444".parse().unwrap()));
        let wi = w.ensure_conn_wan(ci);
        w.conn_wan[wi as usize].as_mut().unwrap().tcpi_min_rtt = 500;
        w.conn_wan[wi as usize].as_mut().unwrap().last_tcpi_ms = 1;
        w.now_ms = 100;
        for seq in 1..=3u32 {
            w.credit_on_pong(ci, seq, 80_000, true);
        }
        assert_ne!(w.conns[ci as usize].xflags & xflags::BEHIND_PROXY, 0, "LAN proxy must latch after 3 idle clean PONGs");

        // Start an active upload stream on this connection -> BEHIND_PROXY must NOT spuriously unlatch.
        let (si, _sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);
        w.streams[si as usize].u_recv = 10;
        w.streams[si as usize].u_bytes = 10 * 16_384;
        w.now_ms = 200;
        w.credit_on_pong(ci, 4, 80_000, true);
        assert_ne!(w.conns[ci as usize].xflags & xflags::BEHIND_PROXY, 0, "active LAN upload must not unlatch BEHIND_PROXY");

        // Once RTT gap disappears, BEHIND_PROXY unlatches cleanly.
        w.now_ms = 12_000;
        w.conn_wan[wi as usize].as_mut().unwrap().last_tcpi_ms = 12_000;
        w.credit_on_pong(ci, 5, 500, true);
        assert_eq!(w.conns[ci as usize].xflags & xflags::BEHIND_PROXY, 0);

        w.shutdown_all();
        for fd in [tgt_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn t1_f11_tls_keyupdate_credits_app_bytes_immediately_mid_batch() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, peer, mut cli_tx) = attach_user_tls_conn(&mut w, ConnState::Ws);
        let ts = w.conns[ci as usize].tls_slot;
        if let Some(Some(Session::User(u))) = w.tls_sess.get_mut(ts as usize) {
            u.ku_burst = tls::KEYUPDATE_BURST_CAP;
            u.rx_since_ku = tls::KEYUPDATE_MIN_DATA - 10;
        }
        // One batch: AppData (16 B WS pong) followed immediately by a KeyUpdate handshake record.
        let pong = [0x8au8, 0x8a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut batch = seal_rec13(&mut cli_tx, &pong);
        let mut ku_slot = vec![0u8; cli_tx.proto.tx_slot_stride()];
        let hdr = cli_tx.proto.tx_hdr_len();
        ku_slot[hdr..hdr + 5].copy_from_slice(&[24, 0, 0, 1, 0]);
        let ku_len = cli_tx.seal_slot(tls::REC_HANDSHAKE, &mut ku_slot, 5).unwrap();
        batch.extend_from_slice(&ku_slot[..ku_len]);

        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + batch.len()].copy_from_slice(&batch);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + batch.len());
        // Mid-batch credit replenished ku_burst before KeyUpdate, so KeyUpdate passed the rate-limit check
        // (mock session has kernel==None -> emits ALERT_UNEXPECTED_MSG rather than silent burst-cap close).
        let mut rx = [0u8; 128];
        let got = match sock::read_into(peer, &mut rx) {
            ReadOutcome::Bytes(n) => n,
            other => panic!("expected encrypted fatal alert (proving burst cap was replenished mid-batch), got {other:?}"),
        };
        assert!(got > 20);
        w.shutdown_all();
        sock::close_raw_fd(peer);
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn t1_f12_alternating_small_frames_stage_instead_of_direct_send() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si1, _sg1, tgt1) = attach_bulk_stream(&mut w, ci, 1);
        let (si2, _sg2, tgt2) = attach_bulk_stream(&mut w, ci, 2);

        // Four alternating 1-byte DATA payloads in scratch[0..4]; *pos < end for first 3, *pos == end on 4th.
        w.scratch.as_mut_slice()[..4].copy_from_slice(b"abcd");
        let mut pos = 0usize;
        assert!(!w.dispatch_data_frame(ci, &mut pos, 4, 1, 1, [0; 4]));
        assert!(!w.dispatch_data_frame(ci, &mut pos, 4, 2, 1, [0; 4]));
        assert!(!w.dispatch_data_frame(ci, &mut pos, 4, 1, 1, [0; 4]));
        assert!(!w.dispatch_data_frame(ci, &mut pos, 4, 2, 1, [0; 4]));
        assert_eq!(w.up_n, 2, "alternating small frames must stage into buckets instead of direct send");
        assert_eq!(w.up_bufs[w.streams[si1 as usize].up_bucket as usize].len, 2);
        assert_eq!(w.up_bufs[w.streams[si2 as usize].up_bucket as usize].len, 2);
        w.flush_all_staged();

        // Lone trailing small frame (*pos == end, no staged bucket) still uses direct send path.
        w.scratch.as_mut_slice()[0] = b'z';
        let mut pos2 = 0usize;
        assert!(!w.dispatch_data_frame(ci, &mut pos2, 1, 1, 1, [0; 4]));
        assert_eq!(w.up_n, 0, "lone trailing small frame must still take direct send fast path");

        w.shutdown_all();
        for fd in [tgt1, tgt2, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p0_worker_mixed_size_upload_grants_continue_on_exhaustion() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        // Established low-latency connection with prior answered PING (credit_active == true).
        w.conns[ci as usize].seq.pongs = 1;
        let (si, sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);

        // Feed 1 MiB + 127x 256 B with empty target queue -> packet 128 exhausts initial 128 credit.
        w.begin_data_packet(si, sg, 1024 * 1024);
        w.after_stream_write(si, sg);
        for _ in 0..127 {
            w.begin_data_packet(si, sg, 256);
            w.after_stream_write(si, sg);
        }
        assert!(w.streams[si as usize].credit > 0 && w.streams[si as usize].since == 0,
            "exhausting credit on 1MiB+127x256B must emit a positive CONTINUE and reset since");
        w.flush_dirty();
        let mut buf = [0u8; 256];
        let got = match sock::read_into(cli_peer, &mut buf) {
            ReadOutcome::Bytes(n) => n,
            other => panic!("expected CONTINUE frame on client socket, got {other:?}"),
        };
        // Unmasked server WS binary frame carrying Wisp PKT_CONTINUE (0x03) for sid 1.
        assert!(got >= 11 && buf[0] == (0x80 | OP_BIN) && buf[2] == PKT_CONTINUE);
        assert_eq!(u32::from_le_bytes(buf[3..7].try_into().unwrap()), 1);
        let grant_n = u32::from_le_bytes(buf[7..11].try_into().unwrap());
        assert!(grant_n >= 1, "granted CONTINUE must be positive");

        // Packet 129 progresses immediately.
        w.begin_data_packet(si, sg, 256);
        assert_eq!(w.streams[si as usize].u_recv, 129);

        // Parked stream still respects credit_pace (PACE_HELD) when spent.
        w.streams[si as usize].park = Park::Parked;
        w.streams[si as usize].since = w.streams[si as usize].credit;
        w.maybe_grant_credit(si, sg);
        assert!(w.streams[si as usize].has_flag(sflags::PACE_HELD), "parked stream must still hold PACE_HELD");

        w.shutdown_all();
        for fd in [tgt_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p1a_sweep_phase_parity_8192_8193_16384_slots() {
        for slab_len in [8_192usize, 8_193, 16_384] {
            for want_parity in [0u32, 1] {
                let mut cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
                cfg.pend_worker_cap = 2 * 1024 * 1024;
                let limits = Arc::new(Limits::new(&cfg, 1024));
                let eng = TestEngine::new().unwrap();
                let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
                let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
                let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
                let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
                assert!(ci < 4096);
                while w.conns.len() < slab_len {
                    w.conns.push(Conn::new_free(1));
                }

                // Allocate streams until we get one matching want_parity (0 = even, 1 = odd).
                let mut dummies = Vec::new();
                let (si, sg, peer) = loop {
                    let (s, g, p) = attach_bulk_stream(&mut w, ci, (dummies.len() + 1) as u32);
                    if (s & 1) == want_parity { break (s, g, p); }
                    dummies.push((s, g, p));
                };
                for (ds, dg, dp) in dummies {
                    w.close_stream(ds, dg, None);
                    sock::close_raw_fd(dp);
                }

                // Fill target SNDBUF to EAGAIN, queue 128 KiB pend, then drain peer so target is writable without EPOLLOUT.
                let sidx = w.streams[si as usize].sock_idx;
                let fd = w.sock_slots[sidx as usize].target.as_ref().unwrap().fd();
                let small: libc::c_int = 8192;
                unsafe {
                    libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&small as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
                }
                let z = [0x11u8; 4096];
                while matches!(sock::send_flags(fd, &z, 0), Ok(Some(n)) if n > 0) {}
                w.now_ms = 1_000;
                let mut pend = w.streams[si as usize].pend();
                assert!(pend.try_push_slice(&mut w.pool, &vec![0x33u8; 128 * 1024]));
                w.streams[si as usize].set_pend(pend);
                w.streams[si as usize].pend_blocks = 4;
                w.streams[si as usize].acct = 128 * 1024;
                w.streams[si as usize].last_pend_progress_ms = 1_000;
                w.pend_account(ci, si, 128 * 1024, 0);

                let mut drain = [0u8; 16384];
                while matches!(sock::read_into(peer, &mut drain), ReadOutcome::Bytes(n) if n > 0) {}

                // Advance clock in 50 ms increments without delivering writable events: must probe and progress <= 800 ms.
                let mut progressed = false;
                for step in 1..=16u64 {
                    w.now_ms = 1_000 + step * 50;
                    w.run_periodic_sweep();
                    if w.streams[si as usize].last_pend_progress_ms > 1_000 {
                        progressed = true;
                        break;
                    }
                }
                assert!(progressed, "slab_len={slab_len} parity={want_parity} must progress within 800 ms");
                assert!(w.stream_alive(si, sg));

                w.shutdown_all();
                for fd in [peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
            }
        }
    }

    #[test]
    fn v201_p1b_proxy_dns_refresh_preserves_inflight_failover_cursor() {
        fn peer_ip(fd: RawFd) -> IpAddr {
            let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            assert_eq!(unsafe { libc::getpeername(fd, (&mut ss as *mut libc::sockaddr_storage).cast(), &mut len) }, 0);
            assert_eq!(ss.ss_family as libc::c_int, libc::AF_INET);
            let sa: &libc::sockaddr_in = unsafe { &*(&ss as *const _ as *const libc::sockaddr_in) };
            IpAddr::V4(std::net::Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr)))
        }
        let ip_a = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let ip_b = IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
        let (lfd_a, sa_a) = sock::bind_tcp_listener(SocketAddr::new(ip_a, 0), 8).unwrap();
        let (lfd_b, _sa_b) = sock::bind_tcp_listener(SocketAddr::new(ip_b, sa_a.port()), 8).unwrap();

        let (mut w, lfd) = test_worker();
        let up = Arc::new(upstream::parse_url(&format!("socks5://proxy.example:{}", sa_a.port())).unwrap());
        up.addrs.publish(Ok(vec![ip_a, ip_b]), 1);
        w.attach_m5b(None, Some(Arc::clone(&up))).unwrap();

        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si1, sg1) = w.open_stream(ci, 1, STREAM_TCP, 80).unwrap();
        w.now_ms = 1_000;
        let mut pc1 = PendingConnect::resolving(si1, sg1, 80, (NIL, 0));
        pc1.push("198.51.100.1:80".parse().unwrap());
        pc1.deadline_ms = 11_000;
        let snap1 = w.proxy_list();
        pc1.proxy = Some(Box::new(ProxyHs::new(None, snap1)));
        w.streams[si1 as usize].pending_idx = w.alloc_pending(pc1);
        w.upstream_dial_proxy(si1, sg1);
        let (fd1a, _) = w.stream_target(si1).expect("first dial must have socket");
        assert_eq!(peer_ip(fd1a), ip_a, "first dial must target A");

        // Mid-connect DNS refresh reorders [A, B] -> [B, A].
        up.addrs.publish(Ok(vec![ip_b, ip_a]), 2);

        // Simulate A failing: stream 1 must advance to B (NOT retry A!).
        w.now_ms = 2_000;
        w.upstream_tcp_fail(si1, sg1, CLOSE_TIMEOUT);
        assert!(w.stream_alive(si1, sg1));
        let (fd1b, _) = w.stream_target(si1).expect("second dial must have socket");
        assert_eq!(peer_ip(fd1b), ip_b, "failover after DNS reorder must dial B, not repeat A");

        // A new stream must receive the refreshed order [B, A] and dial B first.
        let (si2, sg2) = w.open_stream(ci, 2, STREAM_TCP, 80).unwrap();
        let mut pc2 = PendingConnect::resolving(si2, sg2, 80, (NIL, 0));
        pc2.push("198.51.100.1:80".parse().unwrap());
        pc2.deadline_ms = 12_000;
        let snap2 = w.proxy_list();
        pc2.proxy = Some(Box::new(ProxyHs::new(None, snap2)));
        w.streams[si2 as usize].pending_idx = w.alloc_pending(pc2);
        w.upstream_dial_proxy(si2, sg2);
        let (fd2a, _) = w.stream_target(si2).expect("new stream dial must have socket");
        assert_eq!(peer_ip(fd2a), ip_b, "subsequent stream must use refreshed order [B, A]");

        w.shutdown_all();
        for fd in [lfd_a, lfd_b, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p1c_held_close_expires_within_300ms_at_32768_slots() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        assert_eq!(ci, 0);
        while w.conns.len() < 32_768 {
            w.conns.push(Conn::new_free(1));
        }
        // Position conn cursor right past ci=0 so a full 32,768-slot conn scan would take 400 ms (8 sweeps).
        w.sweep_conn_cur = SWEEP_SCAN_CAP;
        w.now_ms = 1_000;
        w.now_us = 1_000_000;

        let (si, sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 7);
        w.close_stream(si, sg, Some(CLOSE_VOLUNTARY));
        assert_eq!(w.conns[ci as usize].held_count, 1);
        assert_eq!(w.held_total, 1);
        assert_eq!(w.held_conns.len(), 1);
        assert_ne!(w.conns[ci as usize].xflags & xflags::IN_HELD_LIST, 0);

        // Advance in 50 ms steps without PONG: still held at 200 ms, released by 250-300 ms!
        for step in 1..=4u64 {
            w.now_ms = 1_000 + step * 50;
            w.run_periodic_sweep();
            assert_eq!(w.conns[ci as usize].held_count, 1, "must stay held at +{} ms", step * 50);
        }
        w.now_ms = 1_250;
        w.run_periodic_sweep();
        assert_eq!(w.conns[ci as usize].held_count, 0, "must expire by 250-300 ms despite 32,768 conn slots");
        assert_eq!(w.held_total, 0);
        assert!(w.held_conns.is_empty());
        assert_eq!(w.conns[ci as usize].xflags & xflags::IN_HELD_LIST, 0);
        assert_ne!(w.conns[ci as usize].seq.flags & seqflags::GATE_LOST, 0);

        // Verify GATE_PER_WORKER=1024 cap & PONG ordering remain intact.
        w.conns[ci as usize].seq.flags &= !seqflags::GATE_LOST;
        w.conns[ci as usize].seq.out_seq = 0;
        w.now_ms = 2_000;
        let (s1, g1, p1) = attach_bulk_stream(&mut w, ci, 11);
        w.close_stream(s1, g1, Some(CLOSE_VOLUNTARY));
        let seq1 = w.conns[ci as usize].seq.out_seq;
        let (s2, g2, p2) = attach_bulk_stream(&mut w, ci, 12);
        w.close_stream(s2, g2, Some(CLOSE_VOLUNTARY));
        assert_eq!(w.conns[ci as usize].held_count, 2);
        // PONG for seq1 releases s1 only (s2 is covered by next_seq).
        let mut pong = [0u8; 10];
        pong[..2].copy_from_slice(&PING_TAG);
        pong[2..10].copy_from_slice(&(seq1 as u64).to_le_bytes());
        w.handle_ws_control(ci, OP_PONG, &pong, false);
        assert_eq!(w.conns[ci as usize].held_count, 1, "PONG for seq1 must release only s1, keeping s2 ordered");

        w.shutdown_all();
        for fd in [tgt_peer, p1, p2, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p1d_traffic_byte_accounting_tcp_partial_and_udp_paths() {
        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);

        // 1. 16 KiB TCP DATA frame interrupted after 1 KiB -> UP_BYTES increases by 1024, NOT 16384.
        let (tsi, _tsg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);
        let u0 = w.stats.get(st::UP_BYTES);
        let mut pos = 0usize;
        w.scratch.as_mut_slice()[..1024].fill(0x55);
        assert!(w.dispatch_data_frame(ci, &mut pos, 1024, 1, 16 * 1024, [0; 4]));
        assert_eq!(w.stats.get(st::UP_BYTES) - u0, 1024, "partial TCP frame must charge only received 1 KiB");
        // Deliver another 512 B continuation slice before client disconnects.
        w.scratch.as_mut_slice()[..512].fill(0x66);
        w.process_ws_scratch(ci, 0, 512);
        assert_eq!(w.stats.get(st::UP_BYTES) - u0, 1536, "continuation slice must charge exact received 512 B");
        assert!(matches!(w.conns[ci as usize].cursor, ParseCursor::InData { rem, .. } if rem == 16 * 1024 - 1536));
        w.conns[ci as usize].cursor = ParseCursor::FrameHdr;
        w.flush_all_staged();
        assert_eq!(w.stats.get(st::UP_BYTES) - u0, 1536);

        // 2. 3-byte UDP roundtrip -> UP_BYTES += 3, DOWN_BYTES += 3.
        let echo = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        echo.set_nonblocking(true).unwrap();
        let echo_sa = echo.local_addr().unwrap();
        let (usi, usg) = w.open_stream(ci, 2, STREAM_UDP, echo_sa.port()).unwrap();
        w.udp_open(usi, usg, echo_sa);
        let u1 = w.stats.get(st::UP_BYTES);
        let d1 = w.stats.get(st::DOWN_BYTES);
        w.scratch.as_mut_slice()[..3].copy_from_slice(b"abc");
        let mut pos = 0usize;
        assert!(!w.dispatch_data_frame(ci, &mut pos, 3, 2, 3, [0; 4]));
        w.flush_all_staged();
        assert_eq!(w.stats.get(st::UP_BYTES) - u1, 3, "UDP 3 B upload must charge UP_BYTES");
        let mut rbuf = [0u8; 64];
        let (n, from) = echo.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"abc");
        echo.send_to(&rbuf[..n], from).unwrap();
        w.udp_read(usi, usg);
        assert_eq!(w.stats.get(st::DOWN_BYTES) - d1, 3, "UDP 3 B download must charge DOWN_BYTES");

        // 3. Coalesced UDP batch (5 + 7 + 11 = 23 B) while Resolving + replay on udp_open -> charged ONCE.
        let (usi2, usg2) = w.open_stream(ci, 3, STREAM_UDP, echo_sa.port()).unwrap();
        let u2 = w.stats.get(st::UP_BYTES);
        w.scratch.as_mut_slice()[0..23].copy_from_slice(b"12345abcdefg0123456789!");
        let mut pos = 0usize;
        assert!(!w.dispatch_data_frame(ci, &mut pos, 23, 3, 5, [0; 4]));
        assert!(!w.dispatch_data_frame(ci, &mut pos, 23, 3, 7, [0; 4]));
        assert!(!w.dispatch_data_frame(ci, &mut pos, 23, 3, 11, [0; 4]));
        w.flush_all_staged();
        assert_eq!(w.stats.get(st::UP_BYTES) - u2, 23, "resolving UDP batch must charge 23 B once");
        w.udp_open(usi2, usg2, echo_sa);
        assert_eq!(w.stats.get(st::UP_BYTES) - u2, 23, "udp_open replay must NOT double-count UP_BYTES");

        // 4. Split UDP packet across two reads (10 + 14 = 24 B) -> charged once when reassembled.
        let u3 = w.stats.get(st::UP_BYTES);
        w.scratch.as_mut_slice()[..10].fill(b'X');
        let mut pos = 0usize;
        assert!(w.dispatch_data_frame(ci, &mut pos, 10, 2, 24, [0; 4]));
        assert_eq!(w.stats.get(st::UP_BYTES) - u3, 0);
        w.scratch.as_mut_slice()[..14].fill(b'Y');
        w.process_ws_scratch(ci, 0, 14);
        assert_eq!(w.stats.get(st::UP_BYTES) - u3, 24, "split UDP datagram must charge 24 B once");

        // 5. Fragmented WS UDP packet (via handle_wisp_ctrl) -> charged once.
        let u4 = w.stats.get(st::UP_BYTES);
        let mut pkt = vec![PKT_DATA];
        pkt.extend_from_slice(&2u32.to_le_bytes());
        pkt.extend_from_slice(b"frag-udp");
        w.handle_wisp_ctrl(ci, &pkt);
        assert_eq!(w.stats.get(st::UP_BYTES) - u4, 8);

        let _ = tsi;
        w.shutdown_all();
        for fd in [tgt_peer, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p1e_upstream_fail_counts_exhausted_proxy_timeouts_not_target_refusals() {
        let (proxy_lfd, proxy_sa) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let (mut w, lfd) = test_worker();
        let up = Arc::new(upstream::parse_url(&format!("socks5://127.0.0.1:{}", proxy_sa.port())).unwrap());
        let p_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        up.addrs.publish(Ok(vec![p_ip, p_ip]), 1);
        w.attach_m5b(None, Some(Arc::clone(&up))).unwrap();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);

        // 1. Final SOCKS greeting timeout (proxy_side=true, retries exhausted) -> fail_count increments by 1.
        let (si1, sg1) = w.open_stream(ci, 1, STREAM_TCP, 80).unwrap();
        w.now_ms = 1_000;
        let mut pc1 = PendingConnect::resolving(si1, sg1, 80, (NIL, 0));
        pc1.push("198.51.100.1:80".parse().unwrap());
        pc1.deadline_ms = 11_000;
        let pa1 = w.proxy_list();
        pc1.proxy = Some(Box::new(ProxyHs::new(None, pa1)));
        w.streams[si1 as usize].pending_idx = w.alloc_pending(pc1);
        w.upstream_dial_proxy(si1, sg1);
        let pi1 = w.streams[si1 as usize].pending_idx as usize;
        w.pending_connects[pi1].as_mut().unwrap().proxy.as_mut().unwrap().step = ProxyStep::SocksMethod;
        w.pending_connects[pi1].as_mut().unwrap().proxy.as_mut().unwrap().proxy_idx = 1; // last proxy IP
        w.now_ms = 5_000;
        w.connect_failed(si1, sg1, CLOSE_TIMEOUT);
        assert!(!w.stream_alive(si1, sg1));
        assert_eq!(up.fail_count.load(Ordering::Relaxed), 1, "exhausted SOCKS greeting timeout must increment upstream_fail");

        // 2. Successful failover after first proxy timeout -> fail_count unchanged, ok_count increments.
        let (si2, sg2) = w.open_stream(ci, 2, STREAM_TCP, 80).unwrap();
        w.now_ms = 6_000;
        let mut pc2 = PendingConnect::resolving(si2, sg2, 80, (NIL, 0));
        pc2.push("198.51.100.1:80".parse().unwrap());
        pc2.deadline_ms = 16_000;
        let pa2 = w.proxy_list();
        pc2.proxy = Some(Box::new(ProxyHs::new(None, pa2)));
        w.streams[si2 as usize].pending_idx = w.alloc_pending(pc2);
        w.upstream_dial_proxy(si2, sg2);
        let pi2 = w.streams[si2 as usize].pending_idx as usize;
        w.pending_connects[pi2].as_mut().unwrap().proxy.as_mut().unwrap().step = ProxyStep::SocksMethod;
        w.connect_failed(si2, sg2, CLOSE_TIMEOUT);
        assert!(w.stream_alive(si2, sg2), "must fail over to second proxy");
        assert_eq!(up.fail_count.load(Ordering::Relaxed), 1, "retried failover must not increment upstream_fail");
        up.note_ok();
        w.promote_connected(si2);
        assert_eq!(up.ok_count.load(Ordering::Relaxed), 1);

        // 3. Explicit target refusal (proxy_side=false, retry=true exhausted) -> fail_count unchanged.
        let (si3, sg3) = w.open_stream(ci, 3, STREAM_TCP, 80).unwrap();
        let mut pc3 = PendingConnect::resolving(si3, sg3, 80, (NIL, 0));
        pc3.push("198.51.100.1:80".parse().unwrap());
        pc3.deadline_ms = 16_000;
        let pa3 = w.proxy_list();
        pc3.proxy = Some(Box::new(ProxyHs::new(None, pa3)));
        w.streams[si3 as usize].pending_idx = w.alloc_pending(pc3);
        w.upstream_dial_proxy(si3, sg3);
        let pi3 = w.streams[si3 as usize].pending_idx as usize;
        w.pending_connects[pi3].as_mut().unwrap().proxy.as_mut().unwrap().step = ProxyStep::SocksReply;
        w.upstream_fail(si3, sg3, crate::proto::wisp::CLOSE_REFUSED, true, false);
        assert!(!w.stream_alive(si3, sg3));
        assert_eq!(up.fail_count.load(Ordering::Relaxed), 1, "target refusal must remain excluded from upstream_fail");

        // 4. Timeout while waiting on SOCKS/HTTP CONNECT reply (proxy dialing dead target) must NOT increment fail_count.
        for (sid, reply_step) in [(4u32, ProxyStep::SocksReply), (5u32, ProxyStep::HttpReply)] {
            let (s4, g4) = w.open_stream(ci, sid, STREAM_TCP, 80).unwrap();
            let mut pc4 = PendingConnect::resolving(s4, g4, 80, (NIL, 0));
            pc4.push("198.51.100.1:80".parse().unwrap());
            pc4.deadline_ms = 16_000;
            let pa4 = w.proxy_list();
            pc4.proxy = Some(Box::new(ProxyHs::new(None, pa4)));
            w.streams[s4 as usize].pending_idx = w.alloc_pending(pc4);
            w.upstream_dial_proxy(s4, g4);
            let pi4 = w.streams[s4 as usize].pending_idx as usize;
            let hs4 = w.pending_connects[pi4].as_mut().unwrap().proxy.as_mut().unwrap();
            hs4.step = reply_step;
            hs4.proxy_idx = 1; // last proxy IP -> retries exhausted
            w.connect_failed(s4, g4, CLOSE_TIMEOUT);
            assert!(!w.stream_alive(s4, g4));
            assert_eq!(up.fail_count.load(Ordering::Relaxed), 1, "{reply_step:?} timeout must not blame proxy");
        }

        w.shutdown_all();
        for fd in [proxy_lfd, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p1f_pre_dns_udp_try_push_two_boundaries_and_pool_exhaustion() {
        let mut cfg = Config { workers: 1, allow_loopback: true, block_pool_cap_blocks: 2, ..Default::default() };
        cfg.pend_worker_cap = 2 * BLOCK_SIZE;
        let limits = Arc::new(Limits::new(&cfg, 256));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);

        // 1. Ordering + empty datagram + exact 16 KiB boundary (16384 accepted, 16385 ignored).
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();
        let rx_sa = rx.local_addr().unwrap();
        let (si, sg) = w.open_stream(ci, 1, STREAM_UDP, rx_sa.port()).unwrap();
        w.scratch.as_mut_slice()[0..3].copy_from_slice(b"one");
        w.scratch.as_mut_slice()[3..6].copy_from_slice(b"two");
        w.stage_upload(si, sg, 0, 3);
        w.stage_upload(si, sg, 3, 6);
        w.flush_all_staged(); // 2 + 3 + 2 + 3 = 10 B in pend
        w.udp_send(si, Src::Bytes(&[])); // +2 = 12 B in pend
        assert_eq!(w.streams[si as usize].pend_len(), 12);
        // Fill exact 16 KiB boundary: remaining = 16384 - 12 = 16372 = 2 + 16370.
        let exact = vec![0x7au8; 16370];
        w.udp_send(si, Src::Bytes(&exact));
        assert_eq!(w.streams[si as usize].pend_len(), 16 * 1024);
        // 1 more byte exceeds 16 KiB -> ignored cleanly.
        w.udp_send(si, Src::Bytes(&[]));
        assert_eq!(w.streams[si as usize].pend_len(), 16 * 1024);
        w.udp_open(si, sg, rx_sa);
        let mut got = Vec::new();
        let mut buf = [0u8; 20_000];
        while let Ok(n) = rx.recv(&mut buf) { got.push(buf[..n].to_vec()); }
        assert_eq!(got.len(), 4);
        assert_eq!(got[0], b"one");
        assert_eq!(got[1], b"two");
        assert_eq!(got[2], b"");
        assert_eq!(got[3].len(), 16370);

        // 2. Pool exhaustion leaves pend intact (atomic try_push_two never writes partial 2 B length prefix).
        let (si2, _sg2) = w.open_stream(ci, 2, STREAM_UDP, rx_sa.port()).unwrap();
        let mut held = Vec::new();
        while let Some(b) = w.pool.alloc() { held.push(b); }
        w.udp_send(si2, Src::Bytes(b"blocked"));
        assert_eq!(w.streams[si2 as usize].pend_len(), 0, "pool exhaustion must not leave partial 2-byte header in pend");
        for b in held { w.pool.release(b); }

        w.shutdown_all();
        for fd in [cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn v201_p2_rfc8305_addr_hint_cache_lifecycle() {
        let mut cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        cfg.policy.allow_loopback = true;
        cfg.policy.allow_private = true;
        let limits = Arc::new(Limits::new(&cfg, 256));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
        let (ci, cg, cli_peer) = attach_ws_conn(&mut w, false);

        // Bind a real IPv4 listener on 127.0.0.1 so attempt 2 (IPv4) connects cleanly.
        let (tgt_lfd, tgt_sa) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let port = tgt_sa.port();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let host = "dual.example";
        let h = w.hash_host(host);
        w.now_ms = 1_000;

        // 0. Non-timeout refusal on IPv6 followed by IPv4 success must NOT record a hint (had_timeout == false).
        let (s0, g0) = w.open_stream(ci, 90, STREAM_TCP, port).unwrap();
        let mut pc0 = PendingConnect::resolving(s0, g0, port, (NIL, 0));
        pc0.host_hash = Some(h);
        pc0.push(SocketAddr::new(v6, port));
        pc0.push(SocketAddr::new(v4, port));
        pc0.addr_next = 2;
        pc0.had_timeout = false;
        pc0.dns_exp_ms = 6_000;
        w.streams[s0 as usize].pending_idx = w.alloc_pending(pc0);
        w.promote_connected(s0);
        assert_eq!(w.addr_hints.get((ci, cg, h, port), 1_000), None, "fallback without timeout must not record hint");

        // 1. First stream: IPv6-first (RFC 8305), IPv6 times out -> fallback IPv4 connects -> hint recorded!
        let (s1, g1) = w.open_stream(ci, 1, STREAM_TCP, port).unwrap();
        w.streams[s1 as usize].set_flag(sflags::FALLBACK);
        let mut pc1 = PendingConnect::resolving(s1, g1, port, (NIL, 0));
        pc1.host_hash = Some(h);
        w.streams[s1 as usize].pending_idx = w.alloc_pending(pc1);
        w.dns_deliver(s1, g1, [v6, v4].into_iter(), 6_000, true);
        let pi1 = w.streams[s1 as usize].pending_idx;
        if pi1 != NIL {
            let p = w.pending_connects[pi1 as usize].as_ref().unwrap();
            if p.addr_next == 1 {
                assert_eq!(p.addrs[0].unwrap().ip(), v6);
                w.now_ms = 1_500;
                w.connect_failed(s1, g1, CLOSE_TIMEOUT);
                if w.streams[s1 as usize].state == StreamState::Connecting {
                    w.promote_connected(s1);
                }
            }
        }
        if w.addr_hints.get((ci, cg, h, port), 1_500).is_none() {
            // Host had no IPv6 route -> ENETUNREACH fell back synchronously without timeout; test explicit timeout path.
            let (sx, gx) = w.open_stream(ci, 99, STREAM_TCP, port).unwrap();
            let mut pcx = PendingConnect::resolving(sx, gx, port, (NIL, 0));
            pcx.host_hash = Some(h);
            pcx.push(SocketAddr::new(v6, port));
            pcx.push(SocketAddr::new(v4, port));
            pcx.addr_next = 1;
            pcx.dns_exp_ms = 6_000;
            w.streams[sx as usize].pending_idx = w.alloc_pending(pcx);
            w.streams[sx as usize].state = StreamState::Connecting;
            w.streams[sx as usize].set_flag(sflags::FALLBACK);
            w.now_ms = 1_500;
            w.connect_failed(sx, gx, CLOSE_TIMEOUT);
            if w.streams[sx as usize].state == StreamState::Connecting {
                w.promote_connected(sx);
            }
        }
        assert_eq!(w.addr_hints.get((ci, cg, h, port), 1_500), Some(v4), "IPv4 fallback after timeout must be cached");

        // 2. Repeat stream on same conn/host/port: IPv4 promoted to addrs[0], IPv6 kept as fallback at addrs[1].
        let (s2, g2) = w.open_stream(ci, 2, STREAM_TCP, port).unwrap();
        w.streams[s2 as usize].set_flag(sflags::FALLBACK);
        let mut pc2 = PendingConnect::resolving(s2, g2, port, (NIL, 0));
        pc2.host_hash = Some(h);
        w.streams[s2 as usize].pending_idx = w.alloc_pending(pc2);
        w.now_ms = 1_600;
        // Deliver with upstream=None, check promotion order before advance_dial consumes addrs[0].
        // Keep state Open temporarily? No, inspect pc2 right after dns_deliver if Connecting, or verify instant connect!
        w.dns_deliver(s2, g2, [v6, v4].into_iter(), 6_000, true);
        if w.streams[s2 as usize].state == StreamState::Connecting {
            let pi2 = w.streams[s2 as usize].pending_idx as usize;
            let p2 = w.pending_connects[pi2].as_ref().unwrap();
            assert_eq!(p2.addrs[0].unwrap().ip(), v4, "hinted IPv4 must be promoted to index 0");
            assert_eq!(p2.addrs[1].unwrap().ip(), v6, "IPv6 fallback must be preserved at index 1");
            assert!(p2.used_hint);
            // 3. Health reversal: promoted addrs[0] times out -> hint immediately evicted!
            w.now_ms = 2_100;
            w.connect_failed(s2, g2, CLOSE_TIMEOUT);
            assert_eq!(w.addr_hints.get((ci, cg, h, port), 2_100), None, "health reversal timeout on addrs[0] must evict hint");
        } else {
            // Instant loopback connect succeeded on IPv4 (skipping IPv6 completely!).
            assert_eq!(w.streams[s2 as usize].state, StreamState::Open);
            assert!(w.streams[s2 as usize].has_flag(sflags::IS_V4), "repeat connect must skip IPv6 and connect IPv4 directly");
            // Explicitly test health reversal eviction on addrs[0] timeout.
            let (s3, g3) = w.open_stream(ci, 3, STREAM_TCP, port).unwrap();
            w.streams[s3 as usize].set_flag(sflags::FALLBACK);
            let mut pc3 = PendingConnect::resolving(s3, g3, port, (NIL, 0));
            pc3.host_hash = Some(h);
            pc3.push(SocketAddr::new(v4, port));
            pc3.push(SocketAddr::new(v6, port));
            pc3.addr_next = 1;
            pc3.used_hint = true;
            w.streams[s3 as usize].pending_idx = w.alloc_pending(pc3);
            w.streams[s3 as usize].state = StreamState::Connecting;
            w.connect_failed(s3, g3, CLOSE_TIMEOUT);
            assert_eq!(w.addr_hints.get((ci, cg, h, port), 2_100), None, "health reversal timeout on addrs[0] must evict hint");
        }

        // 4. DNS TTL expiry (min(now+10_000, dns_exp_ms)) & 10 s cap expiry.
        w.addr_hints.put((ci, cg, h, port), v4, (2_000 + ADDR_HINT_TTL_MS).min(4_000), 2_000);
        assert_eq!(w.addr_hints.get((ci, cg, h, port), 3_999), Some(v4));
        assert_eq!(w.addr_hints.get((ci, cg, h, port), 4_000), None, "hint must expire at dns_exp_ms");
        w.addr_hints.put((ci, cg, h, port), v4, (2_000 + ADDR_HINT_TTL_MS).min(60_000), 2_000);
        assert_eq!(w.addr_hints.get((ci, cg, h, port), 12_000), None, "hint must expire at 10 s cap");

        // 5. Reconnect (new conn_gen) must not reuse prior connection's hint.
        w.addr_hints.put((ci, cg, h, port), v4, 50_000, 2_000);
        w.close_client(ci);
        let (ci2, cg2, cli_peer2) = attach_ws_conn(&mut w, false);
        assert_ne!((ci, cg), (ci2, cg2));
        assert_eq!(w.addr_hints.get((ci2, cg2, h, port), 2_100), None, "reconnected WS must not inherit old hint");

        // 6. Policy block respected: hint not in post-policy pc.addrs is never injected and is evicted.
        let mut cfg_blk = Config { workers: 1, allow_loopback: true, ..Default::default() };
        cfg_blk.policy.allow_loopback = true;
        cfg_blk.policy.block_dests.push(crate::policy::Cidr::parse("127.0.0.1/32").unwrap());
        let lim_blk = Arc::new(Limits::new(&cfg_blk, 256));
        let eng2 = TestEngine::new().unwrap();
        let acc2 = Arc::new(AcceptCoordinator::new(vec![eng2.waker()], 10));
        let (lfd2, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w2 = Worker::new(0, eng2, Arc::new(cfg_blk), lim_blk, Arc::new(WorkerControl::new()), acc2, Arc::new(AtomicBool::new(false)), lfd2).unwrap();
        let (cb, gb, clib) = attach_ws_conn(&mut w2, false);
        let hb = w2.hash_host(host);
        w2.now_ms = 2_000;
        w2.addr_hints.put((cb, gb, hb, port), v4, 12_000, 2_000);
        let (sb, gsb) = w2.open_stream(cb, 1, STREAM_TCP, port).unwrap();
        let mut pcb = PendingConnect::resolving(sb, gsb, port, (NIL, 0));
        pcb.host_hash = Some(hb);
        w2.streams[sb as usize].pending_idx = w2.alloc_pending(pcb);
        // Only v4 is delivered, policy blocks v4 -> stream closes 0x48, hint NOT dialed and evicted!
        w2.dns_deliver(sb, gsb, [v4].into_iter(), 12_000, true);
        assert!(!w2.stream_alive(sb, gsb), "policy-blocked hinted IP must still be refused");
        assert_eq!(w2.addr_hints.get((cb, gb, hb, port), 2_000), None, "blocked/missing hint must be evicted");

        // 7. Local CLOSE_THROTTLED must not evict a valid hint; tail re-interleaves after promotion.
        w2.addr_hints.put((cb, gb, hb, port), v4, 20_000, 2_000);
        let (st, gst) = w2.open_stream(cb, 2, STREAM_TCP, port).unwrap();
        let mut pct = PendingConnect::resolving(st, gst, port, (NIL, 0));
        pct.host_hash = Some(hb);
        pct.push(SocketAddr::new(v4, port));
        pct.addr_next = 1;
        pct.used_hint = true;
        w2.streams[st as usize].pending_idx = w2.alloc_pending(pct);
        w2.streams[st as usize].state = StreamState::Connecting;
        w2.connect_failed(st, gst, CLOSE_THROTTLED);
        assert_eq!(w2.addr_hints.get((cb, gb, hb, port), 2_000), Some(v4), "CLOSE_THROTTLED must not evict valid hint");

        // 8. LRU cap bounded at ADDR_HINT_CAP (64) and UDP excluded.
        for k in 0..(ADDR_HINT_CAP as u64 + 16) {
            w2.addr_hints.put((cb, gb, k, 443), v4, 20_000, 2_000);
        }
        assert_eq!(w2.addr_hints.0.len(), ADDR_HINT_CAP);
        assert_eq!(w2.addr_hints.get((cb, gb, 0, 443), 2_000), None, "oldest LRU entry must be evicted");
        assert_eq!(w2.addr_hints.get((cb, gb, ADDR_HINT_CAP as u64 + 15, 443), 2_000), Some(v4));

        w2.shutdown_all();
        w.shutdown_all();
        for fd in [tgt_lfd, cli_peer, cli_peer2, clib, lfd, lfd2] { sock::close_raw_fd(fd); }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn v201_local_tls_rx_cap_gating_and_no_recycle() {
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::os::fd::IntoRawFd;

        fn tcp_pair() -> (RawFd, TcpStream) {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let cli = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let (srv, _) = l.accept().unwrap();
            let fd = cli.into_raw_fd();
            sock::set_nonblocking(fd).unwrap();
            (fd, srv)
        }

        let (mut w, lfd) = test_worker();
        let (ci, _cg, cli_peer) = attach_ws_conn(&mut w, false);
        let mut peers = Vec::new();
        let mut streams = Vec::new();
        for sid in 1u32..=4 {
            let (tfd, srv) = tcp_pair();
            assert!(w.limits.fd_acquire(1));
            let (si, sg) = w.open_stream(ci, sid, STREAM_TCP, 80).unwrap();
            let sidx = w.sock_slots.len() as u32;
            w.sock_slots.push(SockSlot::empty());
            let tslot = Slot::new(SlotKind::Target, sidx, 1);
            w.engine.register(tfd, tslot, Kind::Stream).unwrap();
            w.sock_slots[sidx as usize].slot = tslot;
            w.sock_slots[sidx as usize].owner = SockOwner::Stream { stream_idx: si, stream_gen: sg };
            w.sock_slots[sidx as usize].target = Some(Target::new(tfd, tslot, false, None));
            w.streams[si as usize].state = StreamState::Open;
            w.streams[si as usize].sock_idx = sidx;
            w.streams[si as usize].set_flag(sflags::HAS_WRITTEN);
            peers.push(srv);
            streams.push((si, sg));
        }

        // 0. Pure gate boundaries + direct Stream::recycle_eligible() exclusion (deterministic on every host).
        assert!(!should_cap_local_tls_rx(0, [0, 128 * 1024, 0, 0, 0, 0]));
        assert!(should_cap_local_tls_rx(1, [0, 384 * 1024, 0, 0, 0, 0]));
        assert!(should_cap_local_tls_rx(250, [384 * 1024, 384 * 1024, 0, 0, 0, 0]));
        assert!(!should_cap_local_tls_rx(251, [0, 128 * 1024, 0, 0, 0, 0]));
        assert!(!should_cap_local_tls_rx(20, [384 * 1024 + 1, 128 * 1024, 0, 0, 0, 0]));
        assert!(!should_cap_local_tls_rx(20, [0, 384 * 1024 + 1, 0, 0, 0, 0]));

        // 1. Plain ws:// (!TLS) must NOT set LOCAL_RX_CAP even with 4 streams and a full read.
        let payload = vec![0x41u8; 40 * 1024];
        peers[0].write_all(&payload).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        w.read_target(streams[0].0, streams[0].1);
        assert!(w.streams[streams[0].0 as usize].has_flag(sflags::BULK));
        assert!(!w.streams[streams[0].0 as usize].has_flag(sflags::LOCAL_RX_CAP), "plain ws:// must skip LOCAL_RX_CAP");

        // 2. Direct wss:// with >=4 streams on loopback transitions to BULK and locks 384 KiB SO_RCVBUF when host meets probe.
        w.conns[ci as usize].set_flag(cflags::TLS);
        w.conns[ci as usize].out.clear(&mut w.pool);
        w.streams[streams[1].0 as usize].set_flag(sflags::IS_V4);
        assert!(w.streams[streams[1].0 as usize].recycle_eligible(), "clean IPv4 stream must be recycle_eligible before cap");
        peers[1].write_all(&payload).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let sidx1 = w.streams[streams[1].0 as usize].sock_idx as usize;
        let fd1 = w.sock_slots[sidx1].target.as_ref().unwrap().fd();
        let host_eligible = !w.limits.small_budget_caps()
            && sock::tcp_info(fd1).zip(sock::so_meminfo(fd1)).is_some_and(|(t, m)| should_cap_local_tls_rx(t.min_rtt_us, m));
        w.read_target(streams[1].0, streams[1].1);
        assert!(w.streams[streams[1].0 as usize].has_flag(sflags::BULK));
        if host_eligible {
            assert!(w.streams[streams[1].0 as usize].has_flag(sflags::LOCAL_RX_CAP), "local multiplexed wss:// bulk must set LOCAL_RX_CAP");
            let mi1 = sock::so_meminfo(fd1).unwrap();
            assert!(mi1[1] <= 384 * 1024 + 8192, "expected ~384 KiB locked rcvbuf, got {}", mi1[1]);
        }

        // 2b. The same on a WAN leg, where the response is young: small lane for its first reads, clamp at the very first.
        w.conns[ci as usize].xflags |= xflags::WAN_LEG;
        w.conns[ci as usize].out.clear(&mut w.pool);
        peers[2].write_all(&payload).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let fd2 = w.sock_slots[w.streams[streams[2].0 as usize].sock_idx as usize].target.as_ref().unwrap().fd();
        let host_eligible = !w.limits.small_budget_caps()
            && sock::tcp_info(fd2).zip(sock::so_meminfo(fd2)).is_some_and(|(t, m)| should_cap_local_tls_rx(t.min_rtt_us, m));
        w.read_target(streams[2].0, streams[2].1);
        let s2 = &w.streams[streams[2].0 as usize];
        assert!(!s2.has_flag(sflags::BULK) && s2.flags >= sflags::YOUNG_ONE, "a young response keeps the small lane");
        assert_eq!(s2.has_flag(sflags::LOCAL_RX_CAP), host_eligible, "the clamp must not wait for the bulk lane");
        w.conns[ci as usize].xflags &= !xflags::WAN_LEG;

        // 3. Modified LOCAL_RX_CAP socket must fail recycle_eligible() directly (cannot enter pool on any engine).
        w.streams[streams[1].0 as usize].set_flag(sflags::LOCAL_RX_CAP);
        w.streams[streams[1].0 as usize].clear_flag(sflags::WROTE_SINCE_READ);
        assert!(!w.streams[streams[1].0 as usize].recycle_eligible(), "LOCAL_RX_CAP stream must never be recycle_eligible");
        w.release_stream_socket(streams[1].0, None, true);

        w.shutdown_all();
        for fd in [cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    fn w1b_make_tls13_server_and_client_cfg() -> (Arc<tls::TlsServer>, Arc<rustls::ClientConfig>) {
        use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
        use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
        use rustls::{DigitallySignedStruct, SignatureScheme};
        use std::sync::atomic::AtomicUsize;

        #[derive(Debug)]
        struct NoVerify;
        impl ServerCertVerifier for NoVerify {
            fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> { Ok(ServerCertVerified::assertion()) }
            fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
            fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> { Ok(HandshakeSignatureValid::assertion()) }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> { rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes() }
        }

        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid = std::process::id();
        let cert_p = format!("/tmp/fw_w1b_{pid}_{id}.crt");
        let key_p = format!("/tmp/fw_w1b_{pid}_{id}.key");
        let out = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout", &key_p, "-out", &cert_p])
            .output().expect("openssl");
        assert!(out.status.success(), "openssl failed: {}", String::from_utf8_lossy(&out.stderr));
        let tcfg = Config { tls_cert: vec![cert_p.clone()], tls_key: vec![key_p.clone()], ..Default::default() };
        let srv = tls::TlsServer::new(&tcfg).unwrap();
        let _ = std::fs::remove_file(&cert_p);
        let _ = std::fs::remove_file(&key_p);
        let ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13]).unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        (Arc::new(srv), Arc::new(ccfg))
    }

    fn tcp_pair() -> (RawFd, RawFd) {
        use std::os::fd::IntoRawFd;
        let ln = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = ln.local_addr().unwrap();
        let cli = std::net::TcpStream::connect(addr).unwrap();
        let (srv, _) = ln.accept().unwrap();
        srv.set_nonblocking(true).unwrap();
        cli.set_nonblocking(true).unwrap();
        let _ = srv.set_nodelay(true);
        let _ = cli.set_nodelay(true);
        (srv.into_raw_fd(), cli.into_raw_fd())
    }

    /// Not only `AF_UNIX`: that ignores `MSG_MORE`, with which the close path corks the last record and the tickets on TCP.
    fn w1b_pairs() -> [(RawFd, RawFd); 2] { [TestEngine::socketpair().unwrap(), tcp_pair()] }

    fn w1b_set_small_sndbuf(fd: RawFd, sz: libc::c_int) {
        unsafe {
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, (&sz as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, (&sz as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
    }

    fn w1b_drain_fd(fd: RawFd, out: &mut Vec<u8>) -> bool {
        let mut buf = [0u8; 16384];
        let mut eof = false;
        loop {
            match sock::read_into(fd, &mut buf) {
                ReadOutcome::Bytes(n) if n > 0 => out.extend_from_slice(&buf[..n]),
                ReadOutcome::WouldBlock => break,
                _ => { eof = true; break; }
            }
        }
        eof
    }

    fn w1b_mask_ws_bin(payload: &[u8]) -> Vec<u8> {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = Vec::with_capacity(14 + payload.len());
        out.push(0x80 | OP_BIN);
        if payload.len() <= 125 {
            out.push(0x80 | payload.len() as u8);
        } else if payload.len() <= 65535 {
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    /// Fills the target's kernel buffers, then queues `payload` in `Stream::pend`. Returns how much the target gets before it.
    fn block_upload(w: &mut Worker<TestEngine>, si: u32, tfd: RawFd, tgt_peer: RawFd, payload: &[u8]) -> usize {
        for fd in [tfd, tgt_peer] { w1b_set_small_sndbuf(fd, 8192); }
        let (mut prefix_len, mut full) = (0, 0);
        while full < 3 { // TCP: the receiver's kernel may still be taking some
            match sock::send_flags(tfd, &[0xAA; 4096], 0) {
                Ok(Some(n)) if n > 0 => prefix_len += n,
                _ => { full += 1; std::thread::sleep(Duration::from_millis(2)); }
            }
        }
        let before = w.pool.live_blocks();
        let mut pend = w.streams[si as usize].pend();
        assert!(pend.try_push_slice(&mut w.pool, payload));
        let added = w.pool.live_blocks() - before;
        let s = &mut w.streams[si as usize];
        s.set_pend(pend);
        (s.pend_blocks, s.acct, s.last_pend_progress_ms) = (added as u16, (added * BLOCK_SIZE) as u32, w.now_ms as u32);
        let ci = s.conn_idx;
        w.pend_account(ci, si, added * BLOCK_SIZE, 0);
        prefix_len
    }

    /// A WebSocket CLOSE ends every stream at once, also one whose upload its target does not take and one that drains after
    /// its own CLOSE: nothing of them is left, and the client that gets the connection's slot next is not charged for it.
    #[test]
    fn websocket_close_leaves_no_draining_stream_behind() {
        for closed_first in [false, true] {
            let (mut w, lfd) = test_worker();
            let (ci, cg, cli) = attach_ws_conn(&mut w, false);
            let (si, sg, tgt) = attach_bulk_stream(&mut w, ci, 1);
            let sidx = w.streams[si as usize].sock_idx as usize;
            let (tfd, tslot) = (w.sock_slots[sidx].target.as_ref().unwrap().fd(), w.sock_slots[sidx].slot);
            block_upload(&mut w, si, tfd, tgt, &[7; 100_000]);
            assert!(w.pend_total >= 100_000 && w.limits.live_fds() == 2);
            if closed_first {
                w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 1, 0, 0, 0, 0x02]);
                assert!(w.stream_alive(si, sg) && w.streams[si as usize].has_flag(sflags::CLIENT_CLOSED));
            }
            w.handle_ws_control(ci, OP_CLOSE, &1000u16.to_be_bytes(), false);
            assert!(!w.stream_alive(si, sg), "the connection's end ends its streams");
            assert_eq!((w.pend_total, w.limits.live_fds() <= 1), (0, true), "upload bytes and the target's fd are given back");
            if w.conn_alive(ci, cg) { w.close_client(ci); }
            assert_eq!((w.limits.live_fds(), w.pool.live_blocks()), (0, 0));

            let (ci2, cg2, cli2) = attach_ws_conn(&mut w, false);
            assert!(ci2 == ci && cg2 != cg, "the slot is used again");
            let mut got = Vec::new();
            w1b_drain_fd(tgt, &mut got);
            w.on_target_event(tslot, Ev(Ev::OUT | Ev::IN));
            let c = &w.conns[ci2 as usize];
            assert_eq!((c.pend_bytes, c.stream_count, w.pend_total, w.pool.live_blocks()), (0, 0, 0, 0));
            assert!(w.conn_alive(ci2, cg2));
            w.shutdown_all();
            for fd in [tgt, cli, cli2, lfd] { sock::close_raw_fd(fd); }
        }
    }

    /// The target of a draining upload answers far more than its socket holds, and reads on only once that is taken. With
    /// `poll(2)`, which reports a direction once per rearm, all of it must be dropped and the upload arrive whole.
    #[test]
    fn draining_upload_takes_every_reply_batch() {
        let (mut w, lfd) = test_worker();
        let (ci, _, cli) = attach_ws_conn(&mut w, false);
        let (si, sg, tgt) = attach_target(&mut w, ci, 1, tcp_pair());
        let tfd = w.sock_slots[w.streams[si as usize].sock_idx as usize].target.as_ref().unwrap().fd();
        let payload: Vec<u8> = (0..100_000).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let prefix = block_upload(&mut w, si, tfd, tgt, &payload);
        // Keep tfd->tgt blocked (8 KiB) while letting tgt->tfd send 2 MiB cleanly without delayed-ACK stalling past 5 s.
        unsafe {
            let sz: libc::c_int = 65_536;
            libc::setsockopt(tgt, libc::SOL_SOCKET, libc::SO_SNDBUF, (&sz as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            libc::setsockopt(tfd, libc::SOL_SOCKET, libc::SO_RCVBUF, (&sz as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            let one: libc::c_int = 1;
            libc::setsockopt(tgt, libc::IPPROTO_TCP, libc::TCP_NODELAY, (&one as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            libc::setsockopt(tfd, libc::IPPROTO_TCP, libc::TCP_NODELAY, (&one as *const libc::c_int).cast(), std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        }
        // The reply that came before the CLOSE was reported, and not read: the stream waited for the client.
        assert!(matches!(sock::send_flags(tgt, &[1; 1000], 0), Ok(Some(1000))));
        assert!(sock::poll_in(tfd, 1000));
        w.park_stream(si, false);
        w.step(Some(Duration::ZERO)).unwrap();
        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 1, 0, 0, 0, 0x02]);
        assert!(w.stream_alive(si, sg) && w.streams[si as usize].has_flag(sflags::CLIENT_CLOSED));
        let (mut sent, end) = (0, Instant::now() + Duration::from_secs(20));
        while sent < 2_000_000 {
            assert!(Instant::now() < end, "the target is stuck after {sent} B of its reply");
            while let Ok(Some(n @ 1..)) = sock::send_flags(tgt, &[2; 16 * 1024], 0) { sent += n; }
            w.step(Some(Duration::from_millis(1))).unwrap();
        }
        assert!(w.stream_alive(si, sg) && !w.streams[si as usize].pend_is_empty());
        let mut got = Vec::new();
        while !w1b_drain_fd(tgt, &mut got) {
            assert!(Instant::now() < end, "the upload is stuck after {} B", got.len());
            w.step(Some(Duration::from_millis(1))).unwrap();
        }
        assert!(got.len() == prefix + payload.len() && got[prefix..] == payload[..]);
        assert!(!w.stream_alive(si, sg));
        // At the target's EOF the direction stays off: a rearm would report it for ever.
        let (s2, _, t2) = attach_target(&mut w, ci, 2, tcp_pair());
        let sidx = w.streams[s2 as usize].sock_idx as usize;
        let (fd2, slot2) = (w.sock_slots[sidx].target.as_ref().unwrap().fd(), w.sock_slots[sidx].slot);
        block_upload(&mut w, s2, fd2, t2, &payload);
        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 2, 0, 0, 0, 0x02]);
        sock::shutdown_write(t2);
        assert!(sock::poll_in(fd2, 1000));
        w.engine.rearm_log.clear();
        w.on_target_event(slot2, Ev(Ev::IN | Ev::RDHUP));
        assert!(!w.engine.rearm_log.contains(&(slot2, Dir::In)));
        w.shutdown_all();
        for fd in [tgt, t2, cli, lfd] { sock::close_raw_fd(fd); }
    }

    /// Twice the pause slack is for hosts with room: with a small memory budget a paused connection stops at one.
    #[test]
    fn small_budgets_keep_the_single_pause_slack() {
        for (budget, open) in [(None, true), (Some(64 << 20), false)] {
            let cfg = Config { workers: 1, allow_loopback: true, mem_budget: budget, ..Default::default() };
            let limits = Arc::new(Limits::new(&cfg, 1024));
            assert_eq!(limits.small_budget_caps(), budget.is_some());
            let eng = TestEngine::new().unwrap();
            let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
            let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
            let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();
            let (ci, _, cli) = attach_ws_conn(&mut w, false);
            let (si, sg, tgt) = attach_bulk_stream(&mut w, ci, 1);
            w.conns[ci as usize].pend_bytes = (w.cfg.pend_conn_cap + PAUSE_SLACK) as u32;
            assert_eq!(w.check_pend_caps_before_append(si, sg, 2 * BLOCK_SIZE), open, "budget {budget:?}");
            assert_eq!(w.stream_alive(si, sg), open);
            w.conns[ci as usize].pend_bytes = 0;
            for fd in [tgt, cli, lfd] { sock::close_raw_fd(fd); }
        }
    }

    #[test]
    fn w1b_bug1_client_close_drains_upload_pend_without_truncation() {
        let (mut w, lfd) = test_worker();
        let (ci, cg, cli_peer) = attach_ws_conn(&mut w, false);
        let (si, sg, tgt_peer) = attach_bulk_stream(&mut w, ci, 1);
        let sidx = w.streams[si as usize].sock_idx as usize;
        let tfd = w.sock_slots[sidx].target.as_ref().unwrap().fd();
        let payload: Vec<u8> = (0..128 * 1024).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let prefix_len = block_upload(&mut w, si, tfd, tgt_peer, &payload);

        // Client immediately sends Wisp CLOSE(sid=1) while 128 KiB is still queued in Stream::pend.
        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 1, 0, 0, 0, 0x02]);
        assert!(w.stream_alive(si, sg), "client CLOSE must drain non-empty upload pend instead of truncating");
        assert!(w.stream_table.get(ci, 1).is_none(), "draining stream must leave stream_table for sid reuse");

        // Reply bytes arriving from target during drain must be discarded (no PKT_DATA back to client).
        assert!(matches!(sock::send_flags(tgt_peer, b"ignore-me", 0), Ok(Some(9))));
        let tslot = w.sock_slots[sidx].slot;
        w.on_target_event(tslot, Ev(Ev::IN));

        // Drain target completely while notifying Ev::OUT until EOF.
        let mut got = Vec::new();
        let mut eof = false;
        for _ in 0..256 {
            eof |= w1b_drain_fd(tgt_peer, &mut got);
            if w.stream_alive(si, sg) {
                w.on_target_event(tslot, Ev(Ev::OUT));
            }
            if !w.stream_alive(si, sg) && eof { break; }
            // Closed here; a child process another test is just starting may still hold a copy of the fd for a moment.
            if !w.stream_alive(si, sg) { sock::poll_in(tgt_peer, 100); }
        }
        assert!(!w.stream_alive(si, sg), "draining stream must finish and close once pend empties");
        assert_eq!(got.len(), prefix_len + payload.len(), "upload tail must not be truncated on immediate CLOSE");
        assert_eq!(&got[prefix_len..], &payload[..], "drained upload bytes must match exactly");
        assert!(eof, "target must receive clean EOF after tail drain");
        assert_eq!(w.pool.live_blocks(), 0);
        assert_eq!(w.pend_total, 0);
        assert_eq!(w.conns[ci as usize].stream_count, 0);
        let mut cli_rx = Vec::new();
        w1b_drain_fd(cli_peer, &mut cli_rx);
        assert!(cli_rx.is_empty(), "client must receive no CONTINUE/DATA/CLOSE for client-closed stream, got {} B", cli_rx.len());
        sock::close_raw_fd(tgt_peer);

        // Stalled target after client CLOSE must still be reaped at pend_stall_ms without sending PKT_CLOSE.
        let (si2, sg2, tgt_peer2) = attach_bulk_stream(&mut w, ci, 2);
        let sidx2 = w.streams[si2 as usize].sock_idx as usize;
        let tfd2 = w.sock_slots[sidx2].target.as_ref().unwrap().fd();
        w1b_set_small_sndbuf(tfd2, 8192);
        w1b_set_small_sndbuf(tgt_peer2, 8192);
        while matches!(sock::send_flags(tfd2, &[0xAA; 4096], 0), Ok(Some(n)) if n > 0) {}
        let before2 = w.pool.live_blocks();
        let mut pend2 = w.streams[si2 as usize].pend();
        assert!(pend2.try_push_slice(&mut w.pool, &payload[..32 * 1024]));
        let added2 = w.pool.live_blocks() - before2;
        w.streams[si2 as usize].set_pend(pend2);
        w.streams[si2 as usize].pend_blocks = added2 as u16;
        w.streams[si2 as usize].acct = (added2 * BLOCK_SIZE) as u32;
        w.streams[si2 as usize].last_pend_progress_ms = w.now_ms as u32;
        w.pend_account(ci, si2, added2 * BLOCK_SIZE, 0);
        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 2, 0, 0, 0, 0x02]);
        assert!(w.stream_alive(si2, sg2));
        w.now_ms += w.cfg.pend_stall_ms as u64 + 10;
        w.run_periodic_sweep();
        assert!(!w.stream_alive(si2, sg2), "stalled client-closed stream must be reaped at pend_stall_ms");
        assert_eq!(w.pool.live_blocks(), 0);
        assert_eq!(w.pend_total, 0);
        w1b_drain_fd(cli_peer, &mut cli_rx);
        assert!(cli_rx.is_empty(), "stalled client-closed reap must emit no PKT_CLOSE");
        sock::close_raw_fd(tgt_peer2);

        // Client disconnect mid-drain must free immediately.
        let (si3, sg3, tgt_peer3) = attach_bulk_stream(&mut w, ci, 3);
        let sidx3 = w.streams[si3 as usize].sock_idx as usize;
        let tfd3 = w.sock_slots[sidx3].target.as_ref().unwrap().fd();
        w1b_set_small_sndbuf(tfd3, 8192);
        w1b_set_small_sndbuf(tgt_peer3, 8192);
        while matches!(sock::send_flags(tfd3, &[0xAA; 4096], 0), Ok(Some(n)) if n > 0) {}
        let before3 = w.pool.live_blocks();
        let mut pend3 = w.streams[si3 as usize].pend();
        assert!(pend3.try_push_slice(&mut w.pool, &payload[..32 * 1024]));
        let added3 = w.pool.live_blocks() - before3;
        w.streams[si3 as usize].set_pend(pend3);
        w.streams[si3 as usize].pend_blocks = added3 as u16;
        w.streams[si3 as usize].acct = (added3 * BLOCK_SIZE) as u32;
        w.pend_account(ci, si3, added3 * BLOCK_SIZE, 0);
        w.handle_wisp_ctrl(ci, &[PKT_CLOSE, 3, 0, 0, 0, 0x02]);
        assert!(w.stream_alive(si3, sg3));
        w.close_client(ci);
        assert!(!w.conn_alive(ci, cg));
        assert!(!w.stream_alive(si3, sg3));
        assert_eq!(w.pool.live_blocks(), 0);
        assert_eq!(w.pend_total, 0);

        w.shutdown_all();
        for fd in [tgt_peer3, cli_peer, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn w1b_bug2_unpaused_zero_pend_conn_clamps_read_and_avoids_0x49() {
        let mut cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        cfg.pend_worker_cap = 256 * 1024;
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let eng = TestEngine::new().unwrap();
        let accept = Arc::new(AcceptCoordinator::new(vec![eng.waker()], 10));
        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let mut w = Worker::new(0, eng, Arc::new(cfg), limits, Arc::new(WorkerControl::new()), accept, Arc::new(AtomicBool::new(false)), lfd).unwrap();

        let (c0, g0, p0) = attach_ws_conn(&mut w, false);
        let (c1, g1, p1) = attach_ws_conn(&mut w, false);
        // Simulate c0..cN having already paused slightly below pend_worker_cap + PAUSE_SLACK (64 KiB left).
        w.pend_total = w.cfg.pend_worker_cap + PAUSE_SLACK - 64 * 1024;
        w.conns[c0 as usize].pend_bytes = w.pend_total as u32;
        w.set_mpaused(c0, g0);

        // c1 currently has pend_bytes == 0, so client_read_paused keeps it readable.
        let (s1, sg1, tgt1) = attach_bulk_stream(&mut w, c1, 1);
        let sidx1 = w.streams[s1 as usize].sock_idx as usize;
        let tfd1 = w.sock_slots[sidx1].target.as_ref().unwrap().fd();
        w1b_set_small_sndbuf(tfd1, 8192);
        w1b_set_small_sndbuf(tgt1, 8192);
        let fill = [0x55u8; 4096];
        while matches!(sock::send_flags(tfd1, &fill, 0), Ok(Some(n)) if n > 0) {}

        // Send 128 KiB within-credit Wisp DATA from c1 while target is blocked.
        let mut pkt = Vec::with_capacity(5 + 128 * 1024);
        pkt.push(PKT_DATA);
        pkt.extend_from_slice(&1u32.to_le_bytes());
        pkt.resize(5 + 128 * 1024, 0x33);
        let ws = w1b_mask_ws_bin(&pkt);
        let mut off = 0usize;
        while off < ws.len() {
            match sock::send_flags(p1, &ws[off..], 0) {
                Ok(Some(n)) if n > 0 => off += n,
                _ => break,
            }
        }
        w.conns[c1 as usize].set_flag(cflags::READABLE);
        w.read_client(c1);
        assert!(w.conn_alive(c1, g1));
        assert!(w.stream_alive(s1, sg1), "within-credit zero-pend uploader must pause instead of dying 0x49");
        assert!(w.conns[c1 as usize].has_flag(cflags::MPAUSED), "spilling zero-pend conn must pause immediately");
        assert!(w.streams[s1 as usize].pend_len() <= READ_OVER_CAP, "read while pend_total > cap must clamp to READ_OVER_CAP");

        // Under MEM_HARD, strict PAUSE_SLACK still kills overshoots with 0x49.
        w.mem_hard_active = true;
        w.pend_total = w.cfg.pend_worker_cap + PAUSE_SLACK;
        let (s2, sg2, tgt2) = attach_bulk_stream(&mut w, c1, 2);
        assert!(!w.check_pend_caps_before_append(s2, sg2, 2 * BLOCK_SIZE));
        assert!(!w.stream_alive(s2, sg2), "MEM_HARD must keep strict PAUSE_SLACK cap");

        w.shutdown_all();
        for fd in [tgt1, tgt2, p0, p1, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn w1b_bug3a_keyupdate_after_partial_close_notify_suppressed() {
        for (c_srv, c_cli) in w1b_pairs() { w1b_bug3a(c_srv, c_cli); }
    }

    fn w1b_bug3a(c_srv: RawFd, c_cli: RawFd) {
        let (tls_srv, ccfg) = w1b_make_tls13_server_and_client_cfg();
        let (mut w, lfd) = test_worker();
        w.tls = Some(tls_srv.clone());

        w1b_set_small_sndbuf(c_srv, 8192);
        w1b_set_small_sndbuf(c_cli, 8192);
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
        let (ci, cg) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(c_srv, slot, Kind::Stream).unwrap();
        let hs_idx = w.http_bufs.len() as u32;
        w.http_bufs.push(Some(HttpScratch { conn_idx: ci, conn_gen: cg, buf: Vec::new(), deadline_ms: 60_000 }));
        let ts = w.alloc_tls(Session::Hs(tls::Handshake::new(&tls_srv.config, tls_srv.aead).unwrap()));
        {
            let c = &mut w.conns[ci as usize];
            c.fd = c_srv; c.slot = slot; c.state = ConnState::Tls; c.tls_slot = ts; c.http_slot = hs_idx;
            c.set_client_identity(ClientIdentity::from_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 41000));
        }
        w.live_conns += 1;

        let sname = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut cli = rustls::ClientConnection::new(ccfg, sname).unwrap();
        let mut cli_rx_buf = Vec::new();
        for _ in 0..32 {
            let mut tx = Vec::new();
            let _ = cli.write_tls(&mut tx);
            if !tx.is_empty() { let _ = sock::send_flags(c_cli, &tx, 0); }
            let d = match w.tls_sess[ts as usize].as_mut().unwrap() {
                Session::Hs(hs) => hs.drive(c_srv),
                _ => unreachable!(),
            };
            sock::poll_in(c_cli, 5);
            let mut rx = Vec::new();
            w1b_drain_fd(c_cli, &mut rx);
            if !rx.is_empty() {
                let mut rd = std::io::Cursor::new(&rx);
                let _ = cli.read_tls(&mut rd);
                let _ = cli.process_new_packets();
            }
            if d == Drive::Done { break; }
        }
        w.tls_finish(ci);
        assert!(w.conn_alive(ci, cg));
        assert_eq!(w.conns[ci as usize].state, ConnState::Http);
        w.conns[ci as usize].state = ConnState::Ws;
        assert!(matches!(w.tls_sess[ts as usize], Some(Session::User(ref u)) if u.kernel.is_some()));

        // Fill c_srv kernel send buffer so flush_user_tx seals close_notify into ct_tail with NOTIFIED=1, SHUT_WR=0.
        let mut junk = Vec::new();
        let pad = [0x11u8; 4096];
        for _ in 0..3 {
            while let Ok(Some(n)) = sock::send_flags(c_srv, &pad, 0) {
                if n == 0 { break; }
                junk.extend_from_slice(&pad[..n]);
            }
            std::thread::sleep(Duration::from_millis(50)); // a late ACK on TCP makes room again
        }
        w.conns[ci as usize].state = ConnState::Closing;
        assert!(w.flush_client_out(ci));
        assert!(w.conn_alive(ci, cg));
        assert_ne!(w.conns[ci as usize].tflags & tflags::NOTIFIED, 0);
        assert!(!w.conns[ci as usize].has_flag(cflags::SHUT_WR));
        let ts_now = w.conns[ci as usize].tls_slot;
        assert!(matches!(w.tls_sess[ts_now as usize], Some(Session::User(ref u)) if !u.tx.ct_tail.is_empty()));

        // Client sends KeyUpdate(update_requested = 1) while close_notify sits in ct_tail.
        cli.refresh_traffic_keys().unwrap();
        let mut ku_wire = Vec::new();
        cli.write_tls(&mut ku_wire).unwrap();
        assert!(!ku_wire.is_empty());
        w.scratch.as_mut_slice()[SCRATCH_HEADROOM_TLS..SCRATCH_HEADROOM_TLS + ku_wire.len()].copy_from_slice(&ku_wire);
        w.user_tls_process_buf(ci, cg, SCRATCH_HEADROOM_TLS, SCRATCH_HEADROOM_TLS + ku_wire.len());
        assert!(!w.conns[ci as usize].has_flag(cflags::OWED_CONTROL), "KeyUpdate(1) after NOTIFIED must not schedule OWED_CONTROL");
        assert_eq!(w.stats.get(st::KU_TX), 0, "no outbound KeyUpdate may be sent after close_notify is sealed");

        // Drain the kernel buffer and flush ct_tail; verify KU_TX stays 0 and SHUT_WR completes.
        let mut raw = Vec::new();
        // On TCP the session tickets were still corked when the handshake loop ended: they come before the junk.
        let mut at = 0;
        loop {
            w1b_drain_fd(c_cli, &mut raw);
            while raw.len() >= at + 5 && raw[at] == tls::REC_APPDATA { at += 5 + u16::from_be_bytes([raw[at + 3], raw[at + 4]]) as usize; }
            if raw.len() >= at + junk.len() { break; }
            assert!(sock::poll_in(c_cli, 2_000));
        }
        assert_eq!(raw[at..at + junk.len()], junk);
        cli_rx_buf.extend_from_slice(&raw[..at]);
        cli_rx_buf.extend_from_slice(&raw[at + junk.len()..]);
        for _ in 0..200 {
            assert!(w.flush_client_out(ci));
            if w.conns[ci as usize].has_flag(cflags::SHUT_WR) { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        while !w1b_drain_fd(c_cli, &mut cli_rx_buf) { assert!(sock::poll_in(c_cli, 2_000), "no EOF after close_notify"); }
        assert_eq!(w.stats.get(st::KU_TX), 0, "draining ct_tail must not emit outbound KeyUpdate after close_notify");
        assert!(w.conns[ci as usize].has_flag(cflags::SHUT_WR));

        // Verify client sees no unexpected record after close_notify.
        let mut rd = std::io::Cursor::new(&cli_rx_buf);
        cli.read_tls(&mut rd).unwrap();
        let io_st = cli.process_new_packets().expect("clean TLS close_notify with no trailing KeyUpdate");
        assert!(io_st.peer_has_closed(), "client must receive close_notify");
        assert_eq!(rd.position() as usize, cli_rx_buf.len(), "no bytes may remain after close_notify");

        w.shutdown_all();
        for fd in [c_cli, lfd] { sock::close_raw_fd(fd); }
    }

    #[test]
    fn w1b_bug3b_tickets_with_immediate_peer_close_notify_replies_close_notify() {
        for (c_srv, c_cli) in w1b_pairs() { w1b_bug3b(c_srv, c_cli); }
    }

    fn w1b_bug3b(c_srv: RawFd, c_cli: RawFd) {
        let (tls_srv, ccfg) = w1b_make_tls13_server_and_client_cfg();
        let (mut w, lfd) = test_worker();
        w.tls = Some(tls_srv.clone());

        // Small buffers force Drive::WaitOut across the 2 NewSessionTicket records emitted by rustls.
        w1b_set_small_sndbuf(c_srv, 4096);
        w1b_set_small_sndbuf(c_cli, 4096);
        assert!(w.limits.fd_acquire(1));
        let _ = w.limits.admit_accept("127.0.0.1:1".parse().unwrap()).unwrap();
        let (ci, cg) = w.alloc_conn();
        let slot = Slot::new(SlotKind::Client, ci, cg);
        w.engine.register(c_srv, slot, Kind::Stream).unwrap();
        let hs_idx = w.http_bufs.len() as u32;
        w.http_bufs.push(Some(HttpScratch { conn_idx: ci, conn_gen: cg, buf: Vec::new(), deadline_ms: 60_000 }));
        let ts = w.alloc_tls(Session::Hs(tls::Handshake::new(&tls_srv.config, tls_srv.aead).unwrap()));
        {
            let c = &mut w.conns[ci as usize];
            c.fd = c_srv; c.slot = slot; c.state = ConnState::Tls; c.tls_slot = ts; c.http_slot = hs_idx;
            c.set_client_identity(ClientIdentity::from_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 41001));
        }
        w.live_conns += 1;

        let sname = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut cli = rustls::ClientConnection::new(ccfg, sname).unwrap();
        let mut sent_close = false;
        let mut got_close_notify = false;
        for _ in 0..64 {
            let mut tx = Vec::new();
            let _ = cli.write_tls(&mut tx);
            if !cli.is_handshaking() && !sent_close {
                // Immediately queue TLS 1.3 close_notify right after Client Finished (before reading server tickets).
                cli.send_close_notify();
                let _ = cli.write_tls(&mut tx);
                sent_close = true;
            }
            if !tx.is_empty() { let _ = sock::send_flags(c_cli, &tx, 0); }
            if w.conn_alive(ci, cg) && w.conns[ci as usize].state == ConnState::Tls {
                let d = match w.tls_sess[ts as usize].as_mut().unwrap() {
                    Session::Hs(hs) => hs.drive(c_srv),
                    _ => unreachable!(),
                };
                if d == Drive::Done { w.tls_finish(ci); }
            }
            sock::poll_in(c_cli, 5);
            let mut rx = Vec::new();
            let eof = w1b_drain_fd(c_cli, &mut rx);
            if !rx.is_empty() {
                let mut rd = std::io::Cursor::new(&rx);
                while (rd.position() as usize) < rx.len() {
                    let _ = cli.read_tls(&mut rd);
                    let io_st = cli.process_new_packets().expect("clean TLS flight + tickets + close_notify");
                    if io_st.peer_has_closed() { got_close_notify = true; }
                }
            }
            if got_close_notify || (eof && !w.conn_alive(ci, cg)) { break; }
        }
        assert!(sent_close);
        assert!(got_close_notify, "server must send reciprocal close_notify even with NewSessionTicket flight");
        assert!(!w.conn_alive(ci, cg));
        assert_eq!(w.pool.live_blocks(), 0);

        w.shutdown_all();
        for fd in [c_cli, lfd] { sock::close_raw_fd(fd); }
    }
}
