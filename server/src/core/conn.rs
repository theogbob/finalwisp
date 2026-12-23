//! Per-connection state (`<= 256 B`, zero heap owners) and unified `PongSequencer` / `WriterState`
//! (v2 architecture spec §§2.3, 2.4, 4 hooks 7-8, 5 invariant 6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::RawFd;

use crate::core::blocks::{BlockChain, NIL_BLK};
use crate::core::stream::NIL;
use crate::io::{Pipe, Slot};
use crate::limits::PinnedSlot;

pub const PING_TAG: [u8; 2] = *b"fw";
pub const PING_GAP_MS: u32 = 10;
pub const PONG_LATE_MS: u32 = 2_000;
pub const GATE_CAP_MS: u32 = 250;
/// `aimd-dyn` on-wire splice frame quantum bounds (v2 architecture spec §2.4).
pub const FRAME_MAX: u32 = 512 * 1024;
pub const FRAME_MULTI: u32 = 256 * 1024;
pub const FRAME_FLOOR: u32 = 64 * 1024;

/// Frame quantum: `aimd` clamped to 512 KiB solo / 256 KiB with siblings (floor 64 KiB), never above `cap`.
#[inline]
pub fn frame_quantum(aimd: u32, multi: bool, cap: usize) -> u32 {
    let hi = if multi { FRAME_MULTI } else { FRAME_MAX };
    aimd.clamp(FRAME_FLOOR, hi).min(cap as u32)
}

/// Next `aimd` from the quantum just used: double after a substantial frame (`n >= max(q/2, 32K)`)
/// that drained in one flush; hold steady on tiny target splices; halve on client block.
#[inline]
pub fn aimd_next(q: u32, full: bool, n: usize) -> u32 {
    if !full {
        (q / 2).max(FRAME_FLOOR)
    } else if n >= (q as usize / 2).max(32 * 1024) {
        q.saturating_mul(2).min(FRAME_MAX)
    } else {
        q
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnState {
    Free = 0,
    Http = 1,
    Ws = 2,
    Closing = 3,
    /// TLS handshake in progress (rustls); `Http` follows once userspace `ring` traffic keys are active.
    Tls = 4,
    /// Pre-TLS SNI peek when `--sni-passthrough` is configured; routes to `Tls` or `Pass`.
    SniPeek = 5,
    /// Raw L4 passthrough relay to `--sni-passthrough` backend (splice + copy fallback).
    Pass = 6,
}

/// TLS connection bits (`Conn::tflags`), kept off `cflags` (full) and `xflags` (slow-path WS gate).
pub mod tflags {
    /// A `DeferredItem::Handshake` for this connection is queued.
    pub const HS_QUEUED: u8 = 1 << 0;
    /// close_notify sent (or must not be: a fatal alert came in or TX stream was truncated).
    pub const NOTIFIED: u8 = 1 << 1;
    /// Linux `SO_ZEROCOPY` enabled on this TLS TCP socket (`MSG_ERRQUEUE` completions active).
    pub const ZC_ACTIVE: u8 = 1 << 2;
    /// `MSG_ZEROCOPY` auto-disabled on this connection (`COPIED`, `MSG_CTRUNC`, or sockopt refused).
    pub const ZC_DISABLED: u8 = 1 << 3;
}

/// M3/M5 connection modes kept off the hot `cflags` word.
pub mod xflags {
    /// Wisp v2 handshake: the server's INFO is out, the client's INFO has not arrived.
    pub const WAIT_INFO: u16 = 1 << 0;
    /// Legacy wsproxy: WS payloads are raw bytes of the stream with sid 0.
    pub const WSPROXY: u16 = 1 << 1;
    /// M5B: connection awaits a PROXY protocol v1/v2 header before HTTP/TLS.
    pub const WAIT_PROXY: u16 = 1 << 2;
    /// M5B: client fd is an `AF_UNIX` socket (skip TCP-only sockopts).
    pub const IS_UNIX: u16 = 1 << 3;
    /// Wall A: single bulk baton is currently in-flight for this connection's `parked_bulk` FIFO.
    pub const BULK_INFLIGHT: u16 = 1 << 4;
    /// W2: reverse proxy / CDN detected via clean-PING RTT gap (ignore local-hop `tcpi_min_rtt`).
    pub const BEHIND_PROXY: u16 = 1 << 5;
    /// Connection is tracked in `Worker::held_conns` for O(held) 250 ms pinggate expiry.
    pub const IN_HELD_LIST: u16 = 1 << 6;
    /// The last read turn moved at least `BULK_TURN_BYTES`: the next one queues behind small frames.
    pub const BULK_UP: u16 = 1 << 7;
    /// `TimerKind::SndRetry` is running for this connection.
    pub const SND_RETRY: u16 = 1 << 8;
    /// Client leg measured at a WAN RTT (`>= WAN_MIN_RTT_US`): young responses get the small lane.
    pub const WAN_LEG: u16 = 1 << 9;
    /// Bits that divert WS data frames down the slow path.
    pub const SLOW_WS: u16 = WAIT_INFO | WSPROXY;
}

pub mod cflags {
    pub const READABLE: u16 = 1 << 0;
    pub const RDHUP: u16 = 1 << 1;
    pub const DIRTY: u16 = 1 << 2;
    pub const IN_READY: u16 = 1 << 3;
    pub const SPLICE_OK: u16 = 1 << 4;
    pub const IS_BROWSER: u16 = 1 << 5;
    pub const DOWN_ACTIVE: u16 = 1 << 6;
    pub const HPAUSED: u16 = 1 << 7;
    pub const MPAUSED: u16 = 1 << 8;
    pub const OPAUSED: u16 = 1 << 9;
    pub const FRAG_ACTIVE: u16 = 1 << 10;
    /// Pending TLS 1.3 `KeyUpdate(0)` control record flush.
    pub const OWED_CONTROL: u16 = 1 << 11;
    /// Active pure-userspace `ring` TLS connection (RX + TX encrypted via `Worker::tls_sess`).
    pub const TLS: u16 = 1 << 12;
    pub const PROXY_SEEN: u16 = 1 << 13;
    pub const SHUT_WR: u16 = 1 << 14;
    pub const LOWAT_SET: u16 = 1 << 15;
}

/// Unified client writer state machine (v2 architecture spec §2.4 & §4 hook 8).
/// Reserves `SpliceFrame` variant bytes from M1 so M2 drops splice in without resizing `Conn`.
#[derive(Debug)]
pub enum WriterState {
    Idle,
    Tail,
    SpliceFrame {
        pipe: Pipe,
        rem: u32,
        hdr_buf: [u8; 16],
        hdr_off: u8,
        hdr_len: u8,
    },
}

/// Streaming zero-compaction WS/Wisp parser cursor (v2 architecture spec §2.3).
#[derive(Clone, Copy, Debug)]
pub enum ParseCursor {
    FrameHdr,
    InData {
        sid: u32,
        stream_idx: u32,
        stream_gen: u32,
        rem: u32,
        total_len: u32,
        mask: [u8; 4],
    },
    InFrag {
        fin: bool,
        rem: u32,
        mask: [u8; 4],
    },
    Skip {
        rem: u32,
    },
}

pub mod seqflags {
    pub const CREDIT_WAIT: u8 = 1 << 0;
    pub const CREDIT_URGENT: u8 = 1 << 1;
    pub const GATE_WAIT: u8 = 1 << 2;
    pub const GATE_LOST: u8 = 1 << 3;
    pub const HAS_OUT_AT: u8 = 1 << 4;
    pub const HAS_LAST_PING: u8 = 1 << 5;
    /// W2: outgoing PING was issued with idle client TCP send queue (`TIOCOUTQ == 0`), empty `out`/`ct_tail`, and zero `pend`.
    pub const PING_CLEAN: u8 = 1 << 6;
    pub const PONG_EXPIRED_NOTIFIED: u8 = 1 << 7;
}

/// Packed unified per-connection PONG sequencer (credit v3 + lean `pinggate`, 32 B exact).
/// Held `CLOSE` frames live in `Conn`'s intrusive `held_head..held_tail` list of `CloseHeld` streams.
#[derive(Clone, Copy, Debug)]
pub struct PongSequencer {
    pub next_seq: u32,
    pub out_seq: u32,
    pub out_at_us: u32,
    pub out_at_ms: u32,
    pub last_ping_ms: u32,
    pub pongs: u32,
    /// Cold `Worker::conn_wan` slab index (`NIL` until first PONG or WAN seed; 0 B per idle conn).
    pub wan_idx: u32,
    pub flags: u8,
    pub _pad: [u8; 3],
}

const _: () = assert!(std::mem::size_of::<PongSequencer>() == 32);

impl PongSequencer {
    pub const fn new() -> Self {
        Self {
            next_seq: 1, out_seq: 0, out_at_us: 0, out_at_ms: 0, last_ping_ms: 0, pongs: 0,
            wan_idx: NIL, flags: 0, _pad: [0; 3],
        }
    }
    #[inline] pub const fn epoch(&self) -> u32 { self.next_seq }
    #[inline]
    pub fn gap_ok(&self, now_ms: u32) -> bool {
        (self.flags & seqflags::HAS_LAST_PING) == 0 || now_ms.wrapping_sub(self.last_ping_ms) >= PING_GAP_MS
    }

    pub fn issue_ping(&mut self, now_ms: u32, now_us: u32) -> u32 {
        let s = self.next_seq;
        self.out_seq = s;
        self.out_at_ms = now_ms;
        self.out_at_us = now_us;
        self.last_ping_ms = now_ms;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        self.flags |= seqflags::HAS_OUT_AT | seqflags::HAS_LAST_PING;
        self.flags &= !(seqflags::CREDIT_WAIT
            | seqflags::CREDIT_URGENT
            | seqflags::GATE_WAIT
            | seqflags::PONG_EXPIRED_NOTIFIED);
        s
    }

    pub fn after_continue(&mut self, now_ms: u32, now_us: u32) -> Option<u32> {
        if self.out_seq == 0 && self.gap_ok(now_ms) {
            return Some(self.issue_ping(now_ms, now_us));
        }
        self.flags |= seqflags::CREDIT_WAIT;
        None
    }

    pub fn probe(&mut self, now_ms: u32, now_us: u32) -> (u32, Option<u32>) {
        if self.out_seq == 0 {
            let s = self.issue_ping(now_ms, now_us);
            return (s, Some(s));
        }
        self.flags |= seqflags::CREDIT_WAIT | seqflags::CREDIT_URGENT;
        (self.next_seq, None)
    }

    #[inline]
    pub fn credit_active(&self, now_ms: u32) -> bool {
        self.pongs > 0
            && ((self.flags & seqflags::HAS_OUT_AT) == 0
                || now_ms.wrapping_sub(self.out_at_ms) < PONG_LATE_MS)
    }

    /// Parse incoming PONG payload. Returns `Some((seq, rtt_us, was_clean))` iff it matches `out_seq`.
    pub fn on_pong(&mut self, payload: &[u8], now_us: u32) -> Option<(u32, u32, bool)> {
        if payload.len() != 10 || payload[0..2] != PING_TAG {
            return None;
        }
        let seq = u64::from_le_bytes(payload[2..10].try_into().unwrap()) as u32;
        if seq == 0 || seq != self.out_seq {
            return None;
        }
        let was_clean = (self.flags & seqflags::PING_CLEAN) != 0;
        self.out_seq = 0;
        self.pongs = self.pongs.saturating_add(1);
        self.flags &= !(seqflags::GATE_LOST | seqflags::HAS_OUT_AT | seqflags::PING_CLEAN);
        let rtt_us = now_us.wrapping_sub(self.out_at_us).max(1);
        Some((seq, rtt_us, was_clean))
    }

    /// Lean `pinggate` admission: hold a target CLOSE behind a PING issued after its last DATA.
    /// Returns `(covering_seq, ping_to_send_now)`, or `None` to send the CLOSE at once (gate lost).
    pub fn gate_hold(&mut self, now_ms: u32, now_us: u32) -> Option<(u32, Option<u32>)> {
        if (self.flags & seqflags::GATE_LOST) != 0 {
            return None;
        }
        if self.out_seq != 0 {
            if now_ms.wrapping_sub(self.out_at_ms) >= GATE_CAP_MS {
                self.flags |= seqflags::GATE_LOST;
                return None;
            }
            // The in-flight PING predates this stream's last DATA: the next PING covers it.
            self.flags |= seqflags::GATE_WAIT;
            return Some((self.next_seq, None));
        }
        let s = self.issue_ping(now_ms, now_us);
        Some((s, Some(s)))
    }

    pub fn maybe_next_ping(&mut self, now_ms: u32, now_us: u32) -> Option<u32> {
        if self.out_seq != 0 {
            return None;
        }
        let gate = (self.flags & seqflags::GATE_WAIT) != 0;
        let cred = (self.flags & seqflags::CREDIT_WAIT) != 0;
        let urg = (self.flags & seqflags::CREDIT_URGENT) != 0;
        if gate || (cred && (urg || self.gap_ok(now_ms))) {
            return Some(self.issue_ping(now_ms, now_us));
        }
        None
    }
}

impl Default for PongSequencer { fn default() -> Self { Self::new() } }

/// Client peer identity (v2 architecture spec §4 hook 7: real-IP, PROXY, `--listen-unix`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityKind {
    V4 = 0,
    V6 = 1,
    Unix = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientIdentity {
    pub octets: [u8; 16],
    pub port: u16,
    pub kind: IdentityKind,
}

impl ClientIdentity {
    pub const fn empty() -> Self {
        Self { octets: [0; 16], port: 0, kind: IdentityKind::V4 }
    }

    pub fn from_socket_addr(addr: SocketAddr) -> Self {
        Self::from_ip(addr.ip(), addr.port())
    }

    pub fn from_ip(ip: IpAddr, port: u16) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => {
                let mut octets = [0u8; 16];
                octets[..4].copy_from_slice(&v4.octets());
                Self { octets, port, kind: IdentityKind::V4 }
            }
            IpAddr::V6(v6) => Self { octets: v6.octets(), port, kind: IdentityKind::V6 },
        }
    }

    pub const fn unix() -> Self {
        Self { octets: [0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], port: 0, kind: IdentityKind::Unix }
    }

    #[inline]
    pub const fn is_unix_peer(&self) -> bool {
        matches!(self.kind, IdentityKind::Unix)
    }

    pub fn ip(&self) -> IpAddr {
        match self.kind {
            IdentityKind::V4 => {
                IpAddr::V4(Ipv4Addr::new(self.octets[0], self.octets[1], self.octets[2], self.octets[3]))
            }
            IdentityKind::V6 | IdentityKind::Unix => IpAddr::V6(Ipv6Addr::from(self.octets)),
        }
    }
}

/// Cold HTTP upgrade buffer owned by the worker slab and freed on 101 Switching Protocols.
pub struct HttpScratch {
    pub buf: Vec<u8>,
    pub conn_idx: u32,
    pub conn_gen: u32,
    pub deadline_ms: u64,
}

impl HttpScratch {
    pub fn new() -> Self { Self { buf: Vec::with_capacity(512), conn_idx: NIL, conn_gen: 0, deadline_ms: 0 } }
}
impl Default for HttpScratch { fn default() -> Self { Self::new() } }

/// Compact per-connection state (`256 B == 256 B`, 64-byte aligned, zero heap owners).
///
/// Line 0 (`0..64`) packs hot writer/output/state fields; Line 1 (`64..128`) packs parser cursor,
/// slot, queues, and per-read counters; Lines 2-3 (`128..256`) hold cold handshake/seq/identity state.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct Conn {
    // ---- Cache line 0 (0x00..0x40, 64 B): hot writer & state ----
    pub writer: WriterState,
    pub fd: RawFd,
    pub gen: u32,
    pub out: BlockChain,
    pub flags: u16,
    pub state: ConnState,
    pub tflags: u8,
    // ---- Cache line 1 (0x40..0x80, 64 B): hot reader/parser/queues ----
    pub slot: Slot,
    pub cursor: ParseCursor,
    pub stream_count: u32,
    pub parked_small_head: u32,
    pub parked_bulk_head: u32,
    pub aimd_quantum: u32,
    pub pend_bytes: u32,
    pub parse_since_ms: u32,
    pub xflags: u16,
    pub carry_len: u16,
    // ---- Cache lines 2-3 (0x80..0x100, 125 B used + 3 B pad): cold/warm state ----
    pub seq: PongSequencer,
    pub frag: BlockChain,
    pub rate_slot: PinnedSlot,
    pub http_slot: u32,
    pub tls_slot: u32,
    pub carry_blk: u32,
    pub streams_head: u32,
    pub parked_small_tail: u32,
    pub parked_bulk_tail: u32,
    /// Last bulk-lane stream that parked without getting the writer (NIL = none): waiters queue
    /// FIFO ahead of streams that just sent a frame, so splice frames rotate round-robin.
    pub parked_bulk_wait: u32,
    pub held_head: u32,
    pub held_tail: u32,
    pub pause_since_ms: u32,
    pub close_deadline_ms: u32,
    pub identity: ClientIdentity,
    pub carry_off: u16,
    pub held_count: u16,
    pub over_streams: u16,
    pub frag_blocks: u16,
    /// W4: live over-credit streams on this connection (gates `READ_OVER_CAP` 64 KiB read clamp).
    pub over_credit_cnt: u16,
    pub frag_op: u8,
    pub preopen_pend_blocks: u8,
}

// Compile-time layout & invariants (v2 architecture spec section 5 invariant 6).
const _: () = assert!(std::mem::size_of::<Conn>() <= 256);
const _: () = assert!(std::mem::size_of::<Conn>() == 256 && std::mem::align_of::<Conn>() == 64);
const _: () = assert!(!std::mem::needs_drop::<Conn>());
const _: () = assert!(std::mem::offset_of!(Conn, tflags) < 64 && std::mem::offset_of!(Conn, carry_len) < 128);
const _: () = assert!(
    std::mem::size_of::<usize>() != 8
        || (std::mem::offset_of!(Conn, tflags) == 63
            && std::mem::offset_of!(Conn, slot) == 64
            && std::mem::offset_of!(Conn, carry_len) == 126
            && std::mem::offset_of!(Conn, seq) == 128)
);

impl Conn {
    pub const fn new_free(gen: u32) -> Self {
        Self {
            writer: WriterState::Idle, fd: -1, gen, out: BlockChain::EMPTY, flags: 0, state: ConnState::Free, tflags: 0,
            slot: Slot(0), cursor: ParseCursor::FrameHdr, stream_count: 0, parked_small_head: NIL,
            parked_bulk_head: NIL, aimd_quantum: 512 * 1024, pend_bytes: 0, parse_since_ms: 0, xflags: 0, carry_len: 0,
            seq: PongSequencer::new(), frag: BlockChain::EMPTY, rate_slot: PinnedSlot::NONE,
            http_slot: NIL, tls_slot: NIL, carry_blk: NIL_BLK, streams_head: NIL,
            parked_small_tail: NIL, parked_bulk_tail: NIL, parked_bulk_wait: NIL,
            held_head: NIL, held_tail: NIL, pause_since_ms: 0, close_deadline_ms: 0,
            identity: ClientIdentity::empty(), carry_off: 0, held_count: 0, over_streams: 0,
            frag_blocks: 0, over_credit_cnt: 0, frag_op: 0, preopen_pend_blocks: 0,
        }
    }

    /// Single client identity hook (v2 architecture spec §4 hook 7).
    #[inline] pub fn set_client_identity(&mut self, id: ClientIdentity) { self.identity = id; }
    #[inline] pub const fn has_flag(&self, f: u16) -> bool { (self.flags & f) != 0 }
    #[inline] pub fn set_flag(&mut self, f: u16) { self.flags |= f; }
    #[inline] pub fn clear_flag(&mut self, f: u16) { self.flags &= !f; }
}
