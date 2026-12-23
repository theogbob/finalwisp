//! Stream lifecycle, `SockSlot` table, `PendingConnect` slab, `CreditSlab`, and `(conn, sid)` map
//! (v2 architecture spec §§2.3, 2.5, 4 hooks 1-2, 5 invariant 6).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use crate::core::blocks::BlockChain;
use crate::io::{Slot, Target};

pub const NIL: u32 = u32::MAX;

/// Explicit 6-state stream lifecycle (v2 architecture spec §2.5).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamState {
    Free = 0,
    Resolving = 1,
    Connecting = 2,
    Open = 3,
    /// Target fd already released; waiting for remaining state cleanup / CLOSE flush.
    Draining = 4,
    /// Target fd already released; Wisp CLOSE held in `PongSequencer` until client PONG.
    CloseHeld = 5,
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Park {
    Run = 0,
    Parked = 1,
    Released = 2,
}

pub mod sflags {
    pub const RDHUP: u32 = 1 << 0;
    pub const URG: u32 = 1 << 1;
    pub const BULK: u32 = 1 << 2;
    pub const LANE_READ: u32 = 1 << 3;
    pub const WROTE_SINCE_READ: u32 = 1 << 4;
    pub const IN_READY: u32 = 1 << 5;
    pub const PACE_HELD: u32 = 1 << 6;
    pub const PACE_RELEASED: u32 = 1 << 7;
    pub const HAS_WRITTEN: u32 = 1 << 8;
    pub const IS_UDP: u32 = 1 << 9;
    pub const IS_V4: u32 = 1 << 10;
    pub const HAD_ERROR: u32 = 1 << 11;
    /// `CreditStream::eased` already set for current PONG epoch; zero-backlog writes skip `maybe_grant_credit` while `since < next_grant_since`.
    pub const CREDIT_EASED: u32 = 1 << 12;
    /// Adaptive small-reply hint: previous target read was `<= 120 B`, read directly at `+7` to skip `copy_within`.
    pub const SMALL_RX: u32 = 1 << 13;
    /// Hostname stream with DNS fallback: no optimistic send while connecting (a failed attempt keeps its bytes in
    /// `pend` for the next address).
    pub const FALLBACK: u32 = 1 << 14;
    /// M5B: stream is executing an upstream SOCKS5/HTTP CONNECT handshake (never optimistic-send).
    pub const UPSTREAM_HS: u32 = 1 << 15;
    /// Line-0 mirror of `!pend.is_empty()`, kept in sync via `set_pend`/`take_pend` so keeping-up paths skip Line 1.
    pub const PEND_NONEMPTY: u32 = 1 << 16;
    /// W4: stream exceeded Wisp upload credit (epoxy C0); enforces ratcheting `pend_at_latch` & `HPAUSED`.
    pub const OVER_CREDIT: u32 = 1 << 17;
    /// W4: exact 1:1 owner of one increment on `Conn::over_streams` while `pend` exceeds stream resume threshold.
    pub const PEND_HELD: u32 = 1 << 18;
    /// Target socket has a locked `SO_RCVBUF` cap (slow-reader or local multiplexed TLS bulk) and must not be recycled.
    pub const LOCAL_RX_CAP: u32 = 1 << 19;
    /// Client sent Wisp CLOSE while `pend` still holds upload bytes; drain `pend` then close silently.
    pub const CLIENT_CLOSED: u32 = 1 << 20;
    /// Bits 29..=31 count the full reads a young response has sent from the small lane (saturates at 7).
    pub const YOUNG_ONE: u32 = 1 << 29;
    pub const YOUNG_MAX: u32 = 7 << 29;
}

pub const NO_BUCKET: u8 = u8::MAX;

/// Compact per-stream state (`128 B == 128 B`, 64-byte aligned, zero heap owners).
///
/// Line 0 (`0..64`) packs every hot upload/download/RR field so keeping-up streams touch 1 line and index via `shl $7`.
/// Line 1 (`64..128`) holds `pend` and cold/credit/link fields.
#[repr(C, align(64))]
#[derive(Debug)]
pub struct Stream {
    // ---- Cache line 0 (0x00..0x40, 64 B): hot upload/download/RR fields ----
    pub u_recv: u64,
    pub u_bytes: u64,
    pub gen: u32,
    pub sock_idx: u32,
    pub conn_idx: u32,
    pub conn_gen: u32,
    pub sid: u32,
    pub acct: u32,
    pub since: u32,
    pub next_grant_since: u32,
    pub u_pmax: u32,
    pub u_bound_rem: u32,
    pub flags: u32,
    pub state: StreamState,
    pub park: Park,
    pub up_bucket: u8,
    pub close_reason: u8,
    // ---- Cache line 1 (0x40..0x80, 52 B used + 12 B free): pend & cold/link fields ----
    pend: BlockChain,
    pub pending_idx: u32,
    pub credit_idx: u32,
    pub next_in_conn: u32,
    pub prev_in_conn: u32,
    /// Intrusive link: `parked_small`/`parked_bulk` when `Open`, or `held` queue when `CloseHeld`.
    pub next_aux: u32,
    pub last_pend_progress_ms: u32,
    pub credit: u32,
    pub allow: u32,
    pub held_seq: u32,
    pub held_born_ms: u32,
    /// W4: ratcheting post-transition ceiling captured on `OVER_CREDIT` latch (offsets 116..120).
    pub pend_at_latch: u32,
    /// W4: contention-gated drain-floor byte accumulator (offsets 120..124).
    pub pend_drained_win: u32,
    /// W4: snapshotted over-credit pause/resume thresholds in 32 KiB blocks (offsets 124..126).
    pub over_h_blocks: u8,
    pub over_l_blocks: u8,
    /// Track A T3: exact 32 KiB `BlockPool` blocks held by `pend` (offsets 126..128).
    pub pend_blocks: u16,
}

// Compile-time layout & invariants (v2 architecture spec section 5 invariant 6).
const _: () = assert!(std::mem::size_of::<Stream>() <= 128);
const _: () = assert!(std::mem::size_of::<Stream>() == 128 && std::mem::align_of::<Stream>() == 64);
const _: () = assert!(!std::mem::needs_drop::<Stream>());
const _: () = assert!(std::mem::offset_of!(Stream, close_reason) == 63 && std::mem::offset_of!(Stream, pend) == 64);

impl Stream {
    pub const fn new_free(gen: u32) -> Self {
        Self {
            u_recv: 0, u_bytes: 0, gen, sock_idx: NIL, conn_idx: NIL, conn_gen: 0, sid: 0, acct: 0,
            since: 0, next_grant_since: 0, u_pmax: 0, u_bound_rem: 0, flags: 0,
            state: StreamState::Free, park: Park::Run, up_bucket: NO_BUCKET, close_reason: 0,
            pend: BlockChain::EMPTY, pending_idx: NIL, credit_idx: NIL, next_in_conn: NIL, prev_in_conn: NIL,
            next_aux: NIL, last_pend_progress_ms: 0, credit: 0, allow: 0, held_seq: 0, held_born_ms: 0,
            pend_at_latch: 0, pend_drained_win: 0, over_h_blocks: 0, over_l_blocks: 0, pend_blocks: 0,
        }
    }

    #[inline(always)] pub const fn is_preopen(&self) -> bool { matches!(self.state, StreamState::Resolving | StreamState::Connecting) }

    #[inline(always)] pub const fn has_flag(&self, f: u32) -> bool { (self.flags & f) != 0 }
    #[inline(always)] pub fn set_flag(&mut self, f: u32) { self.flags |= f; }
    #[inline(always)] pub fn clear_flag(&mut self, f: u32) { self.flags &= !f; }
    #[inline(always)] pub fn pend_is_empty(&self) -> bool {
        let empty = !self.has_flag(sflags::PEND_NONEMPTY);
        debug_assert_eq!(empty, self.pend.is_empty());
        empty
    }
    #[inline(always)] pub const fn pend(&self) -> BlockChain { self.pend }
    #[inline(always)] pub const fn pend_len(&self) -> usize { self.pend.len() }
    #[inline(always)] pub fn set_pend(&mut self, pend: BlockChain) {
        self.pend = pend;
        if pend.is_empty() { self.clear_flag(sflags::PEND_NONEMPTY); } else { self.set_flag(sflags::PEND_NONEMPTY); }
    }
    #[inline(always)] pub fn take_pend(&mut self) -> BlockChain {
        self.clear_flag(sflags::PEND_NONEMPTY);
        std::mem::replace(&mut self.pend, BlockChain::EMPTY)
    }

    /// Track C normative recycle eligibility predicate (v2 architecture spec §2.5).
    /// Requires `!WROTE_SINCE_READ` (target spoke last) so `tcp_disconnect()` RST never wipes unread peer RX bytes.
    #[inline]
    pub const fn recycle_eligible(&self) -> bool {
        self.has_flag(sflags::IS_V4) && !self.has_flag(sflags::IS_UDP) && !self.has_flag(sflags::RDHUP)
            && !self.has_flag(sflags::HAD_ERROR) && self.has_flag(sflags::HAS_WRITTEN)
            && !self.has_flag(sflags::WROTE_SINCE_READ) && !self.has_flag(sflags::LOCAL_RX_CAP) && self.close_reason == 0
    }
}

/// Separate physical socket slot table (v2 architecture spec §2.5 & §4 hook 1).
///
/// Indexed by `Target::slot().idx()`. Decouples socket lifetime from `Stream` lifetime so
/// `Draining` and `CloseHeld` release the OS socket immediately without waiting a client RTT.
#[derive(Debug)]
pub enum SockOwner {
    Free,
    Stream { stream_idx: u32, stream_gen: u32 },
}

#[derive(Debug)]
pub struct SockSlot {
    pub target: Option<Target>,
    pub slot: Slot,
    pub owner: SockOwner,
}

impl SockSlot {
    pub const fn empty() -> Self {
        Self { target: None, slot: Slot(0), owner: SockOwner::Free }
    }
}

/// Dial plan hook (v2 architecture spec §4 hook 2): direct target or upstream proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialPlan {
    Direct(SocketAddr),
    Upstream(SocketAddr),
}

#[inline]
pub fn plan_dial(addr: SocketAddr, proxy: Option<SocketAddr>) -> DialPlan {
    match proxy {
        Some(p) => DialPlan::Upstream(p),
        None => DialPlan::Direct(addr),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyStep {
    TcpConnect,
    SocksMethod,
    SocksAuth,
    SocksReply,
    HttpReply,
}

/// Cold per-stream upstream proxy handshake state (allocated only when `--upstream` is active).
#[derive(Debug)]
pub struct ProxyHs {
    pub step: ProxyStep,
    pub out: Vec<u8>,
    pub wpos: usize,
    /// Bytes of a split proxy reply already taken off the socket (never past the reply's end).
    pub held: Vec<u8>,
    pub name: Option<Box<str>>,
    pub proxy_addrs: Arc<Vec<IpAddr>>,
    pub proxy_idx: u8,
    pub attempt_deadline_ms: u64,
}

impl ProxyHs {
    pub fn new(name: Option<Box<str>>, proxy_addrs: Arc<Vec<IpAddr>>) -> Self {
        Self { step: ProxyStep::TcpConnect, out: Vec::new(), wpos: 0, held: Vec::new(), name, proxy_addrs, proxy_idx: 0, attempt_deadline_ms: u64::MAX }
    }
}

/// Cold per-connecting-stream state (`PendingConnect` slab — zero bytes on established streams).
/// Holds sequential address fallback list (M3 DNS) and proxy handshake state (M5 upstream).
#[derive(Debug)]
pub struct PendingConnect {
    pub stream_idx: u32,
    pub stream_gen: u32,
    pub addrs: [Option<SocketAddr>; 8],
    pub addr_count: u8,
    pub addr_next: u8,
    /// Reason of the last failed attempt or policy refusal (0 = none): the CLOSE once nothing is left to try.
    pub last_err: u8,
    pub had_timeout: bool,
    pub used_hint: bool,
    pub port: u16,
    /// DNS flight `(idx, gen)` still delivering addresses (`idx == NIL`: lookup over).
    pub flight: (u32, u32),
    pub deadline_ms: u64,
    pub host_hash: Option<u64>,
    pub dns_exp_ms: u64,
    pub proxy: Option<Box<ProxyHs>>,
}

impl PendingConnect {
    pub fn single(stream_idx: u32, stream_gen: u32, addr: SocketAddr, deadline_ms: u64) -> Self {
        let mut pc = Self::resolving(stream_idx, stream_gen, addr.port(), (NIL, 0));
        pc.push(addr);
        pc.deadline_ms = deadline_ms;
        pc
    }

    /// Hostname stream waiting on DNS flight `flight`; addresses arrive through `push`.
    pub fn resolving(stream_idx: u32, stream_gen: u32, port: u16, flight: (u32, u32)) -> Self {
        Self {
            stream_idx, stream_gen, addrs: [None; 8], addr_count: 0, addr_next: 0,
            last_err: 0, had_timeout: false, used_hint: false, port, flight,
            deadline_ms: u64::MAX, host_hash: None, dns_exp_ms: u64::MAX, proxy: None,
        }
    }

    /// Sort queued addresses IPv4-first (stable) and cap at `max` entries (for upstream proxy retries).
    pub fn sort_ipv4_first_and_cap(&mut self, max: usize) {
        let n = self.addr_count as usize;
        self.addrs[..n].sort_by_key(|a| !a.is_some_and(|s| s.ip().is_ipv4()));
        self.addr_count = n.min(max) as u8;
    }

    /// Interleave untried addresses `addrs[addr_next..addr_count]` alternating AAAA/A per RFC 8305,
    /// starting with the family opposite the last tried address (or IPv6 if none tried yet).
    pub fn interleave_tail(&mut self) {
        let (start, end) = (self.addr_next as usize, self.addr_count as usize);
        if end.saturating_sub(start) < 2 { return; }
        let (mut v6, mut n6, mut v4, mut n4) = ([None; 8], 0usize, [None; 8], 0usize);
        for a in self.addrs[start..end].iter().flatten() {
            if a.is_ipv6() { v6[n6] = Some(*a); n6 += 1; } else { v4[n4] = Some(*a); n4 += 1; }
        }
        if n6 == 0 || n4 == 0 { return; }
        let v4_first = start > 0 && self.addrs[start - 1].is_some_and(|a| a.is_ipv6());
        let mut out = start;
        for i in 0..n6.max(n4) {
            let (a, b) = if v4_first { (v4[i], v6[i]) } else { (v6[i], v4[i]) };
            if let Some(x) = a { self.addrs[out] = Some(x); out += 1; }
            if let Some(x) = b { self.addrs[out] = Some(x); out += 1; }
        }
    }

    pub fn push(&mut self, addr: SocketAddr) {
        if (self.addr_count as usize) < self.addrs.len() {
            self.addrs[self.addr_count as usize] = Some(addr);
            self.addr_count += 1;
        }
    }

    /// Another address or a running lookup can still take over after a failed attempt.
    pub fn has_fallback(&self) -> bool {
        self.flight.0 != NIL || self.addr_next < self.addr_count
    }

    pub fn next_addr(&mut self) -> Option<SocketAddr> {
        if self.addr_next >= self.addr_count {
            return None;
        }
        let a = self.addrs[self.addr_next as usize];
        self.addr_next += 1;
        a
    }
}

/// Bounded PONG-retired credit v2 epoch entry.
#[derive(Clone, Copy, Debug, Default)]
pub struct CreditEpoch {
    pub ep: u32,
    pub sum: u64,
    pub last: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grant {
    No,
    Continue(u32),
    Probe,
}

/// Lossless `u64` bounded PONG credit v3 state stored in the dense per-worker `CreditSlab`.
/// `pmax_win` tracks the 2-epoch rolling average packet size for window/step pacing while lifetime `pmax` guards `by_cap` and `min_grant_since`.
#[derive(Clone, Copy, Debug)]
pub struct CreditStream {
    pub recv: u64,
    pub bytes: u64,
    pub pmax: u64,
    pub pmax_cur: u64,
    pub pmax_prev: u64,
    pub pmax_win: u64,
    pub lim: u64,
    pub bound_cached: u64,
    pub ue: [CreditEpoch; 2],
    pub nue: u8,
    pub win: u64,
    pub est: u64,
    pub probe: u32,
    pub probe_recv: u64,
    pub blocked: bool,
    pub has_mark: bool,
    pub mark_us: u64,
    pub mark_cons: u64,
    pub mark_bytes: u64,
    pub mark_recv: u64,
    pub rate: u64,
    pub starved: bool,
    pub busy: bool,
    pub eased: bool,
    pub grow: bool,
    pub grown_once: bool,
    pub last_tinfo_ms: u32,
    pub extra: u64,
    pub viol: u64,
}

const _: () = assert!(!std::mem::needs_drop::<CreditStream>());

pub const CREDIT_WINIT: u64 = 1024 * 1024;
pub const CREDIT_WSTARVE: u64 = 4 * 1024 * 1024;
pub const CREDIT_WMAX: u64 = 56 * 1024 * 1024;
pub const CREDIT_PKT_MIN: u64 = 1024;
pub const CREDIT_PKT_MIN_WAN: u64 = 256;

impl CreditStream {
    pub const fn new(initial_credit: u32) -> Self {
        Self {
            recv: 0, bytes: 0, pmax: 0, pmax_cur: 0, pmax_prev: 0, pmax_win: 0,
            lim: initial_credit as u64, bound_cached: initial_credit as u64,
            ue: [CreditEpoch { ep: 0, sum: 0, last: 0 }; 2], nue: 0, win: CREDIT_WINIT, est: u64::MAX,
            probe: 0, probe_recv: 0, blocked: false, has_mark: false, mark_us: 0, mark_cons: 0,
            mark_bytes: 0, mark_recv: 0, rate: 0, starved: false, busy: false, eased: false,
            grow: false, grown_once: false, last_tinfo_ms: 0, extra: 0, viol: 0,
        }
    }

    #[inline(always)]
    pub fn calc_step(win: u64, wan: bool) -> u64 {
        let hi = (win / 4 * 3).max(1);
        if wan {
            (win / 8).clamp(64 * 1024, 2 * 1024 * 1024).min(hi)
        } else {
            (win / 16).max(1 << 20).min(hi)
        }
    }

    #[inline(always)] pub fn bound(&self) -> u64 { self.bound_cached }
    #[inline(always)]
    fn recompute_bound(&mut self) {
        let mut s = self.lim;
        for e in self.ue.iter().take(self.nue as usize) { s += e.sum; }
        self.bound_cached = s;
    }

    #[cfg(test)]
    #[inline(always)]
    pub fn on_data(&mut self, len: usize) {
        self.recv += 1;
        self.bytes += len as u64;
        let l = len as u64;
        if l > self.pmax { self.pmax = l; }
        if l > self.pmax_cur { self.pmax_cur = l; self.pmax_win = self.pmax_cur.max(self.pmax_prev); }
        if self.recv > self.bound_cached { self.viol += 1; }
    }

    #[inline(always)]
    pub fn sync_from_stream(&mut self, recv: u64, bytes: u64, pmax: u32) {
        (self.recv, self.bytes) = (recv, bytes);
        if (pmax as u64) > self.pmax {
            self.pmax = pmax as u64;
            if self.pmax_win == 0 {
                self.pmax_cur = self.pmax;
                self.pmax_win = self.pmax;
            }
        }
    }

    #[inline(always)]
    pub fn bound_rem(&self) -> u32 { self.bound_cached.saturating_sub(self.recv).min(u32::MAX as u64) as u32 }

    /// Conservative lower bound on `since` below which `grant()` is guaranteed to return `Grant::No`.
    #[inline]
    pub fn min_grant_since(&self, active: bool, wan: bool, init_credit: u32, credit: u32) -> u32 {
        if !active {
            let half = (credit.min(init_credit) / 2).max(1);
            return if self.pmax < 8192 { half.clamp(1, 32) } else { half };
        }
        let pkt_min = if wan { CREDIT_PKT_MIN_WAN } else { CREDIT_PKT_MIN };
        let max_pkt = self.pmax.max(pkt_min);
        let win_lo = self.win.max(2 * self.pmax_win.max(pkt_min));
        let step_lo = Self::calc_step(win_lo, wan);
        let step_pkts = step_lo.div_ceil(max_pkt).min(u32::MAX as u64) as u32;
        credit.min(step_pkts)
    }

    #[inline]
    pub fn backlog(&mut self, backlog: u64, plow: u64) {
        self.busy |= backlog >= plow;
        self.eased |= backlog < plow;
    }

    #[inline]
    pub fn pushed(&mut self, ep: u32, n: u32) {
        self.blocked = false;
        self.probe = 0;
        let nue = self.nue as usize;
        if nue > 0 && self.ue[nue - 1].ep == ep {
            let e = &mut self.ue[nue - 1];
            e.sum += n as u64;
            e.last = n;
        } else if nue < 2 {
            self.ue[nue] = CreditEpoch { ep, sum: n as u64, last: n };
            self.nue += 1;
        } else {
            let e = &mut self.ue[1];
            e.ep = ep;
            e.sum += n as u64;
            e.last = n;
        }
        self.recompute_bound();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_pong(
        &mut self,
        seq: u32,
        rtt_us: u64,
        r_c_est: u64,
        r_c_min: u64,
        r_c_op: u64,
        backlog: u64,
        plow: u64,
        siblings: bool,
        now_us: u64,
        wan: bool,
        is_open: bool,
        target_ti: Option<crate::io::sock::TcpInfo>,
    ) {
        let nue = self.nue as usize;
        let mut k = 0usize;
        while k < nue && seq.wrapping_sub(self.ue[k].ep) < 0x8000_0000 {
            k += 1;
        }
        if k > 0 {
            self.lim = self.recv + self.ue[k - 1].last as u64;
            self.ue.copy_within(k..nue, 0);
            self.nue = (nue - k) as u8;
            self.recompute_bound();
        }
        if self.probe != 0 && seq.wrapping_sub(self.probe) < 0x8000_0000 {
            self.blocked = self.recv == self.probe_recv;
            self.probe = 0;
        }
        let calm = !std::mem::take(&mut self.busy) && backlog < plow;
        let starved = std::mem::take(&mut self.starved);
        let eased = std::mem::take(&mut self.eased);
        if siblings && backlog >= plow && !eased && self.win > CREDIT_WINIT {
            self.win = (self.win / 2).max(CREDIT_WINIT);
        }
        let cons = self.bytes.saturating_sub(backlog);
        let min_us = r_c_min.max(1);
        if rtt_us < min_us / 2 {
            return;
        }
        self.grow = starved && calm && is_open;
        let prev_mark = self.has_mark.then_some((self.mark_us, self.mark_cons, self.mark_bytes, self.mark_recv));
        self.has_mark = true;
        self.mark_us = now_us;
        self.mark_cons = cons;
        self.mark_bytes = self.bytes;
        self.mark_recv = self.recv;
        if let Some((at, c0, b0, r0)) = prev_mark {
            let ival = now_us.saturating_sub(at).max(rtt_us).max(1);
            let scale = |b: u64, us: u64| ((b as u128 * us as u128) / ival as u128) as u64;
            let dr = self.recv.saturating_sub(r0);
            if let Some(ep_pkt) = self.bytes.saturating_sub(b0).checked_div(dr) {
                self.pmax_prev = self.pmax_cur;
                self.pmax_cur = ep_pkt;
                self.pmax_win = self.pmax_cur.max(self.pmax_prev).min(self.pmax);
            }
            self.est = scale(self.bytes.saturating_sub(b0), r_c_est.max(1));
            let per_rtt = scale(cons.saturating_sub(c0), min_us);
            let prev = std::mem::replace(&mut self.rate, per_rtt);
            let mut allow_grow = is_open;
            let mut t_cap = CREDIT_WMAX;
            if let Some(ti) = target_ti {
                let mss = ti.snd_mss.max(536) as u64;
                let cwnd_b = (ti.snd_cwnd as u64).saturating_mul(mss);
                if ti.ca_state >= 3 || (ti.notsent_bytes as u64) > cwnd_b.saturating_mul(2) {
                    allow_grow = false;
                }
                if (backlog > 0 || ti.notsent_bytes > 0) && !ti.app_limited && ti.delivery_rate > 0 && ti.delivered >= 20 {
                    let lim_b = if ti.snd_wnd > 0 { cwnd_b.min(ti.snd_wnd as u64) } else { cwnd_b };
                    let in_flight = (ti.unacked as u64).saturating_mul(mss).saturating_add(ti.notsent_bytes as u64);
                    let h_t = lim_b.saturating_sub(in_flight);
                    let b_drain = ((ti.delivery_rate as u128 * r_c_op.max(1) as u128) / 1_000_000) as u64 + h_t;
                    let pkt_min = if wan { CREDIT_PKT_MIN_WAN } else { CREDIT_PKT_MIN };
                    let pkt = (self.bytes / self.recv.max(1)).max(pkt_min);
                    let big = self.pmax_win.max(pkt);
                    let step = Self::calc_step(self.win, wan);
                    t_cap = b_drain.saturating_add(step).saturating_add(h_t).clamp(2 * big, CREDIT_WMAX);
                    if self.win > t_cap {
                        self.win = t_cap;
                    }
                    if self.win >= t_cap {
                        allow_grow = false;
                    }
                } else if wan && (backlog > 0 || ti.notsent_bytes > 0) && !ti.app_limited && ti.delivered < 20 {
                    t_cap = t_cap.min(CREDIT_WSTARVE);
                }
            }
            if allow_grow && 2 * per_rtt >= self.win && calm {
                let mut w = 2 * per_rtt;
                if prev > 0 && per_rtt > prev {
                    w += ((w as u128 * 2 * (per_rtt - prev).min(prev) as u128) / prev as u128) as u64;
                }
                let cap = if wan && !self.grown_once { CREDIT_WSTARVE } else { CREDIT_WMAX }.min(t_cap);
                self.win = w.min(cap).max(self.win);
                self.grown_once = true;
            }
            if !allow_grow {
                self.grow = false;
            }
        }
    }

    pub fn starve_grow(&mut self, pool: &mut u64) {
        if std::mem::take(&mut self.grow) && self.win < CREDIT_WSTARVE {
            let target = (self.win * 2).min(CREDIT_WSTARVE);
            let own = target.min(CREDIT_WINIT.saturating_add(self.extra)).saturating_sub(self.win);
            let g = (target - self.win - own).min(*pool);
            self.win += own + g;
            self.extra += g;
            *pool -= g;
        }
    }

    #[inline]
    pub fn grant(&self, backlog: u64, since: u32, last: u32, cap: u64, wan: bool) -> Grant {
        let pkt_min = if wan { CREDIT_PKT_MIN_WAN } else { CREDIT_PKT_MIN };
        let spent = since >= last;
        if !spent {
            let max_pkt = self.pmax.max(pkt_min);
            let win_lo = self.win.max(2 * self.pmax_win.max(pkt_min));
            let step_lo = Self::calc_step(win_lo, wan);
            if (since as u64).saturating_mul(max_pkt) < step_lo {
                return Grant::No;
            }
        }
        let pkt = (self.bytes / self.recv.max(1)).max(pkt_min);
        let big_cap = self.pmax.max(pkt);
        let big_win = self.pmax_win.max(pkt);
        let rest = if self.blocked { 0 } else { self.bound().saturating_sub(self.recv) };
        let rem = rest.saturating_mul(pkt).min(self.est);
        let win = self.win.max(2 * big_win);
        let by_win = win.saturating_sub(backlog.saturating_add(rem)) / pkt;
        let by_cap = cap.saturating_sub(backlog.saturating_add(rest.saturating_mul(big_cap))) / big_cap;
        let n = by_win.min(by_cap).min(u32::MAX as u64) as u32;
        let room = n as u64 * pkt;
        let step = Self::calc_step(win, wan);
        if n >= 1 && ((room >= win / 8 && (spent || (since as u64).saturating_mul(pkt) >= step)) || (spent && backlog == 0)) {
            return Grant::Continue(n);
        }
        if spent && backlog == 0 && rest == 0 {
            return Grant::Continue(1);
        }
        if spent && rest > 0 && self.probe == 0 && !self.blocked {
            return Grant::Probe;
        }
        Grant::No
    }
}

/// Dense per-worker `(conn_idx, sid) -> (stream_idx, stream_gen)` open-addressed table.
/// Uses backward-shift deletion (zero tombstones, zero steady-state rehashes/allocations).
#[derive(Clone, Copy)]
struct TableSlot {
    key: u64, // (conn_idx << 32) | sid; u64::MAX = empty
    stream_idx: u32,
    stream_gen: u32,
}

const KEY_EMPTY: u64 = u64::MAX;

pub struct StreamTable {
    slots: Vec<TableSlot>,
    len: usize,
}

impl StreamTable {
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(16).next_power_of_two();
        Self {
            slots: vec![TableSlot { key: KEY_EMPTY, stream_idx: NIL, stream_gen: 0 }; cap],
            len: 0,
        }
    }

    #[inline(always)]
    fn pack_key(conn_idx: u32, sid: u32) -> u64 {
        let k = ((conn_idx as u64) << 32) | (sid as u64);
        debug_assert!(k < KEY_EMPTY);
        k
    }

    #[inline(always)]
    fn hash_key(k: u64) -> usize {
        // Single-multiply Fibonacci mix: folds conn_idx (high 32) and sid (low 32) uniformly.
        let h = k.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        (h ^ (h >> 32)) as usize
    }

    #[cfg(test)]
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[cfg(test)]
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline(always)]
    pub fn get_or_nil(&self, conn_idx: u32, sid: u32) -> (u32, u32) {
        let slots = self.slots.as_slice();
        let len = slots.len();
        if len == 0 { return (NIL, 0); }
        let key = Self::pack_key(conn_idx, sid);
        let mask = len - 1;
        let mut idx = Self::hash_key(key) & mask;
        loop {
            let s = slots[idx];
            if s.key == key { return (s.stream_idx, s.stream_gen); }
            if s.key == KEY_EMPTY { return (NIL, 0); }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    pub fn get(&self, conn_idx: u32, sid: u32) -> Option<(u32, u32)> {
        let (si, sg) = self.get_or_nil(conn_idx, sid);
        if si == NIL { None } else { Some((si, sg)) }
    }

    pub fn insert(&mut self, conn_idx: u32, sid: u32, stream_idx: u32, stream_gen: u32) -> Option<(u32, u32)> {
        if (self.len + 1) * 10 >= self.slots.len() * 7 {
            self.rehash(self.slots.len() * 2);
        }
        let key = Self::pack_key(conn_idx, sid);
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(key) & mask;
        loop {
            let s = self.slots[idx];
            if s.key == key {
                let prev = (s.stream_idx, s.stream_gen);
                self.slots[idx].stream_idx = stream_idx;
                self.slots[idx].stream_gen = stream_gen;
                return Some(prev);
            }
            if s.key == KEY_EMPTY {
                self.slots[idx] = TableSlot { key, stream_idx, stream_gen };
                self.len += 1;
                return None;
            }
            idx = (idx + 1) & mask;
        }
    }

    #[inline]
    fn remove_at(&mut self, mut hole: usize) {
        let mask = self.slots.len() - 1;
        let mut cur = (hole + 1) & mask;
        loop {
            let s = self.slots[cur];
            if s.key == KEY_EMPTY {
                self.slots[hole] = TableSlot { key: KEY_EMPTY, stream_idx: NIL, stream_gen: 0 };
                self.len -= 1;
                return;
            }
            let ideal = Self::hash_key(s.key) & mask;
            if (hole.wrapping_sub(ideal) & mask) < (cur.wrapping_sub(ideal) & mask) {
                self.slots[hole] = s;
                hole = cur;
            }
            cur = (cur + 1) & mask;
        }
    }

    #[cfg(test)]
    pub fn remove(&mut self, conn_idx: u32, sid: u32) -> Option<(u32, u32)> {
        let key = Self::pack_key(conn_idx, sid);
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(key) & mask;
        loop {
            let s = self.slots[idx];
            if s.key == key {
                let prev = (s.stream_idx, s.stream_gen);
                self.remove_at(idx);
                return Some(prev);
            }
            if s.key == KEY_EMPTY {
                return None;
            }
            idx = (idx + 1) & mask;
        }
    }

    /// Remove `(conn_idx, sid)` in a single probe only if it still maps to `(stream_idx, stream_gen)`.
    #[inline]
    pub fn remove_if(&mut self, conn_idx: u32, sid: u32, stream_idx: u32, stream_gen: u32) -> bool {
        let key = Self::pack_key(conn_idx, sid);
        let mask = self.slots.len() - 1;
        let mut idx = Self::hash_key(key) & mask;
        loop {
            let s = self.slots[idx];
            if s.key == key {
                if s.stream_idx == stream_idx && s.stream_gen == stream_gen {
                    self.remove_at(idx);
                    return true;
                }
                return false;
            }
            if s.key == KEY_EMPTY {
                return false;
            }
            idx = (idx + 1) & mask;
        }
    }

    fn rehash(&mut self, new_cap: usize) {
        let old = std::mem::replace(
            &mut self.slots,
            vec![TableSlot { key: KEY_EMPTY, stream_idx: NIL, stream_gen: 0 }; new_cap],
        );
        self.len = 0;
        let mask = new_cap - 1;
        for s in old {
            if s.key != KEY_EMPTY {
                let mut idx = Self::hash_key(s.key) & mask;
                while self.slots[idx].key != KEY_EMPTY {
                    idx = (idx + 1) & mask;
                }
                self.slots[idx] = s;
                self.len += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t1_f1_starve_grow_no_underflow_below_winit() {
        // Case 1: win < CREDIT_WINIT, target <= CREDIT_WINIT -> no underflow, no starve_pool theft.
        let mut cs = CreditStream::new(128);
        cs.win = CREDIT_WINIT / 2;
        cs.extra = 0;
        cs.grow = true;
        let mut pool = 1_000_000u64;
        cs.starve_grow(&mut pool);
        assert_eq!(cs.win, CREDIT_WINIT);
        assert_eq!(cs.extra, 0);
        assert_eq!(pool, 1_000_000);
        assert!(!cs.grow);

        // Case 2: win < CREDIT_WINIT, target > CREDIT_WINIT -> only draws (target - CREDIT_WINIT) from pool.
        cs.win = CREDIT_WINIT * 3 / 4;
        cs.extra = 0;
        cs.grow = true;
        cs.starve_grow(&mut pool);
        let expected_target = (CREDIT_WINIT * 3 / 2).min(CREDIT_WSTARVE);
        let expected_g = expected_target - CREDIT_WINIT;
        assert_eq!(cs.win, expected_target);
        assert_eq!(cs.extra, expected_g);
        assert_eq!(pool, 1_000_000 - expected_g);

        // Case 3: win == 0 boundary -> no panic, no pool draw.
        cs.win = 0;
        cs.extra = 0;
        cs.grow = true;
        let before = pool;
        cs.starve_grow(&mut pool);
        assert_eq!(cs.win, 0);
        assert_eq!(pool, before);

        // Case 4: win > CREDIT_WINIT with own extra -> reclaims own extra before touching pool.
        cs.win = CREDIT_WINIT + 100;
        cs.extra = 500;
        cs.grow = true;
        let mut empty_pool = 0u64;
        cs.starve_grow(&mut empty_pool);
        assert_eq!(cs.win, CREDIT_WINIT + 500);
        assert_eq!(cs.extra, 500);
    }

    #[test]
    fn v201_p0_credit_mixed_packet_sizes_never_deadlock() {
        // 1. Mixed-size repro: 1 MiB + 127x 256 B, empty backlog, low-latency LAN & WAN.
        for wan in [false, true] {
            let mut cs = CreditStream::new(128);
            cs.on_data(1024 * 1024);
            for _ in 0..127 { cs.on_data(256); }
            let cap = (32 * 1024 * 1024 - 2 * 1024 * 1024) as u64; // 30 MiB
            match cs.grant(0, 128, 128, cap, wan) {
                Grant::Continue(n) => assert!(n >= 1, "spent mixed-size upload must grant >= 1 (wan={wan})"),
                other => panic!("expected Grant::Continue for spent 1MiB+127x256B (wan={wan}), got {other:?}"),
            }
        }

        // 2. Small --mem-budget (cap = 2 MiB) + 16 KiB after a 1 MiB packet.
        let mut cs = CreditStream::new(128);
        cs.on_data(1024 * 1024);
        for _ in 0..127 { cs.on_data(16 * 1024); }
        let small_cap = (2 * 1024 * 1024 - 128 * 1024) as u64; // 1.875 MiB -> by_cap = 1
        assert_eq!(cs.grant(0, 128, 128, small_cap, false), Grant::Continue(1));

        // 3. Capacity / backlog / rest>0 probe checks remain intact when spent.
        assert_eq!(cs.grant(small_cap, 128, 128, small_cap, false), Grant::No, "full backlog must block grant");
        // M1: slow target with non-zero backlog and room < win/8 holds batching until backlog drains or room >= win/8.
        assert_eq!(cs.grant(4096, 128, 128, small_cap, false), Grant::No, "non-empty backlog below win/8 must not spam Continue(1)");
        cs.pushed(1, 32); // rest = 32 > 0
        assert_eq!(cs.grant(0, 128, 128, small_cap, false), Grant::Probe, "spent with unretired rest exceeding cap must probe");

        // 4. T1: --mem-budget 32M --workers 4 (~784 KiB stream cap -> cap ~735 KiB < 1 MiB packet).
        let mut cs_tiny = CreditStream::new(128);
        cs_tiny.on_data(1024 * 1024);
        for _ in 0..127 { cs_tiny.on_data(256); }
        let tiny_cap = 735 * 1024u64;
        assert_eq!(cs_tiny.grant(0, 128, 128, tiny_cap, false), Grant::Continue(1), "empty backlog & rest==0 must grant floor 1 even when pmax > cap");
        assert_eq!(cs_tiny.grant(1024, 128, 128, tiny_cap, false), Grant::No, "non-empty backlog must still block when pmax > cap");
        cs_tiny.pushed(1, 1);
        assert_eq!(cs_tiny.grant(0, 128, 128, tiny_cap, false), Grant::Probe, "unretired rest > 0 must probe instead of floor-granting");
    }
}
