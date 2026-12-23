//! Admission control, lock-free 2-level `/64`+`/48` GCRA `RateTable`, real-IP re-keying,
//! scaled global atomic `FdGate` + spare fd, and 1 Hz cgroup `memory.current` valve
//! (v2 architecture spec §§2.2, 2.7, 4 hook 3, 5 invariants 1/4/8).

use std::collections::HashMap;
use std::fs::{self, File};
use std::hash::{BuildHasher, RandomState};
use std::io::{Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::config::{Config, ProxyProtoMode, SniTarget};
use crate::core::blocks::BLOCK_SIZE;
use crate::io::sock::{self, NofileInfo, PipeBudget, SpareFd, SCRATCH_LEN};
use crate::policy::{Cidr, Policy, CLOSE_BLOCKED, CLOSE_INVALID};
use crate::proto::http::trim_ows;

pub const RATE_SLOT_NONE: u32 = u32::MAX;
pub const CLOCK_BASE_NS: u64 = 1_000_000_000;
/// RFC 6666 discard-only sentinel IP representing a local `--listen-unix` peer.
pub const UNIX_PEER: IpAddr = IpAddr::V6(Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0));

const SHARDS: usize = 64;
const CLOCK_SCAN_K: usize = 16;
const LATE_FDS: usize = 8;
const RESERVE_BASE_FDS: usize = 32; // accept/metrics/reload/DNS reserve
const V1_UNLIMITED: u64 = 1 << 62;
const SMALL_BUDGET_THRESHOLD: u64 = 128 * 1024 * 1024;
const FIXED_BASE_OVERHEAD: u64 = 4 * 1024 * 1024;
const POOLED_SOCK_BYTES: u64 = 4096; // kernel memory of one idle pooled socket (3.9 KiB measured)

/// Non-`Copy`, `!needs_drop` worker-owned handle pinning a live connection's `RateTable` slots.
#[derive(Debug, PartialEq, Eq)]
pub struct PinnedSlot {
    l64: u32,
    l48: u32,
}

const _: () = assert!(std::mem::size_of::<PinnedSlot>() == 8);
const _: () = assert!(!std::mem::needs_drop::<PinnedSlot>());

impl PinnedSlot {
    pub const NONE: Self = Self { l64: RATE_SLOT_NONE, l48: RATE_SLOT_NONE };
    #[inline] pub fn take(&mut self) -> Self { std::mem::replace(self, Self::NONE) }
    #[inline] pub const fn is_pinned(&self) -> bool { self.l64 != RATE_SLOT_NONE }
}

#[inline] fn pack_slot(shard: usize, idx: u32) -> u32 { ((shard as u32) << 24) | (idx & 0x00ff_ffff) }
#[inline] fn unpack_slot(raw: u32) -> Option<(usize, usize)> {
    (raw != RATE_SLOT_NONE).then_some(((raw >> 24) as usize, (raw & 0x00ff_ffff) as usize))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    FdPressure, MemHard, MaxConns, MaxConnsPerIp, MaxStreams, RateLimited, Saturated,
    PolicyBlocked, InvalidTarget,
}

impl RejectReason {
    #[inline]
    pub const fn wisp_close_reason(self) -> u8 {
        match self {
            Self::InvalidTarget => CLOSE_INVALID,
            Self::PolicyBlocked => CLOSE_BLOCKED,
            _ => 0x49,
        }
    }
}

// ---- Lock-Free 2-Level (/64 + /48) 1-Token GCRA RateTable ----

#[inline]
fn key_l64(ip: IpAddr) -> u128 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6) & !((1u128 << 64) - 1),
    }
}

#[inline]
fn key_l48(ip: IpAddr) -> Option<u128> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(u128::from(v6) & !((1u128 << 80) - 1)),
    }
}

#[inline]
fn rate_to_gcra(rate: Option<(u32, u32)>) -> (u64, u64) {
    match rate {
        Some((r, b)) if r > 0 && b > 0 => {
            let ei = (1_000_000_000u64 / (r as u64)).max(1);
            (ei, ei.saturating_mul(b as u64))
        }
        _ => (0, 0),
    }
}

#[repr(C, align(64))]
struct AtomicBucket { tat_ns: AtomicU64 }

impl AtomicBucket {
    fn new() -> Self { Self { tat_ns: AtomicU64::new(0) } }
    #[inline] fn is_idle(&self, now_ns: u64) -> bool { self.tat_ns.load(Ordering::Relaxed) <= now_ns }
    #[inline]
    fn take_one(&self, now_ns: u64, ei_ns: u64, burst_ns: u64) -> bool {
        let limit = now_ns.saturating_add(burst_ns);
        let mut tat = self.tat_ns.load(Ordering::Relaxed);
        loop {
            let new_tat = tat.max(now_ns).saturating_add(ei_ns);
            if new_tat > limit { return false; }
            match self.tat_ns.compare_exchange_weak(tat, new_tat, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(cur) => tat = cur,
            }
        }
    }
    #[inline]
    fn refund_one(&self, now_ns: u64, ei_ns: u64) {
        let mut tat = self.tat_ns.load(Ordering::Relaxed);
        while tat > now_ns {
            match self.tat_ns.compare_exchange_weak(tat, tat.saturating_sub(ei_ns).max(now_ns), Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return, Err(cur) => tat = cur,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct SlotMeta { key: u128, conn_tat_ns: u64, conns: u32, active: bool }
impl SlotMeta { const EMPTY: Self = Self { key: 0, conn_tat_ns: 0, conns: 0, active: false }; }

struct Shard {
    map: HashMap<u128, u32, RandomState>,
    metas: Box<[SlotMeta]>,
    next_unused: u32,
    live_slots: usize,
    clock_hand: usize,
    fallback_conn_tat_ns: u64,
    fallback_stream_tat_ns: u64,
}

enum AllocOutcome { Ready(u32, u64, u64), DebtThrottled, Saturated }

impl Shard {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::with_hasher(RandomState::new()),
            metas: vec![SlotMeta::EMPTY; cap].into_boxed_slice(),
            next_unused: 0, live_slots: 0, clock_hand: 0,
            fallback_conn_tat_ns: 0, fallback_stream_tat_ns: 0,
        }
    }

    fn evict_clean(&mut self, i: usize) -> AllocOutcome {
        let old = self.metas[i].key;
        self.map.remove(&old);
        self.metas[i].active = false;
        AllocOutcome::Ready(i as u32, 0, 0)
    }

    /// Bounded clock scan (`K = 16`) + O(1) full-live saturation + debt-preserving eviction.
    fn alloc_slot(
        &mut self,
        buckets: &[AtomicBucket],
        now_ns: u64,
        conn_ei_ns: u64,
        conn_burst_ns: u64,
        stream_burst_ns: u64,
    ) -> AllocOutcome {
        let cap = self.metas.len();
        if (self.next_unused as usize) < cap {
            let idx = self.next_unused;
            self.next_unused += 1;
            return AllocOutcome::Ready(idx, 0, 0);
        }
        if self.live_slots >= cap { return AllocOutcome::Saturated; }

        let mut best_indebted: Option<(usize, u64)> = None;
        for _ in 0..cap.min(CLOCK_SCAN_K) {
            let i = self.clock_hand;
            self.clock_hand = if i + 1 == cap { 0 } else { i + 1 };
            let m = &self.metas[i];
            if !m.active { return AllocOutcome::Ready(i as u32, 0, 0); }
            if m.conns == 0 {
                if m.conn_tat_ns <= now_ns && buckets[i].is_idle(now_ns) {
                    return self.evict_clean(i);
                }
                let debt = m.conn_tat_ns.saturating_sub(now_ns)
                    .max(buckets[i].tat_ns.load(Ordering::Relaxed).saturating_sub(now_ns));
                if best_indebted.is_none_or(|(_, d)| debt < d) { best_indebted = Some((i, debt)); }
            }
        }
        let Some((victim, _)) = best_indebted else { return AllocOutcome::Saturated };

        let rem_c = self.metas[victim].conn_tat_ns.saturating_sub(now_ns);
        let rem_s = buckets[victim].tat_ns.load(Ordering::Relaxed).saturating_sub(now_ns);
        if conn_ei_ns > 0 && rem_c > 0 {
            let proj = self.fallback_conn_tat_ns.max(now_ns).saturating_add(rem_c)
                .min(now_ns.saturating_add(conn_burst_ns.saturating_mul(2)));
            self.fallback_conn_tat_ns = proj;
            if proj.saturating_add(conn_ei_ns) > now_ns.saturating_add(conn_burst_ns) {
                return AllocOutcome::DebtThrottled;
            }
        }
        if rem_s > 0 {
            self.fallback_stream_tat_ns = self.fallback_stream_tat_ns.max(now_ns).saturating_add(rem_s)
                .min(now_ns.saturating_add(stream_burst_ns.saturating_mul(2)));
        }
        let old = self.metas[victim].key;
        self.map.remove(&old);
        self.metas[victim].active = false;
        let inh_c = if rem_c > 0 { self.fallback_conn_tat_ns.min(now_ns.saturating_add(conn_burst_ns)) } else { 0 };
        let inh_s = if rem_s > 0 { self.fallback_stream_tat_ns.min(now_ns.saturating_add(stream_burst_ns)) } else { 0 };
        AllocOutcome::Ready(victim as u32, inh_c, inh_s)
    }
}

struct RateLevel {
    shards: Box<[Mutex<Shard>]>,
    buckets: Box<[Box<[AtomicBucket]>]>,
    hash: RandomState,
    per_shard: usize,
    max_conns: u32,
    conn_ei_ns: u64,
    conn_burst_ns: u64,
    stream_ei_ns: u64,
    stream_burst_ns: u64,
    refused_conns: AtomicU64,
    refused_conn_rate: AtomicU64,
    refused_stream_rate: AtomicU64,
    refused_saturated: AtomicU64,
}

impl RateLevel {
    fn new(per_shard: usize, max_conns: u32, conn_rate: Option<(u32, u32)>, stream_rate: Option<(u32, u32)>) -> Self {
        let (conn_ei_ns, conn_burst_ns) = rate_to_gcra(conn_rate);
        let (stream_ei_ns, stream_burst_ns) = rate_to_gcra(stream_rate);
        Self {
            shards: (0..SHARDS).map(|_| Mutex::new(Shard::new(per_shard))).collect(),
            buckets: (0..SHARDS).map(|_| (0..per_shard).map(|_| AtomicBucket::new()).collect::<Vec<_>>().into_boxed_slice()).collect(),
            hash: RandomState::new(), per_shard, max_conns,
            conn_ei_ns, conn_burst_ns, stream_ei_ns, stream_burst_ns,
            refused_conns: AtomicU64::new(0), refused_conn_rate: AtomicU64::new(0),
            refused_stream_rate: AtomicU64::new(0), refused_saturated: AtomicU64::new(0),
        }
    }

    fn check_conn_rate(&self, base_tat: u64, now_ns: u64) -> Result<u64, RejectReason> {
        if self.conn_ei_ns == 0 { return Ok(0); }
        let new_tat = base_tat.max(now_ns).saturating_add(self.conn_ei_ns);
        if new_tat > now_ns.saturating_add(self.conn_burst_ns) {
            self.refused_conn_rate.fetch_add(1, Ordering::Relaxed);
            return Err(RejectReason::RateLimited);
        }
        Ok(new_tat)
    }

    fn admit_conn(&self, key: u128, now_ns: u64) -> Result<u32, RejectReason> {
        let si = (self.hash.hash_one(key) as usize) & (SHARDS - 1);
        let mut sh = self.shards[si].lock().unwrap();
        let bkts = &self.buckets[si];
        if let Some(&idx) = sh.map.get(&key) {
            let m = &mut sh.metas[idx as usize];
            if self.max_conns > 0 && m.conns >= self.max_conns {
                self.refused_conns.fetch_add(1, Ordering::Relaxed);
                return Err(RejectReason::MaxConnsPerIp);
            }
            m.conn_tat_ns = self.check_conn_rate(m.conn_tat_ns, now_ns)?;
            let was_zero = m.conns == 0;
            m.conns += 1;
            if was_zero { sh.live_slots += 1; }
            return Ok(pack_slot(si, idx));
        }
        let (idx, inh_c, inh_s) = match sh.alloc_slot(bkts, now_ns, self.conn_ei_ns, self.conn_burst_ns, self.stream_burst_ns) {
            AllocOutcome::Ready(i, c, s) => (i, c, s),
            AllocOutcome::DebtThrottled => { self.refused_conn_rate.fetch_add(1, Ordering::Relaxed); return Err(RejectReason::RateLimited); }
            AllocOutcome::Saturated => { self.refused_saturated.fetch_add(1, Ordering::Relaxed); return Err(RejectReason::Saturated); }
        };
        let conn_tat = self.check_conn_rate(inh_c, now_ns)?;
        bkts[idx as usize].tat_ns.store(inh_s.max(now_ns), Ordering::Relaxed);
        sh.metas[idx as usize] = SlotMeta { key, conn_tat_ns: conn_tat, conns: 1, active: true };
        sh.live_slots += 1;
        sh.map.insert(key, idx);
        Ok(pack_slot(si, idx))
    }

    fn release_conn(&self, packed: u32, refund_now_ns: Option<u64>) {
        let Some((si, idx)) = unpack_slot(packed) else { return; };
        let mut sh = self.shards[si].lock().unwrap();
        let m = &mut sh.metas[idx];
        debug_assert!(m.active && m.conns > 0);
        m.conns -= 1;
        let now_zero = m.conns == 0;
        if let Some(now_ns) = refund_now_ns.filter(|&t| self.conn_ei_ns > 0 && m.conn_tat_ns > t) {
            m.conn_tat_ns = m.conn_tat_ns.saturating_sub(self.conn_ei_ns).max(now_ns);
        }
        if now_zero { sh.live_slots -= 1; }
    }

    #[inline]
    fn admit_stream_lockfree(&self, packed: u32, now_ns: u64) -> bool {
        if self.stream_ei_ns == 0 { return true; }
        let Some((si, idx)) = unpack_slot(packed) else { return true; };
        let ok = self.buckets[si][idx].take_one(now_ns, self.stream_ei_ns, self.stream_burst_ns);
        if !ok { self.refused_stream_rate.fetch_add(1, Ordering::Relaxed); }
        ok
    }

    #[inline]
    fn refund_stream_lockfree(&self, packed: u32, now_ns: u64) {
        if self.stream_ei_ns == 0 { return; }
        if let Some((si, idx)) = unpack_slot(packed) { self.buckets[si][idx].refund_one(now_ns, self.stream_ei_ns); }
    }

    fn bucket_bytes(&self) -> usize {
        SHARDS * self.per_shard * (std::mem::size_of::<AtomicBucket>() + std::mem::size_of::<SlotMeta>())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RateCounters {
    pub refused_conns_64: u64,
    pub refused_conns_48: u64,
    pub refused_conn_rate_64: u64,
    pub refused_conn_rate_48: u64,
    pub refused_stream_rate_64: u64,
    pub refused_stream_rate_48: u64,
    pub refused_saturated_64: u64,
    pub refused_saturated_48: u64,
}

pub struct RateTable { l64: RateLevel, l48: RateLevel }

impl RateTable {
    pub fn new(table_conns: usize, max_conns_64: u32, conn_rate_64: Option<(u32, u32)>, stream_rate_64: Option<(u32, u32)>) -> Self {
        let s4 = |p: Option<(u32, u32)>| p.map(|(r, b)| (r.saturating_mul(4), b.saturating_mul(4)));
        Self::new_two_level(table_conns, max_conns_64, conn_rate_64, stream_rate_64, max_conns_64.saturating_mul(4), s4(conn_rate_64), s4(stream_rate_64))
    }

    pub fn new_two_level(
        table_conns: usize,
        max_conns_64: u32, conn_rate_64: Option<(u32, u32)>, stream_rate_64: Option<(u32, u32)>,
        max_conns_48: u32, conn_rate_48: Option<(u32, u32)>, stream_rate_48: Option<(u32, u32)>,
    ) -> Self {
        let per_shard = (table_conns.saturating_mul(2)).div_ceil(SHARDS).max(64);
        Self {
            l64: RateLevel::new(per_shard, max_conns_64, conn_rate_64, stream_rate_64),
            l48: RateLevel::new(per_shard, max_conns_48, conn_rate_48, stream_rate_48),
        }
    }

    pub fn bucket_bytes(&self) -> usize { self.l64.bucket_bytes() + self.l48.bucket_bytes() }

    /// Check IPv6 `/48` BEFORE `/64` so a blocked `/48` never pollutes `/64`.
    pub fn admit_conn(&self, ip: IpAddr, now_ns: u64) -> Result<PinnedSlot, RejectReason> {
        let s48 = match key_l48(ip) { Some(k48) => self.l48.admit_conn(k48, now_ns)?, None => RATE_SLOT_NONE };
        match self.l64.admit_conn(key_l64(ip), now_ns) {
            Ok(s64) => Ok(PinnedSlot { l64: s64, l48: s48 }),
            Err(e) => { if s48 != RATE_SLOT_NONE { self.l48.release_conn(s48, Some(now_ns)); } Err(e) }
        }
    }

    pub fn release_conn(&self, slot: PinnedSlot) {
        if slot.l64 != RATE_SLOT_NONE { self.l64.release_conn(slot.l64, None); }
        if slot.l48 != RATE_SLOT_NONE { self.l48.release_conn(slot.l48, None); }
    }

    /// Lock-free 1-token GCRA stream open: checks `/48` BEFORE debiting `/64`; refunds `/48` on `/64` refusal.
    #[inline]
    pub fn admit_stream(&self, slot: &PinnedSlot, now_ns: u64) -> Result<(), RejectReason> {
        if slot.l48 != RATE_SLOT_NONE && !self.l48.admit_stream_lockfree(slot.l48, now_ns) {
            return Err(RejectReason::RateLimited);
        }
        if slot.l64 != RATE_SLOT_NONE && !self.l64.admit_stream_lockfree(slot.l64, now_ns) {
            if slot.l48 != RATE_SLOT_NONE { self.l48.refund_stream_lockfree(slot.l48, now_ns); }
            return Err(RejectReason::RateLimited);
        }
        Ok(())
    }

    pub fn counters(&self) -> RateCounters {
        RateCounters {
            refused_conns_64: self.l64.refused_conns.load(Ordering::Relaxed),
            refused_conns_48: self.l48.refused_conns.load(Ordering::Relaxed),
            refused_conn_rate_64: self.l64.refused_conn_rate.load(Ordering::Relaxed),
            refused_conn_rate_48: self.l48.refused_conn_rate.load(Ordering::Relaxed),
            refused_stream_rate_64: self.l64.refused_stream_rate.load(Ordering::Relaxed),
            refused_stream_rate_48: self.l48.refused_stream_rate.load(Ordering::Relaxed),
            refused_saturated_64: self.l64.refused_saturated.load(Ordering::Relaxed),
            refused_saturated_48: self.l48.refused_saturated.load(Ordering::Relaxed),
        }
    }
}

// ---- Scaled Global Atomic FdGate + Shared Spare FD ----

#[derive(Clone, Copy, Debug)]
pub struct FdBudget { pub fixed: usize, pub reserve: usize, pub usable: usize }

impl FdBudget {
    pub fn derive(soft: usize, open_now: usize, workers: usize) -> Self {
        let fixed = open_now.saturating_add(LATE_FDS);
        let room = soft.saturating_sub(fixed);
        let reserve = RESERVE_BASE_FDS.saturating_add(workers).min(room / 4);
        Self { fixed, reserve, usable: room.saturating_sub(reserve) }
    }
}

const FD_PAUSED_BIT: u64 = 1u64 << 63;
const FD_COUNT_MASK: u64 = !FD_PAUSED_BIT;

pub struct FdGate {
    /// Low 63 bits = live fd count; bit 63 = admission paused hysteresis bit (updated atomically together).
    state: AtomicU64,
    usable: usize,
    workers: usize,
    fd_admission: bool,
    admit_high: usize,
    admit_low: usize,
    /// An idle pooled socket may exist since the last `purge_due`.
    pooled: AtomicBool,
    spare: SpareFd,
    refuse_fd_conns: AtomicU64,
    refuse_fd_streams: AtomicU64,
    refuse_mark_conns: AtomicU64,
}

impl FdGate {
    #[cfg(test)]
    pub fn new(usable: usize, fd_admission: bool) -> Self {
        Self::new_for_workers(usable, fd_admission, 1)
    }

    pub fn new_for_workers(usable: usize, fd_admission: bool, workers: usize) -> Self {
        Self {
            state: AtomicU64::new(0), usable, workers: workers.max(1), fd_admission,
            admit_high: (usable as u64).saturating_mul(14).div_ceil(16) as usize,
            admit_low: (usable as u64).saturating_mul(13).div_ceil(16) as usize,
            pooled: AtomicBool::new(false), spare: SpareFd::new(),
            refuse_fd_conns: AtomicU64::new(0), refuse_fd_streams: AtomicU64::new(0),
            refuse_mark_conns: AtomicU64::new(0),
        }
    }

    #[inline] pub fn workers(&self) -> usize { self.workers }
    #[inline] pub fn live_fds(&self) -> usize { (self.state.load(Ordering::Relaxed) & FD_COUNT_MASK) as usize }
    #[inline] pub fn full(&self) -> bool { self.live_fds() >= self.usable }
    #[inline] pub fn admission_paused(&self) -> bool { self.fd_admission && (self.state.load(Ordering::Relaxed) & FD_PAUSED_BIT) != 0 }
    #[inline] pub fn under_pressure(&self) -> bool { let s = self.state.load(Ordering::Relaxed); (s & FD_PAUSED_BIT) != 0 || ((s & FD_COUNT_MASK) as usize) >= self.admit_low }
    #[inline] pub fn note_pooled(&self) { if !self.pooled.load(Ordering::Relaxed) { self.pooled.store(true, Ordering::Relaxed); } }
    /// `true` for one caller once few fds are left and idle pooled sockets may hold some: it makes every worker close them.
    #[inline] pub fn purge_due(&self) -> bool { self.under_pressure() && self.pooled.load(Ordering::Relaxed) && self.pooled.swap(false, Ordering::AcqRel) }
    #[inline] pub fn recover_emfile(&self, lfd: RawFd) -> usize { self.spare.recover_emfile(lfd, 8) }
    #[cfg(test)]
    pub fn spare_armed(&self) -> bool { self.spare.is_armed() }
    pub fn note_refuse_conn(&self) { self.refuse_fd_conns.fetch_add(1, Ordering::Relaxed); }
    pub fn note_refuse_stream(&self) { self.refuse_fd_streams.fetch_add(1, Ordering::Relaxed); }
    pub fn note_refuse_mark(&self) { self.refuse_mark_conns.fetch_add(1, Ordering::Relaxed); }
    /// `[conns refused: no fd, streams refused: no fd, conns refused by --fd-admission]`.
    pub fn refusals(&self) -> [u64; 3] { [&self.refuse_fd_conns, &self.refuse_fd_streams, &self.refuse_mark_conns].map(|a| a.load(Ordering::Relaxed)) }

    #[inline]
    pub fn acquire(&self, count: usize) -> bool {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let live = (cur & FD_COUNT_MASK) as usize;
            let next_live = live.saturating_add(count);
            if next_live > self.usable { return false; }
            let paused = (cur & FD_PAUSED_BIT) != 0 || (self.fd_admission && next_live >= self.admit_high);
            let next = (next_live as u64) | if paused { FD_PAUSED_BIT } else { 0 };
            match self.state.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(a) => cur = a,
            }
        }
    }

    #[inline]
    pub fn release(&self, count: usize) {
        let mut cur = self.state.load(Ordering::Relaxed);
        loop {
            let live = (cur & FD_COUNT_MASK) as usize;
            debug_assert!(live >= count);
            let next_live = live.saturating_sub(count);
            let paused = (cur & FD_PAUSED_BIT) != 0 && !(self.fd_admission && next_live < self.admit_low);
            let next = (next_live as u64) | if paused { FD_PAUSED_BIT } else { 0 };
            match self.state.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => return,
                Err(a) => cur = a,
            }
        }
    }
}

// ---- Real Client IP Extraction (RFC 9110 XFF + Single Header, Zero Heap Alloc) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealIpOutcome { Untrusted, Header, Missing, Bad }

fn parse_ip_entry(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (ip_str, tail) = rest.split_once(']')?;
        if !(tail.is_empty() || tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok())) { return None; }
        return ip_str.parse::<Ipv6Addr>().ok().map(|v6| IpAddr::V6(v6).to_canonical());
    }
    if let Ok(ip) = s.parse::<IpAddr>() { return Some(ip.to_canonical()); }
    let (ip_str, port_str) = s.rsplit_once(':')?;
    port_str.parse::<u16>().ok()?;
    ip_str.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
}

#[inline]
fn header_val<'a>(line: &'a [u8], hdr: &[u8]) -> Option<&'a [u8]> {
    let c = line.iter().position(|&b| b == b':')?;
    trim_ows(&line[..c]).eq_ignore_ascii_case(hdr).then(|| trim_ows(&line[c + 1..]))
}

pub fn extract_real_ip_from_http(peer: IpAddr, trusted: &[Cidr], header_lower: &str, raw_http: &[u8]) -> (IpAddr, RealIpOutcome) {
    let peer = peer.to_canonical();
    let peer_trusted = !trusted.is_empty() && trusted.iter().any(|c| c.contains(peer));
    extract_real_ip_ex(peer, peer_trusted, trusted, header_lower, raw_http)
}

pub fn extract_real_ip_ex(peer: IpAddr, peer_trusted: bool, trusted: &[Cidr], header_lower: &str, raw_http: &[u8]) -> (IpAddr, RealIpOutcome) {
    let peer = peer.to_canonical();
    if !peer_trusted {
        return (peer, RealIpOutcome::Untrusted);
    }
    let Some(first_crlf) = raw_http.windows(2).position(|w| w == b"\r\n") else { return (peer, RealIpOutcome::Missing); };
    let hdr_start = first_crlf + 2;
    let hdr_end = raw_http[hdr_start..].windows(4).position(|w| w == b"\r\n\r\n")
        .map_or(raw_http.len(), |p| hdr_start + p);
    let hdr_block = &raw_http[hdr_start..hdr_end];
    let hdr = header_lower.as_bytes();
    if header_lower != "x-forwarded-for" {
        let (mut found, mut count) = (&[][..], 0usize);
        for line in hdr_block.split(|&b| b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() { break; }
            if let Some(val) = header_val(line, hdr) {
                found = val;
                count += 1;
            }
        }
        if count == 0 { return (peer, RealIpOutcome::Missing); }
        if count != 1 { return (peer, RealIpOutcome::Bad); }
        return std::str::from_utf8(found).ok().and_then(parse_ip_entry)
            .map_or((peer, RealIpOutcome::Bad), |ip| (ip, RealIpOutcome::Header));
    }
    // Walk matching XFF header lines in strict reverse wire order (unlimited repeated fields, zero alloc).
    let (mut last_trusted, mut saw_any) = (peer, false);
    for line in hdr_block.rsplit(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(val) = header_val(line, hdr) else { continue };
        saw_any = true;
        for part in val.rsplit(|&b| b == b',') {
            match std::str::from_utf8(part).ok().and_then(parse_ip_entry) {
                None => return (last_trusted, RealIpOutcome::Bad),
                Some(ip) if trusted.iter().any(|c| c.contains(ip)) => last_trusted = ip,
                Some(ip) => return (ip, RealIpOutcome::Header),
            }
        }
    }
    if !saw_any { (peer, RealIpOutcome::Missing) } else { (last_trusted, RealIpOutcome::Header) }
}

// ---- 1 Hz Cgroup memory.current Valve & Budget Derivation ----

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ValveState { pub soft: bool, pub hard: bool }

impl ValveState {
    /// Hysteresis: `MEM_SOFT` 80% -> clear < 70%; `MEM_HARD` 90% -> clear < 80%.
    pub fn step(&mut self, used: u64, budget: u64) -> Self {
        if budget == 0 { *self = Self::default(); return *self; }
        let pm = ((used as u128).saturating_mul(1000) / (budget as u128)) as u64;
        self.soft = if self.soft { pm >= 700 } else { pm >= 800 };
        self.hard = if self.hard { pm >= 800 } else { pm >= 900 };
        if self.hard { self.soft = true; }
        *self
    }
}

enum MemReader {
    Off,
    CgroupV2 { current: File, stat: Option<File> },
    CgroupV1 { usage: File, stat: Option<File> },
    Host { statm: File, page_size: u64 },
}

fn read_u64_fd(f: &mut File) -> Option<u64> {
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut buf = [0u8; 64];
    let n = f.read(&mut buf).ok()?;
    std::str::from_utf8(&buf[..n]).ok()?.trim().parse().ok()
}

fn read_stat_key(f: &mut File, key: &[u8]) -> u64 {
    if f.seek(SeekFrom::Start(0)).is_err() { return 0; }
    let mut buf = [0u8; 4096];
    let Ok(n) = f.read(&mut buf) else { return 0; };
    buf[..n].split(|&b| b == b'\n').find_map(|l| {
        std::str::from_utf8(l.strip_prefix(key)?).ok()?.trim().parse::<u64>().ok()
    }).unwrap_or(0)
}

fn smallest_limit_in(root: &Path, mut dir: PathBuf, files: &[&str]) -> Option<(u64, PathBuf)> {
    let mut best: Option<(u64, PathBuf)> = None;
    loop {
        for &name in files {
            if let Some(v) = fs::read_to_string(dir.join(name)).ok().and_then(|s| s.trim().parse::<u64>().ok()) {
                if v < V1_UNLIMITED && best.as_ref().is_none_or(|b| v < b.0) { best = Some((v, dir.clone())); }
            }
        }
        if dir == root || !dir.pop() || !dir.starts_with(root) { break; }
    }
    best
}

fn parse_cgroup_v2(cg: &str, v2_root: &Path) -> Option<(u64, PathBuf, bool)> {
    let rel = cg.lines().find_map(|l| l.strip_prefix("0::"))?;
    let leaf = v2_root.join(rel.trim_start_matches('/'));
    smallest_limit_in(v2_root, leaf.clone(), &["memory.max", "memory.high"]).map(|(lim, dir)| { let is_leaf = dir == leaf; (lim, dir, is_leaf) })
}

fn parse_cgroup_v1(cg: &str, mountinfo: &str) -> Option<(u64, PathBuf, bool)> {
    let rel_path = cg.lines().find_map(|l| {
        let mut f = l.splitn(3, ':');
        let (_, ctl, p) = (f.next()?, f.next()?, f.next()?);
        ctl.split(',').any(|c| c == "memory").then_some(p)
    })?;
    let (mnt, leaf) = mountinfo.lines().find_map(|l| {
        let (pre, post) = l.split_once(" - ")?;
        let mut po = post.split(' ');
        if po.next()? != "cgroup" || !po.nth(1)?.split(',').any(|o| o == "memory") { return None; }
        let mut pr = pre.split(' ');
        let (root, mnt) = (pr.nth(3)?, pr.next()?);
        let rel = if root == "/" { rel_path } else { rel_path.strip_prefix(root).filter(|r| r.is_empty() || r.starts_with('/'))? };
        if rel.split('/').any(|c| c == "..") { return None; }
        let (m, lf) = (PathBuf::from(mnt), PathBuf::from(mnt).join(rel.trim_start_matches('/')));
        lf.is_dir().then_some((m, lf))
    })?;
    let walk = smallest_limit_in(&mnt, leaf.clone(), &["memory.limit_in_bytes"]);
    let hier = fs::read(leaf.join("memory.stat")).ok().and_then(|b| {
        b.split(|&c| c == b'\n').find_map(|l| std::str::from_utf8(l.strip_prefix(b"hierarchical_memory_limit ")?).ok()?.trim().parse::<u64>().ok())
    }).filter(|&v| v < V1_UNLIMITED).map(|v| (v, leaf.clone()));
    [walk, hier].into_iter().flatten().min_by_key(|x| x.0).map(|(lim, dir)| { let is_leaf = dir == leaf; (lim, dir, is_leaf) })
}

#[derive(Clone, Debug)]
pub struct MemoryPlan {
    pub budget_bytes: u64,
    pub source_desc: String,
    pub rate_table_bytes: usize,
    pub scratch_bytes: usize,
    pub pipe_pool_bytes: usize,
    pub max_pipes: usize,
    pub block_pool_cap_blocks: usize,
    pub pend_worker_cap: usize,
    pub pend_conn_cap: usize,
    pub pend_stream_cap: usize,
    pub worker_zc_slots: usize,
    pub pool_cap: usize,
    pub small_budget_caps: bool,
}

pub struct MemoryValve {
    budget_bytes: u64,
    source_desc: String,
    reader: Mutex<MemReader>,
    state: Mutex<ValveState>,
    last_used: AtomicU64,
    soft_active: AtomicBool,
    hard_active: AtomicBool,
}

impl MemoryValve {
    fn with_reader(budget_bytes: u64, source_desc: String, reader: MemReader) -> Self {
        Self {
            budget_bytes, source_desc, reader: Mutex::new(reader), state: Mutex::new(ValveState::default()),
            last_used: AtomicU64::new(0), soft_active: AtomicBool::new(false), hard_active: AtomicBool::new(false),
        }
    }

    pub fn disabled() -> Self { Self::with_reader(0, "off".into(), MemReader::Off) }

    pub fn detect(override_budget: Option<u64>) -> Self {
        if override_budget == Some(0) { return Self::disabled(); }
        let cg = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let mi = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        let meminfo = fs::read_to_string("/proc/meminfo").ok();
        Self::detect_from(override_budget, &cg, Path::new("/sys/fs/cgroup"), &mi, meminfo.as_deref(), Path::new("/proc/self/statm"))
    }

    fn detect_from(override_budget: Option<u64>, cg: &str, v2_root: &Path, mi: &str, meminfo: Option<&str>, statm_path: &Path) -> Self {
        if override_budget == Some(0) { return Self::disabled(); }
        if let Some((lim, dir, _)) = parse_cgroup_v2(cg, v2_root).filter(|x| override_budget.is_none() || x.2) {
            let b = override_budget.unwrap_or(lim);
            if let Ok(cur) = File::open(dir.join("memory.current")) {
                return Self::with_reader(b, format!("cgroup v2 ({} MiB)", b >> 20), MemReader::CgroupV2 { current: cur, stat: File::open(dir.join("memory.stat")).ok() });
            }
        }
        if let Some((lim, dir, _)) = parse_cgroup_v1(cg, mi).filter(|x| override_budget.is_none() || x.2) {
            let b = override_budget.unwrap_or(lim);
            if let Ok(u) = File::open(dir.join("memory.usage_in_bytes")) {
                return Self::with_reader(b, format!("cgroup v1 ({} MiB)", b >> 20), MemReader::CgroupV1 { usage: u, stat: File::open(dir.join("memory.stat")).ok() });
            }
        }
        let host_half = meminfo
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("MemTotal:"))?.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
            .map_or(0, |k| k.saturating_mul(512));
        let b = override_budget.unwrap_or(host_half);
        if b > 0 {
            if let Ok(statm) = File::open(statm_path) {
                return Self::with_reader(b, format!("host ({} MiB)", b >> 20), MemReader::Host { statm, page_size: sock::page_size() });
            }
            if override_budget.is_some() {
                return Self::with_reader(b, format!("budget ({} MiB, no live sampler)", b >> 20), MemReader::Off);
            }
        }
        Self::disabled()
    }

    pub fn derive_plan(&self, cfg: &Config, fd_usable: usize, rate_table_bytes: usize) -> MemoryPlan {
        let workers = cfg.workers.max(1);
        let b = self.budget_bytes;
        let pipe_bytes = sock::pipe_bytes();
        let mem_pipes = if b > 0 { ((b / 8) as usize / pipe_bytes).max(2) } else { usize::MAX };
        let max_pipes = PipeBudget::read_system_pipe_quota_for(cfg.max_conns).min((fd_usable / 4).max(1)).min(mem_pipes);
        let scratch_bytes = workers.saturating_mul(SCRATCH_LEN);
        let pipe_pool_bytes = max_pipes.saturating_mul(pipe_bytes);
        let zc_slot_bytes = sock::zc_buf_len();
        // Idle pooled sockets of all workers together: at most a quarter of the fds and 1/32 of the memory budget.
        let mem_socks = if b > 0 { (b / 32 / POOLED_SOCK_BYTES) as usize } else { usize::MAX };
        let pool_cap = (fd_usable / 4).min(mem_socks) / workers;
        if b == 0 {
            return MemoryPlan {
                budget_bytes: 0, source_desc: self.source_desc.clone(), rate_table_bytes, scratch_bytes,
                pipe_pool_bytes, max_pipes, block_pool_cap_blocks: cfg.block_pool_cap_blocks,
                pend_worker_cap: cfg.pend_worker_cap, pend_conn_cap: cfg.pend_conn_cap,
                pend_stream_cap: cfg.pend_stream_cap, worker_zc_slots: sock::ZC_WORKER_MAX_SLOTS, pool_cap,
                small_budget_caps: false,
            };
        }
        let fixed = (scratch_bytes as u64).saturating_add(rate_table_bytes as u64).saturating_add(pipe_pool_bytes as u64).saturating_add(FIXED_BASE_OVERHEAD);
        let worker_share = (b.saturating_sub(fixed) / workers as u64) as usize;
        let cap_blks = ((worker_share / 2) / BLOCK_SIZE).clamp(32, cfg.block_pool_cap_blocks);
        let pw = cfg.pend_worker_cap.min((cap_blks * BLOCK_SIZE * 3 / 4).max(1024 * 1024));
        let pc = cfg.pend_conn_cap.min((pw * 3 / 4).max(512 * 1024));
        let ps = cfg.pend_stream_cap.min((pc * 3 / 4).max(512 * 1024));
        let worker_zc_slots = ((worker_share / 8) / zc_slot_bytes).min(sock::ZC_WORKER_MAX_SLOTS);
        MemoryPlan {
            budget_bytes: b, source_desc: self.source_desc.clone(), rate_table_bytes, scratch_bytes,
            pipe_pool_bytes, max_pipes, block_pool_cap_blocks: cap_blks,
            pend_worker_cap: pw, pend_conn_cap: pc, pend_stream_cap: ps, worker_zc_slots, pool_cap,
            small_budget_caps: b < SMALL_BUDGET_THRESHOLD,
        }
    }

    pub fn budget_bytes(&self) -> u64 { self.budget_bytes }
    pub fn last_used_bytes(&self) -> u64 { self.last_used.load(Ordering::Relaxed) }
    /// 0 normal, 1 soft, 2 hard.
    pub fn level(&self) -> u64 { if self.hard_active.load(Ordering::Relaxed) { 2 } else { self.soft_active.load(Ordering::Relaxed) as u64 } }

    pub fn sample_tick(&self) -> Option<(ValveState, ValveState)> {
        if self.budget_bytes == 0 { return None; }
        let used = {
            let mut r = self.reader.lock().ok()?;
            match &mut *r {
                MemReader::Off => return None,
                MemReader::CgroupV2 { current, stat } => read_u64_fd(current)?.saturating_sub(stat.as_mut().map_or(0, |f| read_stat_key(f, b"inactive_file "))),
                MemReader::CgroupV1 { usage, stat } => read_u64_fd(usage)?.saturating_sub(stat.as_mut().map_or(0, |f| read_stat_key(f, b"total_inactive_file "))),
                MemReader::Host { statm, page_size } => {
                    statm.seek(SeekFrom::Start(0)).ok()?;
                    let mut buf = [0u8; 128];
                    let n = statm.read(&mut buf).ok()?;
                    std::str::from_utf8(&buf[..n]).ok()?.split_whitespace().nth(1)?.parse::<u64>().ok()?.saturating_mul(*page_size)
                }
            }
        };
        self.last_used.store(used, Ordering::Relaxed);
        let mut st = self.state.lock().ok()?;
        let prev = *st;
        let next = st.step(used, self.budget_bytes);
        self.soft_active.store(next.soft, Ordering::Relaxed);
        self.hard_active.store(next.hard, Ordering::Relaxed);
        Some((prev, next))
    }
}

// ---- Unified Limits Facade ----

pub struct PreparedLimits {
    pub limits: Arc<Limits>,
    pub nofile: NofileInfo,
    pub fd_budget: FdBudget,
    pub mem_plan: MemoryPlan,
    pub policy_summary: String,
}

impl PreparedLimits {
    pub fn capabilities_line(&self, cfg: &Config, bound: SocketAddr) -> String {
        let mut parts = vec![
            format!("listen {bound}"),
            format!("workers {}", cfg.workers.max(1)),
            format!("fds: {}; fixed {}, reserve {}, usable {}", self.nofile.describe(), self.fd_budget.fixed, self.fd_budget.reserve, self.fd_budget.usable),
            format!("memory: {} (pipes {}, pool {}x32K, ratetable {} KiB)", self.mem_plan.source_desc, self.mem_plan.max_pipes, self.mem_plan.block_pool_cap_blocks, self.mem_plan.rate_table_bytes >> 10),
        ];
        if let Some(ref p) = cfg.config_path { parts.push(format!("config {p}")); }
        if cfg.public_preset { parts.push("preset public".into()); }
        if !self.policy_summary.is_empty() { parts.push(format!("policy: {}", self.policy_summary)); }
        if cfg.max_conns > 0 { parts.push(format!("limits: conns {}", cfg.max_conns)); }
        if cfg.has_per_ip_limits() {
            let mut ip = Vec::new();
            if cfg.max_conns_per_ip > 0 { ip.push(format!("conns {}", cfg.max_conns_per_ip)); }
            if let Some((r, b)) = cfg.conn_rate_per_ip { ip.push(format!("conn-rate {r}/s burst {b}")); }
            if let Some((r, b)) = cfg.stream_rate_per_ip { ip.push(format!("streams {r}/s burst {b}")); }
            parts.push(format!("per-ip: {}", ip.join(" ")));
        }
        if !cfg.trusted_proxies.is_empty() {
            parts.push(format!("client ip: {} trusted proxies (header {})", cfg.trusted_proxies.len(), cfg.real_ip_header));
        }
        if let Some(pp) = cfg.proxy_protocol {
            let mut ps = Vec::new();
            if pp.has_tcp() { ps.push(format!("tcp (from {} ranges)", cfg.proxy_protocol_from.len())); }
            if pp.has_unix() { ps.push("unix".into()); }
            parts.push(format!("proxy protocol: {}", ps.join(", ")));
        }
        if let Some(ref u) = cfg.upstream {
            if let Ok(up) = crate::upstream::parse_url(u) {
                parts.push(format!("upstream {} (UDP off)", up.shown));
            }
        }
        if cfg.fd_admission { parts.push("--fd-admission: on".into()); }
        format!("capabilities: {}", parts.join("; "))
    }
}

pub struct Limits {
    policy: Policy,
    rate_table: Option<RateTable>,
    fd_gate: Arc<FdGate>,
    memory_valve: MemoryValve,
    trusted_proxies: Box<[Cidr]>,
    proxy_from: Box<[Cidr]>,
    proxy_tcp: bool,
    proxy_unix: bool,
    check_unix_sentinel: bool,
    real_ip_header: Box<str>,
    max_conns: usize,
    max_streams_per_conn: usize,
    worker_zc_slots: usize,
    pool_cap: usize,
    small_budget_caps: bool,
    live_conns: AtomicUsize,
    start: Instant,
    realip_missing: AtomicU64,
    realip_bad: AtomicU64,
    refuse_max_conns: AtomicU64,
    refuse_max_streams: AtomicU64,
    refuse_policy: AtomicU64,
    accepted_unix: AtomicU64,
    refuse_sentinel: AtomicU64,
    pp_ok: AtomicU64,
    pp_local: AtomicU64,
    pp_bad: AtomicU64,
    pp_timeout: AtomicU64,
    pp_refused: AtomicU64,
}

impl Limits {
    fn from_parts(cfg: &Config, policy: Policy, rate_table: Option<RateTable>, fd_gate: Arc<FdGate>, memory_valve: MemoryValve, (worker_zc_slots, pool_cap, small_budget_caps): (usize, usize, bool)) -> Self {
        Self {
            policy, rate_table, fd_gate, memory_valve,
            trusted_proxies: cfg.trusted_proxies.clone().into_boxed_slice(),
            proxy_from: cfg.proxy_protocol_from.clone().into_boxed_slice(),
            proxy_tcp: cfg.proxy_protocol.is_some_and(ProxyProtoMode::has_tcp),
            proxy_unix: cfg.proxy_protocol.is_some_and(ProxyProtoMode::has_unix),
            check_unix_sentinel: cfg.listen_unix.is_some() && (cfg.has_per_ip_limits() || !cfg.trusted_proxies.is_empty()),
            real_ip_header: cfg.real_ip_header.clone().into_boxed_str(),
            max_conns: cfg.max_conns, max_streams_per_conn: cfg.max_streams_per_conn, worker_zc_slots, pool_cap, small_budget_caps,
            live_conns: AtomicUsize::new(0), start: Instant::now(),
            realip_missing: AtomicU64::new(0), realip_bad: AtomicU64::new(0),
            refuse_max_conns: AtomicU64::new(0), refuse_max_streams: AtomicU64::new(0), refuse_policy: AtomicU64::new(0),
            accepted_unix: AtomicU64::new(0), refuse_sentinel: AtomicU64::new(0),
            pp_ok: AtomicU64::new(0), pp_local: AtomicU64::new(0), pp_bad: AtomicU64::new(0),
            pp_timeout: AtomicU64::new(0), pp_refused: AtomicU64::new(0),
        }
    }

    #[cfg(test)]
    pub fn new(cfg: &Config, fd_limit: usize) -> Self {
        Self::from_parts(
            cfg, Policy::new(&cfg.effective_policy(), Vec::new()), Self::build_rate_table(cfg, 0),
            Arc::new(FdGate::new(fd_limit, cfg.fd_admission)), MemoryValve::disabled(), (sock::ZC_WORKER_MAX_SLOTS, usize::MAX, cfg.mem_budget.is_some_and(|b| b < SMALL_BUDGET_THRESHOLD)),
        )
    }

    fn build_rate_table(cfg: &Config, mem_budget: u64) -> Option<RateTable> {
        if !cfg.has_per_ip_limits() { return None; }
        let mut table_conns = if cfg.max_conns == 0 { 100_000 } else { cfg.max_conns };
        if mem_budget > 0 {
            let slot_pair = std::mem::size_of::<AtomicBucket>() + std::mem::size_of::<SlotMeta>();
            let max_per_shard = usize::try_from(mem_budget / 4).unwrap_or(usize::MAX) / (2 * SHARDS * slot_pair);
            let max_by_mem = max_per_shard.saturating_mul(SHARDS) / 2;
            table_conns = table_conns.min(max_by_mem.max(2048));
        }
        Some(RateTable::new(table_conns, cfg.max_conns_per_ip, cfg.conn_rate_per_ip, cfg.stream_rate_per_ip))
    }

    pub fn prepare(cfg: &mut Config) -> std::io::Result<PreparedLimits> {
        let nofile = sock::raise_nofile_ex(!cfg.no_nofile_raise);
        sock::presize_fd_table(nofile.after_soft.min(16_384)); // 128 KiB of kernel memory
        let eff = cfg.effective_policy();
        let need_own = !eff.allow_self || matches!(cfg.sni_passthrough, Some(SniTarget::Tcp(sa)) if cfg.listen.ip().is_unspecified() && sa.port() == cfg.listen.port());
        let own = if need_own { sock::own_interface_addrs()? } else { Vec::new() };
        cfg.check_sni_passthrough_own(&own).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let policy = Policy::new(&eff, if eff.allow_self { Vec::new() } else { own });
        let policy_summary = policy.summary().to_string();
        let memory_valve = MemoryValve::detect(cfg.mem_budget);
        let budget = memory_valve.budget_bytes();
        let rate_table = Self::build_rate_table(cfg, budget);
        let rt_bytes = rate_table.as_ref().map_or(0, RateTable::bucket_bytes);
        if budget > 0 {
            let pb = sock::pipe_bytes() as u64;
            let pipe_res = ((budget / 8) / pb).max(2).saturating_mul(pb);
            let fixed = FIXED_BASE_OVERHEAD.saturating_add(rt_bytes as u64).saturating_add(pipe_res);
            let max_w = (budget.saturating_sub(fixed) / (SCRATCH_LEN as u64 + 1024 * 1024)).max(1) as usize;
            if cfg.workers > max_w {
                crate::startup_log!(crate::log::Level::Warn, "finalwisp: warning: clamping --workers {} -> {max_w} to fit {} MiB memory budget", cfg.workers, budget >> 20);
                cfg.workers = max_w;
            }
        }
        let nw = cfg.workers.max(1);
        let extra_lfd = if cfg.use_reuseport() { nw.saturating_sub(1) } else { 0 };
        let open_now = sock::open_fds_count().map(|n| n.saturating_add(2 * nw + 2 + extra_lfd)).unwrap_or(4 * nw + 8 + extra_lfd);
        let fd_budget = FdBudget::derive(nofile.after_soft as usize, open_now, nw);
        let fd_gate = Arc::new(FdGate::new_for_workers(fd_budget.usable, cfg.fd_admission, nw));
        let mem_plan = memory_valve.derive_plan(cfg, fd_budget.usable, rt_bytes);
        cfg.block_pool_cap_blocks = mem_plan.block_pool_cap_blocks;
        cfg.pend_worker_cap = mem_plan.pend_worker_cap;
        cfg.pend_conn_cap = mem_plan.pend_conn_cap;
        cfg.pend_stream_cap = mem_plan.pend_stream_cap;
        if mem_plan.small_budget_caps { cfg.out_copy_cap = cfg.out_copy_cap.min(64 * 1024); }
        let limits = Arc::new(Self::from_parts(cfg, policy, rate_table, fd_gate, memory_valve, (mem_plan.worker_zc_slots, mem_plan.pool_cap, mem_plan.small_budget_caps)));
        Ok(PreparedLimits { limits, nofile, fd_budget, mem_plan, policy_summary })
    }

    #[inline] pub fn start_instant(&self) -> Instant { self.start }
    #[inline] pub fn now_ns(&self) -> u64 { (self.start.elapsed().as_nanos() as u64).saturating_add(CLOCK_BASE_NS) }
    #[inline] pub fn fd_gate(&self) -> &Arc<FdGate> { &self.fd_gate }
    #[inline] pub fn memory_valve(&self) -> &MemoryValve { &self.memory_valve }
    #[inline] pub fn worker_zc_slots(&self) -> usize { self.worker_zc_slots }
    #[inline] pub fn pool_cap(&self) -> usize { self.pool_cap }
    #[inline] pub fn small_budget_caps(&self) -> bool { self.small_budget_caps }
    #[inline] pub fn fd_acquire(&self, count: usize) -> bool { self.fd_gate.acquire(count) }
    #[inline] pub fn fd_release(&self, count: usize) { self.fd_gate.release(count); }
    #[inline] pub fn fd_admission_paused(&self) -> bool { self.fd_gate.admission_paused() }
    #[inline] pub fn fd_under_pressure(&self) -> bool { self.fd_gate.under_pressure() }
    #[inline] pub fn recover_emfile(&self, lfd: RawFd) -> usize { self.fd_gate.recover_emfile(lfd) }
    #[inline] pub fn live_fds(&self) -> usize { self.fd_gate.live_fds() }
    #[inline] pub fn live_conns(&self) -> usize { self.live_conns.load(Ordering::Relaxed) }
    #[inline] pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool { !self.trusted_proxies.is_empty() && self.trusted_proxies.iter().any(|c| c.contains(ip)) }
    #[inline] pub fn proxy_from_ok(&self, ip: IpAddr) -> bool { self.proxy_from.iter().any(|c| c.contains(ip)) }
    #[inline] pub fn proxy_tcp(&self) -> bool { self.proxy_tcp }
    #[inline] pub fn proxy_unix(&self) -> bool { self.proxy_unix }
    #[inline] pub fn note_accepted_unix(&self) { self.accepted_unix.fetch_add(1, Ordering::Relaxed); }
    #[inline] pub fn note_pp_ok(&self, local: bool) { self.pp_ok.fetch_add(1, Ordering::Relaxed); if local { self.pp_local.fetch_add(1, Ordering::Relaxed); } }
    #[inline] pub fn note_pp_bad(&self) { self.pp_bad.fetch_add(1, Ordering::Relaxed); }
    #[inline] pub fn note_pp_timeout(&self) { self.pp_timeout.fetch_add(1, Ordering::Relaxed); }
    pub fn pp_counters(&self) -> (u64, u64, u64, u64, u64) {
        (self.pp_ok.load(Ordering::Relaxed), self.pp_local.load(Ordering::Relaxed), self.pp_bad.load(Ordering::Relaxed), self.pp_timeout.load(Ordering::Relaxed), self.pp_refused.load(Ordering::Relaxed))
    }
    pub fn unix_counters(&self) -> (u64, u64) { (self.accepted_unix.load(Ordering::Relaxed), self.refuse_sentinel.load(Ordering::Relaxed)) }
    pub fn rate_counters(&self) -> RateCounters { self.rate_table.as_ref().map_or_else(RateCounters::default, RateTable::counters) }
    pub fn realip_counts(&self) -> (u64, u64) { (self.realip_missing.load(Ordering::Relaxed), self.realip_bad.load(Ordering::Relaxed)) }
    pub fn policy_refusals(&self) -> u64 { self.refuse_policy.load(Ordering::Relaxed) }
    /// `(--max-conns refusals, --max-streams-per-conn refusals)`.
    pub fn cap_refusals(&self) -> (u64, u64) { (self.refuse_max_conns.load(Ordering::Relaxed), self.refuse_max_streams.load(Ordering::Relaxed)) }

    #[cfg(test)]
    #[inline]
    pub fn admit_accept(&self, peer: SocketAddr) -> Result<PinnedSlot, RejectReason> {
        self.admit_accept_ex(peer, false, false)
    }

    #[inline]
    pub fn admit_accept_ex(&self, peer: SocketAddr, is_unix: bool, wait_proxy: bool) -> Result<PinnedSlot, RejectReason> {
        if !is_unix {
            let ip = peer.ip().to_canonical();
            if self.proxy_tcp && !self.proxy_from_ok(ip) {
                self.pp_refused.fetch_add(1, Ordering::Relaxed);
                return Err(RejectReason::PolicyBlocked);
            }
            if self.check_unix_sentinel && ip == UNIX_PEER {
                self.refuse_sentinel.fetch_add(1, Ordering::Relaxed);
                return Err(RejectReason::PolicyBlocked);
            }
        }
        if self.fd_gate.admission_paused() { self.fd_gate.note_refuse_mark(); return Err(RejectReason::FdPressure); }
        if self.max_conns > 0 {
            let mut cur = self.live_conns.load(Ordering::Relaxed);
            loop {
                if cur >= self.max_conns { self.refuse_max_conns.fetch_add(1, Ordering::Relaxed); return Err(RejectReason::MaxConns); }
                match self.live_conns.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                    Ok(_) => break, Err(n) => cur = n,
                }
            }
        } else {
            self.live_conns.fetch_add(1, Ordering::AcqRel);
        }
        if wait_proxy || is_unix { return Ok(PinnedSlot::NONE); }
        let Some(ref rt) = self.rate_table else { return Ok(PinnedSlot::NONE); };
        let ip = peer.ip().to_canonical();
        if self.is_trusted_proxy(ip) { return Ok(PinnedSlot::NONE); }
        match rt.admit_conn(ip, self.now_ns()) {
            Ok(s) => Ok(s),
            Err(e) => { self.live_conns.fetch_sub(1, Ordering::AcqRel); Err(e) }
        }
    }

    /// Charge per-IP `RateTable` after a PROXY header resolves the effective peer.
    /// Trusted peers (Unix peer or `--trusted-proxy`) defer charging to `admit_upgrade_ex`.
    pub fn admit_proxy_peer(&self, peer_ip: IpAddr, is_unix_peer: bool) -> Result<PinnedSlot, RejectReason> {
        if is_unix_peer || self.is_trusted_proxy(peer_ip) { return Ok(PinnedSlot::NONE); }
        let Some(ref rt) = self.rate_table else { return Ok(PinnedSlot::NONE); };
        rt.admit_conn(peer_ip.to_canonical(), self.now_ns())
    }

    #[inline]
    pub fn release_conn(&self, rate_slot: PinnedSlot) {
        if let Some(ref rt) = self.rate_table {
            if rate_slot.is_pinned() { rt.release_conn(rate_slot); }
        }
        let prev = self.live_conns.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
    }

    pub fn admit_upgrade_ex(&self, peer: IpAddr, is_unix_peer: bool, raw_http: &[u8], existing: PinnedSlot) -> Result<(IpAddr, PinnedSlot), RejectReason> {
        let peer = peer.to_canonical();
        let peer_trusted = is_unix_peer || self.is_trusted_proxy(peer);
        if !peer_trusted { return Ok((peer, existing)); }
        let (real_ip, out) = extract_real_ip_ex(peer, true, &self.trusted_proxies, &self.real_ip_header, raw_http);
        match out {
            RealIpOutcome::Untrusted => Ok((peer, existing)),
            RealIpOutcome::Missing => { self.realip_missing.fetch_add(1, Ordering::Relaxed); Ok((peer, existing)) }
            RealIpOutcome::Bad | RealIpOutcome::Header => {
                if out == RealIpOutcome::Bad { self.realip_bad.fetch_add(1, Ordering::Relaxed); }
                let Some(ref rt) = self.rate_table else { return Ok((real_ip, existing)); };
                if existing.is_pinned() { rt.release_conn(existing); }
                rt.admit_conn(real_ip, self.now_ns()).map(|s| (real_ip, s))
            }
        }
    }

    #[inline]
    pub fn needs_raw_host_check(&self) -> bool { self.policy.needs_raw_host_check() }

    #[inline]
    pub fn admit_connect_request(&self, udp: bool, host: &str, port: u16) -> Result<(), u8> {
        let res = self.policy.check_request(udp, host, port);
        if res == Err(CLOSE_BLOCKED) { self.refuse_policy.fetch_add(1, Ordering::Relaxed); }
        res
    }

    #[inline]
    pub fn admit_connect(&self, rate_slot: &PinnedSlot, conn_streams: usize, now_ns: u64) -> Result<(), RejectReason> {
        if self.max_streams_per_conn > 0 && conn_streams >= self.max_streams_per_conn {
            self.refuse_max_streams.fetch_add(1, Ordering::Relaxed);
            return Err(RejectReason::MaxStreams);
        }
        if let Some(ref rt) = self.rate_table { rt.admit_stream(rate_slot, now_ns)?; }
        Ok(())
    }

    #[inline]
    pub fn admit_resolved_addr(&self, udp: bool, ip: IpAddr, port: u16) -> Result<(), u8> {
        let res = self.policy.check_ip(udp, ip, port);
        if res == Err(CLOSE_BLOCKED) { self.refuse_policy.fetch_add(1, Ordering::Relaxed); }
        res
    }

    #[cfg(test)]
    #[inline]
    pub fn admit_resolved(&self, ip: IpAddr) -> Result<(), RejectReason> {
        self.policy.check_ip(false, ip, 80).map_err(|_| RejectReason::PolicyBlocked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratetable_two_level_v6_rotation_and_48_before_64() {
        let tbl = RateTable::new_two_level(10_000, 32, Some((100, 32)), Some((100, 100)), 256, Some((1000, 256)), Some((1000, 1000)));
        let now = CLOCK_BASE_NS;
        let (mut handles, mut refused_48) = (Vec::new(), 0usize);
        for sub in 0u16..=65535 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xdead, sub, 0, 0, 0, 1));
            match tbl.admit_conn(ip, now) {
                Ok(h) => handles.push(h),
                Err(RejectReason::MaxConnsPerIp | RejectReason::RateLimited) => refused_48 += 1,
                Err(other) => panic!("unexpected err: {other:?}"),
            }
        }
        assert_eq!((handles.len(), refused_48), (256, 65536 - 256));
        assert_eq!(tbl.counters().refused_conns_48, (65536 - 256) as u64);
        assert_eq!(tbl.counters().refused_conns_64, 0, "/48 must reject before /64");

        let (mut ok_s, mut den_s) = (0, 0);
        for i in 0..5000 {
            if tbl.admit_stream(&handles[i % handles.len()], now).is_ok() { ok_s += 1; } else { den_s += 1; }
        }
        assert_eq!((ok_s, den_s), (1000, 4000));
        assert_eq!((tbl.counters().refused_stream_rate_48, tbl.counters().refused_stream_rate_64), (4000, 0));

        for i in 1..=500u16 {
            let h = tbl.admit_conn(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, i, 1, 0, 0, 0, 1)), now).unwrap();
            tbl.release_conn(h);
        }
        for h in handles { tbl.release_conn(h); }
    }

    #[test]
    fn ratetable_gcra_exact_burst_refill_and_debt_preserving_eviction() {
        let tbl = RateTable::new_two_level(2_048, 10, Some((10, 4)), Some((100, 10)), 100, Some((100, 40)), Some((1000, 100)));
        let t0 = CLOCK_BASE_NS;
        let h = tbl.admit_conn(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), t0).unwrap();
        for _ in 0..10 { assert!(tbl.admit_stream(&h, t0).is_ok()); }
        assert_eq!(tbl.admit_stream(&h, t0), Err(RejectReason::RateLimited));
        let t1 = t0 + 35_000_000; // 35 ms at 100/s => 3 tokens
        for _ in 0..3 { assert!(tbl.admit_stream(&h, t1).is_ok()); }
        assert_eq!(tbl.admit_stream(&h, t1), Err(RejectReason::RateLimited));
        tbl.release_conn(h);

        let small = RateTable::new_two_level(128, 10, Some((1, 2)), None, 100, Some((10, 20)), None);
        let mut throttled = 0usize;
        for i in 0..10_000u32 {
            let a = IpAddr::V4(Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8));
            match small.admit_conn(a, t1) {
                Ok(h) => small.release_conn(h),
                Err(RejectReason::RateLimited) => throttled += 1,
                Err(other) => panic!("unexpected err: {other:?}"),
            }
        }
        assert!(throttled > 0, "indebted eviction must preserve debt");
        let t_later = t1 + 5_000_000_000;
        for i in 0..100u8 {
            let h = small.admit_conn(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)), t_later).unwrap();
            small.release_conn(h);
        }
    }

    #[test]
    fn ratetable_separate_l1_l2_saturation_counters() {
        let tbl = RateTable::new_two_level(64, 4, None, None, 4, None, None);
        let t0 = CLOCK_BASE_NS;
        let mut live_v4 = Vec::new();
        for i in 0..10_000u32 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, ((i >> 16) & 255) as u8, ((i >> 8) & 255) as u8, (i & 255) as u8));
            match tbl.admit_conn(ip, t0) {
                Ok(h) => live_v4.push(h),
                Err(RejectReason::Saturated) => break,
                Err(other) => panic!("unexpected: {other:?}"),
            }
        }
        assert!(tbl.counters().refused_saturated_64 >= 1 && tbl.counters().refused_saturated_48 == 0);
        for h in live_v4 { tbl.release_conn(h); }

        let mut live_v6 = Vec::new();
        for i in 0..10_000u32 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2a01, (i >> 16) as u16, (i & 0xffff) as u16, 1, 0, 0, 0, 1));
            match tbl.admit_conn(ip, t0) {
                Ok(h) => live_v6.push(h),
                Err(RejectReason::Saturated) if tbl.counters().refused_saturated_48 > 0 => break,
                Err(RejectReason::Saturated) => {}
                Err(other) => panic!("unexpected: {other:?}"),
            }
        }
        assert!(tbl.counters().refused_saturated_48 >= 1);
        for h in live_v6 { tbl.release_conn(h); }
    }

    #[test]
    fn real_ip_extraction_xff_and_single_header() {
        let trusted = [Cidr::parse("127.0.0.1/32").unwrap(), Cidr::parse("10.0.0.0/8").unwrap()];
        let req = b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 5.5.5.5, 6.6.6.6, 127.0.0.1\r\n\r\n";
        assert_eq!(extract_real_ip_from_http("127.0.0.1".parse().unwrap(), &trusted, "x-forwarded-for", req), ("6.6.6.6".parse().unwrap(), RealIpOutcome::Header));
        assert_eq!(extract_real_ip_from_http("127.0.0.2".parse().unwrap(), &trusted, "x-forwarded-for", req), ("127.0.0.2".parse().unwrap(), RealIpOutcome::Untrusted));
        assert_eq!(extract_real_ip_from_http("127.0.0.1".parse().unwrap(), &trusted, "x-forwarded-for", b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"), ("127.0.0.1".parse().unwrap(), RealIpOutcome::Missing));
        assert_eq!(extract_real_ip_from_http("127.0.0.1".parse().unwrap(), &trusted, "x-real-ip", b"GET / HTTP/1.1\r\nX-Real-IP: [2001:db8::1]:443\r\n\r\n"), ("2001:db8::1".parse().unwrap(), RealIpOutcome::Header));
        assert_eq!(extract_real_ip_from_http("127.0.0.1".parse().unwrap(), &trusted, "x-real-ip", b"GET / HTTP/1.1\r\nX-Real-IP: 1.1.1.1\r\nX-Real-IP: 2.2.2.2\r\n\r\n"), ("127.0.0.1".parse().unwrap(), RealIpOutcome::Bad));
    }

    #[test]
    fn fdgate_hysteresis_and_spare_fd() {
        let g = FdGate::new(160, true);
        assert!(g.spare_armed());
        assert!(g.acquire(139) && !g.admission_paused());
        assert!(g.acquire(1) && g.admission_paused());
        g.release(10); assert!(g.admission_paused());
        g.release(1); assert!(!g.admission_paused());
        assert!(!g.acquire(32) && g.acquire(31) && g.live_fds() == 160);
        g.release(160); assert_eq!(g.live_fds(), 0);
    }

    #[test]
    fn memory_valve_hysteresis_cgroup_and_budget_derivation() {
        let mut v = ValveState::default();
        assert_eq!(v.step(799, 1000), ValveState { soft: false, hard: false });
        assert_eq!(v.step(800, 1000), ValveState { soft: true, hard: false });
        assert_eq!(v.step(700, 1000), ValveState { soft: true, hard: false });
        assert_eq!(v.step(699, 1000), ValveState { soft: false, hard: false });
        assert_eq!(v.step(900, 1000), ValveState { soft: true, hard: true });
        assert_eq!(v.step(800, 1000), ValveState { soft: true, hard: true });
        assert_eq!(v.step(799, 1000), ValveState { soft: true, hard: false });
        assert_eq!(v.step(699, 1000), ValveState { soft: false, hard: false });

        let cfg = Config { workers: 1, ..Default::default() };
        let v32 = MemoryValve::with_reader(32 << 20, "test 32M".into(), MemReader::Off);
        let p32 = v32.derive_plan(&cfg, 1000, 0);
        assert!(p32.small_budget_caps && p32.max_pipes <= 8 && p32.block_pool_cap_blocks < cfg.block_pool_cap_blocks);
        assert!(p32.worker_zc_slots > 0 && p32.worker_zc_slots <= sock::ZC_WORKER_MAX_SLOTS);
        let p0 = MemoryValve::disabled().derive_plan(&cfg, 1000, 0);
        assert_eq!(p0.worker_zc_slots, sock::ZC_WORKER_MAX_SLOTS);
        assert_eq!((p0.pool_cap, p32.pool_cap), (250, 250), "a quarter of the fds");
        assert_eq!(MemoryValve::disabled().derive_plan(&Config { workers: 4, ..Default::default() }, 950, 0).pool_cap, 59);
        let cfg8 = Config { workers: 8, ..Default::default() };
        let v16 = MemoryValve::with_reader(16 << 20, "test 16M".into(), MemReader::Off);
        assert_eq!(v16.derive_plan(&cfg8, 1000, 0).worker_zc_slots, 0, "tiny per-worker share must cap ZC slots to 0");
        assert_eq!(v16.derive_plan(&cfg8, 1_000_000, 0).pool_cap, 16, "1/32 of the memory budget over 8 workers");
        let rt = RateTable::new(100_000, 4096, Some((2000, 4096)), Some((20000, 65536)));
        let mb = rt.bucket_bytes() as f64 / (1024.0 * 1024.0);
        assert!((35.0..=38.0).contains(&mb), "expected ~36.6 MiB RateTable (buckets+meta), got {mb:.2} MiB");

        let root = std::env::temp_dir().join(format!("fw_cg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let v2 = root.join("v2");
        fs::create_dir_all(v2.join("a/b")).unwrap();
        fs::write(v2.join("a/memory.max"), "67108864\n").unwrap();
        fs::write(v2.join("a/b/memory.max"), "max\n").unwrap();
        assert_eq!(parse_cgroup_v2("0::/a/b\n", &v2), Some((67_108_864, v2.join("a"), false)));
        fs::write(v2.join("a/b/memory.high"), "33554432\n").unwrap();
        assert_eq!(parse_cgroup_v2("0::/a/b\n", &v2), Some((33_554_432, v2.join("a/b"), true)));
        let v1 = root.join("v1");
        fs::create_dir_all(v1.join("svc")).unwrap();
        fs::write(v1.join("memory.limit_in_bytes"), "9223372036854771712\n").unwrap();
        fs::write(v1.join("svc/memory.limit_in_bytes"), "50331648\n").unwrap();
        let mi = format!("25 24 0:22 / {} rw - cgroup cgroup rw,memory\n", v1.display());
        assert_eq!(parse_cgroup_v1("4:memory:/svc\n", &mi), Some((50_331_648, v1.join("svc"), true)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ratetable_budget_cap_and_worker_clamping() {
        // --public --mem-budget 16M: RateTable <= 4 MiB and workers clamped with rate-table + pipe reserve.
        let mut c16 = Config { workers: 16, ..Default::default() };
        c16.apply_public_preset();
        c16.mem_budget = Some(16 << 20);
        let p16 = Limits::prepare(&mut c16).unwrap();
        assert!(p16.mem_plan.rate_table_bytes <= (16 << 20) / 4, "rt={} B", p16.mem_plan.rate_table_bytes);
        assert!(c16.workers <= 2, "expected workers clamped <= 2 for 16M public budget, got {}", c16.workers);

        // --max-conns 1000000 --mem-budget 256M: RateTable capped at <= 64 MiB (no 256M cutoff bypass).
        let mut c256 = Config { max_conns: 1_000_000, max_conns_per_ip: 100, mem_budget: Some(256 << 20), workers: 2, ..Default::default() };
        let rt256 = Limits::build_rate_table(&c256, 256 << 20).unwrap();
        assert!(rt256.bucket_bytes() <= (256 << 20) / 4, "rt={} B", rt256.bucket_bytes());
        let p256 = Limits::prepare(&mut c256).unwrap();
        assert!(p256.mem_plan.rate_table_bytes <= (256 << 20) / 4);
    }

    #[test]
    fn memory_valve_override_skips_ancestor_cgroup_and_survives_missing_statm() {
        let root = std::env::temp_dir().join(format!("fw_cg_ovr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let v2 = root.join("v2");
        fs::create_dir_all(v2.join("parent/leaf")).unwrap();
        fs::write(v2.join("parent/memory.max"), "268435456\n").unwrap();
        fs::write(v2.join("parent/memory.current"), "200000000\n").unwrap();
        fs::write(v2.join("parent/leaf/memory.max"), "max\n").unwrap();
        let statm = root.join("statm");
        fs::write(&statm, "100 10 0 0 0 0 0\n").unwrap();

        // Explicit --mem-budget with ancestor-only cgroup limit falls through to Host (/proc/self/statm).
        let v_host = MemoryValve::detect_from(Some(64 << 20), "0::/parent/leaf\n", &v2, "", None, &statm);
        assert_eq!(v_host.budget_bytes(), 64 << 20);
        assert!(v_host.source_desc.starts_with("host "), "{}", v_host.source_desc);
        v_host.sample_tick().unwrap();
        assert_eq!(v_host.last_used_bytes(), 10 * sock::page_size());

        // Without override, ancestor cgroup limit + memory.current is used.
        let v_auto = MemoryValve::detect_from(None, "0::/parent/leaf\n", &v2, "", None, &statm);
        assert_eq!(v_auto.budget_bytes(), 268_435_456);
        assert!(v_auto.source_desc.starts_with("cgroup v2 "), "{}", v_auto.source_desc);

        // Explicit --mem-budget without /proc/self/statm retains budget for sizing/clamping instead of 0.
        let missing = root.join("no_such_statm");
        let v_nosamp = MemoryValve::detect_from(Some(32 << 20), "0::/parent/leaf\n", &v2, "", None, &missing);
        assert_eq!(v_nosamp.budget_bytes(), 32 << 20);
        assert!(v_nosamp.sample_tick().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ratetable_48_refund_on_64_refusal_and_strict_clock_scan_k() {
        let tbl = RateTable::new_two_level(1024, 2, Some((10, 2)), Some((10, 3)), 100, Some((100, 6)), Some((100, 9)));
        let t0 = CLOCK_BASE_NS;
        let ip_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 1, 0, 0, 0, 1));
        let ip_b = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 2, 0, 0, 0, 1));
        let ip_c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 3, 0, 0, 0, 1));

        // Abusive /64 hits max_conns_64 (2) and hammers 20 more conn opens; /48 conn rate burst (6) must not drain.
        let a1 = tbl.admit_conn(ip_a, t0).unwrap();
        let a2 = tbl.admit_conn(ip_a, t0).unwrap();
        for _ in 0..20 { assert_eq!(tbl.admit_conn(ip_a, t0), Err(RejectReason::MaxConnsPerIp)); }
        assert_eq!(tbl.counters().refused_conn_rate_48, 0);
        let b1 = tbl.admit_conn(ip_b, t0).unwrap();
        let b2 = tbl.admit_conn(ip_b, t0).unwrap();
        let c1 = tbl.admit_conn(ip_c, t0).unwrap();
        let c2 = tbl.admit_conn(ip_c, t0).unwrap();

        // Abusive /64 exhausts its stream burst (3) and hammers 50 more; sibling /64s still get their full 3 + 3 = 6.
        for _ in 0..3 { assert!(tbl.admit_stream(&a1, t0).is_ok()); }
        for _ in 0..50 { assert_eq!(tbl.admit_stream(&a1, t0), Err(RejectReason::RateLimited)); }
        assert_eq!(tbl.counters().refused_stream_rate_48, 0);
        for _ in 0..3 { assert!(tbl.admit_stream(&b1, t0).is_ok()); }
        for _ in 0..3 { assert!(tbl.admit_stream(&c1, t0).is_ok()); }
        for h in [a1, a2, b1, b2, c1, c2] { tbl.release_conn(h); }

        // Strict CLOCK_SCAN_K bound: 40 live slots followed by 24 idle slots.
        let mut sh = Shard::new(64);
        let buckets: Vec<AtomicBucket> = (0..64).map(|_| AtomicBucket::new()).collect();
        sh.next_unused = 64;
        sh.live_slots = 40;
        for i in 0..64usize {
            let k = i as u128 + 1;
            sh.map.insert(k, i as u32);
            sh.metas[i] = SlotMeta { key: k, conn_tat_ns: 0, conns: if i < 40 { 1 } else { 0 }, active: true };
        }
        assert!(matches!(sh.alloc_slot(&buckets, t0, 0, 0, 0), AllocOutcome::Saturated));
        assert_eq!(sh.clock_hand, CLOCK_SCAN_K);
        assert!(matches!(sh.alloc_slot(&buckets, t0, 0, 0, 0), AllocOutcome::Saturated));
        assert_eq!(sh.clock_hand, 2 * CLOCK_SCAN_K);
        assert!(matches!(sh.alloc_slot(&buckets, t0, 0, 0, 0), AllocOutcome::Ready(40, 0, 0)));
        assert_eq!(sh.clock_hand, 41);
    }
}
