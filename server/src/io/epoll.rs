//! Primary Linux `epoll` engine (v2 architecture spec §2.1, §2.4, §2.5).

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::sock::{self, PipeBudget};
use super::{Dir, Engine, EngineWake, Ev, Family, Kind, Pipe, Ready, Release, Released, Slot, SlotKind};

const MAX_HOT_ENDPOINTS: usize = 32;
const MAX_POOLED_PER_EP: usize = 32;
const MAX_POOLED_TOTAL: usize = 128;
const EP_INDEX_CAP: usize = 64;
const NO_BUCKET: u8 = u8::MAX;
const KEY_NONE: u64 = u64::MAX;

#[derive(Clone)]
pub struct EpollWaker {
    efd: Arc<OwnedFd>,
}

impl EngineWake for EpollWaker {
    #[inline]
    fn wake(&self) {
        let one: u64 = 1;
        unsafe {
            libc::write(self.efd.as_raw_fd(), &one as *const _ as *const libc::c_void, 8);
        }
    }
}

#[inline(always)]
fn pack_dst(dst: (Ipv4Addr, u16)) -> u64 {
    ((u32::from(dst.0) as u64) << 16) | (dst.1 as u64)
}

#[inline(always)]
fn hash_dst(key: u64) -> usize {
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 58) as usize
}

struct PooledSock {
    fd: RawFd,
    slot: Slot,
    idle_since_ms: u64,
}

struct EpBucket {
    key: u64,
    last_use: u64,
    ready: Vec<PooledSock>,
    pending: Vec<PooledSock>,
}

impl EpBucket {
    fn empty() -> Self {
        Self {
            key: KEY_NONE,
            last_use: 0,
            ready: Vec::new(),
            pending: Vec::new(),
        }
    }

    #[inline]
    fn total(&self) -> usize {
        self.ready.len() + self.pending.len()
    }
}

pub struct EpollEngine {
    epfd: RawFd,
    waker_fd: Arc<OwnedFd>,
    events: Vec<libc::epoll_event>,
    start: Instant,
    cached_now_ms: u64,
    next_sock_idx: u32,
    free_sock_slots: Vec<(u32, u32)>, // (idx, next_gen)
    slot_pooled: Vec<bool>,           // O(1) lookup by Target slot.idx()
    slot_fd: Vec<RawFd>,              // O(1) fd lookup by Target slot.idx() for sticky-lazy EPOLLOUT
    slot_out_armed: Vec<bool>,        // true once EPOLLOUT has been permanently added to Target slot
    ep_index: [u8; EP_INDEX_CAP],     // O(1) open-addressed index: key -> bucket idx
    buckets: Vec<EpBucket>,           // fixed MAX_HOT_ENDPOINTS direct-indexed LIFO buckets
    orphan_idle: Vec<PooledSock>,     // sockets from LRU-evicted buckets awaiting swap or sweep
    cold_ring: [u64; 16],             // key-only admission probation when all 32 buckets hold sockets
    cold_ring_pos: usize,
    touch_seq: u64,
    total_pooled: usize,
    has_pending: bool,
    pipe_budget: Arc<PipeBudget>,
    pipe_cache: Vec<(Pipe, u64)>,
    pipe_retry_at: Option<Instant>,
    evict_hook_closed: usize,
}

/// After the kernel refuses a pipe (per-user pipe quota shared with other processes, fd limit), this worker
/// uses the copy path for this long instead of paying the failing syscalls on every bulk read (as v1.6.0).
const PIPE_RETRY: Duration = Duration::from_secs(1);

impl EpollEngine {
    pub fn new(pipe_budget: Arc<PipeBudget>) -> io::Result<Self> {
        let epfd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }
        let raw_waker = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw_waker < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(epfd) };
            return Err(e);
        }
        // SAFETY: raw_waker was just created and is owned exclusively here.
        let waker_fd = Arc::new(unsafe { OwnedFd::from_raw_fd(raw_waker) });
        let mut ev = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLET) as u32,
            u64: Slot::WAKE.raw(),
        };
        if unsafe { libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, waker_fd.as_raw_fd(), &mut ev) } < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(epfd) };
            return Err(e);
        }
        Ok(Self {
            epfd,
            waker_fd,
            events: vec![libc::epoll_event { events: 0, u64: 0 }; 512],
            start: Instant::now(),
            cached_now_ms: 0,
            next_sock_idx: 1,
            free_sock_slots: Vec::new(),
            slot_pooled: vec![false; 64],
            slot_fd: vec![-1; 64],
            slot_out_armed: vec![false; 64],
            ep_index: [NO_BUCKET; EP_INDEX_CAP],
            buckets: (0..MAX_HOT_ENDPOINTS).map(|_| EpBucket::empty()).collect(),
            orphan_idle: Vec::new(),
            cold_ring: [KEY_NONE; 16],
            cold_ring_pos: 0,
            touch_seq: 0,
            total_pooled: 0,
            has_pending: false,
            pipe_cache: Vec::with_capacity(pipe_budget.cache_cap().min(32)),
            pipe_budget,
            pipe_retry_at: None,
            evict_hook_closed: 0,
        })
    }

    #[inline]
    fn find_bucket(&self, key: u64) -> Option<usize> {
        let mut h = hash_dst(key);
        loop {
            let bi = self.ep_index[h];
            if bi == NO_BUCKET {
                return None;
            }
            if self.buckets[bi as usize].key == key {
                return Some(bi as usize);
            }
            h = (h + 1) & (EP_INDEX_CAP - 1);
        }
    }

    #[inline]
    fn insert_ep_index(&mut self, key: u64, bi: u8) {
        let mut h = hash_dst(key);
        while self.ep_index[h] != NO_BUCKET {
            h = (h + 1) & (EP_INDEX_CAP - 1);
        }
        self.ep_index[h] = bi;
    }

    #[inline]
    fn remove_ep_index(&mut self, old_key: u64) {
        const MASK: usize = EP_INDEX_CAP - 1;
        let mut hole = hash_dst(old_key);
        loop {
            let bi = self.ep_index[hole];
            if bi == NO_BUCKET {
                return;
            }
            if self.buckets[bi as usize].key == old_key {
                break;
            }
            hole = (hole + 1) & MASK;
        }
        let mut cur = (hole + 1) & MASK;
        loop {
            let bi = self.ep_index[cur];
            if bi == NO_BUCKET {
                self.ep_index[hole] = NO_BUCKET;
                return;
            }
            let ideal = hash_dst(self.buckets[bi as usize].key);
            if (hole.wrapping_sub(ideal) & MASK) < (cur.wrapping_sub(ideal) & MASK) {
                self.ep_index[hole] = bi;
                hole = cur;
            }
            cur = (cur + 1) & MASK;
        }
    }

    #[inline]
    fn init_bucket(&mut self, bi: usize, key: u64, seq: u64) {
        let b = &mut self.buckets[bi];
        b.key = key;
        b.last_use = seq;
        self.insert_ep_index(key, bi as u8);
    }

    #[inline]
    fn close_pooled(&mut self, e: PooledSock) {
        unsafe { libc::close(e.fd) };
        self.retire_sock_slot(e.slot);
        self.total_pooled -= 1;
    }

    #[inline]
    fn ctl(&self, op: libc::c_int, fd: RawFd, events: libc::c_int, slot: Slot) -> io::Result<()> {
        let mut ev = libc::epoll_event { events: events as u32, u64: slot.raw() };
        if unsafe { libc::epoll_ctl(self.epfd, op, fd, &mut ev) } < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Admit a newly seen cold key into a free/empty bucket, or track it in `cold_ring` if all 32
    /// buckets currently hold live sockets. Returns `Some(bi)` only if the key was already hot in
    /// `cold_ring` and promoted into an evicted LRU bucket.
    fn admit_cold_key(&mut self, key: u64) -> Option<usize> {
        self.touch_seq += 1;
        let seq = self.touch_seq;

        let mut empty_victim: Option<(usize, u64)> = None;
        for (bi, b) in self.buckets.iter().enumerate() {
            if b.key == KEY_NONE {
                self.init_bucket(bi, key, seq);
                return None;
            }
            if b.total() == 0 && empty_victim.is_none_or(|(_, lu)| b.last_use < lu) {
                empty_victim = Some((bi, b.last_use));
            }
        }
        if let Some((bi, _)) = empty_victim {
            let old_key = self.buckets[bi].key;
            self.remove_ep_index(old_key);
            self.init_bucket(bi, key, seq);
            return None;
        }
        if let Some(pos) = self.cold_ring.iter().position(|&k| k == key) {
            self.cold_ring[pos] = KEY_NONE;
            let (lru_bi, _) = self.buckets.iter().enumerate().min_by_key(|(_, b)| b.last_use).unwrap();
            let old_key = self.buckets[lru_bi].key;
            self.remove_ep_index(old_key);
            self.orphan_idle.append(&mut self.buckets[lru_bi].ready);
            self.orphan_idle.append(&mut self.buckets[lru_bi].pending);
            self.init_bucket(lru_bi, key, seq);
            return Some(lru_bi);
        }
        self.cold_ring[self.cold_ring_pos] = key;
        self.cold_ring_pos = (self.cold_ring_pos + 1) & 15;
        None
    }

    #[inline]
    fn has_swappable(&self, exclude_bi: usize) -> bool {
        !self.orphan_idle.is_empty()
            || self.buckets.iter().enumerate().any(|(bi, b)| bi != exclude_bi && !b.ready.is_empty())
    }

    /// Close exactly 1 idle socket (preferring `orphan_idle`, else the oldest LRU bucket) so
    /// pooling a new socket at `MAX_POOLED_TOTAL` has exact net fd delta = 0.
    fn evict_one_for_swap(&mut self, exclude_bi: usize) -> bool {
        if let Some(e) = self.orphan_idle.pop() {
            self.close_pooled(e);
            return true;
        }
        let victim = self.buckets.iter().enumerate()
            .filter(|(bi, b)| *bi != exclude_bi && !b.ready.is_empty())
            .min_by_key(|(_, b)| (b.total() <= MAX_POOLED_PER_EP, b.last_use))
            .map(|(bi, _)| bi);
        if let Some(bi) = victim {
            let e = self.buckets[bi].ready.remove(0);
            self.close_pooled(e);
            return true;
        }
        false
    }

    #[inline]
    pub fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn alloc_sock_slot(&mut self, fd: RawFd) -> Slot {
        let (idx, gen) = if let Some((idx, gen)) = self.free_sock_slots.pop() {
            (idx, gen)
        } else {
            let idx = self.next_sock_idx;
            self.next_sock_idx = self.next_sock_idx.wrapping_add(1);
            (idx, 1)
        };
        let pos = idx as usize;
        if pos >= self.slot_pooled.len() {
            self.slot_pooled.resize(pos + 1, false);
            self.slot_fd.resize(pos + 1, -1);
            self.slot_out_armed.resize(pos + 1, false);
        }
        self.slot_pooled[pos] = false;
        self.slot_fd[pos] = fd;
        self.slot_out_armed[pos] = false;
        Slot::new(SlotKind::Target, idx, gen)
    }

    fn retire_sock_slot(&mut self, slot: Slot) {
        let pos = slot.idx() as usize;
        if pos < self.slot_pooled.len() {
            self.slot_pooled[pos] = false;
            self.slot_fd[pos] = -1;
            self.slot_out_armed[pos] = false;
        }
        let next_gen = slot.gen().wrapping_add(1).max(1);
        self.free_sock_slots.push((slot.idx(), next_gen));
    }

    #[inline]
    fn set_slot_pooled(&mut self, slot: Slot, val: bool) {
        let pos = slot.idx() as usize;
        if pos < self.slot_pooled.len() {
            self.slot_pooled[pos] = val;
        }
    }

    #[inline]
    fn is_pooled_slot(&self, slot: Slot) -> bool {
        if slot.kind() != Some(SlotKind::Target) {
            return false;
        }
        let pos = slot.idx() as usize;
        pos < self.slot_pooled.len() && self.slot_pooled[pos]
    }

    fn promote_pending_recycles(&mut self) {
        if !self.has_pending {
            return;
        }
        self.has_pending = false;
        for b in &mut self.buckets {
            if !b.pending.is_empty() {
                b.ready.append(&mut b.pending);
            }
        }
    }

    #[inline]
    fn drain_waker(&self) {
        // Non-semaphore eventfd atomically drains all coalesced wakes to 0 in a single 8-byte read,
        // re-arming EPOLLET cleanly for any subsequent write (avoids a guaranteed second EAGAIN read).
        let mut buf = 0u64;
        unsafe {
            libc::read(
                self.waker_fd.as_raw_fd(),
                &mut buf as *mut _ as *mut libc::c_void,
                8,
            );
        }
    }
}

impl Engine for EpollEngine {
    const SPLICE: bool = true;
    const RECYCLE: bool = true;
    const CLEAN_CONNECT_OUT: bool = true;
    const OPTIMISTIC_CONNECT_SEND: bool = true;
    const ZEROCOPY: bool = true;
    type Waker = EpollWaker;

    fn waker(&self) -> Self::Waker {
        EpollWaker { efd: Arc::clone(&self.waker_fd) }
    }

    fn register(&mut self, fd: RawFd, slot: Slot, kind: Kind) -> io::Result<()> {
        let mask = match kind {
            Kind::Stream => libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLPRI | libc::EPOLLET,
            Kind::Dgram => libc::EPOLLIN | libc::EPOLLET,
        };
        self.ctl(libc::EPOLL_CTL_ADD, fd, mask, slot)
    }

    #[inline]
    fn close(&mut self, fd: RawFd, _slot: Slot) {
        // Track A Q3a: skip EPOLL_CTL_DEL before close(fd); kernel removes fd on last close.
        unsafe { libc::close(fd) };
    }

    #[inline]
    fn rearm(&mut self, slot: Slot, dir: Dir) {
        // Sticky-lazy EPOLLOUT on target sockets: short churn streams completing via optimistic
        // send() never arm EPOLLOUT, while WAN connects / bulk uploads upgrade once on first EAGAIN.
        if dir == Dir::Out && slot.kind() == Some(SlotKind::Target) {
            let pos = slot.idx() as usize;
            if pos < self.slot_out_armed.len() && !self.slot_out_armed[pos] && self.slot_fd[pos] >= 0 {
                self.slot_out_armed[pos] = true;
                let mask = libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLPRI | libc::EPOLLET;
                let _ = self.ctl(libc::EPOLL_CTL_MOD, self.slot_fd[pos], mask, slot);
            }
        }
    }

    fn listener_add(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_ADD, lfd, libc::EPOLLONESHOT, slot)
    }

    fn listener_arm(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        self.ctl(libc::EPOLL_CTL_MOD, lfd, libc::EPOLLIN | libc::EPOLLONESHOT, slot)
    }

    #[inline]
    fn target_open_pooled(&mut self, key: (Ipv4Addr, u16)) -> Option<super::Target> {
        let packed = pack_dst(key);
        let bi = self.find_bucket(packed)?;
        let entry = self.buckets[bi].ready.pop()?;
        self.total_pooled -= 1;
        self.touch_seq += 1;
        self.buckets[bi].last_use = self.touch_seq;
        self.set_slot_pooled(entry.slot, false);
        Some(super::Target::new(entry.fd, entry.slot, true, Some(key)))
    }

    fn target_open(&mut self, fam: Family, dst: Option<(Ipv4Addr, u16)>) -> io::Result<super::Target> {
        if fam == Family::V6 && dst.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 recycle key passed with Family::V6",
            ));
        }
        if fam == Family::V4 {
            if let Some(key) = dst {
                if let Some(t) = self.target_open_pooled(key) {
                    return Ok(t);
                }
            }
        }
        let fd = sock::new_tcp_socket(fam)?;
        sock::set_full_local_port_range(fd, fam);
        let slot = self.alloc_sock_slot(fd);
        let mask = libc::EPOLLIN | libc::EPOLLRDHUP | libc::EPOLLPRI | libc::EPOLLET;
        if let Err(e) = self.ctl(libc::EPOLL_CTL_ADD, fd, mask, slot) {
            unsafe { libc::close(fd) };
            self.retire_sock_slot(slot);
            return Err(e);
        }
        Ok(super::Target::new(fd, slot, false, if fam == Family::V4 { dst } else { None }))
    }

    fn target_release(&mut self, t: super::Target, how: Release) -> Released {
        let (fd, slot, dst) = (t.fd(), t.slot(), t.dst());
        let mut mi: Option<Option<[u32; 6]>> = None;
        let abort_if_empty = match how {
            Release::GracefulClose => false,
            Release::LingerAbort => true,
            Release::Recycle => {
                let mut swapped = false;
                let pooled_bi = dst.and_then(|key| {
                    let packed = pack_dst(key);
                    let bi = match self.find_bucket(packed) {
                        Some(bi) => {
                            self.touch_seq += 1;
                            self.buckets[bi].last_use = self.touch_seq;
                            bi
                        }
                        None => self.admit_cold_key(packed)?,
                    };
                    if self.total_pooled >= MAX_POOLED_TOTAL
                        && ((self.buckets[bi].total() >= MAX_POOLED_PER_EP && self.orphan_idle.is_empty())
                            || !self.has_swappable(bi))
                    {
                        return None;
                    }
                    let info = sock::so_meminfo(fd);
                    mi = Some(info);
                    if info.is_some_and(|i| sock::meminfo_recycle_ok_raw(&i, key.0)) && sock::tcp_disconnect(fd) {
                        if self.total_pooled >= MAX_POOLED_TOTAL {
                            swapped = self.evict_one_for_swap(bi);
                            debug_assert!(swapped);
                        }
                        Some(bi)
                    } else {
                        None
                    }
                });
                if let Some(bi) = pooled_bi {
                    self.set_slot_pooled(slot, true);
                    self.buckets[bi].pending.push(PooledSock { fd, slot, idle_since_ms: self.cached_now_ms });
                    self.total_pooled += 1;
                    self.has_pending = true;
                    return if swapped { Released::PooledSwapped } else { Released::Pooled };
                }
                true
            }
        };
        // Never use SO_LINGER {1,0} while kernel TX bytes remain unsent/unacked (`wmem_queued > 0`):
        // downgrade to GracefulClose (and drop unread RX so Linux `tcp_close()` does not RST the TX tail).
        let info = if abort_if_empty { mi.unwrap_or_else(|| sock::so_meminfo(fd)) } else { None };
        let res = if info.is_some_and(|i| i[5] == 0) {
            sock::set_linger_abort(fd);
            Released::Aborted
        } else {
            if !abort_if_empty || info.is_none_or(|i| i[0] > 0) { sock::drain_rx_trunc(fd); }
            Released::Closed
        };
        unsafe { libc::close(fd) };
        self.retire_sock_slot(slot);
        res
    }

    fn pool_len(&self) -> usize {
        self.total_pooled
    }

    fn pool_evict(&mut self, max: usize, idle_before_ms: u64) -> usize {
        if idle_before_ms == u64::MAX {
            for (p, _) in self.pipe_cache.drain(..) {
                sock::close_pipe(p, &self.pipe_budget);
            }
        } else if !self.pipe_cache.is_empty() {
            let now = self.cached_now_ms;
            let mut i = 0;
            while i < self.pipe_cache.len() {
                if now.saturating_sub(self.pipe_cache[i].1) >= 250 {
                    let (p, _) = self.pipe_cache.swap_remove(i);
                    sock::close_pipe(p, &self.pipe_budget);
                } else {
                    i += 1;
                }
            }
        }
        if max == 0 {
            return 0;
        }
        let mut evicted = 0;
        while evicted < max {
            let Some(entry) = self.orphan_idle.pop() else { break };
            self.close_pooled(entry);
            evicted += 1;
        }
        for bi in 0..self.buckets.len() {
            for pending in [false, true] {
                let mut i = 0;
                while evicted < max {
                    let v = if pending { &mut self.buckets[bi].pending } else { &mut self.buckets[bi].ready };
                    if i >= v.len() { break; }
                    if v[i].idle_since_ms <= idle_before_ms {
                        let entry = v.swap_remove(i);
                        self.close_pooled(entry);
                        evicted += 1;
                    } else {
                        i += 1;
                    }
                }
            }
        }
        self.evict_hook_closed += evicted;
        evicted
    }

    fn pipe_get(&mut self) -> Option<Pipe> {
        if let Some((p, _)) = self.pipe_cache.pop() {
            return Some(p);
        }
        if self.pipe_retry_at.is_some_and(|t| Instant::now() < t) {
            return None;
        }
        // Only an actual kernel refusal (pipe2/F_SETPIPE_SZ) starts the 1 s back-off;
        // contention on our atomic PipeBudget never triggers back-off.
        match sock::create_splice_pipe(&self.pipe_budget) {
            sock::PipeCreate::Created(p) => Some(p),
            sock::PipeCreate::BudgetFull => None,
            sock::PipeCreate::KernelRefused => {
                self.pipe_retry_at = Some(Instant::now() + PIPE_RETRY);
                None
            }
        }
    }

    fn pipe_put(&mut self, p: Pipe, empty: bool) {
        if empty && self.pipe_cache.len() < self.pipe_budget.cache_cap() {
            self.pipe_cache.push((p, self.cached_now_ms));
        } else {
            sock::close_pipe(p, &self.pipe_budget);
        }
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Ready>) -> io::Result<()> {
        // Promote PendingRecycle -> Pooled strictly after the previous event batch completed.
        self.promote_pending_recycles();
        out.clear();
        let has_pooled = self.total_pooled > 0;
        let ms: libc::c_int = match timeout {
            None => -1,
            Some(d) if d.is_zero() => 0,
            Some(d) => d.as_millis().max(1).min(libc::c_int::MAX as u128) as libc::c_int,
        };
        let n = loop {
            let r = unsafe {
                libc::epoll_wait(
                    self.epfd,
                    self.events.as_mut_ptr(),
                    self.events.len() as libc::c_int,
                    ms,
                )
            };
            if r < 0 {
                let e = sock::last_errno();
                if e == libc::EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(e));
            }
            break r as usize;
        };
        self.cached_now_ms = self.now_ms();
        for i in 0..n {
            let raw = self.events[i].u64;
            if raw == Slot::WAKE.raw() {
                self.drain_waker();
                out.push(Ready { slot: Slot::WAKE, ev: Ev(Ev::IN) });
                continue;
            }
            let slot = Slot(raw);
            if has_pooled && self.is_pooled_slot(slot) {
                continue;
            }
            let e = self.events[i].events as i32;
            let mut bits = 0u8;
            if (e & libc::EPOLLIN) != 0 { bits |= Ev::IN; }
            if (e & libc::EPOLLOUT) != 0 { bits |= Ev::OUT; }
            if (e & libc::EPOLLHUP) != 0 { bits |= Ev::HUP; }
            if (e & libc::EPOLLERR) != 0 { bits |= Ev::ERR; }
            if (e & libc::EPOLLRDHUP) != 0 { bits |= Ev::RDHUP; }
            if (e & libc::EPOLLPRI) != 0 { bits |= Ev::PRI; }
            out.push(Ready { slot, ev: Ev(bits) });
        }
        Ok(())
    }
}

impl Drop for EpollEngine {
    fn drop(&mut self) {
        for e in self.orphan_idle.drain(..) {
            unsafe { libc::close(e.fd) };
        }
        for b in &mut self.buckets {
            for e in b.ready.drain(..).chain(b.pending.drain(..)) {
                unsafe { libc::close(e.fd) };
            }
        }
        for (p, _) in self.pipe_cache.drain(..) {
            sock::close_pipe(p, &self.pipe_budget);
        }
        unsafe {
            libc::close(self.epfd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn t2_graceful_close_with_unread_rx_preserves_upload_tail() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let bound = listener.local_addr().unwrap();
        let mut eng = EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let t = eng.target_open(Family::V4, None).unwrap();
        let _ = sock::connect_nonblocking(t.fd(), bound).unwrap();
        let (mut srv, _) = listener.accept().unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // Park unread RX in the target socket's receive queue.
        srv.write_all(&[0xabu8; 4096]).unwrap();
        assert!(sock::poll_in(t.fd(), 500), "target did not receive peer bytes");
        assert!(sock::so_meminfo(t.fd()).is_some_and(|i| i[0] > 0), "expected unread rmem_alloc > 0");

        // Queue a 64 KiB upload tail without the peer reading yet, then Release::GracefulClose.
        let tail: Vec<u8> = (0..65_536usize).map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8).collect();
        let mut sent = 0;
        while sent < tail.len() {
            let n = unsafe {
                libc::send(
                    t.fd(),
                    tail[sent..].as_ptr() as *const libc::c_void,
                    tail.len() - sent,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if n > 0 {
                sent += n as usize;
            } else {
                let e = sock::last_errno();
                assert!(e == libc::EINTR || e == libc::EAGAIN, "unexpected send errno {e}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(eng.target_release(t, Release::GracefulClose), Released::Closed);

        // Peer must receive the full upload tail + clean FIN (no TCP RST from unread RX).
        let mut got = Vec::new();
        srv.read_to_end(&mut got).expect("GracefulClose with unread RX must not RST upload tail");
        assert_eq!(got, tail);
    }

    #[test]
    fn t2_never_armed_listener_does_not_spin_epollhup() {
        let mut eng = EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let lfd = sock::new_tcp_socket(Family::V4).unwrap();
        eng.listener_add(lfd, Slot::new(SlotKind::Listener, 0, 1)).unwrap();

        let mut ready = Vec::new();
        // First poll may report one-shot EPOLLHUP on an unbound TCP socket; second poll must be silent.
        eng.poll(Some(Duration::from_millis(10)), &mut ready).unwrap();
        eng.poll(Some(Duration::from_millis(10)), &mut ready).unwrap();
        assert!(ready.is_empty(), "never-armed listener spun epoll events: {ready:?}");
        sock::close_raw_fd(lfd);
    }
}
