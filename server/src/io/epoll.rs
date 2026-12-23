//! Primary Linux `epoll` engine (v2 architecture spec §2.1, §2.4, §2.5).

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::sock::{self, PipeBudget};
use super::{Dir, Engine, EngineWake, Ev, Family, Kind, Pipe, Ready, Release, Released, Slot, SlotKind};

/// Recycled sockets one worker may hold at most, idle or carrying a stream again (`lent`). `Limits::pool_cap` lowers it
/// where fds or memory are short: an idle one costs 3.9 KiB of kernel memory (measured) and is charged to `FdGate`.
pub(crate) const POOL_MAX: usize = 512;
/// At the cap one in this many new sockets replaces the longest-idle one. Each swap costs a disconnect and a close;
/// admitting every new socket would only make rare destinations push each other out.
const POOL_SWAP_ONE_IN: u32 = 8;
/// Every socket taken in must be paid for by the reuse of a warm one (the first `POOL_MAX` are free). Unpaid, one in this
/// many gets in: enough to notice destinations that do come back, next to nothing when they do not.
const POOL_UNPAID_ONE_IN: u32 = 64;
/// A socket still idle after this many pools' worth of streams is cold and gets closed: its kernel memory has left the
/// caches, so reusing it costs about what a new socket does, and more on CPUs with a small cache.
const POOL_COLD_FACTOR: u32 = 3;
/// At the cap, a set already holding this many sockets stops displacing sockets of other destinations.
const POOL_SET_SHARE: usize = 32;
const POOL_SETS: usize = 256;
const GHOST_KEYS: usize = 4096;
/// Non-empty sets sampled per eviction; the one with the longest-idle socket loses it.
const EVICT_SAMPLES: usize = 8;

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

/// Top `log2(slots)` bits of a multiplicative hash (`slots` = a power of two).
#[inline(always)]
fn hash_dst(key: u64, slots: usize) -> usize {
    (key.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - slots.trailing_zeros())) as usize
}

/// A disconnected socket. It may only ever reconnect to `key`: `tcp_disconnect` keeps `write_seq`, so
/// the next ISN is predictable to the previous peer.
struct PooledSock {
    key: u64,
    fd: RawFd,
    slot: Slot,
    idle_since_ms: u64,
    opens: u32, // `EpollEngine::opens` when it was released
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
    pool: Vec<Vec<PooledSock>>,       // `POOL_SETS` sets by key hash, each ordered oldest to newest
    pool_pending: Vec<PooledSock>,    // released during the current event batch; reusable after the next `poll()`
    pool_hand: usize,                 // set where the next eviction starts sampling
    ghosts: Vec<u64>,                 // last key released per hash slot: a first release is remembered, not pooled
    total_pooled: usize,
    lent: usize,                      // recycled sockets carrying a stream; `total_pooled + lent <= pool_cap`
    pool_cap: usize,
    swap_dice: u32,
    reuses: usize,                    // of warm sockets, not yet spent on taking sockets in; at most one full turnover
    opens: u32,                       // streams opened so far (wraps)
    pipe_budget: Arc<PipeBudget>,
    pipe_cache: Vec<(Pipe, u64)>,
    pipe_retry_at: Option<Instant>,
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
            pool: (0..POOL_SETS).map(|_| Vec::new()).collect(),
            pool_pending: Vec::new(),
            pool_hand: 0,
            ghosts: vec![0; GHOST_KEYS],
            total_pooled: 0,
            lent: 0,
            pool_cap: POOL_MAX,
            swap_dice: 0,
            reuses: POOL_MAX,
            opens: 0,
            pipe_cache: Vec::with_capacity(pipe_budget.cache_cap().min(32)),
            pipe_budget,
            pipe_retry_at: None,
        })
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

    #[inline]
    fn is_cold(&self, e: &PooledSock) -> bool {
        self.opens.wrapping_sub(e.opens) > self.pool_cap as u32 * POOL_COLD_FACTOR
    }

    /// May a new socket for the set `si` enter the pool, in place of an idle one if that is full?
    fn may_pool(&mut self, si: usize, full: bool) -> bool {
        self.swap_dice = self.swap_dice.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let one_in = if self.reuses == 0 { POOL_UNPAID_ONE_IN } else if full { POOL_SWAP_ONE_IN } else { 1 };
        (self.swap_dice >> 16).is_multiple_of(one_in)
            && (!full || (self.pool[si].len() < POOL_SET_SHARE && self.pool_pending.len() < self.total_pooled))
    }

    /// Close one idle socket so the pool can take another at the cap; the caller checked that one is idle.
    fn evict_one_for_swap(&mut self) {
        let mut victim: Option<(u64, usize)> = None;
        let mut seen = 0;
        for i in 0..POOL_SETS {
            let si = (self.pool_hand + i) & (POOL_SETS - 1);
            let Some(e) = self.pool[si].first() else { continue };
            if victim.is_none_or(|(t, _)| e.idle_since_ms < t) { victim = Some((e.idle_since_ms, si)); }
            seen += 1;
            if seen == EVICT_SAMPLES { break; }
        }
        let (_, si) = victim.expect("idle pooled socket");
        self.pool_hand = (si + 1) & (POOL_SETS - 1);
        let e = self.pool[si].remove(0);
        self.close_pooled(e);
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
        for e in self.pool_pending.drain(..) {
            self.pool[hash_dst(e.key, POOL_SETS)].push(e);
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
        let set = &mut self.pool[hash_dst(packed, POOL_SETS)];
        let entry = set.iter().rposition(|e| e.key == packed).map(|i| set.remove(i))?;
        self.total_pooled -= 1;
        self.lent += 1;
        if !self.is_cold(&entry) { self.reuses = (self.reuses + 1).min(POOL_MAX); }
        self.opens = self.opens.wrapping_add(1);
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
        self.opens = self.opens.wrapping_add(1);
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
        if t.recycled() { self.lent -= 1; }
        let mut mi: Option<Option<[u32; 6]>> = None;
        let abort_if_empty = match how {
            Release::GracefulClose => false,
            Release::LingerAbort => true,
            Release::Recycle => {
                if let Some(key) = dst {
                    let packed = pack_dst(key);
                    let ghost = &mut self.ghosts[hash_dst(packed, GHOST_KEYS)];
                    let known = std::mem::replace(ghost, packed) == packed;
                    let full = self.total_pooled + self.lent >= self.pool_cap; // never for a recycled socket: it was counted
                    if t.recycled() || (known && self.may_pool(hash_dst(packed, POOL_SETS), full)) {
                        let info = sock::so_meminfo(fd);
                        mi = Some(info);
                        if info.is_some_and(|i| sock::meminfo_recycle_ok_raw(&i, key.0)) && sock::tcp_disconnect(fd) {
                            if full { self.evict_one_for_swap(); }
                            if !t.recycled() { self.reuses = self.reuses.saturating_sub(1); }
                            self.set_slot_pooled(slot, true);
                            self.pool_pending.push(PooledSock { key: packed, fd, slot, idle_since_ms: self.cached_now_ms, opens: self.opens });
                            self.total_pooled += 1;
                            debug_assert!(self.total_pooled + self.lent <= self.pool_cap);
                            return if full { Released::PooledSwapped } else { Released::Pooled };
                        }
                    }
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

    fn set_pool_cap(&mut self, cap: usize) {
        self.pool_cap = cap.min(POOL_MAX);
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
        while evicted < max && self.pool_pending.last().is_some_and(|e| e.idle_since_ms <= idle_before_ms) {
            let e = self.pool_pending.pop().unwrap();
            self.close_pooled(e);
            evicted += 1;
        }
        for si in 0..POOL_SETS {
            while evicted < max && self.pool[si].first().is_some_and(|e| e.idle_since_ms <= idle_before_ms || self.is_cold(e)) {
                let e = self.pool[si].remove(0);
                self.close_pooled(e);
                evicted += 1;
            }
        }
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
        for e in self.pool.iter_mut().flatten().chain(&mut self.pool_pending) {
            unsafe { libc::close(e.fd) };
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
