//! Scripted-readiness test engine over real Unix sockets/socketpairs (`#[cfg(test)]`).
//!
//! Supports both deterministic scripted readiness injection and real `poll(2)` backing so tests
//! can run real socket I/O as well as exact edge-contract / paused-reader no-spin assertions.

use std::collections::VecDeque;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::poll::PollEngine;
use super::{Dir, Engine, EngineWake, Ev, Family, Kind, Pipe, Ready, Release, Released, Slot, Target};

#[derive(Clone)]
pub struct TestWaker {
    flag: Arc<AtomicBool>,
    inner: super::poll::PollWaker,
}

impl EngineWake for TestWaker {
    fn wake(&self) {
        self.flag.store(true, Ordering::Release);
        self.inner.wake();
    }
}

pub struct TestEngine {
    inner: PollEngine,
    wake_flag: Arc<AtomicBool>,
    scripted: VecDeque<Vec<Ready>>,
    pub rearm_log: Vec<(Slot, Dir)>,
    pub poll_calls: usize,
    /// Shared count of readiness events delivered by real `poll(2)` (spin probe readable from other threads).
    events: Arc<AtomicUsize>,
}

impl TestEngine {
    pub fn new() -> io::Result<Self> {
        Self::with_counter(Arc::new(AtomicUsize::new(0)))
    }

    /// `PollEngine`-backed engine whose delivered readiness events (wakeups excluded) add to `events`.
    pub fn with_counter(events: Arc<AtomicUsize>) -> io::Result<Self> {
        Ok(Self {
            inner: PollEngine::new()?,
            wake_flag: Arc::new(AtomicBool::new(false)),
            scripted: VecDeque::new(),
            rearm_log: Vec::new(),
            poll_calls: 0,
            events,
        })
    }

    /// Push a scripted batch returned by the next `poll()` call without entering the kernel.
    pub fn push_scripted(&mut self, batch: Vec<Ready>) {
        self.scripted.push_back(batch);
    }

    /// Create a connected nonblocking Unix stream socketpair for in-process tests.
    pub fn socketpair() -> io::Result<(RawFd, RawFd)> {
        let mut sv = [-1 as RawFd; 2];
        if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &sv {
            super::sock::set_nonblocking(fd)?;
            super::sock::set_cloexec(fd)?;
            // BSD and macOS default to about 8 KiB here; the tests write up to 64 KiB at once.
            #[cfg(not(target_os = "linux"))]
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                let n: libc::c_int = 256 * 1024;
                if unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, opt, (&n as *const libc::c_int).cast(), size_of::<libc::c_int>() as libc::socklen_t) } < 0 {
                    return Err(io::Error::last_os_error());
                }
            }
        }
        Ok((sv[0], sv[1]))
    }

    pub fn armed_events(&self, slot: Slot) -> Option<i16> {
        self.inner.debug_armed_events(slot)
    }
}

impl Engine for TestEngine {
    const SPLICE: bool = false;
    const RECYCLE: bool = false;
    type Waker = TestWaker;

    fn waker(&self) -> Self::Waker {
        TestWaker { flag: Arc::clone(&self.wake_flag), inner: self.inner.waker() }
    }

    fn register(&mut self, fd: RawFd, slot: Slot, kind: Kind) -> io::Result<()> {
        self.inner.register(fd, slot, kind)
    }

    fn close(&mut self, fd: RawFd, slot: Slot) {
        self.inner.close(fd, slot);
    }

    fn rearm(&mut self, slot: Slot, dir: Dir) {
        self.rearm_log.push((slot, dir));
        self.inner.rearm(slot, dir);
    }

    fn listener_add(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        self.inner.listener_add(lfd, slot)
    }

    fn listener_arm(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        self.inner.listener_arm(lfd, slot)
    }

    fn target_open(&mut self, fam: Family, dst: Option<(Ipv4Addr, u16)>) -> io::Result<Target> {
        self.inner.target_open(fam, dst)
    }

    fn target_release(&mut self, t: Target, how: Release) -> Released {
        self.inner.target_release(t, how)
    }

    fn set_pool_cap(&mut self, cap: usize) {
        self.inner.set_pool_cap(cap);
    }

    fn pool_len(&self) -> usize {
        self.inner.pool_len()
    }

    fn pool_evict(&mut self, max: usize, idle_before_ms: u64) -> usize {
        self.inner.pool_evict(max, idle_before_ms)
    }

    fn pipe_get(&mut self) -> Option<Pipe> {
        self.inner.pipe_get()
    }

    fn pipe_put(&mut self, p: Pipe, empty: bool) {
        self.inner.pipe_put(p, empty);
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Ready>) -> io::Result<()> {
        self.poll_calls += 1;
        out.clear();
        if let Some(batch) = self.scripted.pop_front() {
            out.extend(batch);
            return Ok(());
        }
        if self.wake_flag.swap(false, Ordering::AcqRel) {
            out.push(Ready { slot: Slot::WAKE, ev: Ev(Ev::IN) });
        }
        let mut inner_out = Vec::new();
        self.inner.poll(timeout, &mut inner_out)?;
        let socket_events = inner_out.iter().filter(|r| r.slot != Slot::WAKE).count();
        self.events.fetch_add(socket_events, Ordering::Relaxed);
        for r in inner_out {
            if r.slot == Slot::WAKE && out.iter().any(|x| x.slot == Slot::WAKE) {
                continue;
            }
            out.push(r);
        }
        Ok(())
    }
}
