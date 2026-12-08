//! Thin Unix `poll(2)` fallback engine (v2 architecture spec §2.1).
//!
//! Works on Linux 5.15+ and macOS/BSD. Emulates edge-triggered readiness by disarming each
//! delivered direction until `core` calls `rearm(slot, dir)` on `EAGAIN`, so a paused reader
//! with unread kernel data never spins at 100% CPU.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::time::Duration;

use super::sock;
use super::{
    Dir, Engine, EngineWake, Ev, Family, Kind, Pipe, Ready, Release, Released, Slot, SlotKind,
    Target,
};

#[derive(Clone)]
pub struct PollWaker {
    wfd: Arc<OwnedFd>,
}

impl EngineWake for PollWaker {
    #[inline]
    fn wake(&self) {
        let b = 1u8;
        unsafe {
            libc::write(self.wfd.as_raw_fd(), &b as *const _ as *const libc::c_void, 1);
        }
    }
}

pub struct PollEngine {
    wake_rfd: OwnedFd,
    wake_wfd: Arc<OwnedFd>,
    fds: Vec<libc::pollfd>,
    /// True OS fd for each entry in `fds` (while `fds[i].fd` is set to `-1` whenever disarmed
    /// so POSIX `poll(2)` never wakes on `POLLHUP`/`POLLERR`/`POLLNVAL` for a disarmed slot).
    raw_fds: Vec<RawFd>,
    slots: Vec<Slot>,
    index: HashMap<u64, usize>,
    next_sock_idx: u32,
    free_sock_slots: Vec<(u32, u32)>,
}

impl PollEngine {
    pub fn new() -> io::Result<Self> {
        let mut pair = [-1 as RawFd; 2];
        if unsafe { libc::pipe(pair.as_mut_ptr()) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both pipe ends were just created and belong exclusively to us.
        let rfd = unsafe { OwnedFd::from_raw_fd(pair[0]) };
        let wfd = unsafe { OwnedFd::from_raw_fd(pair[1]) };
        sock::set_nonblocking(rfd.as_raw_fd())?;
        sock::set_cloexec(rfd.as_raw_fd())?;
        sock::set_nonblocking(wfd.as_raw_fd())?;
        sock::set_cloexec(wfd.as_raw_fd())?;

        let mut fds = Vec::with_capacity(64);
        let mut raw_fds = Vec::with_capacity(64);
        let mut slots = Vec::with_capacity(64);
        let mut index = HashMap::with_capacity(64);
        fds.push(libc::pollfd { fd: rfd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        raw_fds.push(rfd.as_raw_fd());
        slots.push(Slot::WAKE);
        index.insert(Slot::WAKE.raw(), 0);

        Ok(Self {
            wake_rfd: rfd,
            wake_wfd: Arc::new(wfd),
            fds,
            raw_fds,
            slots,
            index,
            next_sock_idx: 1,
            free_sock_slots: Vec::new(),
        })
    }

    fn insert_entry(&mut self, fd: RawFd, slot: Slot, events: i16) {
        let poll_fd = if events == 0 { -1 } else { fd };
        if let Some(&pos) = self.index.get(&slot.raw()) {
            self.raw_fds[pos] = fd;
            self.fds[pos].fd = poll_fd;
            self.fds[pos].events = events;
            self.fds[pos].revents = 0;
            return;
        }
        let pos = self.fds.len();
        self.fds.push(libc::pollfd { fd: poll_fd, events, revents: 0 });
        self.raw_fds.push(fd);
        self.slots.push(slot);
        self.index.insert(slot.raw(), pos);
    }

    fn remove_entry(&mut self, slot: Slot) {
        let Some(pos) = self.index.remove(&slot.raw()) else {
            return;
        };
        let last = self.fds.len() - 1;
        self.fds.swap_remove(pos);
        self.raw_fds.swap_remove(pos);
        self.slots.swap_remove(pos);
        if pos < last {
            let moved = self.slots[pos];
            self.index.insert(moved.raw(), pos);
        }
    }

    fn alloc_sock_slot(&mut self) -> Slot {
        let (idx, gen) = if let Some((idx, gen)) = self.free_sock_slots.pop() {
            (idx, gen)
        } else {
            let idx = self.next_sock_idx;
            self.next_sock_idx = self.next_sock_idx.wrapping_add(1);
            (idx, 1)
        };
        Slot::new(SlotKind::Target, idx, gen)
    }

    fn retire_sock_slot(&mut self, slot: Slot) {
        let next_gen = slot.gen().wrapping_add(1).max(1);
        self.free_sock_slots.push((slot.idx(), next_gen));
    }

    fn drain_waker(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc::read(
                    self.wake_rfd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
        }
    }

    /// Expose current armed `events` mask for a slot (used by unit tests to verify disarm).
    #[cfg(test)]
    pub fn debug_armed_events(&self, slot: Slot) -> Option<i16> {
        self.index.get(&slot.raw()).map(|&pos| self.fds[pos].events)
    }
}

impl Engine for PollEngine {
    const SPLICE: bool = false;
    const RECYCLE: bool = false;
    type Waker = PollWaker;

    fn waker(&self) -> Self::Waker {
        PollWaker { wfd: Arc::clone(&self.wake_wfd) }
    }

    fn register(&mut self, fd: RawFd, slot: Slot, kind: Kind) -> io::Result<()> {
        let events = match kind {
            Kind::Stream => libc::POLLIN | libc::POLLOUT,
            Kind::Dgram => libc::POLLIN,
        };
        self.insert_entry(fd, slot, events);
        Ok(())
    }

    fn close(&mut self, fd: RawFd, slot: Slot) {
        // Contract: drop pollfd entry BEFORE close(2) so poll(2) never sees a closed/reused fd.
        self.remove_entry(slot);
        unsafe { libc::close(fd) };
    }

    fn rearm(&mut self, slot: Slot, dir: Dir) {
        if let Some(&pos) = self.index.get(&slot.raw()) {
            match dir {
                Dir::In => self.fds[pos].events |= libc::POLLIN,
                Dir::Out => self.fds[pos].events |= libc::POLLOUT,
            }
            if self.fds[pos].events != 0 {
                self.fds[pos].fd = self.raw_fds[pos];
            }
        }
    }

    fn listener_add(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        // Registered disarmed (pollfd.fd = -1); listener_arm enables one-shot POLLIN.
        self.insert_entry(lfd, slot, 0);
        Ok(())
    }

    fn listener_arm(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()> {
        if let Some(pos) = self.index.get(&slot.raw()).copied().or_else(|| {
            self.slots.iter().position(|s| s.kind() == slot.kind() && s.idx() == slot.idx())
        }) {
            let old = self.slots[pos];
            if old != slot {
                self.index.remove(&old.raw());
                self.slots[pos] = slot;
                self.index.insert(slot.raw(), pos);
            }
            self.raw_fds[pos] = lfd;
            self.fds[pos].fd = lfd;
            self.fds[pos].events = libc::POLLIN;
            Ok(())
        } else {
            self.insert_entry(lfd, slot, libc::POLLIN);
            Ok(())
        }
    }

    fn target_open(&mut self, fam: Family, dst: Option<(Ipv4Addr, u16)>) -> io::Result<Target> {
        if fam == Family::V6 && dst.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv4 recycle key passed with Family::V6",
            ));
        }
        let fd = sock::new_tcp_socket(fam)?;
        sock::set_full_local_port_range(fd, fam);
        let slot = self.alloc_sock_slot();
        if let Err(e) = self.register(fd, slot, Kind::Stream) {
            unsafe { libc::close(fd) };
            self.retire_sock_slot(slot);
            return Err(e);
        }
        Ok(Target::new(fd, slot, false, if fam == Family::V4 { dst } else { None }))
    }

    fn target_release(&mut self, t: Target, how: Release) -> Released {
        let (fd, slot) = (t.fd(), t.slot());
        self.remove_entry(slot);
        let res = match how {
            Release::GracefulClose => Released::Closed,
            Release::LingerAbort | Release::Recycle if sock::tx_queue_empty(fd) => {
                sock::set_linger_abort(fd);
                Released::Aborted
            }
            Release::LingerAbort | Release::Recycle => Released::Closed,
        };
        unsafe { libc::close(fd) };
        self.retire_sock_slot(slot);
        res
    }

    fn pool_len(&self) -> usize {
        0
    }

    fn pool_evict(&mut self, _max: usize, _idle_before_ms: u64) -> usize {
        0
    }

    fn pipe_get(&mut self) -> Option<Pipe> {
        None
    }

    fn pipe_put(&mut self, p: Pipe, _empty: bool) {
        unsafe {
            libc::close(p.rfd());
            libc::close(p.wfd());
        }
    }

    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Ready>) -> io::Result<()> {
        out.clear();
        let ms: libc::c_int = match timeout {
            None => -1,
            Some(d) if d.is_zero() => 0,
            Some(d) => d.as_millis().max(1).min(libc::c_int::MAX as u128) as libc::c_int,
        };
        loop {
            let r = unsafe { libc::poll(self.fds.as_mut_ptr(), self.fds.len() as libc::nfds_t, ms) };
            if r < 0 {
                let e = sock::last_errno();
                if e == libc::EINTR {
                    continue;
                }
                return Err(io::Error::from_raw_os_error(e));
            }
            break;
        }
        for i in 0..self.fds.len() {
            let rev = self.fds[i].revents;
            if rev == 0 {
                continue;
            }
            self.fds[i].revents = 0;
            let slot = self.slots[i];
            if slot == Slot::WAKE {
                self.drain_waker();
                out.push(Ready { slot: Slot::WAKE, ev: Ev(Ev::IN) });
                continue;
            }
            if slot.kind() == Some(SlotKind::Listener) {
                // One-shot listener: disable at kernel boundary (fd = -1) until next listener_arm.
                self.fds[i].fd = -1;
                self.fds[i].events = 0;
                if (rev & libc::POLLIN) != 0 {
                    out.push(Ready { slot, ev: Ev(Ev::IN) });
                } else if (rev & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    out.push(Ready { slot, ev: Ev(Ev::ERR) });
                }
                continue;
            }
            let mut bits = 0u8;
            if (rev & libc::POLLIN) != 0 {
                bits |= Ev::IN;
                // Edge emulation: disarm POLLIN until core hits EAGAIN and calls rearm(In).
                self.fds[i].events &= !libc::POLLIN;
            }
            if (rev & libc::POLLOUT) != 0 {
                bits |= Ev::OUT;
                self.fds[i].events &= !libc::POLLOUT;
            }
            if (rev & libc::POLLHUP) != 0 {
                bits |= Ev::HUP;
                self.fds[i].events = 0;
            }
            if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                bits |= Ev::ERR;
                self.fds[i].events = 0;
            }
            // Disable in poll(2) whenever no directions remain armed so terminal POLLHUP/POLLERR
            // or a fully paused reader/writer can never spin.
            if self.fds[i].events == 0 {
                self.fds[i].fd = -1;
            }
            if bits != 0 {
                out.push(Ready { slot, ev: Ev(bits) });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl PollEngine {
    pub fn poll_fds_len(&self) -> usize {
        self.fds.len()
    }
}
