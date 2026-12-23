//! Readiness-shaped I/O engine boundary (v2 architecture spec section 2.1).
//!
//! `core/` and `proto/` are generic over `E: Engine` and contain no syscalls, no `dyn`, and no
//! platform `#[cfg]` (other than `cfg(test)`). Data-plane syscalls live in `io/sock.rs`.

use std::io;
use std::net::Ipv4Addr;
use std::os::unix::io::RawFd;
use std::time::Duration;

pub mod sock;

#[cfg(target_os = "linux")]
pub mod epoll;

pub mod poll;

#[cfg(test)]
pub mod test_engine;

#[cfg(target_os = "linux")]
pub type DefaultEngine = epoll::EpollEngine;

#[cfg(not(target_os = "linux"))]
pub type DefaultEngine = poll::PollEngine;

/// Slot kinds packed into the top 4 bits of `Slot`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    Listener = 1,
    Client = 2,
    Target = 3,
    Udp = 4,
    Dns = 5,
    Wake = 6,
    Pass = 7,
}

impl SlotKind {
    #[inline]
    pub fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            1 => Some(Self::Listener),
            2 => Some(Self::Client),
            3 => Some(Self::Target),
            4 => Some(Self::Udp),
            5 => Some(Self::Dns),
            6 => Some(Self::Wake),
            7 => Some(Self::Pass),
            _ => None,
        }
    }
}

/// Opaque engine token: `kind:4 | idx:28 | gen:32`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(transparent)]
pub struct Slot(pub u64);

impl Slot {
    pub const WAKE: Slot = Slot::new(SlotKind::Wake, 0, 0);

    #[inline]
    pub const fn new(kind: SlotKind, idx: u32, gen: u32) -> Self {
        debug_assert!(idx < (1 << 28));
        Self(((kind as u64) << 60) | (((idx as u64) & 0x0fff_ffff) << 32) | (gen as u64))
    }

    #[inline] pub fn kind(self) -> Option<SlotKind> { SlotKind::from_bits((self.0 >> 60) as u8) }
    #[inline] pub const fn idx(self) -> u32 { ((self.0 >> 32) & 0x0fff_ffff) as u32 }
    #[inline] pub const fn gen(self) -> u32 { self.0 as u32 }
    #[inline] pub const fn raw(self) -> u64 { self.0 }
}

/// Bitflags for socket readiness events.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
pub struct Ev(pub u8);

impl Ev {
    pub const IN: u8 = 1 << 0;
    pub const OUT: u8 = 1 << 1;
    pub const HUP: u8 = 1 << 2;
    pub const ERR: u8 = 1 << 3;
    pub const RDHUP: u8 = 1 << 4;
    pub const PRI: u8 = 1 << 5;

    #[inline]
    pub const fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ready {
    pub slot: Slot,
    pub ev: Ev,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// TCP / Unix stream socket: `IN | OUT | RDHUP | ET`.
    Stream,
    /// UDP / DNS datagram socket: `IN | ET`.
    Dgram,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    In,
    Out,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    Recycle,
    LingerAbort,
    GracefulClose,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Released {
    Pooled,
    /// Socket pooled after closing 1 evicted pooled socket (net OS fd delta = -1 -> caller releases 1 fd permit).
    PooledSwapped,
    Aborted,
    Closed,
}

/// Owned, non-`Copy` target socket handle returned by `Engine::target_open` and consumed by
/// `Engine::target_release`. Prevents accidental double-close or double-recycle.
#[derive(Debug, PartialEq, Eq)]
pub struct Target {
    fd: RawFd,
    slot: Slot,
    recycled: bool,
    dst: Option<(Ipv4Addr, u16)>,
}

impl Target {
    pub(crate) fn new(fd: RawFd, slot: Slot, recycled: bool, dst: Option<(Ipv4Addr, u16)>) -> Self {
        Self { fd, slot, recycled, dst }
    }
    #[inline] pub fn fd(&self) -> RawFd { self.fd }
    #[inline] pub fn slot(&self) -> Slot { self.slot }
    #[inline] pub fn recycled(&self) -> bool { self.recycled }
    #[inline]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn dst(&self) -> Option<(Ipv4Addr, u16)> { self.dst }
}

/// Owned, non-`Copy` splice pipe returned by `Engine::pipe_get` and consumed by `Engine::pipe_put`.
#[derive(Debug, PartialEq, Eq)]
pub struct Pipe { rfd: RawFd, wfd: RawFd, cap: usize }

impl Pipe {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(rfd: RawFd, wfd: RawFd, cap: usize) -> Self { Self { rfd, wfd, cap } }
    #[inline] pub fn rfd(&self) -> RawFd { self.rfd }
    #[inline] pub fn wfd(&self) -> RawFd { self.wfd }
    #[inline] pub fn cap(&self) -> usize { self.cap }
}

/// Cross-thread wakeup handle for a single worker's `Engine`.
pub trait EngineWake: Clone + Send + Sync + 'static {
    fn wake(&self);
}

/// Readiness-shaped I/O engine trait (no `dyn`, monomorphized per engine).
///
/// Contract:
/// 1. Edge contract: core never relies on a second notification. Any stop before `EAGAIN`,
///    and any un-pause, pushes the entity onto the worker's ready ring; every `EAGAIN` site
///    calls `rearm(slot, dir)`.
/// 2. Syscall placement: data-plane syscalls live in `io/sock.rs`; pure-userspace TLS lives in `tls.rs`.
/// 3. Test engine: scripted readiness over real Unix socketpairs (`io/test_engine.rs`).
pub trait Engine: Sized {
    const SPLICE: bool;
    const RECYCLE: bool;
    /// True on Linux `epoll`: `tcp_poll()` guarantees `sk_err == 0` when `OUT` fires without `ERR|HUP`.
    const CLEAN_CONNECT_OUT: bool = false;
    /// True on Linux `epoll`: `send()` on an in-progress nonblocking TCP connect returns `EAGAIN`
    /// (never `ENOTCONN` as on macOS/FreeBSD), permitting optimistic sends before `OUT`.
    const OPTIMISTIC_CONNECT_SEND: bool = false;
    /// True strictly on Linux `epoll`: `POLLERR` completion wakeups do not disarm the fd
    /// (`PollEngine` sets `fd = -1` on `POLLERR` and must never enable `MSG_ZEROCOPY`).
    const ZEROCOPY: bool = false;
    type Waker: EngineWake;

    fn waker(&self) -> Self::Waker;
    fn register(&mut self, fd: RawFd, slot: Slot, kind: Kind) -> io::Result<()>;
    fn close(&mut self, fd: RawFd, slot: Slot);
    fn rearm(&mut self, slot: Slot, dir: Dir);
    fn listener_add(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()>;
    fn listener_arm(&mut self, lfd: RawFd, slot: Slot) -> io::Result<()>;
    fn target_open(&mut self, fam: Family, dst: Option<(Ipv4Addr, u16)>) -> io::Result<Target>;
    /// Fast-path pop from the same-destination IPv4 recycle pool without acquiring a new OS fd.
    #[inline]
    fn target_open_pooled(&mut self, _dst: (Ipv4Addr, u16)) -> Option<Target> {
        None
    }
    fn target_release(&mut self, t: Target, how: Release) -> Released;
    /// Recycled sockets this engine may hold (`Limits::pool_cap`).
    fn set_pool_cap(&mut self, _cap: usize) {}
    fn pool_len(&self) -> usize;
    fn pool_evict(&mut self, max: usize, idle_before_ms: u64) -> usize;
    fn pipe_get(&mut self) -> Option<Pipe>;
    fn pipe_put(&mut self, p: Pipe, empty: bool);
    fn poll(&mut self, timeout: Option<Duration>, out: &mut Vec<Ready>) -> io::Result<()>;
}
