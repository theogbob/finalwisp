//! Data-plane socket, scratch arena, splice pipe budget, and recycle helpers.
//!
//! One of the 4 files permitted to hold platform `#[cfg]` blocks (v2 architecture spec).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use super::{Family, Pipe};

pub const PIPE_SLOTS: usize = 128;
pub const PIPE_IDLE_CACHE_MAX: usize = 2;
pub const PRIV_PIPE_CAP: usize = 4096;
pub const SCRATCH_ALIGN: usize = 2 * 1024 * 1024; // 2 MiB alignment
pub const SCRATCH_LEN: usize = 2 * 1024 * 1024;

/// Target splice pipe byte capacity derived from host `_SC_PAGESIZE` (128 slots capped at `pipe-max-size`).
pub fn pipe_bytes() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        let pg = (page_size() as usize).max(4096);
        let want = PIPE_SLOTS.saturating_mul(pg);
        #[cfg(target_os = "linux")]
        let cap = std::fs::read_to_string("/proc/sys/fs/pipe-max-size")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|&v| v >= pg)
            .unwrap_or(1024 * 1024);
        #[cfg(not(target_os = "linux"))]
        let cap = 1024 * 1024;
        want.min(cap).max(pg)
    })
}

/// Pipe page-slot count corresponding to `pipe_bytes()` on the host page size.
pub fn pipe_slots() -> usize {
    let pg = (page_size() as usize).max(4096);
    (pipe_bytes() / pg).max(1)
}

/// Unified nonblocking socket read result.
#[derive(Debug)]
pub enum ReadOutcome {
    Bytes(usize),
    WouldBlock,
    Eof,
    Err(io::Error),
}

#[inline] pub fn last_errno() -> i32 { io::Error::last_os_error().raw_os_error().unwrap_or(0) }
#[inline] pub fn would_block(errno: i32) -> bool { errno == libc::EAGAIN || errno == libc::EWOULDBLOCK }
#[inline]
fn io_opt(n: isize) -> io::Result<Option<usize>> {
    if n >= 0 { return Ok(Some(n as usize)); }
    let e = last_errno();
    if would_block(e) { Ok(None) } else { Err(io::Error::from_raw_os_error(e)) }
}

#[inline(always)]
fn read_res(n: isize) -> ReadOutcome {
    if n > 0 { return ReadOutcome::Bytes(n as usize); }
    if n == 0 { return ReadOutcome::Eof; }
    let e = last_errno();
    if would_block(e) { ReadOutcome::WouldBlock } else { ReadOutcome::Err(io::Error::from_raw_os_error(e)) }
}

pub fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let f = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if f < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, f | libc::O_NONBLOCK) } < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

pub fn set_cloexec(fd: RawFd) -> io::Result<()> {
    let f = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if f < 0 || unsafe { libc::fcntl(fd, libc::F_SETFD, f | libc::FD_CLOEXEC) } < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

#[inline]
fn setsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int, val: libc::c_int) -> io::Result<()> {
    let rc = unsafe { libc::setsockopt(fd, level, opt, &val as *const _ as *const libc::c_void, std::mem::size_of_val(&val) as libc::socklen_t) };
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn set_nodelay(fd: RawFd) -> io::Result<()> { setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NODELAY, 1) }

pub fn set_notsent_lowat(fd: RawFd, bytes: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    { setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_NOTSENT_LOWAT, bytes as libc::c_int) }
    #[cfg(not(target_os = "linux"))]
    { let _ = (fd, bytes); Ok(()) }
}

/// `true` on Linux where `SO_RCVLOWAT` silences readiness until `bytes` arrive (enables Tier C kernel-hold).
/// Cap the kernel's send rate (B/s, 0 = no cap); TCP paces by itself then, whatever qdisc and congestion control are in use.
pub fn set_max_pacing_rate(fd: RawFd, bytes_s: u64) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    { setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_MAX_PACING_RATE, if bytes_s == 0 { -1 } else { bytes_s.min(u32::MAX as u64 - 1) as u32 as libc::c_int }) }
    #[cfg(not(target_os = "linux"))]
    { let _ = (fd, bytes_s); Ok(()) }
}

pub const RCVLOWAT_SUPPORTED: bool = cfg!(target_os = "linux");

/// Set `SO_RCVLOWAT` on Linux (BSD/macOS `soreceive` returns EWOULDBLOCK below lowat differently).
pub fn set_rcvlowat(fd: RawFd, bytes: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    { setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVLOWAT, bytes.max(1) as libc::c_int) }
    #[cfg(not(target_os = "linux"))]
    { let _ = (fd, bytes); Ok(()) }
}

pub fn fionread(fd: RawFd) -> io::Result<usize> {
    let mut n: libc::c_int = 0;
    if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut n) } == 0 { Ok(n.max(0) as usize) } else { Err(io::Error::last_os_error()) }
}

pub fn set_linger_abort(fd: RawFd) {
    let l = libc::linger { l_onoff: 1, l_linger: 0 };
    unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, &l as *const _ as *const libc::c_void, std::mem::size_of_val(&l) as libc::socklen_t); }
}

pub fn get_so_error(fd: RawFd) -> i32 {
    let (mut err, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
    let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_ERROR, &mut err as *mut _ as *mut libc::c_void, &mut len) };
    if rc < 0 { last_errno() } else { err }
}

fn open_socket(domain: libc::c_int, ty: libc::c_int) -> io::Result<RawFd> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::socket(domain, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(domain, ty, 0) };
    if fd < 0 { return Err(io::Error::last_os_error()); }
    #[cfg(not(target_os = "linux"))]
    if let Err(e) = set_nonblocking(fd).and_then(|_| set_cloexec(fd)) { unsafe { libc::close(fd) }; return Err(e); }
    Ok(fd)
}

/// Create a nonblocking, CLOEXEC TCP socket with eager `TCP_NODELAY`.
pub fn new_tcp_socket(fam: Family) -> io::Result<RawFd> {
    let domain = match fam { Family::V4 => libc::AF_INET, Family::V6 => libc::AF_INET6 };
    let fd = open_socket(domain, libc::SOCK_STREAM)?;
    let _ = set_nodelay(fd);
    Ok(fd)
}

/// Whether `SO_REUSEPORT` spreads TCP accepts across listeners (Linux only; BSD/macOS need different options).
pub const REUSEPORT_SUPPORTED: bool = cfg!(target_os = "linux");

/// Verify no existing listener (including a `SO_REUSEPORT` one) holds `addr` before auto-reuseport binds.
pub fn check_port_available(addr: SocketAddr) -> io::Result<()> {
    let raw = new_tcp_socket(match addr { SocketAddr::V4(_) => Family::V4, SocketAddr::V6(_) => Family::V6 })?;
    let guard = unsafe { OwnedFd::from_raw_fd(raw) };
    let _ = setsockopt_int(guard.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    let (storage, slen) = sockaddr_from(addr);
    if unsafe { libc::bind(guard.as_raw_fd(), &storage as *const _ as *const libc::sockaddr, slen) } < 0 { return Err(io::Error::last_os_error()); }
    Ok(())
}

/// Bind and listen on a nonblocking TCP listener (`SO_REUSEADDR`; optional Linux `SO_REUSEPORT` and BBR).
pub fn bind_tcp_listener_opts(addr: SocketAddr, backlog: i32, reuseport: bool, bbr: bool) -> io::Result<(RawFd, SocketAddr)> {
    let raw = new_tcp_socket(match addr { SocketAddr::V4(_) => Family::V4, SocketAddr::V6(_) => Family::V6 })?;
    let guard = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd = guard.as_raw_fd();
    let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, 1);
    if reuseport {
        #[cfg(target_os = "linux")]
        if let Err(e) = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1) {
            return Err(io::Error::new(e.kind(), format!("SO_REUSEPORT: {e}")));
        }
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(io::ErrorKind::Unsupported, "--reuseport is only supported on Linux"));
    }
    #[cfg(target_os = "linux")]
    let _ = setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, 1);
    if bbr { let _ = set_tcp_cc_bbr(fd); }
    let (storage, slen) = sockaddr_from(addr);
    if unsafe { libc::bind(fd, &storage as *const _ as *const libc::sockaddr, slen) } < 0 { return Err(io::Error::last_os_error()); }
    if unsafe { libc::listen(fd, backlog) } < 0 { return Err(io::Error::last_os_error()); }
    let bound = getsockname(fd)?;
    Ok((guard.into_raw_fd(), bound))
}

/// Bind and listen on a single nonblocking TCP listener (`SO_REUSEADDR`, no `SO_REUSEPORT`).
pub fn bind_tcp_listener(addr: SocketAddr, backlog: i32) -> io::Result<(RawFd, SocketAddr)> {
    bind_tcp_listener_opts(addr, backlog, false, false)
}

fn accept_raw(lfd: RawFd, sa: *mut libc::sockaddr, len: *mut libc::socklen_t) -> io::Result<Option<RawFd>> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::accept4(lfd, sa, len, libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::accept(lfd, sa, len) };
    if fd < 0 {
        let e = last_errno();
        return if would_block(e) || e == libc::EINTR || e == libc::ECONNABORTED { Ok(None) } else { Err(io::Error::from_raw_os_error(e)) };
    }
    #[cfg(not(target_os = "linux"))]
    if let Err(e) = set_nonblocking(fd).and_then(|_| set_cloexec(fd)) { unsafe { libc::close(fd) }; return Err(e); }
    Ok(Some(fd))
}

pub fn accept_one(lfd: RawFd) -> io::Result<Option<(RawFd, SocketAddr)>> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&storage) as libc::socklen_t;
    let Some(fd) = accept_raw(lfd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len)? else { return Ok(None); };
    // Linux accepted sockets inherit TCP_NODELAY from the listening socket (`bind_tcp_listener_opts`).
    #[cfg(not(target_os = "linux"))]
    let _ = set_nodelay(fd);
    let peer = sockaddr_to(&storage).unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    Ok(Some((fd, peer)))
}

#[cfg(target_os = "linux")]
fn packed_local_port_range() -> u32 {
    static PACKED: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *PACKED.get_or_init(|| {
        let (lo, hi) = std::fs::read_to_string("/proc/sys/net/ipv4/ip_local_port_range").ok()
            .and_then(|s| { let mut w = s.split_whitespace(); Some((w.next()?.parse::<u16>().ok()?, w.next()?.parse::<u16>().ok()?)) })
            .filter(|&(lo, hi)| lo >= 1024 && lo < hi).unwrap_or((32768, 60999));
        ((hi as u32) << 16) | (lo as u32)
    })
}

/// Eagerly prime `/proc/sys/net/ipv4/ip_local_port_range` at startup so workers never read `/proc`.
pub fn init_local_port_range() { #[cfg(target_os = "linux")] { let _ = packed_local_port_range(); } }

/// Set full-range `IP_LOCAL_PORT_RANGE` (`step=1`, NO slicing) on fresh outbound TCP sockets (Linux 6.3+/6.8+).
/// Doubles single-destination FIN-churn port-search ceiling; silently latches off on older kernels.
pub fn set_full_local_port_range(fd: RawFd, fam: Family) {
    #[cfg(target_os = "linux")] {
        static OK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);
        if !OK.load(Ordering::Relaxed) { return; }
        const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
        let val = packed_local_port_range();
        let rc = unsafe { libc::setsockopt(fd, libc::IPPROTO_IP, IP_LOCAL_PORT_RANGE, &val as *const _ as *const libc::c_void, 4) };
        if rc < 0 && fam == Family::V4 && matches!(last_errno(), libc::ENOPROTOOPT | libc::EOPNOTSUPP) { OK.store(false, Ordering::Relaxed); }
    }
    #[cfg(not(target_os = "linux"))] { let _ = (fd, fam); }
}

/// Nonblocking accept on a Unix domain socket listener (skips TCP-only `TCP_NODELAY`).
pub fn accept_unix_one(lfd: RawFd) -> io::Result<Option<RawFd>> {
    accept_raw(lfd, std::ptr::null_mut(), std::ptr::null_mut())
}

fn unix_sockaddr(bytes: &[u8]) -> io::Result<(libc::sockaddr_un, libc::socklen_t)> {
    let mut sa: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= sa.sun_path.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("not a usable socket path (1-{} bytes, no NUL)", sa.sun_path.len() - 1)));
    }
    sa.sun_family = libc::AF_UNIX as _;
    for (d, &s) in sa.sun_path.iter_mut().zip(bytes) { *d = s as libc::c_char; }
    let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    { sa.sun_len = len as u8; }
    Ok((sa, len))
}

/// Nonblocking `AF_UNIX` stream connect. Returns `Ok((fd, true))` if connected immediately, `Ok((fd, false))` if pending.
pub fn connect_unix_nonblocking(path: &str) -> io::Result<(RawFd, bool)> {
    let (sa, len) = unix_sockaddr(path.as_bytes())?;
    let fd = open_socket(libc::AF_UNIX, libc::SOCK_STREAM)?;
    let rc = unsafe { libc::connect(fd, &sa as *const _ as *const libc::sockaddr, len) };
    if rc == 0 { return Ok((fd, true)); }
    let e = last_errno();
    if e == libc::EINPROGRESS { return Ok((fd, false)); }
    unsafe { libc::close(fd) };
    Err(io::Error::from_raw_os_error(e))
}

/// Owned `--listen-unix` socket + flock guard. Unlinks `path` only if `(dev, ino)` still matches before close.
pub struct UnixListen { fd: RawFd, path: std::path::PathBuf, id: Option<(u64, u64)>, _lock: std::fs::File, cleaned: bool }

impl UnixListen {
    #[inline] pub fn fd(&self) -> RawFd { self.fd }
    #[inline] pub fn path(&self) -> &std::path::Path { &self.path }
    pub fn cleanup(&mut self) {
        if std::mem::replace(&mut self.cleaned, true) { return; }
        if self.id.is_some() && file_id(&self.path) == self.id { let _ = std::fs::remove_file(&self.path); }
        unsafe { libc::close(self.fd) };
    }
}
impl Drop for UnixListen { fn drop(&mut self) { self.cleanup(); } }

fn file_id(path: &std::path::Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Bind and listen on `AF_UNIX` at `path` with `mode`, holding `PATH.lock` via `flock(2)`.
pub fn listen_unix(path: &std::path::Path, mode: u32) -> io::Result<UnixListen> {
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _};
    let (sa, len) = unix_sockaddr(path.as_os_str().as_bytes())?;
    let mut lock_path = path.as_os_str().to_owned();
    lock_path.push(".lock");
    let lock = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false)
        .mode(0o600).custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW).open(&lock_path)
        .map_err(|e| io::Error::new(e.kind(), format!("lock file {}: {e}", std::path::Path::new(&lock_path).display())))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
        let e = io::Error::last_os_error();
        return Err(if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            io::Error::new(io::ErrorKind::AddrInUse, "another finalwisp holds this path (its .lock file is locked)")
        } else { io::Error::new(e.kind(), format!("flock on the .lock file: {e}")) });
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_socket() => return Err(io::Error::new(io::ErrorKind::AlreadyExists, "exists and is not a socket")),
        Ok(m) => {
            let stale_id = (m.dev(), m.ino());
            let pfd = open_socket(libc::AF_UNIX, libc::SOCK_STREAM)?;
            let pr = if unsafe { libc::connect(pfd, &sa as *const _ as *const libc::sockaddr, len) } == 0 { 0 } else { last_errno() };
            unsafe { libc::close(pfd) };
            match pr {
                libc::ECONNREFUSED => {
                    if file_id(path) == Some(stale_id) {
                        std::fs::remove_file(path)?;
                    } else {
                        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "socket path was replaced while probing"));
                    }
                }
                0 | libc::EAGAIN => return Err(io::Error::new(io::ErrorKind::AddrInUse, "a server is accepting on it")),
                e => { let ie = io::Error::from_raw_os_error(e); return Err(io::Error::new(ie.kind(), format!("exists, and connect() to it failed: {ie}"))); }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let fd = open_socket(libc::AF_UNIX, libc::SOCK_STREAM)?;
    let old = unsafe { libc::umask(!(mode as libc::mode_t) & 0o777) };
    let r = unsafe { libc::bind(fd, &sa as *const _ as *const libc::sockaddr, len) };
    let bind_err = io::Error::last_os_error();
    unsafe { libc::umask(old) };
    if r < 0 { unsafe { libc::close(fd) }; return Err(bind_err); }
    let id = file_id(path);
    if unsafe { libc::listen(fd, 4096) } < 0 {
        let e = io::Error::last_os_error();
        if id.is_some() && file_id(path) == id { let _ = std::fs::remove_file(path); }
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(UnixListen { fd, path: path.to_owned(), id, _lock: lock, cleaned: false })
}

pub fn recv_peek(fd: RawFd, dst: &mut [u8]) -> ReadOutcome {
    loop {
        let n = unsafe { libc::recv(fd, dst.as_mut_ptr() as *mut libc::c_void, dst.len(), libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        if n < 0 && last_errno() == libc::EINTR { continue; }
        return read_res(n);
    }
}

pub fn recv_discard(fd: RawFd, mut rem: usize) -> bool {
    let mut sink = [0u8; 4096];
    while rem > 0 {
        let n = unsafe { libc::recv(fd, sink.as_mut_ptr() as *mut libc::c_void, rem.min(sink.len()), libc::MSG_DONTWAIT) };
        if n > 0 { rem -= n as usize; }
        else if n < 0 && last_errno() == libc::EINTR { continue; }
        else { return false; }
    }
    true
}

pub fn peer_closed(fd: RawFd) -> bool {
    #[cfg(target_os = "linux")] let ev = libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))] let ev = 0;
    let mut pfd = libc::pollfd { fd, events: ev, revents: 0 };
    unsafe { libc::poll(&mut pfd, 1, 0) > 0 && (pfd.revents & (ev | libc::POLLHUP | libc::POLLERR)) != 0 }
}

/// Nonblocking read from a socket into `dst`: `recv` skips `read`'s file layer (365 fewer kernel instructions per call).
#[inline]
pub fn read_into(fd: RawFd, dst: &mut [u8]) -> ReadOutcome {
    read_res(unsafe { libc::recv(fd, dst.as_mut_ptr() as *mut libc::c_void, dst.len(), 0) })
}
/// `read_into` for a pipe, where `recv` fails with `ENOTSOCK`.
pub fn read_pipe(fd: RawFd, dst: &mut [u8]) -> ReadOutcome {
    read_res(unsafe { libc::read(fd, dst.as_mut_ptr() as *mut libc::c_void, dst.len()) })
}

/// Nonblocking send with explicit flags (`MSG_NOSIGNAL | extra_flags`, e.g. `MSG_MORE`).
#[inline]
pub fn send_flags(fd: RawFd, buf: &[u8], extra_flags: i32) -> io::Result<Option<usize>> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL | extra_flags;
    #[cfg(not(target_os = "linux"))]
    let flags = extra_flags;
    io_opt(unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), flags) })
}

/// `send` flag that holds a splice frame's WS+Wisp header in the socket until its payload follows,
/// so header and first payload bytes leave in one segment under `TCP_NODELAY`.
#[cfg(target_os = "linux")]
pub const MSG_MORE: i32 = libc::MSG_MORE;
#[cfg(not(target_os = "linux"))]
pub const MSG_MORE: i32 = 0;

/// Zero-copy `splice(2)` from a socket into a pipe (v2 architecture spec §2.4).
/// `Eof` means the peer finished *or* the read stopped at a TCP urgent mark (check `at_mark`).
#[inline]
pub fn splice_to_pipe(fd: RawFd, pipe_wfd: RawFd, len: usize) -> ReadOutcome {
    #[cfg(target_os = "linux")]
    {
        let null = std::ptr::null_mut();
        read_res(unsafe { libc::splice(fd, null, pipe_wfd, null, len, libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) })
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = (fd, pipe_wfd, len); ReadOutcome::Err(io::Error::from_raw_os_error(libc::ENOSYS)) }
}

/// Drain up to `len` bytes from a pipe into a socket. `Ok(None)` on `EAGAIN`.
#[inline]
pub fn splice_from_pipe(pipe_rfd: RawFd, fd: RawFd, len: usize) -> io::Result<Option<usize>> {
    #[cfg(target_os = "linux")]
    {
        let null = std::ptr::null_mut();
        io_opt(unsafe { libc::splice(pipe_rfd, null, fd, null, len, libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) })
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = (pipe_rfd, fd, len); Err(io::Error::from_raw_os_error(libc::ENOSYS)) }
}

/// `EINVAL`/`ENOSYS` from splice: this socket type or kernel cannot splice; use the copy path.
#[inline]
pub fn splice_unsupported(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EINVAL) | Some(libc::ENOSYS))
}

/// `SIOCATMARK`: true when the next byte to read is the TCP urgent mark (splice cannot step over it).
pub fn at_mark(fd: RawFd) -> bool {
    #[cfg(target_os = "linux")]
    {
        const SIOCATMARK: u32 = 0x8905; // asm-generic/sockios.h (not exported by libc on Linux)
        let mut m: libc::c_int = 0;
        unsafe { libc::ioctl(fd, SIOCATMARK as _, &mut m) == 0 && m != 0 }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = fd; false }
}

/// Nonblocking connect. Returns `Ok(true)` if immediately connected, `Ok(false)` on `EINPROGRESS`.
pub fn connect_nonblocking(fd: RawFd, addr: SocketAddr) -> io::Result<bool> {
    let (storage, slen) = sockaddr_from(addr);
    if unsafe { libc::connect(fd, &storage as *const _ as *const libc::sockaddr, slen) } == 0 { return Ok(true); }
    let e = last_errno();
    if e == libc::EINPROGRESS { Ok(false) } else { Err(io::Error::from_raw_os_error(e)) }
}

/// Read Linux `SO_MEMINFO` `[rmem_alloc, rcvbuf, wmem_alloc, sndbuf, fwd_alloc, wmem_queued]`.
pub fn so_meminfo(fd: RawFd) -> Option<[u32; 6]> {
    #[cfg(target_os = "linux")]
    {
        const SO_MEMINFO: libc::c_int = 55;
        let mut info = [0u32; 9];
        let mut len = std::mem::size_of_val(&info) as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, SO_MEMINFO, info.as_mut_ptr() as *mut libc::c_void, &mut len) };
        (rc == 0 && (len as usize) >= 6 * std::mem::size_of::<u32>()).then(|| info[..6].try_into().unwrap())
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = fd; None }
}

/// Linux `SO_MEMINFO` recycle gate (`[rmem_alloc, rcvbuf, wmem_alloc, sndbuf, fwd_alloc, wmem_queued]`):
/// require zero live RX / queued TX, qdisc-ACK-only `wmem_alloc` (`<= 4 KiB`), `rcvbuf <= 1 MiB` (bounds
/// inherited RX window on reuse), and `sndbuf <= 4 MiB` (filters when host `tcp_wmem[2]` is raised).
#[inline]
pub fn meminfo_recycle_ok_raw(info: &[u32; 6], dst_ip: Ipv4Addr) -> bool {
    const MAX_RCVBUF: u32 = 1024 * 1024;
    const MAX_SNDBUF: u32 = 4 * 1024 * 1024;
    info[5] == 0 && info[0] == 0 && info[2] <= 4096
        && info[1] <= MAX_RCVBUF && (info[3] <= MAX_SNDBUF || dst_ip.is_loopback())
}

/// True iff kernel TX queue is verified empty (`wmem_queued == 0`) so `SO_LINGER {1,0}` cannot truncate data.
#[inline]
pub fn tx_queue_empty(fd: RawFd) -> bool { so_meminfo(fd).is_some_and(|i| i[5] == 0) }

/// Zero-copy kernel RX discard before `close(fd)` when unsent TX bytes remain, preventing Linux `tcp_close()` RST.
/// `false` = the peer's EOF or an error: nothing more will come.
pub fn drain_rx_trunc(fd: RawFd) -> bool {
    #[cfg(target_os = "linux")]
    let (buf, len, flags) = (std::ptr::null_mut(), 1 << 20, libc::MSG_TRUNC | libc::MSG_DONTWAIT);
    #[cfg(not(target_os = "linux"))]
    let mut b = [0u8; 4096];
    #[cfg(not(target_os = "linux"))]
    let (buf, len, flags) = (b.as_mut_ptr() as *mut libc::c_void, b.len(), libc::MSG_DONTWAIT);
    for _ in 0..8 {
        let n = unsafe { libc::recv(fd, buf, len, flags) };
        if n <= 0 { return n < 0 && would_block(last_errno()); }
    }
    true
}

/// Reset a Linux IPv4 TCP socket in place via `connect(AF_UNSPEC)` (`tcp_disconnect()`).
#[cfg(target_os = "linux")]
pub fn tcp_disconnect(fd: RawFd) -> bool {
    let mut sa: libc::sockaddr = unsafe { std::mem::zeroed() };
    sa.sa_family = libc::AF_UNSPEC as libc::sa_family_t;
    unsafe { libc::connect(fd, &sa, std::mem::size_of::<libc::sockaddr>() as libc::socklen_t) == 0 }
}

/// Process-wide atomic pipe budget (v2 architecture spec §2.4).
/// Derived from Linux `fs.pipe-user-pages-soft` so idle workers never strand pipe quota.
/// Optionally coupled to `FdGate` so pipe fds (`2 * live_pipes`) count in the same fd budget.
pub struct PipeBudget {
    max_pipes: usize,
    cache_cap: usize,
    live: AtomicUsize,
    fd_gate: Option<Arc<crate::limits::FdGate>>,
}

impl PipeBudget {
    fn derive_cache_cap(max_pipes: usize, workers: usize) -> usize {
        if max_pipes == 0 { 0 } else { (max_pipes / (4 * workers.max(1))).clamp(1, PIPE_IDLE_CACHE_MAX) }
    }

    pub fn from_system_with_gate(cap_pipes: usize, fd_gate: &Arc<crate::limits::FdGate>) -> Arc<Self> {
        let max_pipes = Self::read_system_pipe_quota_for(cap_pipes).min(cap_pipes);
        Arc::new(Self { max_pipes, cache_cap: Self::derive_cache_cap(max_pipes, fd_gate.workers()), live: AtomicUsize::new(0), fd_gate: Some(Arc::clone(fd_gate)) })
    }

    #[cfg(test)]
    pub fn with_max(max_pipes: usize) -> Arc<Self> { Self::with_max_workers(max_pipes, 1) }
    #[cfg(test)]
    pub fn with_max_workers(max_pipes: usize, workers: usize) -> Arc<Self> {
        Arc::new(Self { max_pipes, cache_cap: Self::derive_cache_cap(max_pipes, workers), live: AtomicUsize::new(0), fd_gate: None })
    }

    #[cfg(target_os = "linux")]
    pub fn read_system_pipe_quota() -> usize {
        std::fs::read_to_string("/proc/sys/fs/pipe-user-pages-soft").ok()
            .and_then(|s| s.trim().parse::<usize>().ok()).filter(|&p| p > 0).unwrap_or(16_384) / pipe_slots()
    }
    #[cfg(not(target_os = "linux"))]
    pub fn read_system_pipe_quota() -> usize { 0 }

    /// Privileged processes with `CAP_SYS_RESOURCE`/`CAP_SYS_ADMIN` in `init_user_ns` bypass Linux's soft pipe clamp.
    #[inline]
    pub fn resolve_pipe_quota(privileged: bool, max_conns: usize, soft_quota: usize) -> usize {
        if !privileged { soft_quota } else if max_conns == 0 { PRIV_PIPE_CAP } else { max_conns.clamp(1, PRIV_PIPE_CAP) }
    }

    /// Verify Linux `fs/pipe.c` privilege gate (`CAP_SYS_RESOURCE` bit 24 or `CAP_SYS_ADMIN` bit 21 in `init_user_ns`).
    pub fn parse_init_pipe_cap(status: &str, uid_map: &str) -> bool {
        parse_init_cap(status, uid_map, (1u64 << 21) | (1u64 << 24))
    }

    #[cfg(target_os = "linux")]
    pub fn read_system_pipe_quota_for(max_conns: usize) -> usize {
        let priv_ok = has_init_cap((1u64 << 21) | (1u64 << 24));
        Self::resolve_pipe_quota(priv_ok, max_conns, if priv_ok { 0 } else { Self::read_system_pipe_quota() })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn read_system_pipe_quota_for(_max_conns: usize) -> usize { 0 }

    pub fn try_acquire(&self) -> bool {
        // Reserve pipe budget slot BEFORE FdGate so a full pipe budget never bumps FdGate past admit_high.
        let mut cur = self.live.load(Ordering::Relaxed);
        loop {
            if cur >= self.max_pipes { return false; }
            match self.live.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
        if self.fd_gate.as_ref().is_some_and(|g| !g.acquire(2)) {
            self.live.fetch_sub(1, Ordering::AcqRel);
            return false;
        }
        true
    }

    pub fn release(&self) {
        let prev = self.live.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
        if let Some(ref gate) = self.fd_gate { gate.release(2); }
    }

    pub fn cache_cap(&self) -> usize { self.cache_cap }
    #[cfg(test)]
    pub fn live(&self) -> usize { self.live.load(Ordering::Relaxed) }
}

/// Outcome of allocating a splice pipe so callers distinguish budget contention from kernel refusal.
#[cfg(target_os = "linux")]
pub enum PipeCreate {
    Created(Pipe),
    BudgetFull,
    KernelRefused,
}

#[cfg(target_os = "linux")]
pub fn create_splice_pipe(budget: &PipeBudget) -> PipeCreate {
    if !budget.try_acquire() {
        return PipeCreate::BudgetFull;
    }
    let mut fds = [-1 as RawFd; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0 {
        budget.release();
        return PipeCreate::KernelRefused;
    }
    let actual = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, pipe_bytes() as libc::c_int) };
    if actual < 65_536 {
        unsafe { libc::close(fds[0]); libc::close(fds[1]); }
        budget.release();
        return PipeCreate::KernelRefused;
    }
    PipeCreate::Created(Pipe::new(fds[0], fds[1], actual as usize))
}

pub fn close_pipe(p: Pipe, budget: &PipeBudget) {
    unsafe {
        libc::close(p.rfd());
        libc::close(p.wfd());
    }
    budget.release();
}

/// Check `CapEff` bits against `init_user_ns` (`uid_map` `0 0 4294967295`), matching Linux `capable()`.
pub fn parse_init_cap(status: &str, uid_map: &str, cap_mask: u64) -> bool {
    let cap_ok = status.lines().find_map(|l| l.strip_prefix("CapEff:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
        .is_some_and(|c| (c & cap_mask) != 0);
    cap_ok && uid_map.lines().any(|l| { let mut w = l.split_whitespace(); w.next() == Some("0") && w.next() == Some("0") && w.next() == Some("4294967295") })
}

#[cfg(target_os = "linux")]
fn has_init_cap(cap_mask: u64) -> bool {
    std::fs::read_to_string("/proc/self/status").ok().zip(std::fs::read_to_string("/proc/self/uid_map").ok())
        .is_some_and(|(s, u)| parse_init_cap(&s, &u, cap_mask))
}

/// True iff this process holds `CAP_IPC_LOCK` (bit 14) in `init_user_ns` (matches Linux `mm_account_pinned_pages`).
pub fn has_cap_ipc_lock() -> bool {
    #[cfg(target_os = "linux")] { has_init_cap(1u64 << 14) }
    #[cfg(not(target_os = "linux"))] { false }
}

/// Query soft `RLIMIT_MEMLOCK` in bytes (`u64::MAX` for `RLIM_INFINITY`, `0` off Linux or on error).
pub fn get_rlimit_memlock() -> u64 {
    #[cfg(target_os = "linux")] {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut rl) } == 0 { from_rlim(rl.rlim_cur) } else { 0 }
    }
    #[cfg(not(target_os = "linux"))] { 0 }
}

pub const ZC_WORKER_MAX_SLOTS: usize = 16;
pub const ZC_MIN_BUF_BYTES: usize = 16 * 16_416; // TLS_TX_SLOTS * TLS_TX_SLOT_MAX (262,656 B)

/// Page-aligned byte size of one `MSG_ZEROCOPY` TLS TX buffer (`266,240 B` = `260 KiB` on 4 KiB pages).
pub fn zc_buf_len() -> usize {
    static LEN: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *LEN.get_or_init(|| { let pg = (page_size() as usize).max(4096); ZC_MIN_BUF_BYTES.div_ceil(pg) * pg })
}

/// Enable Linux `SO_ZEROCOPY` on a TCP socket (`ENOPROTOOPT` off Linux).
pub fn set_zerocopy(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "linux")] { setsockopt_int(fd, libc::SOL_SOCKET, 60, 1) } // SO_ZEROCOPY = 60
    #[cfg(not(target_os = "linux"))] { let _ = fd; Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT)) }
}

/// One-time startup probe of kernel `SO_ZEROCOPY` support on an IPv4 (or IPv6 fallback) TCP socket.
pub fn probe_so_zerocopy() -> bool {
    #[cfg(target_os = "linux")] {
        static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *OK.get_or_init(|| {
            let mut fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 { fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) }; }
            if fd < 0 { return false; }
            let ok = set_zerocopy(fd).is_ok();
            unsafe { libc::close(fd) };
            ok
        })
    }
    #[cfg(not(target_os = "linux"))] { false }
}

/// Direct page-aligned anonymous `mmap` buffer for `MSG_ZEROCOPY` TLS TX; `Drop` calls `munmap`.
pub struct ZcBuf { ptr: *mut u8, len: usize }

impl ZcBuf {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")] {
            let len = zc_buf_len();
            let flags = libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_POPULATE;
            let raw = unsafe { libc::mmap(std::ptr::null_mut(), len, libc::PROT_READ | libc::PROT_WRITE, flags, -1, 0) };
            if raw == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
            Ok(Self { ptr: raw as *mut u8, len })
        }
        #[cfg(not(target_os = "linux"))] { Err(io::Error::from_raw_os_error(libc::ENOSYS)) }
    }
    #[inline(always)] pub fn as_slice(&self) -> &[u8] { unsafe { std::slice::from_raw_parts(self.ptr, self.len) } }
    #[inline(always)] pub fn as_mut_slice(&mut self) -> &mut [u8] { unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) } }
}

impl Drop for ZcBuf {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if !self.ptr.is_null() { unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len); } }
    }
}

/// Outcome of `send(..., MSG_NOSIGNAL | MSG_ZEROCOPY)`. Only `Sent(n > 0)` consumes a `sk_zckey` ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZcSend { Sent(usize), WouldBlock, NoBufs, ZeroOrErr }

/// Nonblocking `MSG_ZEROCOPY` send. Loops on `EINTR` (kernel aborts `sk_zckey` when `copied == 0`).
#[inline]
pub fn send_zc(fd: RawFd, buf: &[u8]) -> ZcSend {
    if buf.is_empty() { return ZcSend::ZeroOrErr; }
    #[cfg(target_os = "linux")] {
        const MSG_ZEROCOPY: libc::c_int = 0x400_0000;
        loop {
            let n = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, buf.len(), libc::MSG_NOSIGNAL | MSG_ZEROCOPY) };
            if n > 0 { return ZcSend::Sent(n as usize); }
            if n == 0 { return ZcSend::ZeroOrErr; }
            match last_errno() {
                libc::EINTR => continue,
                e if would_block(e) => return ZcSend::WouldBlock,
                libc::ENOBUFS | libc::ENOMEM => return ZcSend::NoBufs,
                _ => return ZcSend::ZeroOrErr,
            }
        }
    }
    #[cfg(not(target_os = "linux"))] { let _ = fd; ZcSend::ZeroOrErr }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockExtendedErr { ee_errno: u32, ee_origin: u8, ee_type: u8, ee_code: u8, ee_pad: u8, ee_info: u32, ee_data: u32 }

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
unsafe fn parse_zc_errq_cmsg(msg: &libc::msghdr, on_range: &mut impl FnMut(u32, u32, bool)) -> bool {
    if msg.msg_control.is_null() || msg.msg_controllen == 0 { return true; }
    let (base, end) = (msg.msg_control as usize, (msg.msg_control as usize).saturating_add(msg.msg_controllen as usize));
    let (min_hdr, ee_sz) = (std::mem::size_of::<libc::cmsghdr>(), std::mem::size_of::<SockExtendedErr>());
    let need_ee = unsafe { libc::CMSG_LEN(ee_sz as u32) } as usize;
    let mut c = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !c.is_null() {
        let ca = c as usize;
        if ca < base || ca.saturating_add(min_hdr) > end { return false; }
        let hdr = unsafe { &*c };
        let clen = hdr.cmsg_len as usize;
        if clen < min_hdr || ca.saturating_add(clen) > end { return false; }
        if (hdr.cmsg_level == libc::IPPROTO_IP && hdr.cmsg_type == 11) // IP_RECVERR
            || (hdr.cmsg_level == libc::IPPROTO_IPV6 && hdr.cmsg_type == 25) // IPV6_RECVERR
        {
            let dp = unsafe { libc::CMSG_DATA(c) } as usize;
            if clen < need_ee || dp.saturating_add(ee_sz) > end { return false; }
            let ee = unsafe { std::ptr::read_unaligned(dp as *const SockExtendedErr) };
            if ee.ee_origin == 5 && ee.ee_errno == 0 { // SO_EE_ORIGIN_ZEROCOPY, SO_EE_CODE_ZEROCOPY_COPIED = 1
                on_range(ee.ee_info, ee.ee_data, (ee.ee_code & 1) != 0);
            }
        }
        c = unsafe { libc::CMSG_NXTHDR(msg, c) };
    }
    true
}

/// Drain up to 64 `MSG_ERRQUEUE` `SO_EE_ORIGIN_ZEROCOPY` ranges `(lo, hi, copied)`. Returns `true` on `MSG_CTRUNC`/bad cmsg.
#[allow(clippy::unnecessary_cast)]
pub fn recv_zc_errqueue(fd: RawFd, mut on_range: impl FnMut(u32, u32, bool)) -> bool {
    #[cfg(target_os = "linux")] {
        let (mut cbuf, mut trunc) = ([0u64; 64], false);
        for _ in 0..64 {
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = std::mem::size_of_val(&cbuf) as _;
            if unsafe { libc::recvmsg(fd, &mut msg, 0x2000 | libc::MSG_DONTWAIT) } < 0 { // MSG_ERRQUEUE = 0x2000
                if last_errno() == libc::EINTR { continue; }
                break;
            }
            if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || !unsafe { parse_zc_errq_cmsg(&msg, &mut on_range) } { trunc = true; }
        }
        trunc
    }
    #[cfg(not(target_os = "linux"))] { let _ = (fd, &mut on_range); false }
}

/// 2 MiB-aligned worker read scratch arena (lazy physical backing on Linux via `MADV_NOHUGEPAGE`).
#[repr(C)]
pub struct ScratchArena {
    ptr: *mut u8,
    len: usize,
}

impl ScratchArena {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let reserve = SCRATCH_LEN + SCRATCH_ALIGN;
            let raw = unsafe {
                libc::mmap(std::ptr::null_mut(), reserve, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
            };
            if raw == libc::MAP_FAILED { return Err(io::Error::last_os_error()); }
            let addr = raw as usize;
            let aligned = (addr + SCRATCH_ALIGN - 1) & !(SCRATCH_ALIGN - 1);
            let (prefix, suffix) = (aligned - addr, (addr + reserve) - (aligned + SCRATCH_LEN));
            if prefix > 0 { unsafe { libc::munmap(raw, prefix) }; }
            if suffix > 0 { unsafe { libc::munmap((aligned + SCRATCH_LEN) as *mut libc::c_void, suffix) }; }
            let ptr = aligned as *mut u8;
            // Defer physical page faults so idle/light workers do not eagerly commit 2 MiB each
            // (and block silent 2 MiB THP fault-in on the first 4 KiB touch on thp=always hosts).
            unsafe { libc::madvise(ptr as *mut libc::c_void, SCRATCH_LEN, libc::MADV_NOHUGEPAGE); }
            Ok(Self { ptr, len: SCRATCH_LEN })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let ptr = Box::into_raw(vec![0u8; SCRATCH_LEN].into_boxed_slice()) as *mut u8;
            Ok(Self { ptr, len: SCRATCH_LEN })
        }
    }

    #[inline] pub fn as_mut_slice(&mut self) -> &mut [u8] { unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) } }
    #[inline(always)] pub fn as_slice(&self) -> &[u8] { unsafe { std::slice::from_raw_parts(self.ptr, self.len) } }
    #[cfg(test)]
    #[inline] pub(crate) fn len(&self) -> usize { self.len }
}

impl Drop for ScratchArena {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        unsafe { libc::munmap(self.ptr as *mut libc::c_void, self.len); }
        #[cfg(not(target_os = "linux"))]
        unsafe { let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(self.ptr, self.len)); }
    }
}

pub fn sockaddr_from(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(v4.ip().octets()) },
                sin_zero: [0; 8],
                #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
                sin_len: std::mem::size_of::<libc::sockaddr_in>() as u8,
            };
            unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in, sin); }
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr { s6_addr: v6.ip().octets() },
                sin6_scope_id: v6.scope_id(),
                #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
                sin6_len: std::mem::size_of::<libc::sockaddr_in6>() as u8,
            };
            unsafe { std::ptr::write(&mut storage as *mut _ as *mut libc::sockaddr_in6, sin6); }
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

pub fn sockaddr_to(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::new(IpAddr::V4(ip), u16::from_be(sin.sin_port)))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(SocketAddr::new(IpAddr::V6(ip), u16::from_be(sin6.sin6_port)))
        }
        _ => None,
    }
}

pub fn getsockname(fd: RawFd) -> io::Result<SocketAddr> {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&storage) as libc::socklen_t;
    if unsafe { libc::getsockname(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    sockaddr_to(&storage).ok_or_else(|| io::Error::other("unsupported socket family"))
}

/// Ignore `SIGPIPE` so nonblocking `writev`/`send` return `EPIPE` instead of killing the process.
pub fn ignore_sigpipe() { unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN); } }

static SIG_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static SIG_FIRST: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

extern "C" fn on_term_signal(sig: libc::c_int) {
    let _ = SIG_FIRST.compare_exchange(0, sig, Ordering::Relaxed, Ordering::Relaxed);
    SIG_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Install SIGINT / SIGTERM handlers that count stop signals (first = drain, second = exit now).
/// A SIGINT inherited as ignored (`nohup`, `&` in a script) stays ignored.
pub fn install_stop_signals() {
    SIG_COUNT.store(0, Ordering::Relaxed);
    SIG_FIRST.store(0, Ordering::Relaxed);
    let h = on_term_signal as *const () as libc::sighandler_t;
    unsafe {
        if libc::signal(libc::SIGINT, h) == libc::SIG_IGN {
            libc::signal(libc::SIGINT, libc::SIG_IGN);
        }
        libc::signal(libc::SIGTERM, h);
    }
}

/// `(stop signals received, name of the first)`.
#[inline]
pub fn stop_signals() -> (u32, &'static str) {
    let n = SIG_COUNT.load(Ordering::Relaxed);
    (n, if SIG_FIRST.load(Ordering::Relaxed) == libc::SIGINT { "SIGINT" } else { "SIGTERM" })
}

static HUP_COUNT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

extern "C" fn on_hup(_: libc::c_int) {
    HUP_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// SIGHUP (certificate reload, polled by the housekeeping thread) instead of the default terminate.
pub fn install_hup() { unsafe { libc::signal(libc::SIGHUP, on_hup as *const () as libc::sighandler_t); } }
#[inline] pub fn hup_count() -> u32 { HUP_COUNT.load(Ordering::Relaxed) }

/// Nonblocking check-and-write to stderr without altering inherited `O_NONBLOCK` on fd 2.
/// Returns bytes written, or `buf.len()` on broken/closed stderr so callers do not spawn `fw-log`.
pub fn try_write_stderr(buf: &[u8]) -> usize {
    if buf.is_empty() || buf.len() > 4096 { return 0; }
    let mut pfd = libc::pollfd { fd: libc::STDERR_FILENO, events: libc::POLLOUT, revents: 0 };
    let r = unsafe { libc::poll(&mut pfd, 1, 0) };
    if r > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
        return buf.len();
    }
    if r <= 0 || (pfd.revents & libc::POLLOUT) == 0 {
        return 0;
    }
    loop {
        let n = unsafe { libc::write(libc::STDERR_FILENO, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if n >= 0 {
            return n as usize;
        }
        let e = last_errno();
        if e == libc::EINTR {
            continue;
        }
        return if would_block(e) { 0 } else { buf.len() };
    }
}

/// Disable POSIX thread cancellation on hot worker threads so glibc `__syscall_cancel` takes its fast branch.
pub fn disable_thread_cancel() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        unsafe extern "C" {
            fn pthread_setcancelstate(state: libc::c_int, oldstate: *mut libc::c_int) -> libc::c_int;
        }
        const PTHREAD_CANCEL_DISABLE: libc::c_int = 1; // <pthread.h> glibc enum PTHREAD_CANCEL_DISABLE = 1
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, std::ptr::null_mut());
    }
}

/// Unshare the calling helper thread's fd table and close all fds >= 3 (Linux 5.9+ `CLOSE_RANGE_UNSHARE`),
/// preserving single-owner `files->count == 1` lockless `fdget()` on `--threads 1` even if `fw-log` spawns.
pub fn unshare_close_above_stdio() {
    #[cfg(target_os = "linux")]
    unsafe {
        const CLOSE_RANGE_UNSHARE: libc::c_uint = 1 << 1;
        libc::syscall(libc::SYS_close_range, 3 as libc::c_uint, libc::c_uint::MAX, CLOSE_RANGE_UNSHARE);
    }
}

/// Nonblocking poll check for readability (`ms` timeout).
pub fn poll_in(fd: RawFd, ms: i32) -> bool {
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut pfd, 1, ms.max(0)) > 0 && (pfd.revents & libc::POLLIN) != 0 }
}

/// Stop accepting: `shutdown(SHUT_RD)` on the listener makes new connects fail (the backlog was drained first).
pub fn shutdown_listener(lfd: RawFd) { unsafe { libc::shutdown(lfd, libc::SHUT_RD); } }

/// Nonblocking, CLOEXEC UDP socket `connect()`ed to `addr` (replies from other sources are filtered by the kernel).
pub fn udp_connect(addr: SocketAddr) -> io::Result<RawFd> {
    let domain = if addr.is_ipv4() { libc::AF_INET } else { libc::AF_INET6 };
    let fd = open_socket(domain, libc::SOCK_DGRAM)?;
    let (ss, len) = sockaddr_from(addr);
    if unsafe { libc::connect(fd, &ss as *const _ as *const libc::sockaddr, len) } < 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok(fd)
}

/// One datagram (or stream chunk) from a nonblocking socket: `Ok(None)` = `EAGAIN`; a 0-byte datagram is `Some(0)`.
pub fn recv_dgram(fd: RawFd, dst: &mut [u8]) -> io::Result<Option<usize>> {
    io_opt(unsafe { libc::recv(fd, dst.as_mut_ptr() as *mut libc::c_void, dst.len(), libc::MSG_DONTWAIT) })
}

#[cfg(target_os = "linux")]
fn pin_udp_gro_key(v4: bool) {
    // Keep udp_encap_needed_key / udpv6_encap_needed_key >= 1 so sparse UDP open/close never triggers
    // kernel static_branch 0<->1 text_poke_bp IPI storms across CPUs.
    static PIN_V4: std::sync::OnceLock<RawFd> = std::sync::OnceLock::new();
    static PIN_V6: std::sync::OnceLock<RawFd> = std::sync::OnceLock::new();
    let (slot, dom) = if v4 { (&PIN_V4, libc::AF_INET) } else { (&PIN_V6, libc::AF_INET6) };
    let _ = slot.get_or_init(|| {
        let fd = unsafe { libc::socket(dom, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 { return -1; }
        if setsockopt_int(fd, libc::SOL_UDP, libc::UDP_GRO, 1).is_err() { unsafe { libc::close(fd) }; return -1; }
        fd
    });
}

/// Eagerly pin Linux UDP GRO static-branch key(s) at startup (no-op off Linux) so the permanent
/// guard socket(s) exist before steady-state fd accounting begins.
pub fn init_udp_gro(ipv6: bool) {
    #[cfg(target_os = "linux")]
    {
        pin_udp_gro_key(true);
        if ipv6 { pin_udp_gro_key(false); }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = ipv6;
}

/// Enable Linux `UDP_GRO` (`SOL_UDP`, `UDP_GRO`) on a Wisp UDP target socket (silently ignored if unsupported).
pub fn enable_udp_gro(fd: RawFd, v4: bool) {
    #[cfg(target_os = "linux")]
    {
        pin_udp_gro_key(v4);
        let _ = setsockopt_int(fd, libc::SOL_UDP, libc::UDP_GRO, 1);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (fd, v4);
}

/// Metadata for one datagram (or coalesced `UDP_GRO` super-packet) returned by `recv_batch`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecvMsg { pub len: u32, pub gso: u16, pub trunc: bool }

#[cfg(target_os = "linux")]
#[allow(clippy::unnecessary_cast)]
unsafe fn parse_udp_gro_cmsg(msg: &libc::msghdr) -> Result<u16, ()> {
    if msg.msg_control.is_null() { return Ok(0); }
    let (base, end) = (msg.msg_control as usize, (msg.msg_control as usize).saturating_add(msg.msg_controllen as usize));
    let min_hdr = std::mem::size_of::<libc::cmsghdr>();
    let need_int = unsafe { libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) } as usize;
    let (mut c, mut gso) = (unsafe { libc::CMSG_FIRSTHDR(msg) }, 0u16);
    while !c.is_null() {
        let ca = c as usize;
        if ca < base || ca.saturating_add(min_hdr) > end { return Err(()); }
        let hdr = unsafe { &*c };
        let clen = hdr.cmsg_len as usize;
        if clen < min_hdr || ca.saturating_add(clen) > end { return Err(()); }
        if hdr.cmsg_level == libc::SOL_UDP && hdr.cmsg_type == libc::UDP_GRO {
            let dp = unsafe { libc::CMSG_DATA(c) } as usize;
            if clen < need_int || dp.saturating_add(std::mem::size_of::<libc::c_int>()) > end { return Err(()); }
            let v = unsafe { std::ptr::read_unaligned(dp as *const libc::c_int) };
            if v < 0 || v > u16::MAX as libc::c_int { return Err(()); }
            gso = v as u16;
        }
        c = unsafe { libc::CMSG_NXTHDR(msg, c) };
    }
    Ok(gso)
}

/// Receive up to `msgs.len()` datagrams (or coalesced `UDP_GRO` super-packets) into `buf[k * slot ..][..slot]`
/// (`recvmmsg` with `UDP_GRO` cmsg decoding on Linux; a `recv` loop elsewhere).
/// Returns how many arrived (0 = `EAGAIN`); a 0-byte datagram has `len = 0, trunc = false`.
pub fn recv_batch(fd: RawFd, buf: &mut [u8], slot: usize, msgs: &mut [RecvMsg]) -> io::Result<usize> {
    if slot == 0 || msgs.is_empty() { return Ok(0); }
    let cnt = msgs.len().min(16).min(buf.len() / slot);
    if cnt == 0 { return Ok(0); }
    #[cfg(target_os = "linux")]
    {
        use std::mem::MaybeUninit;
        const CBUF_SZ: usize = std::mem::size_of::<[libc::cmsghdr; 4]>();
        debug_assert!(CBUF_SZ >= unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize);
        let base = buf.as_mut_ptr();
        let mut iov = [MaybeUninit::<libc::iovec>::uninit(); 16];
        let mut hdrs = [MaybeUninit::<libc::mmsghdr>::uninit(); 16];
        let mut cbufs = [MaybeUninit::<[libc::cmsghdr; 4]>::uninit(); 16];
        for k in 0..cnt {
            iov[k].write(libc::iovec { iov_base: unsafe { base.add(k * slot) } as *mut libc::c_void, iov_len: slot });
            let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
            h.msg_hdr.msg_iov = iov[k].as_mut_ptr();
            h.msg_hdr.msg_iovlen = 1;
            h.msg_hdr.msg_control = cbufs[k].as_mut_ptr() as *mut libc::c_void;
            h.msg_hdr.msg_controllen = CBUF_SZ as _;
            hdrs[k].write(h);
        }
        let n = unsafe { libc::recvmmsg(fd, hdrs.as_mut_ptr() as *mut libc::mmsghdr, cnt as u32, libc::MSG_DONTWAIT, std::ptr::null_mut()) };
        if n < 0 {
            let e = last_errno();
            return if would_block(e) { Ok(0) } else { Err(io::Error::from_raw_os_error(e)) };
        }
        for k in 0..n as usize {
            let h = unsafe { hdrs[k].assume_init_ref() };
            let len = h.msg_len as usize;
            let bad = (h.msg_hdr.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 || len > slot;
            let (gso, trunc) = if bad { (0, true) } else { unsafe { parse_udp_gro_cmsg(&h.msg_hdr) }.map_or((0, true), |g| (g, false)) };
            msgs[k] = RecvMsg { len: len.min(slot) as u32, gso, trunc };
        }
        Ok(n as usize)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut got = 0;
        while got < cnt {
            match recv_dgram(fd, &mut buf[got * slot..(got + 1) * slot]) {
                Ok(Some(n)) => msgs[got] = RecvMsg { len: n as u32, gso: 0, trunc: false },
                Ok(None) => break,
                Err(e) if got == 0 => return Err(e),
                Err(_) => break,
            }
            got += 1;
        }
        Ok(got)
    }
}

/// Send each `buf[a..b]` range as one datagram on a connected UDP socket (`sendmmsg`; a `send` loop elsewhere).
/// Returns how many went out (`Ok(0)` = `EAGAIN` on the first); an error on the first is returned.
pub fn send_batch(fd: RawFd, buf: &[u8], ranges: &[(u32, u32)]) -> io::Result<usize> {
    let cnt = ranges.len().min(64);
    if cnt == 0 { return Ok(0); }
    if cnt == 1 {
        let Some(s) = buf.get(ranges[0].0 as usize..ranges[0].1 as usize) else { return Err(io::ErrorKind::InvalidInput.into()); };
        return send_flags(fd, s, libc::MSG_DONTWAIT).map(|o| usize::from(o.is_some()));
    }
    #[cfg(target_os = "linux")]
    {
        use std::mem::MaybeUninit;
        let mut iov = [MaybeUninit::<libc::iovec>::uninit(); 64];
        let mut hdrs = [MaybeUninit::<libc::mmsghdr>::uninit(); 64];
        for (k, &(a, b)) in ranges[..cnt].iter().enumerate() {
            let Some(s) = buf.get(a as usize..b as usize) else { return Err(io::ErrorKind::InvalidInput.into()); };
            iov[k].write(libc::iovec { iov_base: s.as_ptr() as *mut libc::c_void, iov_len: s.len() });
            let mut h: libc::mmsghdr = unsafe { std::mem::zeroed() };
            h.msg_hdr.msg_iov = iov[k].as_mut_ptr();
            h.msg_hdr.msg_iovlen = 1;
            hdrs[k].write(h);
        }
        let n = unsafe { libc::sendmmsg(fd, hdrs.as_mut_ptr() as *mut libc::mmsghdr, cnt as u32, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if n >= 0 { return Ok(n as usize); }
        let e = last_errno();
        if would_block(e) { Ok(0) } else { Err(io::Error::from_raw_os_error(e)) }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if ranges[..cnt].iter().any(|&(a, b)| buf.get(a as usize..b as usize).is_none()) { return Err(io::ErrorKind::InvalidInput.into()); }
        for (k, &(a, b)) in ranges[..cnt].iter().enumerate() {
            match send_flags(fd, &buf[a as usize..b as usize], 0) {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(k),
                Err(e) if k == 0 => return Err(e),
                Err(_) => return Ok(k),
            }
        }
        Ok(cnt)
    }
}

/// Whether Linux `UDP_SEGMENT` TX GSO is available on this platform.
pub const UDP_GSO_SUPPORTED: bool = cfg!(target_os = "linux");

/// Outcome of a single `UDP_SEGMENT` TX GSO send attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GsoResult { Sent, Partial(usize), Fallback, Unsupported }

#[cfg(target_os = "linux")]
#[inline]
fn gso_errno_result(e: i32) -> GsoResult {
    if matches!(e, libc::EINVAL | libc::EIO | libc::EOPNOTSUPP | libc::ENOPROTOOPT) { GsoResult::Unsupported } else { GsoResult::Fallback }
}

/// `--udp-gso`: one `sendmsg` with `UDP_SEGMENT = seg` carrying all ranges (every range `seg` bytes except a
/// shorter non-empty last). Returns `Sent` only when the kernel took every byte (`ret == total`).
pub fn send_gso(fd: RawFd, buf: &[u8], ranges: &[(u32, u32)], seg: u16) -> GsoResult {
    #[cfg(target_os = "linux")]
    {
        let cnt = ranges.len().min(64);
        let mut iov = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; 64];
        let mut total = 0usize;
        for (k, &(a, b)) in ranges[..cnt].iter().enumerate() {
            let Some(s) = buf.get(a as usize..b as usize) else { return GsoResult::Fallback; };
            iov[k] = libc::iovec { iov_base: s.as_ptr() as *mut libc::c_void, iov_len: s.len() };
            total = match total.checked_add(s.len()) { Some(t) => t, None => return GsoResult::Fallback };
        }
        let mut cbuf = [0u64; 4]; // CMSG_SPACE(sizeof(u16)) = 24 on 64-bit, u64-aligned
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = iov.as_mut_ptr();
        msg.msg_iovlen = cnt as _;
        msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_SEGMENT;
            (*c).cmsg_len = libc::CMSG_LEN(2) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, seg);
        }
        let n = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
        if n >= 0 {
            if n as usize == total { GsoResult::Sent } else if n > 0 { GsoResult::Partial(n as usize) } else { GsoResult::Fallback }
        } else {
            gso_errno_result(last_errno())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (fd, buf, ranges, seg);
        GsoResult::Unsupported
    }
}

/// Path MTU of a connected UDP socket (`IP_MTU` / `IPV6_MTU`), for `--udp-gso` segment caps.
pub fn udp_mtu(fd: RawFd, v4: bool) -> usize {
    #[cfg(target_os = "linux")]
    {
        let mut mtu: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let (lvl, opt) = if v4 { (libc::IPPROTO_IP, libc::IP_MTU) } else { (libc::IPPROTO_IPV6, libc::IPV6_MTU) };
        let rc = unsafe { libc::getsockopt(fd, lvl, opt, &mut mtu as *mut _ as *mut libc::c_void, &mut len) };
        if rc == 0 && mtu > 0 {
            return mtu as usize;
        }
    }
    let _ = (fd, v4);
    1500
}

/// Soft UDP errors (an ICMP error from an earlier datagram, a full buffer): the stream lives on.
pub fn udp_soft_error(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ECONNREFUSED | libc::EHOSTUNREACH | libc::ENETUNREACH | libc::EMSGSIZE | libc::ENOBUFS | libc::EPERM)
    )
}

/// CSPRNG bytes (DNS transaction IDs): `getrandom(2)` on Linux, `/dev/urandom` elsewhere.
pub fn fill_random(dst: &mut [u8]) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let mut off = 0;
        while off < dst.len() {
            let n = unsafe { libc::getrandom(dst[off..].as_mut_ptr() as *mut libc::c_void, dst.len() - off, 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
                continue;
            }
            off += n as usize;
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(dst)
    }
}

#[inline] pub fn close_raw_fd(fd: RawFd) { unsafe { libc::close(fd); } }
#[inline] pub fn shutdown_write(fd: RawFd) { unsafe { libc::shutdown(fd, libc::SHUT_WR); } }
#[inline] pub fn fd_readable_now(fd: RawFd) -> bool { poll_in(fd, 0) }

/// `false` only when `lfd`'s accept queue is empty; a failed or odd `poll` says `true` and leaves the verdict to `accept4`.
/// For listeners shared by several workers: an empty `accept4` is no cheap probe, because the kernel allocates an fd,
/// inode and file and takes the listener's sleeping lock before it looks at the queue (measured on Linux 7.0: 1 us
/// alone, 3 us with 4 and 18 us with 8 threads on one listener). `poll` reads the queue without that lock (0.13-0.4 us).
#[inline]
pub fn accept_pending(lfd: RawFd) -> bool {
    let mut pfd = libc::pollfd { fd: lfd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut pfd, 1, 0) != 0 }
}

pub const NOFILE_AUTO_MAX: u64 = 1_048_576;

/// Result of inspecting / raising `RLIMIT_NOFILE` at startup.
#[derive(Clone, Debug)]
pub struct NofileInfo {
    pub before_soft: u64,
    pub before_hard: u64,
    pub after_soft: u64,
    pub after_hard: u64,
    pub warn: Option<String>,
}

impl NofileInfo {
    pub fn describe(&self) -> String {
        let f = |v: u64| if v == u64::MAX { "unlimited".into() } else { v.to_string() };
        let p = |k: &str, a, b| if a == b { format!("{k} {}", f(a)) } else { format!("{k} {} -> {}", f(a), f(b)) };
        format!("nofile {}, {}", p("soft", self.before_soft, self.after_soft), p("hard", self.before_hard, self.after_hard))
    }
}

#[allow(clippy::unnecessary_cast)]
fn from_rlim(v: libc::rlim_t) -> u64 { if v == libc::RLIM_INFINITY { u64::MAX } else { v as u64 } }
fn to_rlim(v: u64) -> libc::rlim_t { if v == u64::MAX { libc::RLIM_INFINITY } else { libc::rlim_t::try_from(v).unwrap_or(libc::RLIM_INFINITY) } }

fn get_nofile() -> Option<(u64, u64)> {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    (unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0).then(|| (from_rlim(rl.rlim_cur), from_rlim(rl.rlim_max)))
}

fn read_nr_open() -> Option<u64> {
    #[cfg(target_os = "linux")]
    { std::fs::read_to_string("/proc/sys/fs/nr_open").ok()?.trim().parse().ok() }
    #[cfg(not(target_os = "linux"))]
    { None }
}

/// Inspect and optionally raise soft `RLIMIT_NOFILE` to `min(hard, 1_048_576, fs.nr_open)`.
pub fn raise_nofile_ex(raise: bool) -> NofileInfo {
    let Some((bs, bh)) = get_nofile() else {
        return NofileInfo { before_soft: 1024, before_hard: 1024, after_soft: 1024, after_hard: 1024, warn: None };
    };
    if !raise { return NofileInfo { before_soft: bs, before_hard: bh, after_soft: bs, after_hard: bh, warn: None }; }
    let nr = read_nr_open();
    let want = bh.min(NOFILE_AUTO_MAX).min(nr.unwrap_or(u64::MAX));
    let mut warn = None;
    if want > bs {
        let mut steps = Vec::with_capacity(2);
        if nr.is_none_or(|n| bh <= n) { steps.push((want, bh)); }
        if cfg!(target_os = "linux") && bh > nr.unwrap_or(want) { steps.push((want, nr.unwrap_or(want))); }
        if cfg!(not(target_os = "linux")) && want > 10_240 && bs < 10_240 { steps.push((10_240, bh)); }
        for (i, (s, h)) in steps.into_iter().enumerate() {
            let rl = libc::rlimit { rlim_cur: to_rlim(s), rlim_max: to_rlim(h) };
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) } == 0 {
                warn = (h != bh).then(|| format!("hard open-file limit lowered to {h} (fs.nr_open) to allow soft raise"));
                break;
            }
            let e = last_errno();
            warn = Some(format!("open-file limit raise {bs} -> {s} failed ({})", io::Error::from_raw_os_error(e)));
            if !((cfg!(target_os = "linux") && e == libc::EPERM) || (cfg!(not(target_os = "linux")) && e == libc::EINVAL)) || i > 0 { break; }
        }
    }
    let (asoft, ahard) = get_nofile().unwrap_or((bs, bh));
    NofileInfo { before_soft: bs, before_hard: bh, after_soft: asoft, after_hard: ahard, warn }
}

/// Size the process's fd table for `n` fds; call it before any thread starts. The kernel doubles the table as fds are
/// opened, and once threads share it each doubling waits for an RCU grace period (4-6 ms) inside that `socket()`.
pub fn presize_fd_table(n: u64) {
    let fd = unsafe { libc::fcntl(2, libc::F_DUPFD_CLOEXEC, to_rlim(n) as libc::c_int - 1) };
    if fd >= 0 { close_raw_fd(fd); }
}

/// Raise `RLIMIT_NOFILE` up to the hard limit (capped at 1,048,576) and return the active limit.
#[cfg(test)]
pub fn raise_nofile() -> usize { raise_nofile_ex(true).after_soft.min(usize::MAX as u64) as usize }

/// Count currently open process fds once at startup (`/proc/self/fd` on Linux, excluding dir fd).
pub fn open_fds_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    { Some(std::fs::read_dir("/proc/self/fd").ok()?.count().saturating_sub(1)) }
    #[cfg(not(target_os = "linux"))]
    { None }
}

/// Snapshot of the host's non-loopback interface addresses at startup (`getifaddrs`).
pub fn own_interface_addrs() -> io::Result<Vec<IpAddr>> {
    let (mut out, mut ifa) = (Vec::new(), std::ptr::null_mut::<libc::ifaddrs>());
    if unsafe { libc::getifaddrs(&mut ifa) } != 0 { return Err(io::Error::last_os_error()); }
    let mut p = ifa;
    while !p.is_null() {
        let e = unsafe { &*p };
        if !e.ifa_addr.is_null() {
            let ip = match unsafe { (*e.ifa_addr).sa_family } as libc::c_int {
                libc::AF_INET => Some(IpAddr::V4(Ipv4Addr::from(unsafe { &*(e.ifa_addr as *const libc::sockaddr_in) }.sin_addr.s_addr.to_ne_bytes()))),
                libc::AF_INET6 => Some(IpAddr::V6(std::net::Ipv6Addr::from(unsafe { &*(e.ifa_addr as *const libc::sockaddr_in6) }.sin6_addr.s6_addr))),
                _ => None,
            };
            if let Some(canon) = ip.map(|x| x.to_canonical()) {
                if !crate::policy::is_loopback_class(canon) && !out.contains(&canon) { out.push(canon); }
            }
        }
        p = e.ifa_next;
    }
    unsafe { libc::freeifaddrs(ifa) };
    Ok(out)
}

/// OS memory page size in bytes (`sysconf(_SC_PAGESIZE)`).
pub fn page_size() -> u64 {
    let v = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if v > 0 { v as u64 } else { 4096 }
}

/// Cap target `SO_RCVBUF` pre-connect (`target_bytes` kernel `sk_rcvbuf`; Linux doubles the passed value
/// and silently clamps to `2 * net.core.rmem_max`).
pub fn set_rcvbuf(fd: RawFd, target_bytes: u32) -> io::Result<()> {
    #[cfg(target_os = "linux")] { setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, (target_bytes / 2).clamp(16 * 1024, libc::c_int::MAX as u32) as libc::c_int) }
    #[cfg(not(target_os = "linux"))] { let _ = (fd, target_bytes); Ok(()) }
}

/// Apply conservative socket buffer caps only on small-memory containers (`0 < mem_budget < 128 MiB`).
pub fn apply_small_budget_caps(fd: RawFd, is_client: bool) {
    let val: libc::c_int = if is_client { 64 * 1024 } else { 32 * 1024 };
    let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, val);
    let _ = setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, val);
}

/// Shared spare fd reserve (`/dev/null`) for `EMFILE` accept livelock recovery.
pub struct SpareFd(std::sync::Mutex<Option<RawFd>>);

impl SpareFd {
    fn open_dev_null() -> Option<RawFd> {
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        (fd >= 0).then_some(fd)
    }
    pub fn new() -> Self { Self(std::sync::Mutex::new(Self::open_dev_null())) }
    #[cfg(test)]
    pub fn is_armed(&self) -> bool { self.0.lock().is_ok_and(|g| g.is_some()) }

    /// Release the spare fd, drain and RST up to `max_drain` queued sockets on `lfd`, and re-arm.
    pub fn recover_emfile(&self, lfd: RawFd, max_drain: usize) -> usize {
        let Ok(mut g) = self.0.lock() else { return 0 };
        if let Some(sfd) = g.take() { unsafe { libc::close(sfd) }; }
        let mut drained = 0usize;
        for _ in 0..max_drain {
            match accept_one(lfd) {
                Ok(Some((fd, _))) => { set_linger_abort(fd); unsafe { libc::close(fd) }; drained += 1; }
                _ => break,
            }
        }
        *g = Self::open_dev_null();
        drained
    }
}

impl Default for SpareFd { fn default() -> Self { Self::new() } }
impl Drop for SpareFd {
    fn drop(&mut self) { if let Ok(mut g) = self.0.lock() { if let Some(fd) = g.take() { unsafe { libc::close(fd) }; } } }
}

/// Scatter-read into up to 16 `(offset, len)` windows inside `buf` in one `readv(2)` syscall.
#[inline]
pub fn readv_slots(fd: RawFd, buf: &mut [u8], slots: &[(usize, usize)]) -> ReadOutcome {
    let cnt = slots.len().min(16);
    if cnt == 0 {
        return ReadOutcome::WouldBlock;
    }
    if cnt == 1 {
        let (off, len) = slots[0];
        return read_into(fd, &mut buf[off..off + len]);
    }
    let mut iovs = [std::mem::MaybeUninit::<libc::iovec>::uninit(); 16];
    let base = buf.as_mut_ptr();
    let cap = buf.len();
    for (k, &(off, len)) in slots[..cnt].iter().enumerate() {
        assert!(off <= cap && len <= cap - off);
        iovs[k].write(libc::iovec {
            iov_base: unsafe { base.add(off) } as *mut libc::c_void,
            iov_len: len,
        });
    }
    read_res(unsafe { libc::readv(fd, iovs.as_ptr() as *const libc::iovec, cnt as libc::c_int) })
}

/// Gather-write up to 128 `(start, end)` ranges from `scratch` using uninitialized stack `iovec`s.
/// Uses `send(MSG_NOSIGNAL)` for 1 range and `writev` for >1 ranges.
#[inline]
pub fn writev_ranges(
    fd: RawFd,
    scratch: &[u8],
    ranges: &[(u32, u32)],
    first_off: usize,
) -> io::Result<Option<usize>> {
    let cnt = ranges.len();
    if cnt == 0 {
        return Ok(Some(0));
    }
    if cnt == 1 {
        let (a, b) = ranges[0];
        let start = a as usize + first_off;
        let end = b as usize;
        if start >= end {
            return Ok(Some(0));
        }
        return send_flags(fd, &scratch[start..end], 0);
    }
    let batch = cnt.min(136);
    let mut iovs = [std::mem::MaybeUninit::<libc::iovec>::uninit(); 136];
    let mut n_iov = 0usize;
    for (k, &(a, b)) in ranges.iter().take(batch).enumerate() {
        let start = a as usize + if k == 0 { first_off } else { 0 };
        let end = b as usize;
        if start < end {
            let s = &scratch[start..end];
            iovs[n_iov].write(libc::iovec {
                iov_base: s.as_ptr() as *mut libc::c_void,
                iov_len: s.len(),
            });
            n_iov += 1;
        }
    }
    if n_iov == 0 {
        return Ok(Some(0));
    }
    io_opt(unsafe { libc::writev(fd, iovs.as_ptr() as *const libc::iovec, n_iov as libc::c_int) })
}

/// Gather-write up to 32 slices to a nonblocking socket.
/// Uses `send(MSG_NOSIGNAL)` for 1 slice and `writev` for >1 slices.
/// Returns `Ok(None)` on `EAGAIN`/`EWOULDBLOCK`, `Ok(Some(n))` on bytes written.
#[inline]
pub fn writev_slices(fd: RawFd, slices: &[&[u8]]) -> io::Result<Option<usize>> {
    if slices.is_empty() { return Ok(Some(0)); }
    if slices.len() == 1 { return send_flags(fd, slices[0], 0); }
    let cnt = slices.len().min(32);
    let mut iovs = [libc::iovec { iov_base: std::ptr::null_mut(), iov_len: 0 }; 32];
    for (dst, src) in iovs[..cnt].iter_mut().zip(slices[..cnt].iter()) {
        dst.iov_base = src.as_ptr() as *mut libc::c_void;
        dst.iov_len = src.len();
    }
    io_opt(unsafe { libc::writev(fd, iovs.as_ptr(), cnt as libc::c_int) })
}

/// Verified Linux `struct tcp_info` subset for WAN CC gating (W1) and Credit v3 (W2).
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpInfo {
    pub ca_state: u8,
    pub app_limited: bool,
    pub snd_mss: u32,
    pub unacked: u32,
    pub rtt_us: u32,
    pub snd_ssthresh: u32,
    pub snd_cwnd: u32,
    pub notsent_bytes: u32,
    pub min_rtt_us: u32,
    pub bytes_acked: u64,
    pub delivery_rate: u64,
    pub delivered: u32,
    pub snd_wnd: u32,
}

/// Query Linux `TCP_INFO` in one `getsockopt` (`len` checked per trailing field; endian-safe `app_limited`).
pub fn tcp_info(fd: RawFd) -> Option<TcpInfo> {
    #[cfg(target_os = "linux")]
    {
        let mut b = [0u8; 248];
        let mut len = b.len() as libc::socklen_t;
        let rc = unsafe { libc::getsockopt(fd, libc::IPPROTO_TCP, libc::TCP_INFO, b.as_mut_ptr() as *mut libc::c_void, &mut len) };
        let n = len as usize;
        if rc != 0 || n < 104 { return None; }
        let u32_at = |o: usize| u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
        #[cfg(target_endian = "little")]
        let app_limited = (b[7] & 1) != 0;
        #[cfg(target_endian = "big")]
        let app_limited = (b[7] & 0x80) != 0;
        let raw_min = if n >= 152 { u32_at(148) } else { 0 };
        Some(TcpInfo {
            ca_state: b[1],
            app_limited,
            snd_mss: u32_at(16),
            unacked: u32_at(24),
            rtt_us: u32_at(68),
            snd_ssthresh: u32_at(76),
            snd_cwnd: u32_at(80),
            notsent_bytes: if n >= 148 { u32_at(144) } else { 0 },
            min_rtt_us: if raw_min == u32::MAX { 0 } else { raw_min },
            bytes_acked: if n >= 128 { u64::from_ne_bytes(b[120..128].try_into().unwrap()) } else { 0 },
            delivery_rate: if n >= 168 { u64::from_ne_bytes(b[160..168].try_into().unwrap()) } else { 0 },
            delivered: if n >= 196 { u32_at(192) } else { 0 },
            snd_wnd: if n >= 232 { u32_at(228) } else { 0 },
        })
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = fd; None }
}

/// `ioctl(TIOCOUTQ)` (`SIOCOUTQ`): unacked + unsent bytes in the TCP send queue (0 = completely idle).
pub fn outq_bytes(fd: RawFd) -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        let mut n: libc::c_int = 0;
        if unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut n) } == 0 && n >= 0 { Some(n as u32) } else { None }
    }
    #[cfg(not(target_os = "linux"))]
    { let _ = fd; None }
}

/// `tcp_wmem[2]`: the largest send buffer TCP autotuning gives a socket; 0 where unknown.
pub fn sndbuf_autotune_max() -> u32 {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_wmem").ok().and_then(|s| s.split_whitespace().nth(2)?.parse().ok()).unwrap_or(0)
}

/// One-time startup check of `/proc/sys/net/ipv4/tcp_{available,allowed}_congestion_control` for `"bbr"`,
/// preventing surprise `tcp_bbr.ko` module autoload even when running as root (W1).
#[cfg(target_os = "linux")]
pub fn bbr_available() -> bool {
    static AVAIL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *AVAIL.get_or_init(|| {
        let has = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.split_whitespace().any(|t| t == "bbr"));
        let avail = has("/proc/sys/net/ipv4/tcp_available_congestion_control").unwrap_or(false);
        avail && has("/proc/sys/net/ipv4/tcp_allowed_congestion_control").unwrap_or(true)
    })
}

#[cfg(not(target_os = "linux"))]
pub fn bbr_available() -> bool { false }

/// Switch a TCP socket to Linux BBR (`setsockopt(TCP_CONGESTION, "bbr")`); never called unless `bbr_available()`.
#[cfg(target_os = "linux")]
pub fn set_tcp_cc_bbr(fd: RawFd) -> bool {
    let name = b"bbr";
    unsafe { libc::setsockopt(fd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, name.as_ptr() as *const libc::c_void, name.len() as libc::socklen_t) == 0 }
}

#[cfg(not(target_os = "linux"))]
pub fn set_tcp_cc_bbr(_fd: RawFd) -> bool { false }

/// True on Linux when `lfd` has `TCP_CONGESTION == "bbr"` so `accept4` children inherit it without per-accept `setsockopt`.
#[cfg(target_os = "linux")]
pub fn listener_inherits_bbr(lfd: RawFd) -> bool {
    let (mut buf, mut len) = ([0u8; 16], 16 as libc::socklen_t);
    let ok = unsafe { libc::getsockopt(lfd, libc::IPPROTO_TCP, libc::TCP_CONGESTION, buf.as_mut_ptr() as *mut libc::c_void, &mut len) == 0 };
    ok && buf[..(len as usize).min(buf.len())].split(|&b| b == 0).next() == Some(b"bbr".as_slice())
}

#[cfg(not(target_os = "linux"))]
pub fn listener_inherits_bbr(_lfd: RawFd) -> bool { false }

/// Query kernel `TCP_INFO` `tcpi_min_rtt` (microseconds) on Linux for credit RTT floor.
pub fn min_rtt_us(fd: RawFd) -> Option<u32> {
    tcp_info(fd).and_then(|t| (t.min_rtt_us > 0).then_some(t.min_rtt_us))
}

/// Map a socket error (or `SO_ERROR` raw errno) to a Wisp v1/v2 CLOSE reason byte.
/// Official Wisp spec: 0x42 unreachable, 0x43 timeout, 0x44 refused.
#[inline]
pub fn wisp_reason_from_errno(errno: i32) -> u8 {
    match errno {
        libc::ECONNREFUSED => 0x44,
        libc::ETIMEDOUT => 0x43,
        libc::EHOSTUNREACH | libc::ENETUNREACH | libc::ENETDOWN | libc::EADDRNOTAVAIL => 0x42,
        _ => 0x03,
    }
}

#[inline]
pub fn wisp_reason_from_io(err: &io::Error) -> u8 {
    err.raw_os_error().map(wisp_reason_from_errno).unwrap_or(0x03)
}

#[inline(always)]
fn unmask_scalar(buf: &mut [u8], mask: [u8; 4]) {
    let m32 = u32::from_ne_bytes(mask) as u64;
    let m64 = m32 | (m32 << 32);
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    let mut i = 0usize;
    unsafe {
        while i + 8 <= len {
            let v = (ptr.add(i) as *const u64).read_unaligned() ^ m64;
            (ptr.add(i) as *mut u64).write_unaligned(v);
            i += 8;
        }
        while i < len {
            *ptr.add(i) ^= mask[i & 3];
            i += 1;
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn rot_mask_bytes(mask: [u8; 4], shift: usize) -> [u8; 4] {
    u32::from_le_bytes(mask).rotate_right(((shift & 3) * 8) as u32).to_le_bytes()
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn unmask_avx2(buf: &mut [u8], mask: [u8; 4]) {
    use std::arch::x86_64::*;
    let len = buf.len();
    let mut i = buf.as_ptr().align_offset(32).min(len);
    if i >= 32 {
        unmask_scalar(buf, mask);
        return;
    }
    if i > 0 {
        unmask_scalar(&mut buf[..i], mask);
    }
    let ptr = buf.as_mut_ptr();
    let rmask = rot_mask_bytes(mask, i);
    let vmask = _mm256_set1_epi32(i32::from_ne_bytes(rmask));
    unsafe {
        while i + 128 <= len {
            let p0 = ptr.add(i) as *mut __m256i;
            let p1 = ptr.add(i + 32) as *mut __m256i;
            let p2 = ptr.add(i + 64) as *mut __m256i;
            let p3 = ptr.add(i + 96) as *mut __m256i;
            let v0 = _mm256_xor_si256(_mm256_load_si256(p0), vmask);
            let v1 = _mm256_xor_si256(_mm256_load_si256(p1), vmask);
            let v2 = _mm256_xor_si256(_mm256_load_si256(p2), vmask);
            let v3 = _mm256_xor_si256(_mm256_load_si256(p3), vmask);
            _mm256_store_si256(p0, v0);
            _mm256_store_si256(p1, v1);
            _mm256_store_si256(p2, v2);
            _mm256_store_si256(p3, v3);
            i += 128;
        }
        while i + 32 <= len {
            let p0 = ptr.add(i) as *mut __m256i;
            _mm256_store_si256(p0, _mm256_xor_si256(_mm256_load_si256(p0), vmask));
            i += 32;
        }
    }
    if i < len {
        unmask_scalar(&mut buf[i..], rmask);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw")]
unsafe fn unmask_avx512(buf: &mut [u8], mask: [u8; 4]) {
    use std::arch::x86_64::*;
    let len = buf.len();
    let ptr = buf.as_mut_ptr();
    unsafe {
        if len < 64 {
            if len > 0 {
                let k = (1u64 << len) - 1;
                let pm = _mm512_set1_epi32(i32::from_ne_bytes(mask));
                let v = _mm512_maskz_loadu_epi8(k, ptr as *const i8);
                _mm512_mask_storeu_epi8(ptr as *mut i8, k, _mm512_xor_si512(v, pm));
            }
            return;
        }
        let mut i = ptr.align_offset(64).min(len);
        if i >= 64 {
            unmask_scalar(buf, mask);
            return;
        }
        if i > 0 {
            let k = (1u64 << i) - 1;
            let pm = _mm512_set1_epi32(i32::from_ne_bytes(mask));
            let v = _mm512_maskz_loadu_epi8(k, ptr as *const i8);
            _mm512_mask_storeu_epi8(ptr as *mut i8, k, _mm512_xor_si512(v, pm));
        }
        let rmask = rot_mask_bytes(mask, i);
        let vmask = _mm512_set1_epi32(i32::from_ne_bytes(rmask));
        while i + 256 <= len {
            let p0 = ptr.add(i) as *mut __m512i;
            let p1 = ptr.add(i + 64) as *mut __m512i;
            let p2 = ptr.add(i + 128) as *mut __m512i;
            let p3 = ptr.add(i + 192) as *mut __m512i;
            _mm512_store_si512(p0, _mm512_xor_si512(_mm512_load_si512(p0), vmask));
            _mm512_store_si512(p1, _mm512_xor_si512(_mm512_load_si512(p1), vmask));
            _mm512_store_si512(p2, _mm512_xor_si512(_mm512_load_si512(p2), vmask));
            _mm512_store_si512(p3, _mm512_xor_si512(_mm512_load_si512(p3), vmask));
            i += 256;
        }
        while i + 64 <= len {
            let p0 = ptr.add(i) as *mut __m512i;
            _mm512_store_si512(p0, _mm512_xor_si512(_mm512_load_si512(p0), vmask));
            i += 64;
        }
        let rem = len - i;
        if rem > 0 {
            let k = (1u64 << rem) - 1;
            let p = ptr.add(i) as *mut i8;
            let v = _mm512_maskz_loadu_epi8(k, p);
            _mm512_mask_storeu_epi8(p, k, _mm512_xor_si512(v, vmask));
        }
    }
}

#[cfg(target_arch = "x86_64")]
static SIMD_TIER: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

#[cfg(target_arch = "x86_64")]
#[cold]
fn detect_simd_tier() -> u8 {
    let tier = if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
        3
    } else if std::is_x86_feature_detected!("avx2") {
        2
    } else {
        1
    };
    SIMD_TIER.store(tier, Ordering::Relaxed);
    tier
}

/// Runtime-dispatched AVX-512 / AVX2 WebSocket XOR unmasking (scalar fallback on non-x86_64).
/// Lives in `io/sock.rs` so `proto/` remains 100% free of `#[cfg]`.
#[inline(always)]
pub fn unmask_in_place(buf: &mut [u8], mask: [u8; 4]) {
    #[cfg(target_arch = "x86_64")]
    if buf.len() >= 128 {
        let mut tier = SIMD_TIER.load(Ordering::Relaxed);
        if tier == 0 { tier = detect_simd_tier(); }
        if tier == 3 { unsafe { return unmask_avx512(buf, mask); } }
        if tier == 2 { unsafe { return unmask_avx2(buf, mask); } }
    }
    unmask_scalar(buf, mask);
}

#[cfg(test)]
mod unmask_tests {
    use super::*;

    #[test]
    fn r1_unmask_all_64_offsets_by_lengths_0_to_400() {
        #[repr(align(64))]
        struct Aligned([u8; 640]);
        let mask = [0x13u8, 0x37, 0xa5, 0x5c];
        let mut src = Aligned([0u8; 640]);
        for (idx, b) in src.0.iter_mut().enumerate() {
            *b = ((idx * 37 + 11) & 0xff) as u8;
        }
        let mut buf = Aligned([0u8; 640]);
        let mut expect = Aligned([0u8; 640]);
        for off in 0..64usize {
            for len in 0..=400usize {
                let start = 64 + off;
                let end = start + len;
                expect.0.copy_from_slice(&src.0);
                unmask_scalar(&mut expect.0[start..end], mask);

                buf.0.copy_from_slice(&src.0);
                unmask_in_place(&mut buf.0[start..end], mask);
                assert_eq!(buf.0, expect.0, "unmask_in_place mismatch off={off} len={len}");

                #[cfg(target_arch = "x86_64")]
                if std::is_x86_feature_detected!("avx2") {
                    buf.0.copy_from_slice(&src.0);
                    unsafe { unmask_avx2(&mut buf.0[start..end], mask); }
                    assert_eq!(buf.0, expect.0, "unmask_avx2 mismatch off={off} len={len}");
                }
                #[cfg(target_arch = "x86_64")]
                if std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw") {
                    buf.0.copy_from_slice(&src.0);
                    unsafe { unmask_avx512(&mut buf.0[start..end], mask); }
                    assert_eq!(buf.0, expect.0, "unmask_avx512 mismatch off={off} len={len}");
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn r1_unmask_avx512_guard_page_boundary() {
        if !(std::is_x86_feature_detected!("avx512f") && std::is_x86_feature_detected!("avx512bw")) {
            return;
        }
        let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize };
        let map = unsafe {
            libc::mmap(std::ptr::null_mut(), ps * 2, libc::PROT_READ | libc::PROT_WRITE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0)
        };
        assert_ne!(map, libc::MAP_FAILED);
        assert_eq!(unsafe { libc::mprotect((map as *mut u8).add(ps) as *mut libc::c_void, ps, libc::PROT_NONE) }, 0);
        let mask = [0xde, 0xad, 0xbe, 0xef];
        let base = map as *mut u8;
        // Every length 1..=320 flush against the PROT_NONE guard page must neither fault nor mis-XOR.
        for len in 1..=320usize {
            let slice = unsafe { std::slice::from_raw_parts_mut(base.add(ps - len), len) };
            let mut expect = vec![0u8; len];
            for (i, b) in slice.iter_mut().enumerate() {
                let v = ((i * 29 + 7) & 0xff) as u8;
                *b = v;
                expect[i] = v;
            }
            unmask_scalar(&mut expect, mask);
            unsafe { unmask_avx512(slice, mask); }
            assert_eq!(slice, &expect[..], "guard-page mismatch len={len}");
        }
        unsafe { libc::munmap(map, ps * 2); }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t0_accept_inherits_nodelay_and_local_port_range() {
        let (lfd, addr) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let mut cli = std::net::TcpStream::connect(addr).unwrap();
        // Send 1 byte so TCP_DEFER_ACCEPT hands the socket to accept4 immediately.
        std::io::Write::write_all(&mut cli, b"x").unwrap();
        assert!(poll_in(lfd, 500), "listener did not become readable");
        let (afd, _) = accept_one(lfd).unwrap().expect("accepted socket");
        let (mut nodelay, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        assert_eq!(
            unsafe { libc::getsockopt(afd, libc::IPPROTO_TCP, libc::TCP_NODELAY, &mut nodelay as *mut _ as *mut libc::c_void, &mut len) },
            0
        );
        assert_eq!(nodelay, 1, "accepted TCP socket on Linux must inherit TCP_NODELAY=1 from listener");
        close_raw_fd(afd);
        close_raw_fd(lfd);

        // Full-range IP_LOCAL_PORT_RANGE on outbound sockets (Linux 6.3+ sets [lo..hi], older kernels ignore).
        const IP_LOCAL_PORT_RANGE: libc::c_int = 51;
        for fam in [Family::V4, Family::V6] {
            let Ok(fd) = new_tcp_socket(fam) else { continue };
            set_full_local_port_range(fd, fam);
            let (mut val, mut vlen) = (0u32, 4 as libc::socklen_t);
            let rc = unsafe { libc::getsockopt(fd, libc::IPPROTO_IP, IP_LOCAL_PORT_RANGE, &mut val as *mut _ as *mut libc::c_void, &mut vlen) };
            if rc == 0 {
                let (lo, hi) = ((val & 0xffff) as u16, (val >> 16) as u16);
                assert!(lo >= 1024 && lo < hi, "bad IP_LOCAL_PORT_RANGE ({lo}..{hi}) on {fam:?}");
            } else {
                let e = last_errno();
                assert!(matches!(e, libc::ENOPROTOOPT | libc::EOPNOTSUPP), "unexpected getsockopt errno {e} on {fam:?}");
            }
            close_raw_fd(fd);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s5a_create_splice_pipe_cap_ge_64k() {
        let budget = PipeBudget::with_max(4);
        let p = match create_splice_pipe(&budget) {
            PipeCreate::Created(p) => p,
            _ => panic!("create_splice_pipe failed with open budget"),
        };
        assert!(p.cap() >= 65_536, "F_SETPIPE_SZ return must be >= 65536, got {}", p.cap());
        let actual = unsafe { libc::fcntl(p.wfd(), libc::F_GETPIPE_SZ) };
        assert_eq!(p.cap(), actual as usize, "F_SETPIPE_SZ return must match F_GETPIPE_SZ");
        close_pipe(p, &budget);
        assert_eq!(budget.live(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s5a_parse_udp_gro_cmsg_edge_cases() {
        let make_msg = |buf: &mut [libc::cmsghdr; 8], len: usize| -> libc::msghdr {
            let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
            m.msg_control = buf.as_mut_ptr() as *mut libc::c_void;
            m.msg_controllen = len as _;
            m
        };
        let mut buf: [libc::cmsghdr; 8] = unsafe { std::mem::zeroed() };

        // 1. Null / empty control buffer -> Ok(0).
        let empty: libc::msghdr = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { parse_udp_gro_cmsg(&empty) }, Ok(0));
        let zero_len = make_msg(&mut buf, 0);
        assert_eq!(unsafe { parse_udp_gro_cmsg(&zero_len) }, Ok(0));

        // 2. Valid 4-byte c_int UDP_GRO cmsg (Linux udp_cmsg_recv standard ABI).
        buf = unsafe { std::mem::zeroed() };
        let sp_int = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) } as usize;
        let m_int = make_msg(&mut buf, sp_int);
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m_int);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_GRO;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, 1200);
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_int) }, Ok(1200));

        // 3. Truncated 2-byte UDP_GRO cmsg (kernel ABI always writes 4-byte c_int) -> Err(()).
        buf = unsafe { std::mem::zeroed() };
        let sp_u16 = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) } as usize;
        let m_u16 = make_msg(&mut buf, sp_u16);
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m_u16);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_GRO;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, 1400);
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_u16) }, Err(()));

        // 4. gso_size == 0 -> Ok(0).
        buf = unsafe { std::mem::zeroed() };
        let m_zero = make_msg(&mut buf, sp_int);
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m_zero);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_GRO;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, 0);
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_zero) }, Ok(0));

        // 5. Preceding non-UDP_GRO cmsg followed by valid UDP_GRO cmsg.
        buf = unsafe { std::mem::zeroed() };
        let m_two = make_msg(&mut buf, sp_int * 2);
        unsafe {
            let c1 = libc::CMSG_FIRSTHDR(&m_two);
            (*c1).cmsg_level = libc::IPPROTO_IP;
            (*c1).cmsg_type = libc::IP_TOS;
            (*c1).cmsg_len = libc::CMSG_LEN(1) as _;
            let c2 = libc::CMSG_NXTHDR(&m_two, c1);
            assert!(!c2.is_null());
            (*c2).cmsg_level = libc::SOL_UDP;
            (*c2).cmsg_type = libc::UDP_GRO;
            (*c2).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c2) as *mut libc::c_int, 1350);
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_two) }, Ok(1350));

        // 6. Malformed cmsg_len == 0 -> Err(()) without looping.
        buf = unsafe { std::mem::zeroed() };
        let m_bad0 = make_msg(&mut buf, sp_int);
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_bad0) }, Err(()));

        // 7. Malformed cmsg_len > msg_controllen -> Err(()).
        buf = unsafe { std::mem::zeroed() };
        let m_oob = make_msg(&mut buf, sp_int);
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m_oob);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_GRO;
            (*c).cmsg_len = (sp_int + 16) as _;
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_oob) }, Err(()));

        // 8. Truncated UDP_GRO payload (1 byte) -> Err(()).
        buf = unsafe { std::mem::zeroed() };
        let m_short = make_msg(&mut buf, sp_int);
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&m_short);
            (*c).cmsg_level = libc::SOL_UDP;
            (*c).cmsg_type = libc::UDP_GRO;
            (*c).cmsg_len = libc::CMSG_LEN(1) as _;
        }
        assert_eq!(unsafe { parse_udp_gro_cmsg(&m_short) }, Err(()));

        // 9. Out-of-range c_int (-1 and 70_000) -> Err(()).
        for bad in [-1 as libc::c_int, 70_000] {
            buf = unsafe { std::mem::zeroed() };
            let m_rng = make_msg(&mut buf, sp_int);
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&m_rng);
                (*c).cmsg_level = libc::SOL_UDP;
                (*c).cmsg_type = libc::UDP_GRO;
                (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut libc::c_int, bad);
            }
            assert_eq!(unsafe { parse_udp_gro_cmsg(&m_rng) }, Err(()));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s5a_recv_batch_msg_trunc_empty_and_enable_gro() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.set_nonblocking(true).unwrap();
        enable_udp_gro(rx.as_raw_fd(), true);
        enable_udp_gro(-1, true); // silently ignored on invalid fd
        enable_udp_gro(-1, false); // exercises IPv6 sentinel pin cleanly

        // 1. Empty datagram -> len=0, gso=0, trunc=false.
        // 2. Oversized datagram (4000 B > slot 1024 B) -> MSG_TRUNC -> trunc=true.
        // 3. Normal datagram (500 B <= slot 1024 B) -> len=500, gso=0, trunc=false.
        tx.send(&[]).unwrap();
        tx.send(&vec![0xabu8; 4000]).unwrap();
        tx.send(&vec![0xcdu8; 500]).unwrap();
        let mut buf = vec![0u8; 4 * 1024];
        let mut msgs = [RecvMsg::default(); 4];
        let mut got = Vec::new();
        for _ in 0..10 {
            let n = recv_batch(rx.as_raw_fd(), &mut buf, 1024, &mut msgs).unwrap();
            got.extend_from_slice(&msgs[..n]);
            if got.len() >= 3 { break; }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(got.len(), 3);
        assert_eq!(got[0], RecvMsg { len: 0, gso: 0, trunc: false });
        assert!(got[1].trunc, "oversized datagram must set trunc=true via MSG_TRUNC");
        assert_eq!(got[2], RecvMsg { len: 500, gso: 0, trunc: false });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s6a_gso_errno_classification_and_unsupported_fallback() {
        const { assert!(UDP_GSO_SUPPORTED); }
        for e in [libc::EINVAL, libc::EIO, libc::EOPNOTSUPP, libc::ENOPROTOOPT] {
            assert_eq!(gso_errno_result(e), GsoResult::Unsupported, "errno {e}");
        }
        for e in [libc::EAGAIN, libc::EWOULDBLOCK, libc::EMSGSIZE, libc::ECONNREFUSED, libc::ENOBUFS] {
            assert_eq!(gso_errno_result(e), GsoResult::Fallback, "errno {e}");
        }
        // Connected IPv4 UDP socket with SO_NO_CHECK=1: Linux rejects UDP_SEGMENT with EIO/EINVAL
        // (matching kernel selftests/net/udpgso.c) while plain sendmmsg succeeds normally.
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        tx.set_nonblocking(true).unwrap();
        setsockopt_int(tx.as_raw_fd(), libc::SOL_SOCKET, libc::SO_NO_CHECK, 1).unwrap();
        let buf = [0x42u8; 256];
        assert_eq!(send_gso(tx.as_raw_fd(), &buf, &[(0, 128), (128, 256)], 128), GsoResult::Unsupported);

        // Auto SO_REUSEPORT pre-check must reject an address already held by a SO_REUSEPORT listener.
        let (lfd, bound) = bind_tcp_listener_opts("127.0.0.1:0".parse().unwrap(), 8, true, false).unwrap();
        let err = check_port_available(bound).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrInUse, "expected EADDRINUSE against SO_REUSEPORT listener, got {err}");
        close_raw_fd(lfd);
        assert!(check_port_available(bound).is_ok(), "port should be available once listener closes");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn s6b_zc_cap_cmsg_and_ipv4_ipv6_loopback_errqueue() {
        // 1. CAP_IPC_LOCK (bit 14 = 0x4000) requires init_user_ns uid_map.
        assert!(parse_init_cap("CapEff:\t0000000000004000\n", "         0          0 4294967295\n", 1 << 14));
        assert!(!parse_init_cap("CapEff:\t0000000000004000\n", "         0     100000      65536\n", 1 << 14));
        assert!(!parse_init_cap("CapEff:\t0000000000000000\n", "         0          0 4294967295\n", 1 << 14));

        // 2. parse_zc_errq_cmsg bounds & IPv4/IPv6 decoding.
        let empty: libc::msghdr = unsafe { std::mem::zeroed() };
        let mut out = Vec::new();
        assert!(unsafe { parse_zc_errq_cmsg(&empty, &mut |a, b, c| out.push((a, b, c))) } && out.is_empty());

        let sp = unsafe { libc::CMSG_SPACE(std::mem::size_of::<SockExtendedErr>() as u32) } as usize;
        for (lvl, ty, code, origin, errno, expect) in [
            (libc::IPPROTO_IP, 11, 0u8, 5u8, 0u32, Some((10, 12, false))),
            (libc::IPPROTO_IPV6, 25, 1u8, 5u8, 0u32, Some((u32::MAX, 1, true))),
            (libc::IPPROTO_IP, 11, 0u8, 2u8, 0u32, None), // non-ZC origin ignored
            (libc::IPPROTO_IP, 11, 0u8, 5u8, 1u32, None), // non-zero errno ignored
        ] {
            let mut cbuf: [libc::cmsghdr; 8] = unsafe { std::mem::zeroed() };
            let mut m: libc::msghdr = unsafe { std::mem::zeroed() };
            m.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
            m.msg_controllen = sp as _;
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&m);
                (*c).cmsg_level = lvl;
                (*c).cmsg_type = ty;
                (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<SockExtendedErr>() as u32) as _;
                let ee = SockExtendedErr { ee_errno: errno, ee_origin: origin, ee_type: 0, ee_code: code, ee_pad: 0, ee_info: expect.map_or(1, |x| x.0), ee_data: expect.map_or(2, |x| x.1) };
                std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut SockExtendedErr, ee);
            }
            out.clear();
            assert!(unsafe { parse_zc_errq_cmsg(&m, &mut |a, b, c| out.push((a, b, c))) });
            assert_eq!(out.first().copied(), expect);
        }
        // Truncated cmsg_len must fail closed (`false`).
        let mut cbuf: [libc::cmsghdr; 8] = unsafe { std::mem::zeroed() };
        let mut bad: libc::msghdr = unsafe { std::mem::zeroed() };
        bad.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
        bad.msg_controllen = sp as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&bad);
            (*c).cmsg_level = libc::IPPROTO_IP; (*c).cmsg_type = 11; (*c).cmsg_len = libc::CMSG_LEN(4) as _;
        }
        assert!(!unsafe { parse_zc_errq_cmsg(&bad, &mut |_, _, _| {}) });

        // 3. Live kernel MSG_ZEROCOPY over both IPv4 (`IP_RECVERR`) and IPv6 (`IPV6_RECVERR`) loopback.
        if !probe_so_zerocopy() { return; }
        for bind_addr in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(ls) = std::net::TcpListener::bind(bind_addr) else { continue };
            let addr = ls.local_addr().unwrap();
            let cli = std::net::TcpStream::connect(addr).unwrap();
            let (mut srv, _) = ls.accept().unwrap();
            cli.set_nonblocking(true).unwrap();
            srv.set_nonblocking(true).unwrap();
            set_zerocopy(cli.as_raw_fd()).unwrap();
            let mut zb = ZcBuf::new().unwrap();
            zb.as_mut_slice()[..65536].fill(0x5a);
            match send_zc(cli.as_raw_fd(), &zb.as_slice()[..65536]) {
                ZcSend::Sent(n) => {
                    assert!(n > 0);
                    let (mut got_bytes, mut tmp) = (0usize, [0u8; 16384]);
                    let mut ranges = Vec::new();
                    for _ in 0..50 {
                        if let Ok(r) = std::io::Read::read(&mut srv, &mut tmp) { got_bytes += r; }
                        assert!(!recv_zc_errqueue(cli.as_raw_fd(), |lo, hi, cp| ranges.push((lo, hi, cp))));
                        if got_bytes >= n && !ranges.is_empty() { break; }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    assert_eq!(got_bytes, n);
                    assert_eq!(ranges, vec![(0, 0, true)], "loopback {bind_addr} must report ZC completion with COPIED=true");
                }
                ZcSend::NoBufs => {} // acceptable if test runner has tiny RLIMIT_MEMLOCK
                other => panic!("unexpected send_zc result on {bind_addr}: {other:?}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t3_listener_inherits_nodelay_and_bbr_v4_v6_dualstack_reuseport() {
        use std::io::Write;
        assert!(!listener_inherits_bbr(-1), "invalid fd must return false");
        let bbr = bbr_available();
        let assert_child = |afd: RawFd, label: &str| {
            let (mut nodelay, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
            assert_eq!(
                unsafe { libc::getsockopt(afd, libc::IPPROTO_TCP, libc::TCP_NODELAY, &mut nodelay as *mut _ as *mut libc::c_void, &mut len) },
                0, "{label}: getsockopt TCP_NODELAY failed"
            );
            assert_eq!(nodelay, 1, "{label}: accepted child must inherit TCP_NODELAY=1");
            if bbr {
                assert!(listener_inherits_bbr(afd), "{label}: accepted child must inherit TCP_CONGESTION=bbr with zero per-accept setsockopt");
            }
        };

        // 1. IPv4, IPv6-only, and dual-stack ([::] with both IPv6 and IPv4-mapped clients).
        for (bind_s, peers, label) in [
            ("127.0.0.1:0", vec!["127.0.0.1"], "ipv4"),
            ("[::1]:0", vec!["::1"], "ipv6"),
            ("[::]:0", vec!["::1", "127.0.0.1"], "dualstack"),
        ] {
            let Ok((lfd, bound)) = bind_tcp_listener_opts(bind_s.parse().unwrap(), 16, false, bbr) else { continue };
            if bbr { assert!(listener_inherits_bbr(lfd), "{label}: listener must hold bbr"); }
            for p in peers {
                let target: SocketAddr = (p.parse::<IpAddr>().unwrap(), bound.port()).into();
                let Ok(mut cli) = std::net::TcpStream::connect(target) else { continue };
                cli.write_all(b"x").unwrap();
                assert!(poll_in(lfd, 500), "{label}/{p}: listener did not wake");
                let (afd, _) = accept_one(lfd).unwrap().expect("accepted socket");
                assert_child(afd, &format!("{label}/{p}"));
                close_raw_fd(afd);
            }
            close_raw_fd(lfd);
        }

        // 2. SO_REUSEPORT: every listener binds with BBR + TCP_NODELAY and all accepted children inherit both.
        let (l0, bound) = bind_tcp_listener_opts("127.0.0.1:0".parse().unwrap(), 16, true, bbr).unwrap();
        let (l1, _) = bind_tcp_listener_opts(bound, 16, true, bbr).unwrap();
        if bbr { assert!(listener_inherits_bbr(l0) && listener_inherits_bbr(l1)); }
        for _ in 0..8 {
            let mut cli = std::net::TcpStream::connect(bound).unwrap();
            cli.write_all(b"x").unwrap();
            let afd = loop {
                if let Some((fd, _)) = accept_one(l0).unwrap() { break fd; }
                if let Some((fd, _)) = accept_one(l1).unwrap() { break fd; }
                std::thread::sleep(std::time::Duration::from_millis(1));
            };
            assert_child(afd, "reuseport");
            close_raw_fd(afd);
        }
        close_raw_fd(l1);
        close_raw_fd(l0);
    }

    #[test]
    fn t1_meminfo_recycle_wan_autotuned_and_bloated() {
        let wan = Ipv4Addr::new(198, 18, 1, 1);
        let lo = Ipv4Addr::LOCALHOST;
        // Empirically observed Linux 7.0 SO_MEMINFO on non-loopback local (MTU 65536) and 40 ms WAN browse/upload:
        assert!(meminfo_recycle_ok_raw(&[0, 204_122, 0, 2_626_560, 0, 0], wan), "local non-loopback 198.18.1.1 must recycle");
        assert!(meminfo_recycle_ok_raw(&[0, 290_735, 14, 87_040, 0, 0], wan), "40ms WAN 32K browse with qdisc pure ACKs must recycle");
        assert!(meminfo_recycle_ok_raw(&[0, 864_938, 12, 87_040, 0, 0], wan), "40ms WAN 128K browse must recycle");
        assert!(meminfo_recycle_ok_raw(&[0, 131_072, 2, 966_144, 0, 0], wan), "40ms WAN 1M upload must recycle");
        assert!(meminfo_recycle_ok_raw(&[0, 267_345, 0, 2_626_560, 0, 0], lo), "loopback 128K browse must recycle");
        // Reject >1 MiB autotuned rcvbuf, >4 MiB non-loopback sndbuf, unread RX, unsent TX, or large non-ACK wmem_alloc:
        assert!(!meminfo_recycle_ok_raw(&[0, 1_500_000, 0, 87_040, 0, 0], wan), ">1 MiB autotuned rcvbuf must abort");
        assert!(!meminfo_recycle_ok_raw(&[0, 5_058_240, 162, 87_040, 0, 0], wan), "4.8 MiB autotuned rcvbuf must abort");
        assert!(!meminfo_recycle_ok_raw(&[0, 18_034_962, 490, 87_040, 0, 0], wan), "17 MiB autotuned rcvbuf must abort");
        assert!(!meminfo_recycle_ok_raw(&[0, 131_072, 0, 5_000_000, 0, 0], wan), "bloated non-loopback sndbuf must abort");
        assert!(!meminfo_recycle_ok_raw(&[1, 131_072, 0, 87_040, 0, 0], wan), "unread rmem_alloc must abort");
        assert!(!meminfo_recycle_ok_raw(&[0, 131_072, 0, 87_040, 0, 1], wan), "unsent wmem_queued must abort");
        assert!(!meminfo_recycle_ok_raw(&[0, 131_072, 8192, 87_040, 0, 0], wan), "stale TX skb wmem_alloc must abort");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t1_udp_single_and_multi_send_recv_batch() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.set_nonblocking(true).unwrap();
        tx.set_nonblocking(true).unwrap();

        // Empty batch = 0, single datagram fast path (normal + 0-byte), and multi-datagram batch.
        let payload = [0x33u8; 200];
        assert_eq!(send_batch(tx.as_raw_fd(), &payload, &[]).unwrap(), 0);
        assert_eq!(send_batch(tx.as_raw_fd(), &payload, &[(0, 64)]).unwrap(), 1);
        assert_eq!(send_batch(tx.as_raw_fd(), &payload, &[(0, 0)]).unwrap(), 1);
        assert_eq!(send_batch(tx.as_raw_fd(), &payload, &[(0, 100), (100, 200)]).unwrap(), 2);

        let mut buf = vec![0u8; 4 * 512];
        let mut one = [RecvMsg::default(); 1];
        let mut got = Vec::new();
        for _ in 0..20 {
            let n = recv_batch(rx.as_raw_fd(), &mut buf, 512, &mut one).unwrap();
            if n == 1 { got.push(one[0]); if got.len() == 2 { break; } }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(got, vec![RecvMsg { len: 64, gso: 0, trunc: false }, RecvMsg { len: 0, gso: 0, trunc: false }]);

        let mut two = [RecvMsg::default(); 2];
        let mut got2 = Vec::new();
        for _ in 0..20 {
            let n = recv_batch(rx.as_raw_fd(), &mut buf, 512, &mut two).unwrap();
            got2.extend_from_slice(&two[..n]);
            if got2.len() == 2 { break; }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        assert_eq!(got2, vec![RecvMsg { len: 100, gso: 0, trunc: false }; 2]);
        assert_eq!(recv_batch(rx.as_raw_fd(), &mut buf, 512, &mut one).unwrap(), 0, "EAGAIN on cnt==1 must return 0");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn b1_set_rcvbuf_doubles_and_locked_target_never_pools() {
        use crate::io::{epoll::EpollEngine, Engine, Release, Released};
        let (lfd, bound) = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        let fd = new_tcp_socket(Family::V4).unwrap();
        set_rcvbuf(fd, 256 * 1024).unwrap();
        let (mut got, mut len) = (0 as libc::c_int, std::mem::size_of::<libc::c_int>() as libc::socklen_t);
        assert_eq!(unsafe { libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &mut got as *mut _ as *mut libc::c_void, &mut len) }, 0);
        let rmem_max = std::fs::read_to_string("/proc/sys/net/core/rmem_max").ok().and_then(|s| s.trim().parse::<i32>().ok()).unwrap_or(212_992);
        let want = (128 * 1024).min(rmem_max) * 2;
        assert_eq!(got, want, "SO_RCVBUF half-value must produce target sk_rcvbuf={want}, got {got}");
        close_raw_fd(fd);

        // Passing dst=None on rate-clamped sockets guarantees EpollEngine never pools a SOCK_RCVBUF_LOCK fd.
        let mut eng = EpollEngine::new(PipeBudget::with_max(4)).unwrap();
        let t = eng.target_open(Family::V4, None).unwrap();
        set_rcvbuf(t.fd(), 256 * 1024).unwrap();
        let _ = connect_nonblocking(t.fd(), bound);
        let released = eng.target_release(t, Release::Recycle);
        assert_ne!(released, Released::Pooled);
        assert_ne!(released, Released::PooledSwapped);
        assert_eq!(eng.pool_len(), 0);
        close_raw_fd(lfd);
    }

    #[test]
    fn t2_send_batch_and_gso_reject_oob_and_inverted_ranges() {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.connect(tx.local_addr().unwrap()).unwrap();
        tx.connect(rx.local_addr().unwrap()).unwrap();
        rx.set_nonblocking(true).unwrap();
        tx.set_nonblocking(true).unwrap();

        let buf = [0x42u8; 16];
        for bad in [
            &[(0u32, 17u32)][..],
            &[(20, 24)][..],
            &[(10, 5)][..],
            &[(0, u32::MAX)][..],
            &[(0, 8), (8, 17)][..],
            &[(0, 8), (9, 8)][..],
            &[(0, 8), (20, 20)][..],
        ] {
            let err = send_batch(tx.as_raw_fd(), &buf, bad).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "send_batch bad={bad:?}");
            #[cfg(target_os = "linux")]
            assert_eq!(send_gso(tx.as_raw_fd(), &buf, bad, 8), GsoResult::Fallback, "send_gso bad={bad:?}");
        }
        // Nothing should have been transmitted by any rejected batch.
        let mut tmp = [0u8; 32];
        assert!(matches!(rx.recv(&mut tmp), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        // Valid boundary range including empty slice at buf.len() succeeds.
        assert_eq!(send_batch(tx.as_raw_fd(), &buf, &[(0, 8), (16, 16)]).unwrap(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t2_connect_unix_eagain_and_init_local_port_range() {
        init_local_port_range();
        let path = std::env::temp_dir().join(format!("fw-t2-uconn-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let (sa, len) = unix_sockaddr(path.as_os_str().as_encoded_bytes()).unwrap();
        let lfd = open_socket(libc::AF_UNIX, libc::SOCK_STREAM).unwrap();
        assert_eq!(unsafe { libc::bind(lfd, &sa as *const _ as *const libc::sockaddr, len) }, 0);
        assert_eq!(unsafe { libc::listen(lfd, 1) }, 0);

        let pstr = path.to_str().unwrap();
        let mut opened = Vec::new();
        let mut saw_eagain = false;
        for _ in 0..32 {
            match connect_unix_nonblocking(pstr) {
                Ok((fd, true)) => opened.push(fd),
                Ok((fd, false)) => {
                    opened.push(fd);
                    panic!("connect_unix_nonblocking must never treat full AF_UNIX backlog EAGAIN as pending");
                }
                Err(e) if e.raw_os_error() == Some(libc::EAGAIN) => {
                    saw_eagain = true;
                    break;
                }
                Err(e) => panic!("unexpected AF_UNIX connect error: {e}"),
            }
        }
        for fd in opened { close_raw_fd(fd); }
        close_raw_fd(lfd);
        let _ = std::fs::remove_file(&path);
        assert!(saw_eagain, "expected EAGAIN once AF_UNIX backlog=1 filled");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t2_tcp_info_decodes_bytes_acked_on_loopback() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let mut cli = TcpStream::connect(addr).unwrap();
        let (mut srv, _) = l.accept().unwrap();
        let b0 = tcp_info(srv.as_raw_fd()).unwrap().bytes_acked;
        let payload = vec![0x5au8; 32 * 1024];
        srv.write_all(&payload).unwrap();
        let mut got = vec![0u8; payload.len()];
        cli.read_exact(&mut got).unwrap();
        // Wait briefly for loopback ACK processing if needed.
        let mut b1 = tcp_info(srv.as_raw_fd()).unwrap().bytes_acked;
        for _ in 0..20 {
            if b1.wrapping_sub(b0) >= payload.len() as u64 { break; }
            std::thread::sleep(std::time::Duration::from_millis(2));
            b1 = tcp_info(srv.as_raw_fd()).unwrap().bytes_acked;
        }
        assert!(b1.wrapping_sub(b0) >= payload.len() as u64, "bytes_acked delta={} < {}", b1.wrapping_sub(b0), payload.len());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t3_scratch_arena_lazy_resident_pages() {
        let mut arena = ScratchArena::new().unwrap();
        let pg = (page_size() as usize).max(4096);
        let npages = SCRATCH_LEN / pg;
        let mut vec = vec![0u8; npages];
        let rc = unsafe { libc::mincore(arena.as_slice().as_ptr() as *mut libc::c_void, SCRATCH_LEN, vec.as_mut_ptr()) };
        assert_eq!(rc, 0, "mincore failed");
        let res_before = vec.iter().filter(|&&b| (b & 1) != 0).count();
        assert_eq!(res_before, 0, "fresh ScratchArena must fault 0 physical pages");
        arena.as_mut_slice()[160] = 0x5a;
        vec.fill(0);
        let rc2 = unsafe { libc::mincore(arena.as_slice().as_ptr() as *mut libc::c_void, SCRATCH_LEN, vec.as_mut_ptr()) };
        assert_eq!(rc2, 0, "mincore after touch failed");
        let res_after = vec.iter().filter(|&&b| (b & 1) != 0).count();
        assert!((1..=2).contains(&res_after), "single small touch must fault 1 page (not 2 MiB THP), got {res_after}");
    }
}
