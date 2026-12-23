//! TCP target server for wbench (pointer 30.01).
use crate::{SinkMode, SourceMode, TargetMode};
use std::io::{self, ErrorKind};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use tokio::io::Interest;

const SHARDS: usize = 16;
#[cfg(target_os = "linux")]
const SENDFILE_SIZE: usize = 256 * 1024 * 1024;
#[cfg(target_os = "linux")]
const SENDFILE_STRIDE: u64 = 4 * 1024 * 1024;
#[cfg(target_os = "linux")]
const FAST_LOOP_BATCH: usize = 16;

pub struct TargetCfg {
    pub bind: String,
    pub port: u16,
    pub mode: TargetMode,
    pub chunk: usize,
    pub report: u64,
    pub verify: bool,
    pub source_mode: SourceMode,
    pub sink_mode: SinkMode,
    pub stats_port: Option<u16>,
}

#[repr(align(64))]
#[derive(Default)]
struct Shard {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl Shard {
    #[inline]
    fn add_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Relaxed);
    }

    #[inline]
    fn add_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Relaxed);
    }
}

struct Counters {
    shards: [Shard; SHARDS],
    conns: AtomicU64,
    next_id: AtomicU64,
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Shard::default()),
            conns: AtomicU64::new(0),
            next_id: AtomicU64::new(0),
        }
    }
}

impl Counters {
    fn total_in(&self) -> u64 {
        self.shards.iter().map(|s| s.bytes_in.load(Relaxed)).sum()
    }

    fn total_out(&self) -> u64 {
        self.shards.iter().map(|s| s.bytes_out.load(Relaxed)).sum()
    }

    #[inline]
    fn shard(&self, id: u64) -> &Shard {
        &self.shards[(id as usize) & (SHARDS - 1)]
    }
}

#[cfg(target_os = "linux")]
struct SourceFile {
    fd: OwnedFd,
    len: u64,
}

#[cfg(target_os = "linux")]
impl SourceFile {
    /// Allocate a backing file filled with distinct non-zero 8-byte words across every page
    /// so copy-path servers are never flattered by zero-page sharing or KSM deduplication.
    fn new(size: usize) -> io::Result<Self> {
        let fd = create_backing_fd()?;
        let mut buf = vec![0u8; 1024 * 1024];
        let mut state: u64 = 0x243F_6A88_85A3_08D3;
        let mut written = 0usize;
        while written < size {
            let chunk = (size - written).min(buf.len());
            let mut off = 0;
            while off + 8 <= chunk {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                let word = (state ^ (state >> 32)) | 0x0101_0101_0101_0101;
                buf[off..off + 8].copy_from_slice(&word.to_le_bytes());
                off += 8;
            }
            for b in &mut buf[off..chunk] {
                *b = 0x5A;
            }
            let mut pos = 0;
            while pos < chunk {
                let r = unsafe { libc::write(fd.as_raw_fd(), buf[pos..chunk].as_ptr().cast(), chunk - pos) };
                if r < 0 {
                    let e = io::Error::last_os_error();
                    if e.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(e);
                }
                if r == 0 {
                    return Err(io::Error::new(ErrorKind::WriteZero, "short write initializing source file"));
                }
                pos += r as usize;
            }
            written += chunk;
        }
        Ok(Self { fd, len: size as u64 })
    }
}

#[cfg(target_os = "linux")]
fn create_backing_fd() -> io::Result<OwnedFd> {
    let name = std::ffi::CString::new("wbench-src").expect("cstr");
    let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
    if raw >= 0 {
        return Ok(unsafe { OwnedFd::from_raw_fd(raw) });
    }
    // Fallback: unlinked file in /dev/shm or temp_dir if memfd_create is unavailable.
    let pid = std::process::id();
    let seq = BACKING_SEQ.fetch_add(1, Relaxed);
    for dir in [std::path::Path::new("/dev/shm"), std::env::temp_dir().as_path()] {
        let path = dir.join(format!("wbench-src-{pid}-{seq}.bin"));
        if let Ok(file) = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path) {
            let _ = std::fs::remove_file(&path);
            return Ok(OwnedFd::from(file));
        }
    }
    Err(io::Error::last_os_error())
}

#[cfg(target_os = "linux")]
static BACKING_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
fn sendfile_once(sock_fd: RawFd, file_fd: RawFd, off: &mut libc::off_t, count: usize) -> io::Result<usize> {
    loop {
        let r = unsafe { libc::sendfile(sock_fd, file_fd, off, count) };
        if r >= 0 {
            return Ok(r as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(e);
    }
}

#[cfg(target_os = "linux")]
fn recv_trunc_once(sock_fd: RawFd, len: usize) -> io::Result<usize> {
    loop {
        let r = unsafe { libc::recv(sock_fd, std::ptr::null_mut(), len, libc::MSG_TRUNC | libc::MSG_DONTWAIT) };
        if r >= 0 {
            return Ok(r as usize);
        }
        let e = io::Error::last_os_error();
        if e.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(e);
    }
}

#[cfg(not(target_os = "linux"))]
struct SourceFile;

#[derive(Clone)]
struct RunCtx {
    mode: TargetMode,
    chunk: usize,
    verify: bool,
    source_mode: SourceMode,
    sink_mode: SinkMode,
    source_file: Option<Arc<SourceFile>>,
    c: Arc<Counters>,
}

pub async fn serve(cfg: TargetCfg) -> io::Result<()> {
    if cfg.verify && !matches!(cfg.mode, TargetMode::Source | TargetMode::Sink) {
        return Err(io::Error::other("--verify needs --mode source or sink (60.15 T06)"));
    }
    if cfg.source_mode == SourceMode::Sendfile && cfg.mode != TargetMode::Source {
        return Err(io::Error::other("--source-mode sendfile / --sendfile requires --mode source"));
    }
    if cfg.sink_mode == SinkMode::Trunc && cfg.mode != TargetMode::Sink {
        return Err(io::Error::other("--sink-mode trunc / --discard-sink requires --mode sink"));
    }
    if cfg.verify && cfg.source_mode == SourceMode::Sendfile {
        return Err(io::Error::other("--verify cannot be combined with --source-mode sendfile"));
    }
    if cfg.verify && cfg.sink_mode == SinkMode::Trunc {
        return Err(io::Error::other("--verify cannot be combined with --sink-mode trunc"));
    }
    if cfg.mode == TargetMode::UdpEcho {
        return serve_udp(&cfg.bind, cfg.port).await;
    }

    let source_file = if cfg.mode == TargetMode::Source && cfg.source_mode == SourceMode::Sendfile {
        #[cfg(target_os = "linux")]
        {
            Some(Arc::new(SourceFile::new(SENDFILE_SIZE)?))
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err(io::Error::new(ErrorKind::Unsupported, "--source-mode sendfile requires Linux"));
        }
    } else {
        None
    };

    #[cfg(not(target_os = "linux"))]
    if cfg.mode == TargetMode::Sink && cfg.sink_mode == SinkMode::Trunc {
        return Err(io::Error::new(ErrorKind::Unsupported, "--sink-mode trunc requires Linux"));
    }

    let c = Arc::new(Counters::default());

    if let Some(sp) = cfg.stats_port {
        let saddr: std::net::SocketAddr = tokio::net::lookup_host((cfg.bind.as_str(), sp)).await?.next().expect("stats bind addr");
        let s = if saddr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
        s.set_reuseaddr(true)?;
        s.bind(saddr)?;
        let sl = s.listen(128)?;
        let sc = c.clone();
        tokio::spawn(serve_stats(sl, sc));
    }

    // Several SO_REUSEPORT listeners with a deep backlog: one accept loop (backlog 1024) overflowed
    // under churn and added 1 s SYN-retransmit tails to every server's numbers.
    let addr: std::net::SocketAddr = tokio::net::lookup_host((cfg.bind.as_str(), cfg.port)).await?.next().expect("bind addr");
    let acceptors = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let mut listeners = Vec::new();
    for _ in 0..acceptors {
        let s = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
        s.set_reuseaddr(true)?;
        s.set_reuseport(true)?;
        s.bind(addr)?;
        listeners.push(s.listen(65535)?);
    }
    eprintln!(
        "wbench target: {:?} on {}:{} chunk={} acceptors={}{}{}{}{}",
        cfg.mode,
        cfg.bind,
        cfg.port,
        cfg.chunk,
        acceptors,
        if cfg.verify { " verify" } else { "" },
        if cfg.mode == TargetMode::Source && cfg.source_mode == SourceMode::Sendfile { " source=sendfile" } else { "" },
        if cfg.mode == TargetMode::Sink && cfg.sink_mode == SinkMode::Trunc { " sink=trunc" } else { "" },
        cfg.stats_port.map(|p| format!(" stats_port={p}")).unwrap_or_default(),
    );
    if cfg.report > 0 {
        let c = c.clone();
        let report = cfg.report;
        tokio::spawn(async move {
            let mut last = (0u64, 0u64);
            let mut tick = tokio::time::interval(Duration::from_millis(report));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            tick.tick().await;
            loop {
                tick.tick().await;
                let now = (c.total_in(), c.total_out());
                let mib = |b: u64| b as f64 / (1024.0 * 1024.0) / (report as f64 / 1000.0);
                // cum_in/cum_out = cumulative bytes since start, for exact windowed rates (30.03 wispmark.py)
                eprintln!(
                    "target: conns={} in={:.1} MiB/s out={:.1} MiB/s cum_in={} cum_out={}",
                    c.conns.load(Relaxed),
                    mib(now.0 - last.0),
                    mib(now.1 - last.1),
                    now.0,
                    now.1
                );
                last = now;
            }
        });
    }

    let ctx = Arc::new(RunCtx {
        mode: cfg.mode,
        chunk: cfg.chunk,
        verify: cfg.verify,
        source_mode: cfg.source_mode,
        sink_mode: cfg.sink_mode,
        source_file,
        c,
    });
    let mut tasks = Vec::new();
    for listener in listeners {
        let ctx = ctx.clone();
        tasks.push(tokio::spawn(accept_loop(listener, ctx)));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

async fn serve_stats(listener: TcpListener, c: Arc<Counters>) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let _ = sock.set_nodelay(true);
        let line = format!(
            "{{\"cum_in\":{},\"cum_out\":{},\"conns\":{}}}\n",
            c.total_in(),
            c.total_out(),
            c.conns.load(Relaxed),
        );
        let _ = sock.write_all(line.as_bytes()).await;
    }
}

async fn accept_loop(listener: TcpListener, ctx: Arc<RunCtx>) {
    loop {
        let (sock, _) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                // EMFILE etc.: back off instead of spinning.
                eprintln!("target accept: {e}");
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let _ = sock.set_nodelay(true);
        let ctx = ctx.clone();
        let conn_id = ctx.c.next_id.fetch_add(1, Relaxed);
        ctx.c.conns.fetch_add(1, Relaxed);
        tokio::spawn(async move {
            let r = if ctx.verify {
                handle_verify(sock, ctx.mode, ctx.chunk, &ctx.c, conn_id).await
            } else {
                handle(sock, &ctx, conn_id).await
            };
            if let (true, Err(e)) = (ctx.verify, r) {
                eprintln!("target verify: {e}"); // a broken verify stream must be visible (the client counts it too)
            }
            ctx.c.conns.fetch_sub(1, Relaxed);
        });
    }
}

async fn handle(mut sock: TcpStream, ctx: &RunCtx, conn_id: u64) -> io::Result<()> {
    let tc = ctx.c.shard(conn_id);
    let chunk = ctx.chunk;
    match ctx.mode {
        TargetMode::Echo => {
            let mut buf = vec![0u8; chunk];
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                tc.add_in(n as u64);
                sock.write_all(&buf[..n]).await?;
                tc.add_out(n as u64);
            }
        }
        TargetMode::Sink => {
            #[cfg(target_os = "linux")]
            if ctx.sink_mode == SinkMode::Trunc {
                return handle_sink_trunc(sock, chunk, tc).await;
            }
            let mut buf = vec![0u8; chunk.max(256 * 1024)];
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                tc.add_in(n as u64);
            }
        }
        TargetMode::UdpEcho => unreachable!("UDP has its own loop (serve_udp)"),
        TargetMode::Reply => {
            // 20.19: [u32 LE response_len][u32 LE request_len] + padding -> response_len zero bytes
            let mut buf = vec![0u8; chunk.max(65536)];
            let zeros = vec![0u8; chunk];
            let (mut hdr, mut hl, mut skip) = ([0u8; 8], 0usize, 0usize);
            let mut resp = 0usize;
            loop {
                let n = sock.read(&mut buf).await?;
                if n == 0 {
                    return Ok(());
                }
                tc.add_in(n as u64);
                let mut p = &buf[..n];
                while !p.is_empty() {
                    if skip > 0 {
                        let k = skip.min(p.len());
                        skip -= k;
                        p = &p[k..];
                    } else {
                        let k = (8 - hl).min(p.len());
                        hdr[hl..hl + k].copy_from_slice(&p[..k]);
                        hl += k;
                        p = &p[k..];
                        if hl < 8 {
                            continue;
                        }
                        hl = 0;
                        resp = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                        skip = (u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize).saturating_sub(8);
                    }
                    if skip == 0 {
                        let mut left = resp;
                        while left > 0 {
                            let w = left.min(zeros.len());
                            sock.write_all(&zeros[..w]).await?;
                            tc.add_out(w as u64);
                            left -= w;
                            // Without this, each bulk body holds the thread for tokio's 128-write budget and small
                            // replies wait about 5 ms in the target: browse + --bulk then measures the target.
                            if left > 0 {
                                tokio::task::yield_now().await;
                            }
                        }
                    }
                }
            }
        }
        TargetMode::Source => {
            #[cfg(target_os = "linux")]
            if ctx.source_mode == SourceMode::Sendfile {
                let sf = ctx.source_file.as_ref().expect("source_file initialized for sendfile mode");
                return handle_source_sendfile(sock, sf, chunk, conn_id, tc).await;
            }
            let buf = vec![0u8; chunk];
            let (mut rd, mut wr) = sock.split();
            // Stop writing once the peer closes (read side hits EOF / error).
            let mut sink = [0u8; 4096];
            loop {
                tokio::select! {
                    r = rd.read(&mut sink) => {
                        match r { Ok(0) | Err(_) => return Ok(()), Ok(n) => { tc.add_in(n as u64); } }
                    }
                    r = wr.write(&buf) => {
                        let n = r?;
                        tc.add_out(n as u64);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn handle_source_sendfile(
    sock: TcpStream,
    file: &SourceFile,
    chunk: usize,
    conn_id: u64,
    tc: &Shard,
) -> io::Result<()> {
    let send_chunk = chunk.max(2 * 1024 * 1024);
    let mut off: libc::off_t = (conn_id.wrapping_mul(SENDFILE_STRIDE) % file.len) as libc::off_t;
    let mut drain_buf = [0u8; 4096];
    let sock_fd = sock.as_raw_fd();
    let file_fd = file.fd.as_raw_fd();
    loop {
        let ready = sock.ready(Interest::WRITABLE | Interest::READABLE).await?;
        if ready.is_readable() || ready.is_read_closed() {
            loop {
                match sock.try_read(&mut drain_buf) {
                    Ok(0) => return Ok(()),
                    Ok(n) => tc.add_in(n as u64),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => return Ok(()),
                }
            }
            if ready.is_read_closed() {
                return Ok(());
            }
        }
        if ready.is_writable() {
            for _ in 0..FAST_LOOP_BATCH {
                if off as u64 >= file.len {
                    off = 0;
                }
                let rem = (file.len - off as u64) as usize;
                let want = send_chunk.min(rem);
                match sock.try_io(Interest::WRITABLE, || sendfile_once(sock_fd, file_fd, &mut off, want)) {
                    Ok(0) => return Ok(()),
                    Ok(n) => tc.add_out(n as u64),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            tokio::task::consume_budget().await;
        }
    }
}

#[cfg(target_os = "linux")]
async fn handle_sink_trunc(sock: TcpStream, chunk: usize, tc: &Shard) -> io::Result<()> {
    let discard_chunk = chunk.max(1024 * 1024);
    let sock_fd = sock.as_raw_fd();
    loop {
        let ready = sock.ready(Interest::READABLE).await?;
        if ready.is_readable() || ready.is_read_closed() {
            for _ in 0..FAST_LOOP_BATCH {
                match sock.try_io(Interest::READABLE, || recv_trunc_once(sock_fd, discard_chunk)) {
                    Ok(0) => return Ok(()),
                    Ok(n) => tc.add_in(n as u64),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e),
                }
            }
            tokio::task::consume_budget().await;
        }
    }
}

/// 60.15 T06 (bench/src/verify.rs): read HELLO, then send pattern (source) or check incoming pattern (sink) until
/// the client's END; answer with our END (bytes sent, bytes received, content errors) and close.
async fn handle_verify(mut sock: TcpStream, mode: TargetMode, chunk: usize, c: &Counters, conn_id: u64) -> io::Result<()> {
    use crate::verify;
    let tc = c.shard(conn_id);
    let mut h = [0u8; verify::HELLO_LEN];
    // a client without --verify (or a lost first DATA) must not hang this stream silently
    tokio::time::timeout(Duration::from_secs(15), sock.read_exact(&mut h))
        .await
        .map_err(|_| io::Error::other("no HELLO within 15 s (client without --verify?)"))??;
    tc.add_in(h.len() as u64);
    let key = verify::parse_hello(&h).ok_or_else(|| io::Error::other("no HELLO at the start of the stream"))?;
    let mut rx = verify::Rx::new(key);
    // source only reads the client's END: a small buffer (thousands of streams)
    let mut rbuf = vec![0u8; if mode == TargetMode::Source { 4096 } else { chunk.max(256 * 1024) }];
    let mut wbuf = vec![0u8; if mode == TargetMode::Source { chunk } else { 0 }];
    let mut sent = 0u64;
    let (mut rd, mut wr) = sock.split();
    while rx.end.is_none() {
        let n = if mode == TargetMode::Source {
            verify::fill(key, sent, &mut wbuf); // regenerated from `sent` every time: a partial write leaves no gap
            tokio::select! {
                r = rd.read(&mut rbuf) => Some(r?),
                r = wr.write(&wbuf) => {
                    let n = r?;
                    sent += n as u64;
                    tc.add_out(n as u64);
                    None
                }
            }
        } else {
            Some(rd.read(&mut rbuf).await?)
        };
        match n {
            Some(0) => return Err(io::Error::other(format!("stream ended without END after {} pattern bytes", rx.off))),
            Some(n) => {
                tc.add_in(n as u64);
                rx.feed(&rbuf[..n]);
            }
            None => {}
        }
    }
    let end = verify::End { sent, received: rx.off, errs: rx.errs };
    wr.write_all(&end.bytes()).await?;
    tc.add_out(verify::END_LEN as u64);
    wr.shutdown().await?;
    // wait for the client's side to close (the Wisp server closes the target socket after the stream's CLOSE)
    let _ = tokio::time::timeout(Duration::from_secs(30), async { while rd.read(&mut rbuf).await.is_ok_and(|n| n > 0) {} }).await;
    Ok(())
}

/// 20.16 UDP echo target: a few tasks share one socket, each datagram goes back to its sender.
async fn serve_udp(bind: &str, port: u16) -> io::Result<()> {
    let sock = Arc::new(UdpSocket::bind((bind, port)).await?);
    eprintln!("wbench target: UdpEcho on {bind}:{port}");
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let sock = sock.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else { continue };
                let _ = sock.send_to(&buf[..n], peer).await;
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sharded_counters_sum_across_shards() {
        let c = Counters::default();
        c.shard(0).add_in(100);
        c.shard(0).add_out(200);
        c.shard(1).add_in(300);
        c.shard(17).add_out(50);
        assert_eq!(c.total_in(), 400);
        assert_eq!(c.total_out(), 250);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn source_file_has_distinct_nonzero_pages() {
        const { assert!(SENDFILE_SIZE >= 256 * 1024 * 1024) };
        let sf = SourceFile::new(64 * 1024).expect("source file");
        let mut data = vec![0u8; 64 * 1024];
        let r = unsafe { libc::pread(sf.fd.as_raw_fd(), data.as_mut_ptr().cast(), data.len(), 0) };
        assert_eq!(r, data.len() as isize);
        assert!(data.iter().all(|&b| b != 0), "source file must not contain zero bytes");
        let mut pages = std::collections::HashSet::new();
        for p in data.as_chunks::<4096>().0 {
            assert!(pages.insert(p.to_vec()), "duplicate 4 KiB page in source file");
        }
        assert_eq!(pages.len(), 16);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn linux_sendfile_and_recv_trunc_roundtrip() {
        let sf = Arc::new(SourceFile::new(256 * 1024).expect("source file"));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let c = Arc::new(Counters::default());
        let c2 = c.clone();
        let sf2 = sf.clone();

        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.expect("accept");
            let tc = c2.shard(0);
            let _ = handle_source_sendfile(sock, &sf2, 65536, 0, tc).await;
        });

        let client = TcpStream::connect(addr).await.expect("connect");
        let mut read_total = 0usize;
        let target_bytes = 2 * 1024 * 1024;
        while read_total < target_bytes {
            client.ready(Interest::READABLE).await.expect("ready");
            match client.try_io(Interest::READABLE, || recv_trunc_once(client.as_raw_fd(), 256 * 1024)) {
                Ok(0) => break,
                Ok(n) => read_total += n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("recv_trunc failed: {e}"),
            }
        }
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(5), srv).await;
        assert!(read_total >= target_bytes, "read_total={read_total}");
        assert!(c.total_out() >= target_bytes as u64, "total_out={}", c.total_out());
    }
}
