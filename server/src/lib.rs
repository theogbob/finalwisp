//! finalwisp v2 library root.

pub mod config;
pub mod dns;
pub mod core;
pub mod io;
pub mod limits;
pub mod log;
pub mod metrics;
pub mod policy;
pub mod proto;
pub mod tls;
pub mod upstream;

#[cfg(test)]
mod m0_echo {
    use std::collections::VecDeque;
    use std::io as stdio;
    use std::net::SocketAddr;
    use std::os::unix::io::RawFd;
    use std::time::Duration;

    use crate::io::sock::{self, ReadOutcome};
    use crate::io::{Dir, Engine, Ev, Kind, Ready, Slot, SlotKind};

    /// Minimal M0 raw TCP echo server generic over `E: Engine`.
    pub struct RawEchoServer<E: Engine> {
    pub engine: E,
    lfd: RawFd,
    lslot: Slot,
    conns: Vec<Option<EchoConn>>,
    ready_ring: VecDeque<usize>,
    events: Vec<Ready>,
    scratch: Vec<u8>,
    pub paused_read_limit: usize,
}

struct EchoConn {
    fd: RawFd,
    slot: Slot,
    buf: Vec<u8>,
    off: usize,
    read_paused: bool,
    read_pending: bool,
    peer_eof: bool,
    in_ring: bool,
}

impl<E: Engine> RawEchoServer<E> {
    pub fn bind(mut engine: E, addr: SocketAddr) -> stdio::Result<(Self, SocketAddr)> {
        let (lfd, bound) = sock::bind_tcp_listener(addr, 128)?;
        let lslot = Slot::new(SlotKind::Listener, 0, 1);
        if let Err(e) = engine.listener_add(lfd, lslot).and_then(|_| engine.listener_arm(lfd, lslot))
        {
            engine.close(lfd, lslot);
            return Err(e);
        }
        Ok((
            Self {
                engine,
                lfd,
                lslot,
                conns: Vec::new(),
                ready_ring: VecDeque::new(),
                events: Vec::with_capacity(64),
                scratch: vec![0u8; 64 * 1024],
                paused_read_limit: 4096,
            },
            bound,
        ))
    }

    /// Run one poll + drain step. Returns number of events received from `engine.poll`.
    pub fn step(&mut self, timeout: Option<Duration>) -> stdio::Result<usize> {
        let eff_timeout = if self.ready_ring.is_empty() { timeout } else { Some(Duration::ZERO) };
        self.engine.poll(eff_timeout, &mut self.events)?;
        let n_events = self.events.len();

        let mut rearm_listener = false;
        for i in 0..n_events {
            let ev = self.events[i];
            if ev.slot == self.lslot {
                rearm_listener = true;
                self.accept_pending()?;
            } else if ev.slot.kind() == Some(SlotKind::Client) {
                let idx = ev.slot.idx() as usize;
                if let Some(Some(c)) = self.conns.get_mut(idx) {
                    if c.slot == ev.slot {
                        if ev.ev.has(Ev::ERR) {
                            self.close_conn(idx);
                            continue;
                        }
                        // Note: do NOT mark `peer_eof` on RDHUP/HUP before read() returns Eof;
                        // unread bytes may still sit in the kernel recv queue.
                        if ev.ev.has(Ev::IN) || ev.ev.has(Ev::RDHUP) || ev.ev.has(Ev::HUP) {
                            c.read_pending = true;
                        }
                        self.enqueue(idx);
                    }
                }
            }
        }
        if rearm_listener {
            self.engine.listener_arm(self.lfd, self.lslot)?;
        }

        while let Some(idx) = self.ready_ring.pop_front() {
            if let Some(Some(c)) = self.conns.get_mut(idx) {
                c.in_ring = false;
            }
            self.service_conn(idx);
        }
        Ok(n_events)
    }

    /// Pause or unpause reading on connection `idx` (used by M0 paused-reader no-spin test).
    pub fn set_read_paused(&mut self, idx: usize, paused: bool) {
        if let Some(Some(c)) = self.conns.get_mut(idx) {
            let was = c.read_paused;
            c.read_paused = paused;
            if was && !paused {
                c.read_pending = true;
                self.enqueue(idx);
            }
        }
    }

    pub fn live_conns(&self) -> usize {
        self.conns.iter().filter(|c| c.is_some()).count()
    }

    fn accept_pending(&mut self) -> stdio::Result<()> {
        while let Some((fd, _peer)) = sock::accept_one(self.lfd)? {
            let idx = self.conns.iter().position(|c| c.is_none()).unwrap_or_else(|| {
                self.conns.push(None);
                self.conns.len() - 1
            });
            let slot = Slot::new(SlotKind::Client, idx as u32, 1);
            if self.engine.register(fd, slot, Kind::Stream).is_err() {
                self.engine.close(fd, slot);
                continue;
            }
            self.conns[idx] = Some(EchoConn {
                fd,
                slot,
                buf: Vec::new(),
                off: 0,
                read_paused: false,
                read_pending: true,
                peer_eof: false,
                in_ring: false,
            });
            self.enqueue(idx);
        }
        Ok(())
    }

    fn enqueue(&mut self, idx: usize) {
        if let Some(Some(c)) = self.conns.get_mut(idx) {
            if !c.in_ring {
                c.in_ring = true;
                self.ready_ring.push_back(idx);
            }
        }
    }

    fn flush_out(&mut self, idx: usize) -> bool {
        let mut close_now = false;
        if let Some(Some(c)) = self.conns.get_mut(idx) {
            while c.off < c.buf.len() {
                match sock::send_flags(c.fd, &c.buf[c.off..], 0) {
                    Ok(Some(0)) | Err(_) => {
                        close_now = true;
                        break;
                    }
                    Ok(Some(n)) => c.off += n,
                    Ok(None) => {
                        self.engine.rearm(c.slot, Dir::Out);
                        break;
                    }
                }
            }
            if c.off == c.buf.len() {
                c.buf.clear();
                c.off = 0;
            }
        }
        close_now
    }

    fn service_conn(&mut self, idx: usize) {
        // 1. Flush any buffered output first.
        if self.flush_out(idx) {
            self.close_conn(idx);
            return;
        }

        // 2. Read while unpaused and within backpressure limit.
        let mut close_now = false;
        let mut needs_flush = false;
        if let Some(Some(c)) = self.conns.get_mut(idx) {
            if !c.read_paused && !c.peer_eof {
                loop {
                    let buffered = c.buf.len() - c.off;
                    let room = self.paused_read_limit.saturating_sub(buffered);
                    if room == 0 {
                        // Stopped before EAGAIN due to buffer cap: retain `read_pending = true`
                        // and do NOT rearm Dir::In until space frees up.
                        c.read_pending = true;
                        break;
                    }
                    let ask = room.min(self.scratch.len());
                    match sock::read_into(c.fd, &mut self.scratch[..ask]) {
                        ReadOutcome::Bytes(n) => {
                            c.buf.extend_from_slice(&self.scratch[..n]);
                            needs_flush = true;
                        }
                        ReadOutcome::WouldBlock => {
                            c.read_pending = false;
                            self.engine.rearm(c.slot, Dir::In);
                            break;
                        }
                        ReadOutcome::Eof => {
                            c.read_pending = false;
                            c.peer_eof = true;
                            break;
                        }
                        ReadOutcome::Err(_) => {
                            close_now = true;
                            break;
                        }
                    }
                }
            }
        }
        if close_now {
            self.close_conn(idx);
            return;
        }

        // 3. Flush newly read data immediately.
        if needs_flush && self.flush_out(idx) {
            self.close_conn(idx);
            return;
        }

        // 4. If we stopped at the buffer cap and flushing freed space, reschedule immediately
        //    so edge-triggered engines never strand unread bytes.
        let (requeue, done) = self
            .conns
            .get(idx)
            .and_then(|c| c.as_ref())
            .map(|c| {
                let buffered = c.buf.len() - c.off;
                let rq = !c.read_paused && !c.peer_eof && c.read_pending && buffered < self.paused_read_limit;
                let dn = c.peer_eof && buffered == 0;
                (rq, dn)
            })
            .unwrap_or((false, false));

        if done {
            self.close_conn(idx);
        } else if requeue {
            self.enqueue(idx);
        }
    }

    fn close_conn(&mut self, idx: usize) {
        if let Some(Some(c)) = self.conns.get_mut(idx).map(|slot| slot.take()) {
            self.engine.close(c.fd, c.slot);
        }
    }
}

impl<E: Engine> Drop for RawEchoServer<E> {
    fn drop(&mut self) {
        for i in 0..self.conns.len() {
            self.close_conn(i);
        }
        self.engine.close(self.lfd, self.lslot);
    }
}
}

#[cfg(test)]
mod tests {
    // Linux-only engines (epoll, splice pipes) are cfg-gated per test; keep the portable rest warning-free.
    #![cfg_attr(not(target_os = "linux"), allow(unused_imports, dead_code))]
    use super::m0_echo::RawEchoServer;
    use crate::io::poll::PollEngine;
    use crate::io::sock::{self, PipeBudget, ScratchArena, SCRATCH_ALIGN};
    use crate::io::test_engine::TestEngine;
    use crate::io::{Engine, EngineWake, Ev, Family, Kind, Ready, Release, Released, Slot, SlotKind};
    use std::io::{self as stdio, Read, Write};
    use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    fn run_echo_and_paused_nospin<E: Engine>(engine: E) {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let (mut srv, bound) = RawEchoServer::bind(engine, addr).unwrap();
        srv.paused_read_limit = 1024; // Small cap so over-cap half-close exercises multiple chunks.

        // 1. Raw TCP echo roundtrip.
        let mut client = TcpStream::connect(bound).unwrap();
        client.set_nodelay(true).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let payload = b"echo-payload-0123456789abcdef";
        client.write_all(payload).unwrap();

        let (tx_pause_ok, rx_pause_ok) = mpsc::channel();
        let (tx_burst_sent, rx_burst_sent) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut got = vec![0u8; payload.len()];
            client.read_exact(&mut got).unwrap();
            assert_eq!(&got, payload);
            // Wait until server explicitly pauses reading BEFORE sending the unread burst.
            rx_pause_ok.recv().unwrap();
            client.write_all(&vec![0x5a; 4096]).unwrap();
            tx_burst_sent.send(()).unwrap();
            client
        });

        // Drive until connection is accepted and first payload is echoed.
        for _ in 0..50 {
            srv.step(Some(Duration::from_millis(5))).unwrap();
            if srv.live_conns() == 1 {
                break;
            }
        }
        assert_eq!(srv.live_conns(), 1);
        for _ in 0..5 {
            srv.step(Some(Duration::from_millis(5))).unwrap();
        }

        // 2. Paused-reader no-spin gate (v2 architecture spec §2.1 & M0 gate):
        // Pause connection 0 FIRST, then let client send 4096 bytes into the kernel recv buffer.
        srv.set_read_paused(0, true);
        tx_pause_ok.send(()).unwrap();
        rx_burst_sent.recv().unwrap();
        // Allow loopback delivery and drain at most one already-armed readiness notification.
        thread::sleep(Duration::from_millis(5));
        let _ = srv.step(Some(Duration::from_millis(5))).unwrap();

        let t0 = std::time::Instant::now();
        let mut spin_events = 0usize;
        for _ in 0..3 {
            spin_events += srv.step(Some(Duration::from_millis(15))).unwrap();
        }
        let elapsed = t0.elapsed();
        assert_eq!(
            spin_events, 0,
            "paused reader with 4096 unread kernel bytes spun with {spin_events} readiness events"
        );
        assert!(
            elapsed >= Duration::from_millis(30),
            "paused reader poll returned immediately ({elapsed:?}) instead of waiting"
        );

        // 3. Unpause + over-cap half-close: send another 3072 bytes (> paused_read_limit=1024)
        //    and half-close immediately (triggers RDHUP while unread bytes sit in kernel).
        //    Server must echo all 4096 + 3072 = 7168 bytes without truncating or stalling.
        let mut client = handle.join().unwrap();
        let reader = thread::spawn(move || {
            client.write_all(&vec![0x3c; 3072]).unwrap();
            client.shutdown(Shutdown::Write).unwrap();
            let mut back = Vec::new();
            client.read_to_end(&mut back).unwrap();
            assert_eq!(back.len(), 4096 + 3072);
            assert!(back[..4096].iter().all(|&b| b == 0x5a));
            assert!(back[4096..].iter().all(|&b| b == 0x3c));
        });

        srv.set_read_paused(0, false);
        for _ in 0..200 {
            srv.step(Some(Duration::from_millis(5))).unwrap();
            if srv.live_conns() == 0 {
                break;
            }
        }
        reader.join().unwrap();
        assert_eq!(srv.live_conns(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m0_epoll_echo_and_paused_reader_nospin() {
        let budget = PipeBudget::with_max(4);
        let eng = crate::io::epoll::EpollEngine::new(budget).unwrap();
        run_echo_and_paused_nospin(eng);
    }

    #[test]
    fn m0_poll_echo_and_paused_reader_nospin() {
        let eng = PollEngine::new().unwrap();
        run_echo_and_paused_nospin(eng);
    }

    #[test]
    fn m0_test_engine_echo_and_paused_reader_nospin() {
        let eng = TestEngine::new().unwrap();
        run_echo_and_paused_nospin(eng);
    }

    #[test]
    fn m0_poll_terminal_hup_and_disarmed_listener_nospin() {
        let mut eng = PollEngine::new().unwrap();
        let (a, b) = TestEngine::socketpair().unwrap();
        let slot = Slot::new(SlotKind::Client, 1, 1);
        eng.register(a, slot, Kind::Stream).unwrap();
        // Close peer immediately to trigger POLLHUP.
        unsafe { libc::close(b) };

        let mut out = Vec::new();
        eng.poll(Some(Duration::from_millis(20)), &mut out).unwrap();
        assert!(out.iter().any(|r| r.slot == slot && (r.ev.has(Ev::HUP) || r.ev.has(Ev::IN))));

        // Even if caller defers close(a), subsequent polls must NOT spin on POLLHUP.
        let t0 = std::time::Instant::now();
        eng.poll(Some(Duration::from_millis(20)), &mut out).unwrap();
        assert!(out.is_empty(), "retained HUP fd spun in PollEngine: {out:?}");
        assert!(t0.elapsed() >= Duration::from_millis(12));

        // Reject Family::V6 with IPv4 recycle key.
        let err = eng.target_open(Family::V6, Some((Ipv4Addr::LOCALHOST, 80))).unwrap_err();
        assert_eq!(err.kind(), stdio::ErrorKind::InvalidInput);

        eng.close(a, slot);
    }

    #[test]
    fn m0_waker_cross_thread_and_scripted_socketpair() {
        let mut eng = TestEngine::new().unwrap();
        let waker = eng.waker();
        let (a, b) = TestEngine::socketpair().unwrap();
        let slot = Slot::new(SlotKind::Client, 7, 1);
        eng.register(a, slot, Kind::Stream).unwrap();

        // Scripted delivery works without touching kernel.
        eng.push_scripted(vec![Ready { slot, ev: Ev(Ev::IN) }]);
        let mut out = Vec::new();
        eng.poll(Some(Duration::from_millis(5)), &mut out).unwrap();
        assert_eq!(out, vec![Ready { slot, ev: Ev(Ev::IN) }]);

        // Drain initial POLLOUT readiness on the freshly connected socketpair.
        eng.poll(Some(Duration::from_millis(5)), &mut out).unwrap();

        // Cross-thread wake arrives as Slot::WAKE while polling.
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(10));
            waker.wake();
        });
        let mut saw_wake = false;
        for _ in 0..10 {
            eng.poll(Some(Duration::from_millis(100)), &mut out).unwrap();
            if out.iter().any(|r| r.slot == Slot::WAKE) {
                saw_wake = true;
                break;
            }
        }
        t.join().unwrap();
        assert!(saw_wake, "expected Slot::WAKE from cross-thread waker");

        eng.close(a, slot);
        unsafe { libc::close(b) };
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m0_epoll_same_dst_recycle_and_evict() {
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let key = (Ipv4Addr::LOCALHOST, port);
        let accept_thread = thread::spawn(move || {
            let mut accepted = Vec::new();
            for _ in 0..3 {
                if let Ok((s, _)) = listener.accept() {
                    accepted.push(s);
                }
            }
            accepted
        });

        let mut eng = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let mut out = Vec::new();

        // Reject Family::V6 with IPv4 recycle key.
        let err = eng.target_open(Family::V6, Some(key)).unwrap_err();
        assert_eq!(err.kind(), stdio::ErrorKind::InvalidInput);

        // 1st touch to key: cold in HotDstLru -> Recycle downgrades to Aborted.
        let t1 = eng.target_open(Family::V4, Some(key)).unwrap();
        assert!(!t1.recycled());
        let _ = sock::connect_nonblocking(t1.fd(), SocketAddr::from((key.0, key.1))).unwrap();
        let r1 = eng.target_release(t1, Release::Recycle);
        assert_eq!(r1, Released::Aborted);
        assert_eq!(eng.pool_len(), 0);

        // 2nd touch to same key: hot in HotDstLru + clean SO_MEMINFO -> PendingRecycle.
        let t2 = eng.target_open(Family::V4, Some(key)).unwrap();
        assert!(!t2.recycled());
        let _ = sock::connect_nonblocking(t2.fd(), SocketAddr::from((key.0, key.1))).unwrap();
        eng.poll(Some(Duration::from_millis(10)), &mut out).unwrap();
        let r2 = eng.target_release(t2, Release::Recycle);
        assert_eq!(r2, Released::Pooled);
        assert_eq!(eng.pool_len(), 1);

        // Same turn before poll(): target_open must NOT return PendingRecycle entry!
        let t_mid = eng.target_open(Family::V4, Some(key)).unwrap();
        assert!(!t_mid.recycled());
        assert_eq!(eng.target_release(t_mid, Release::LingerAbort), Released::Aborted);

        // Next poll() promotes PendingRecycle -> Pooled; subsequent target_open hits pool.
        eng.poll(Some(Duration::from_millis(1)), &mut out).unwrap();
        let t3 = eng.target_open(Family::V4, Some(key)).unwrap();
        assert!(t3.recycled(), "expected recycled socket after poll() promotion");
        assert_eq!(eng.pool_len(), 0);

        // Recycle again, promote, and verify pool_evict closes it.
        let _ = sock::connect_nonblocking(t3.fd(), SocketAddr::from((key.0, key.1))).unwrap();
        eng.poll(Some(Duration::from_millis(10)), &mut out).unwrap();
        assert_eq!(eng.target_release(t3, Release::Recycle), Released::Pooled);
        eng.poll(Some(Duration::from_millis(1)), &mut out).unwrap();
        assert_eq!(eng.pool_evict(8, u64::MAX), 1);
        assert_eq!(eng.pool_len(), 0);

        let _ = accept_thread.join();
    }

    #[test]
    fn m1_layout_sizes_and_zero_heap_owners() {
        use crate::core::blocks::{BlockChain, BlockPool, BLOCK_SIZE};
        use crate::core::conn::{ClientIdentity, Conn, ConnState, WriterState};
        use crate::core::stream::{
            plan_dial, CreditStream, DialPlan, PendingConnect, SockSlot, Stream, StreamState,
            StreamTable,
        };
        use crate::core::timers::{TimerEntry, TimerKind, TimerWheel};
        use crate::core::worker::{ctrl, AcceptCoordinator, DeferredItem, DeferredQueue, WorkerControl};
        use crate::limits::{Limits, RejectReason};

        let s_sz = std::mem::size_of::<Stream>();
        let c_sz = std::mem::size_of::<Conn>();
        eprintln!("compiled layout: Stream = {s_sz} B (<= 128), Conn = {c_sz} B (<= 256)");
        assert!(s_sz <= 128);
        assert!(c_sz <= 256);
        assert!(!std::mem::needs_drop::<Stream>());
        assert!(!std::mem::needs_drop::<Conn>());

        // Verify all 6 lifecycle states, SockSlot, PendingConnect, DialPlan.
        let mut st = Stream::new_free(1);
        for next in [
            StreamState::Free,
            StreamState::Resolving,
            StreamState::Connecting,
            StreamState::Open,
            StreamState::Draining,
            StreamState::CloseHeld,
        ] {
            st.state = next;
            assert_eq!(st.state, next);
        }
        let _sock = SockSlot::empty();
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(plan_dial(addr, None), DialPlan::Direct(addr));
        let paddr: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        assert_eq!(plan_dial(addr, Some(paddr)), DialPlan::Upstream(paddr));
        let mut pc = PendingConnect::single(0, 1, addr, 100);
        assert_eq!(pc.next_addr(), Some(addr));
        assert_eq!(pc.next_addr(), None);

        // Verify Conn::set_client_identity and WriterState::SpliceFrame reservation.
        let mut c = Conn::new_free(1);
        assert_eq!(c.state, ConnState::Free);
        assert!(matches!(c.writer, WriterState::Idle));
        c.set_client_identity(ClientIdentity::from_socket_addr(addr));
        assert_eq!(c.identity.ip(), addr.ip());

        // Verify fallible BlockPool cap + reserved turn block + atomic rollback.
        let mut pool = BlockPool::new(2);
        let mut chain = BlockChain::EMPTY;
        assert!(chain.try_push_slice(&mut pool, &vec![1u8; BLOCK_SIZE * 2]));
        assert_eq!(pool.live_blocks(), 2);
        assert!(pool.alloc().is_none());
        // Atomic failure: pushing 1 more byte fails cleanly without mutating chain.
        assert!(!chain.try_push_slice(&mut pool, &[9u8]));
        assert_eq!(chain.len(), BLOCK_SIZE * 2);
        // Reserved turn block remains usable even when general pool is at cap.
        pool.turn_block_mut().data[0] = 0x7f;
        chain.clear(&mut pool);
        assert_eq!(pool.live_blocks(), 0);

        // Verify StreamTable open-addressed insert/get/remove/rehash.
        let mut tbl = StreamTable::with_capacity(16);
        for sid in 1..=64u32 {
            assert!(tbl.insert(3, sid, sid * 10, 1).is_none());
        }
        assert_eq!(tbl.len(), 64);
        assert_eq!(tbl.get(3, 42), Some((420, 1)));
        assert_eq!(tbl.remove(3, 42), Some((420, 1)));
        assert_eq!(tbl.get(3, 42), None);

        // Verify CreditStream, TimerWheel, DeferredQueue, WorkerControl, Limits, AcceptCoordinator.
        let mut cs = CreditStream::new(127);
        cs.on_data(16384);
        assert_eq!(cs.pmax, 16384);

        let mut tw = TimerWheel::new();
        tw.schedule(50, TimerEntry { kind: TimerKind::DnsFlight, idx: 1, gen: 1 });
        let mut exp = Vec::new();
        tw.drain_expired(49, &mut exp);
        assert!(exp.is_empty());
        tw.drain_expired(50, &mut exp);
        assert_eq!(exp.len(), 1);

        let mut dq = DeferredQueue::new();
        dq.push(DeferredItem::Handshake { conn_idx: 0, conn_gen: 1 });
        assert!(dq.pop().is_some());

        let eng0 = TestEngine::new().unwrap();
        let eng1 = TestEngine::new().unwrap();
        let wc = WorkerControl::new();
        wc.set_and_wake(ctrl::MEM_SOFT, &eng0.waker());
        assert_eq!(wc.load(), ctrl::MEM_SOFT);
        assert_eq!(wc.take_edge(ctrl::MEM_SOFT), ctrl::MEM_SOFT);
        assert_eq!(wc.load(), 0);

        let acc = AcceptCoordinator::new(vec![eng0.waker(), eng1.waker()], 10);
        let (ep, holder) = acc.current_turn();
        assert_eq!((ep, holder), (1, 0));
        assert!(acc.handoff(0, 1));
        assert_eq!(acc.current_turn(), (2, 1));

        let cfg = crate::config::Config::default();
        let lim = Limits::new(&cfg, 100);
        assert!(lim.fd_acquire(1));
        assert_eq!(lim.admit_resolved(addr.ip()), Err(RejectReason::PolicyBlocked));
        lim.fd_release(1);
    }

    #[test]
    fn m1_destination_policy_canonical_ipv6_mapped_and_ctrl_reserve() {
        use crate::config::Config;
        use crate::core::blocks::{BlockChain, BlockPool, BLOCK_SIZE, CTRL_RESERVE_BLOCKS};
        use crate::core::conn::{ClientIdentity, IdentityKind};
        use crate::limits::{Limits, RejectReason};
        use crate::proto::wisp::{parse_connect, ConnectTarget, PKT_CONNECT, STREAM_TCP};
        use std::net::IpAddr;

        let cfg = Config::default(); // allow_loopback=false, allow_private=false
        let lim = Limits::new(&cfg, 100);
        for blocked in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "0.0.0.0",
            "::",
            "100.64.0.1",
            "240.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                lim.admit_resolved(ip),
                Err(RejectReason::PolicyBlocked),
                "{blocked} must be blocked"
            );
        }
        assert!(lim.admit_resolved("1.1.1.1".parse().unwrap()).is_ok());

        // parse_connect canonicalizes IPv4-mapped IPv6 before dialing.
        let mut pkt = vec![PKT_CONNECT, 1, 0, 0, 0, STREAM_TCP, 80, 0];
        pkt.extend_from_slice(b"[::ffff:127.0.0.1]");
        let parsed = parse_connect(&pkt).unwrap();
        assert_eq!(parsed.target, ConnectTarget::Addr("127.0.0.1:80".parse().unwrap()));

        // ClientIdentity canonicalizes dual-stack IPv4-mapped peers to V4.
        let mapped_peer: SocketAddr = "[::ffff:203.0.113.5]:4444".parse().unwrap();
        let id = ClientIdentity::from_socket_addr(mapped_peer);
        assert_eq!(id.kind, IdentityKind::V4);
        assert_eq!(id.ip(), "203.0.113.5".parse::<IpAddr>().unwrap());

        // BlockPool reserves CTRL_RESERVE_BLOCKS exclusively for control frames.
        let cap = CTRL_RESERVE_BLOCKS * 2 + 4;
        let mut pool = BlockPool::new(cap);
        assert_eq!(pool.data_cap_blocks(), cap - CTRL_RESERVE_BLOCKS);
        let data_bytes = pool.data_cap_blocks() * BLOCK_SIZE;
        let mut data_chain = BlockChain::EMPTY;
        assert!(data_chain.try_push_slice(&mut pool, &vec![0u8; data_bytes]));
        assert!(pool.alloc().is_none(), "data plane must pause at data_cap");
        let mut ctrl_chain = BlockChain::EMPTY;
        assert!(ctrl_chain.try_push_slice_ctrl(&mut pool, b"CONTINUE"), "control reserve must succeed");
        ctrl_chain.clear(&mut pool);
        data_chain.clear(&mut pool);
        assert_eq!(pool.live_blocks(), 0);
    }

    #[test]
    fn m1_unmask_simd_boundaries() {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        for len in [0usize, 1, 3, 7, 8, 15, 31, 32, 63, 64, 65, 127, 128, 255, 256, 300, 1025] {
            let orig: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
            let mut masked = orig.clone();
            for (i, b) in masked.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            crate::proto::ws::unmask_in_place(&mut masked, mask);
            assert_eq!(masked, orig, "unmask mismatch at len={len}");
        }
    }

    fn run_wisp_v1_roundtrip<E: Engine + Send + 'static>(make_eng: impl FnOnce() -> E + Send + 'static) {
        use crate::config::Config;
        use crate::core::worker::run_server;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // 1. Local TCP echo target.
        let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        let echo_t = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_l.accept() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });

        // 2. Pick a free server port and start Wisp v1 server.
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = Config {
            listen: srv_addr,
            workers: 1,
            allow_loopback: true,
            allow_private: true,
            ..Default::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let mut make_opt = Some(make_eng);
        let srv_t = thread::spawn(move || {
            run_server(cfg, stop2, move |_| Ok(make_opt.take().unwrap()())).unwrap();
        });

        // 3. Connect as Wisp v1 client.
        let mut cli = loop {
            if let Ok(s) = TcpStream::connect(srv_addr) {
                break s;
            }
            thread::sleep(Duration::from_millis(5));
        };
        cli.set_nodelay(true).unwrap();
        cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let req = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        cli.write_all(req.as_bytes()).unwrap();

        // Read HTTP 101 + initial Wisp CONTINUE(sid=0).
        let mut rbuf = Vec::new();
        let mut tmp = [0u8; 512];
        let hdr_end = loop {
            let n = cli.read(&mut tmp).unwrap();
            assert!(n > 0);
            rbuf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let hdrs = std::str::from_utf8(&rbuf[..hdr_end]).unwrap();
        assert!(hdrs.starts_with("HTTP/1.1 101"), "bad status: {hdrs}");
        assert!(hdrs.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "bad accept key: {hdrs}");
        rbuf.drain(..hdr_end);

        let read_ws_frame = |cli: &mut TcpStream, buf: &mut Vec<u8>| -> (u8, Vec<u8>) {
            loop {
                if let Ok(Some(h)) = crate::proto::ws::parse_ws_hdr(buf) {
                    if buf.len() >= h.hdr_len + h.len {
                        let p = buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                        buf.drain(..h.hdr_len + h.len);
                        return (h.op, p);
                    }
                }
                let mut t = [0u8; 4096];
                let n = cli.read(&mut t).unwrap();
                assert!(n > 0, "unexpected EOF waiting for WS frame");
                buf.extend_from_slice(&t[..n]);
            }
        };

        let send_masked_ws = |cli: &mut TcpStream, op: u8, payload: &[u8]| {
            let mask = [0x11, 0x22, 0x33, 0x44];
            let mut f = Vec::with_capacity(14 + payload.len());
            f.push(0x80 | op);
            if payload.len() <= 125 {
                f.push(0x80 | payload.len() as u8);
            } else {
                f.push(0x80 | 126);
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            f.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                f.push(b ^ mask[i & 3]);
            }
            cli.write_all(&f).unwrap();
        };

        // Initial CONTINUE(0, 128) (v1.6.0 `--buffer` default).
        let (op, cont) = read_ws_frame(&mut cli, &mut rbuf);
        assert_eq!(op, crate::proto::ws::OP_BIN);
        assert_eq!(cont[0], crate::proto::wisp::PKT_CONTINUE);
        assert_eq!(u32::from_le_bytes(cont[1..5].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(cont[5..9].try_into().unwrap()), 128);

        // Send CONNECT(sid=1, TCP, 127.0.0.1:echo_port) + DATA(sid=1, payload).
        let mut conn_pkt = Vec::new();
        conn_pkt.push(crate::proto::wisp::PKT_CONNECT);
        conn_pkt.extend_from_slice(&1u32.to_le_bytes());
        conn_pkt.push(crate::proto::wisp::STREAM_TCP);
        conn_pkt.extend_from_slice(&echo_port.to_le_bytes());
        conn_pkt.extend_from_slice(b"127.0.0.1");
        send_masked_ws(&mut cli, crate::proto::ws::OP_BIN, &conn_pkt);

        let msg = b"hello-from-wisp-v1-tcp-test!";
        let small2 = [0x5au8; 64];
        let large = (0..4096usize).map(|i| (i * 13 + 5) as u8).collect::<Vec<u8>>();
        let small3 = [0xa5u8; 64];
        for payload in [&msg[..], &small2[..], &large[..], &small3[..]] {
            let mut data_pkt = Vec::with_capacity(5 + payload.len());
            data_pkt.push(crate::proto::wisp::PKT_DATA);
            data_pkt.extend_from_slice(&1u32.to_le_bytes());
            data_pkt.extend_from_slice(payload);
            send_masked_ws(&mut cli, crate::proto::ws::OP_BIN, &data_pkt);

            let mut got = Vec::new();
            while got.len() < payload.len() {
                let (op, p) = read_ws_frame(&mut cli, &mut rbuf);
                if op == crate::proto::ws::OP_BIN
                    && p.len() >= 5
                    && p[0] == crate::proto::wisp::PKT_DATA
                {
                    assert_eq!(u32::from_le_bytes(p[1..5].try_into().unwrap()), 1);
                    got.extend_from_slice(&p[5..]);
                }
            }
            assert_eq!(got.as_slice(), payload, "echo mismatch at len={}", payload.len());
        }

        // Send Wisp CLOSE(sid=1) and shut down cleanly.
        let mut close_pkt = vec![crate::proto::wisp::PKT_CLOSE];
        close_pkt.extend_from_slice(&1u32.to_le_bytes());
        close_pkt.push(crate::proto::wisp::CLOSE_VOLUNTARY);
        send_masked_ws(&mut cli, crate::proto::ws::OP_BIN, &close_pkt);
        drop(cli);

        stop.store(true, Ordering::Relaxed);
        srv_t.join().unwrap();
        let _ = echo_t.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m1_wisp_v1_roundtrip_epoll() {
        run_wisp_v1_roundtrip(|| {
            crate::io::epoll::EpollEngine::new(PipeBudget::with_max(4)).unwrap()
        });
    }

    #[test]
    fn m1_wisp_v1_roundtrip_poll() {
        run_wisp_v1_roundtrip(|| PollEngine::new().unwrap());
    }

    #[test]
    fn m0_scratch_arena_and_pipe_budget() {
        let mut arena = ScratchArena::new().unwrap();
        assert_eq!(arena.len(), SCRATCH_ALIGN);
        #[cfg(target_os = "linux")]
        assert_eq!(
            arena.as_mut_slice().as_ptr() as usize % SCRATCH_ALIGN,
            0,
            "Linux ScratchArena must be 2 MiB aligned"
        );
        arena.as_mut_slice()[0] = 0x42;
        arena.as_mut_slice()[SCRATCH_ALIGN - 1] = 0x24;

        let budget = PipeBudget::with_max(2);
        assert!(budget.try_acquire());
        assert!(budget.try_acquire());
        assert!(!budget.try_acquire());
        assert_eq!(budget.live(), 2);
        budget.release();
        assert!(budget.try_acquire());
        budget.release();
        budget.release();
        assert_eq!(budget.live(), 0);
    }

    #[test]
    fn m1_credit_inline_sync_and_min_grant_since() {
        use crate::core::stream::{CreditStream, Grant};

        // Verify min_grant_since never overshoots any Grant::Continue / Grant::Probe (both LAN & WAN).
        for wan in [false, true] {
            for win in [256 * 1024u64, 1024 * 1024, 4 * 1024 * 1024, 16 * 1024 * 1024] {
                let mut cs = CreditStream::new(128);
                cs.win = win;
                cs.est = 0;
                for pkt_len in [64usize, 256, 1024, 4096, 16384, 65536] {
                    cs.on_data(pkt_len);
                    let credit = 1024u32;
                    let thr = cs.min_grant_since(true, wan, 128, credit);
                    assert!(thr <= credit);
                    for since in 0..thr {
                        assert_eq!(
                            cs.grant(0, since, credit, 16 * 1024 * 1024, wan),
                            Grant::No,
                            "wan={wan} win={win} min_grant_since={thr} skipped grant at since={since} pkt_len={pkt_len}"
                        );
                    }
                }
            }
        }
        // Verify WAN step = win/8 allows grants well below LAN's 1 MiB step floor.
        let mut wcs = CreditStream::new(128);
        wcs.est = 256 * 1024;
        for _ in 0..16 { wcs.on_data(16384); } // 256 KiB >= 128 KiB WAN step, < 1 MiB LAN step
        assert_eq!(wcs.grant(0, 16, 128, 16 * 1024 * 1024, false), Grant::No);
        assert!(matches!(wcs.grant(0, 16, 128, 16 * 1024 * 1024, true), Grant::Continue(n) if n >= 1));

        // Verify inline u_bound_rem tracking matches CreditStream::on_data violation count exactly.
        let mut ref_cs = CreditStream::new(10);
        let mut sync_cs = CreditStream::new(10);
        let mut u_recv = 0u64;
        let mut u_bytes = 0u64;
        let mut u_pmax = 0u32;
        let mut u_bound_rem = sync_cs.bound_rem();
        for i in 0..15usize {
            let len = if i == 5 { 4096 } else { 64 };
            ref_cs.on_data(len);
            u_recv += 1;
            u_bytes += len as u64;
            u_pmax = u_pmax.max(len as u32);
            if u_bound_rem > 0 {
                u_bound_rem -= 1;
            } else {
                sync_cs.sync_from_stream(u_recv, u_bytes, u_pmax);
                sync_cs.viol += 1;
            }
        }
        sync_cs.sync_from_stream(u_recv, u_bytes, u_pmax);
        assert_eq!(sync_cs.recv, ref_cs.recv);
        assert_eq!(sync_cs.bytes, ref_cs.bytes);
        assert_eq!(sync_cs.pmax, ref_cs.pmax);
        assert_eq!(sync_cs.viol, ref_cs.viol);
        assert_eq!(sync_cs.viol, 5);
    }

    #[test]
    fn bt_stream_table_backward_shift_stress() {
        use crate::core::stream::StreamTable;
        use std::collections::HashMap;

        let mut tbl = StreamTable::with_capacity(16);
        let mut ref_map: HashMap<(u32, u32), (u32, u32)> = HashMap::new();
        let mut rng: u64 = 0xdead_beef_cafe_babe;
        let next_u64 = |s: &mut u64| -> u64 {
            *s ^= *s << 13;
            *s ^= *s >> 7;
            *s ^= *s << 17;
            *s
        };

        for step in 0..20_000u32 {
            let ci = (next_u64(&mut rng) % 4) as u32;
            let sid = (next_u64(&mut rng) % 24) as u32;
            let op = next_u64(&mut rng) % 4;
            match op {
                0 => {
                    // Insert/overwrite while keeping live size <= 10 so table stays small.
                    if ref_map.len() < 10 || ref_map.contains_key(&(ci, sid)) {
                        let val = (step, step.wrapping_add(1));
                        let prev_t = tbl.insert(ci, sid, val.0, val.1);
                        let prev_r = ref_map.insert((ci, sid), val);
                        assert_eq!(prev_t, prev_r);
                    }
                }
                1 => {
                    assert_eq!(tbl.get(ci, sid), ref_map.get(&(ci, sid)).copied());
                }
                2 => {
                    let rem_t = tbl.remove(ci, sid);
                    let rem_r = ref_map.remove(&(ci, sid));
                    assert_eq!(rem_t, rem_r);
                }
                _ => {
                    let expected = ref_map.get(&(ci, sid)).copied();
                    // Wrong gen must NOT remove.
                    if let Some((si, sg)) = expected {
                        assert!(!tbl.remove_if(ci, sid, si, sg.wrapping_add(1)));
                        assert_eq!(tbl.get(ci, sid), Some((si, sg)));
                        assert!(tbl.remove_if(ci, sid, si, sg));
                        ref_map.remove(&(ci, sid));
                    } else {
                        assert!(!tbl.remove_if(ci, sid, 0, 0));
                    }
                }
            }
            assert_eq!(tbl.len(), ref_map.len());
        }
        for (&(ci, sid), &val) in &ref_map {
            assert_eq!(tbl.get(ci, sid), Some(val));
        }
    }

    #[test]
    fn bt_timer_wheel_cancel_and_order() {
        use crate::core::timers::{TimerEntry, TimerKind, TimerWheel, NIL_TIMER};

        let mut tw = TimerWheel::new();
        assert!(!tw.cancel(NIL_TIMER));
        let h1 = tw.schedule(300, TimerEntry { kind: TimerKind::DnsFlight, idx: 1, gen: 1 });
        let h2 = tw.schedule(100, TimerEntry { kind: TimerKind::DnsFlight, idx: 2, gen: 1 });
        let h3 = tw.schedule(200, TimerEntry { kind: TimerKind::DnsFlight, idx: 3, gen: 1 });
        let h4 = tw.schedule(150, TimerEntry { kind: TimerKind::DnsFlight, idx: 4, gen: 1 });
        assert_eq!(tw.len(), 4);
        assert_eq!(tw.next_deadline_ms(), Some(100));

        // Cancel root, middle, and double-cancel.
        assert!(tw.cancel(h2));
        assert!(!tw.cancel(h2));
        assert_eq!(tw.next_deadline_ms(), Some(150));
        assert!(tw.cancel(h3));
        assert_eq!(tw.len(), 2);

        let mut out = Vec::new();
        tw.drain_expired(149, &mut out);
        assert!(out.is_empty());
        tw.drain_expired(200, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].idx, 4);
        assert!(tw.cancel(h1));
        assert!(tw.is_empty());
        assert_eq!(tw.next_deadline_ms(), None);
        // Cancelled handle h4 is already drained.
        assert!(!tw.cancel(h4));

        // Reusing a freed slot must not allow a stale handle to cancel the newly scheduled timer.
        let h5 = tw.schedule(500, TimerEntry { kind: TimerKind::DnsFlight, idx: 5, gen: 1 });
        assert_eq!(h5.idx, h1.idx);
        assert_ne!(h5.gen, h1.gen);
        assert!(!tw.cancel(h1), "stale handle cancelled reused timer slot");
        assert_eq!(tw.len(), 1);
        assert!(tw.cancel(h5));
        assert!(tw.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bt_epoll_first_touch_probation_and_fd_exactness() {
        use std::net::TcpListener;

        let mut listeners = Vec::new();
        let mut keys = Vec::new();
        for _ in 0..36 {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            listeners.push(l);
            keys.push((Ipv4Addr::LOCALHOST, port));
        }

        let mut eng = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let mut out = Vec::new();
        let mut live_fds: isize = 0;

        // Touch all 36 destinations twice: 1st touch is key-only (Aborted), 2nd touch pools.
        for &key in &keys {
            for round in 0..2 {
                let t = if let Some(p) = eng.target_open_pooled(key) {
                    p
                } else {
                    live_fds += 1;
                    eng.target_open(Family::V4, Some(key)).unwrap()
                };
                let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from((key.0, key.1)));
                eng.poll(Some(Duration::from_millis(2)), &mut out).unwrap();
                let r = eng.target_release(t, Release::Recycle);
                if r != Released::Pooled {
                    live_fds -= 1;
                }
                if round == 0 {
                    assert_eq!(r, Released::Aborted, "1st touch must be key-only");
                }
            }
        }
        eng.poll(Some(Duration::from_millis(1)), &mut out).unwrap();
        assert_eq!(eng.pool_len() as isize, live_fds, "pool_len must match tracked live_fds");
        assert_eq!(eng.pool_len(), 36, "every destination released twice stays pooled");

        // Evict everything and verify exact 0 live_fds.
        let evicted = eng.pool_evict(usize::MAX, u64::MAX);
        live_fds -= evicted as isize;
        assert_eq!(live_fds, 0);
        assert_eq!(eng.pool_len(), 0);
        drop(listeners);
    }

    /// More destinations than the pool may hold: it never exceeds its cap, a socket only ever comes back for its own
    /// destination, the longest-idle ones make room, and every fd is accounted for.
    #[cfg(target_os = "linux")]
    #[test]
    fn pool_many_destinations_reuse_own_key_only_and_evict_longest_idle() {
        use crate::io::epoll::EpollEngine;
        use std::os::fd::FromRawFd;
        sock::raise_nofile();
        const CAP: usize = 64;
        let (n, mut swap_tries) = (CAP + 100, 0);
        let ls: Vec<_> = (0..n + 2).map(|_| sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 1024).unwrap()).collect();
        let key = |i: usize| (Ipv4Addr::LOCALHOST, ls[i].1.port());
        let mut eng = EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        eng.set_pool_cap(CAP);
        let (mut out, mut live) = (Vec::new(), 0isize);
        let mut cycle = |eng: &mut EpollEngine, i: usize, live: &mut isize| {
            let t = eng.target_open(Family::V4, Some(key(i))).unwrap();
            assert_eq!(t.dst(), Some(key(i)));
            let recycled = t.recycled();
            if !recycled { *live += 1; }
            let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(key(i)));
            // SAFETY: borrowed fd, never dropped by the wrapper.
            let peer = std::mem::ManuallyDrop::new(unsafe { std::net::TcpStream::from_raw_fd(t.fd()) }).peer_addr().unwrap();
            assert_eq!(peer, SocketAddr::from(key(i)), "socket must reach the destination it was opened for");
            let r = eng.target_release(t, Release::Recycle);
            if r != Released::Pooled { *live -= 1; }
            assert!(eng.pool_len() <= CAP);
            if i.is_multiple_of(8) { std::thread::sleep(Duration::from_millis(1)); } // spread `idle_since_ms`
            eng.poll(Some(Duration::ZERO), &mut out).unwrap();
            (recycled, r)
        };
        for i in 0..n {
            assert_eq!(cycle(&mut eng, i, &mut live), (false, Released::Aborted), "first release is only remembered");
            if i < CAP {
                assert_eq!(cycle(&mut eng, i, &mut live), (false, Released::Pooled));
                continue;
            }
            // Full: most new sockets are closed, one in eight or so replaces the longest-idle one.
            let mut tries = 1;
            loop {
                match cycle(&mut eng, i, &mut live) {
                    (false, Released::Aborted) if tries < 200 => tries += 1,
                    r => { assert_eq!(r, (false, Released::PooledSwapped)); break; }
                }
            }
            swap_tries += tries;
        }
        assert!((3 * 100..16 * 100).contains(&swap_tries), "{swap_tries} tries for 100 swaps");
        assert_eq!((eng.pool_len(), live), (CAP, CAP as isize));
        assert!((n - 12..n).all(|i| cycle(&mut eng, i, &mut live).0), "the most recent destinations are all still pooled");
        assert!(eng.target_open_pooled(key(n + 1)).is_none(), "unknown destination never gets a pooled socket");
        live -= eng.pool_evict(usize::MAX, u64::MAX) as isize;
        assert_eq!((eng.pool_len(), live), (0, 0));
        for (l, _) in ls { sock::close_raw_fd(l); }
    }

    /// Sockets nobody reuses hardly enter the pool (they would only cost memory and cache), whether it is full or not;
    /// once sockets are reused, new destinations get in at the normal rate. One that has gone cold is closed.
    #[cfg(target_os = "linux")]
    #[test]
    fn pool_takes_sockets_in_only_while_they_are_reused() {
        use crate::io::epoll::{EpollEngine, POOL_MAX};
        sock::raise_nofile();
        let ls: Vec<_> = (0..3).map(|_| sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 1024).unwrap()).collect();
        let mut eng = EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let mut out = Vec::new();
        // `n` sockets of one destination open at once, so none of them can reuse another; returns how many the pool took.
        let mut wave = |eng: &mut EpollEngine, dest: usize, n: usize| {
            let key = (Ipv4Addr::LOCALHOST, ls[dest].1.port());
            let ts: Vec<_> = (0..n).map(|_| eng.target_open(Family::V4, Some(key)).unwrap()).collect();
            for t in &ts { let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(key)); }
            eng.poll(Some(Duration::ZERO), &mut out).unwrap();
            let kept = ts.into_iter().map(|t| eng.target_release(t, Release::Recycle)).filter(|r| matches!(r, Released::Pooled | Released::PooledSwapped)).count();
            eng.poll(Some(Duration::ZERO), &mut out).unwrap();
            assert!(eng.pool_len() <= POOL_MAX);
            kept
        };
        for dest in 0..3 { assert_eq!(wave(&mut eng, dest, 1), 0, "a first release is only remembered"); }
        assert_eq!(wave(&mut eng, 0, POOL_MAX), POOL_MAX, "the first fill is free");
        let unpaid = wave(&mut eng, 1, 400);
        assert!((1..=16).contains(&unpaid), "{unpaid} of 400 swapped in without any reuse");
        for _ in 0..160 { assert_eq!(wave(&mut eng, 0, 1), 1); }
        let paid = wave(&mut eng, 2, 160);
        assert!((10..=32).contains(&paid), "{paid} of 160 swapped in after 160 reuses");
        eng.pool_evict(usize::MAX, u64::MAX);
        let kept = wave(&mut eng, 1, 400);
        assert!((160 - paid..200).contains(&kept), "{kept} of 400 taken into the empty pool");

        eng.pool_evict(usize::MAX, u64::MAX);
        eng.set_pool_cap(8);
        std::thread::sleep(Duration::from_millis(2));
        while eng.pool_len() == 0 { wave(&mut eng, 0, 1); }
        for _ in 0..3 * 8 {
            assert_eq!(eng.pool_evict(32, 0), 0, "still worth keeping");
            let t = eng.target_open(Family::V4, None).unwrap();
            assert_ne!(eng.target_release(t, Release::LingerAbort), Released::Pooled);
        }
        let t = eng.target_open(Family::V4, None).unwrap();
        eng.target_release(t, Release::LingerAbort);
        assert_eq!((eng.pool_evict(32, 0), eng.pool_len()), (1, 0), "three pools' worth of streams later it is cold");
        for (l, _) in ls { sock::close_raw_fd(l); }
    }

    /// Destinations that come back while their socket is warm keep the pool full; when they all take too long, it
    /// empties itself and stays that way.
    #[cfg(target_os = "linux")]
    #[test]
    fn pool_empties_itself_when_every_socket_goes_cold() {
        use crate::io::epoll::EpollEngine;
        const CAP: usize = 4; // cold after 12 streams
        let ls: Vec<_> = (0..64).map(|_| sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 1024).unwrap()).collect();
        for (dests, want) in [(8, 3.0..=4.0), (64, 0.0..=1.0)] {
            let mut eng = EpollEngine::new(PipeBudget::with_max(2)).unwrap();
            eng.set_pool_cap(CAP);
            std::thread::sleep(Duration::from_millis(2));
            let (mut out, mut idle) = (Vec::new(), 0);
            for i in 0..6000 {
                let key = (Ipv4Addr::LOCALHOST, ls[i % dests].1.port());
                let t = eng.target_open(Family::V4, Some(key)).unwrap();
                let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from(key));
                eng.target_release(t, Release::Recycle);
                eng.poll(Some(Duration::ZERO), &mut out).unwrap();
                if i % 4 == 0 { eng.pool_evict(32, 0); }
                if i >= 5000 { idle += eng.pool_len(); }
            }
            let mean = idle as f64 / 1000.0;
            assert!(want.contains(&mean), "{dests} destinations: {mean} idle sockets on average, want {want:?}");
            eng.pool_evict(usize::MAX, u64::MAX);
        }
        for (l, _) in ls { sock::close_raw_fd(l); }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t3_epoll_single_ep_scales_past_32_and_yields_fairly_under_contention() {
        use crate::io::epoll::POOL_MAX;
        sock::raise_nofile();
        let (l_hot, a_hot) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 1024).unwrap();
        let k_hot = (Ipv4Addr::LOCALHOST, a_hot.port());
        let (l_sib, a_sib) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 64).unwrap();
        let k_sib = (Ipv4Addr::LOCALHOST, a_sib.port());

        let mut eng = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let mut out = Vec::new();
        let mut live_fds: isize = 0;

        let open_and_connect = |eng: &mut crate::io::epoll::EpollEngine, key: (Ipv4Addr, u16), live: &mut isize| {
            let t = eng.target_open(Family::V4, Some(key)).unwrap();
            if !t.recycled() { *live += 1; }
            let _ = sock::connect_nonblocking(t.fd(), SocketAddr::from((key.0, key.1)));
            t
        };

        // 1st touch admits k_hot and k_sib keys (key-only probation -> Aborted).
        for key in [k_hot, k_sib] {
            let t = open_and_connect(&mut eng, key, &mut live_fds);
            eng.poll(Some(Duration::from_millis(2)), &mut out).unwrap();
            assert_eq!(eng.target_release(t, Release::Recycle), Released::Aborted);
            live_fds -= 1;
        }

        // Open POOL_MAX + 1 concurrent sockets to k_hot: recycle POOL_MAX in one wave (one destination may fill the
        // whole pool), keep the last one held.
        let mut batch = Vec::with_capacity(POOL_MAX + 1);
        for _ in 0..=POOL_MAX {
            batch.push(open_and_connect(&mut eng, k_hot, &mut live_fds));
        }
        eng.poll(Some(Duration::from_millis(5)), &mut out).unwrap();
        let extra_hot = batch.pop().unwrap();
        for t in batch {
            assert_eq!(eng.target_release(t, Release::Recycle), Released::Pooled);
        }
        eng.poll(Some(Duration::from_millis(1)), &mut out).unwrap();
        assert_eq!(eng.pool_len(), POOL_MAX);
        assert_eq!(live_fds, POOL_MAX as isize + 1);

        for _ in 0..60 { // reuses pay for the swaps
            let t = open_and_connect(&mut eng, k_hot, &mut live_fds);
            assert_eq!((t.recycled(), eng.target_release(t, Release::Recycle)), (true, Released::Pooled));
            eng.poll(Some(Duration::ZERO), &mut out).unwrap();
        }
        // Now sibling k_sib recycles 60 sockets at POOL_MAX: about one in eight takes the place of a k_hot socket
        // (`PooledSwapped`), keeping pool_len == POOL_MAX; the others close.
        let (mut sib_batch, mut swapped) = (Vec::new(), 0);
        for _ in 0..60 {
            sib_batch.push(open_and_connect(&mut eng, k_sib, &mut live_fds));
        }
        eng.poll(Some(Duration::from_millis(2)), &mut out).unwrap();
        for t in sib_batch {
            match eng.target_release(t, Release::Recycle) {
                Released::PooledSwapped => swapped += 1,
                r => assert_eq!(r, Released::Aborted),
            }
            live_fds -= 1; // closed itself, or the socket it replaced
        }
        assert!((2..=20).contains(&swapped), "{swapped} of 60 swapped in");
        eng.poll(Some(Duration::from_millis(1)), &mut out).unwrap();
        assert_eq!(eng.pool_len(), POOL_MAX);
        assert_eq!(live_fds, POOL_MAX as isize + 1);

        // Over-quota k_hot (>= POOL_SET_SHARE) at POOL_MAX must NOT steal back from smaller k_sib!
        assert_eq!(eng.target_release(extra_hot, Release::Recycle), Released::Aborted);
        live_fds -= 1;
        assert_eq!(eng.pool_len(), POOL_MAX);
        assert_eq!(live_fds, POOL_MAX as isize);
        // Confirm all k_sib sockets are still intact in pool!
        for _ in 0..swapped {
            let p = eng.target_open_pooled(k_sib).expect("k_sib pooled socket must not be starved");
            assert_eq!(eng.target_release(p, Release::LingerAbort), Released::Aborted);
            live_fds -= 1;
        }
        let evicted = eng.pool_evict(usize::MAX, u64::MAX);
        live_fds -= evicted as isize;
        assert_eq!(live_fds, 0);
        assert_eq!(eng.pool_len(), 0);
        sock::close_raw_fd(l_hot);
        sock::close_raw_fd(l_sib);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bt_connect_refused_banner_and_clean_ws_close() {
        use crate::config::Config;
        use crate::core::worker::run_server;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // Closed port for ECONNREFUSED tests.
        let closed_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_l.local_addr().unwrap().port();
        drop(closed_l);

        // Banner-first target: writes banner immediately on accept without reading first.
        let banner_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let banner_port = banner_l.local_addr().unwrap().port();
        let banner_t = thread::spawn(move || {
            if let Ok((mut s, _)) = banner_l.accept() {
                let _ = s.write_all(b"220 BANNER-OK\r\n");
                thread::sleep(Duration::from_millis(50));
            }
        });

        // Echo target to warm up the recycle pool, then verify recycled socket refuses cleanly.
        let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        let echo_t = thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((mut s, _)) = echo_l.accept() {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf) {
                        if n > 0 {
                            let _ = s.write_all(&buf[..n]);
                        }
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = probe.local_addr().unwrap();
        drop(probe);

        let cfg = Config {
            listen: srv_addr,
            workers: 1,
            allow_loopback: true,
            allow_private: true,
            ..Default::default()
        };
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let srv_t = thread::spawn(move || {
            run_server(cfg, stop2, |_| {
                crate::io::epoll::EpollEngine::new(PipeBudget::with_max(4))
            })
            .unwrap();
        });

        let ws_connect = || -> (TcpStream, Vec<u8>) {
            let mut cli = loop {
                if let Ok(s) = TcpStream::connect(srv_addr) {
                    break s;
                }
                thread::sleep(Duration::from_millis(5));
            };
            cli.set_nodelay(true).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            cli.write_all(
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
            let mut rbuf = Vec::new();
            let mut tmp = [0u8; 512];
            let hdr_end = loop {
                let n = cli.read(&mut tmp).unwrap();
                assert!(n > 0);
                rbuf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = rbuf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            rbuf.drain(..hdr_end);
            (cli, rbuf)
        };

        let read_ws = |cli: &mut TcpStream, buf: &mut Vec<u8>| -> (u8, Vec<u8>) {
            loop {
                if let Ok(Some(h)) = crate::proto::ws::parse_ws_hdr(buf) {
                    if buf.len() >= h.hdr_len + h.len {
                        let p = buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                        buf.drain(..h.hdr_len + h.len);
                        return (h.op, p);
                    }
                }
                let mut t = [0u8; 4096];
                let n = cli.read(&mut t).unwrap();
                assert!(n > 0, "unexpected EOF waiting for WS frame");
                buf.extend_from_slice(&t[..n]);
            }
        };

        let encode_masked = |op: u8, payload: &[u8]| -> Vec<u8> {
            let mask = [0x11, 0x22, 0x33, 0x44];
            let mut f = Vec::with_capacity(14 + payload.len());
            f.push(0x80 | op);
            assert!(payload.len() <= 125);
            f.push(0x80 | payload.len() as u8);
            f.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                f.push(b ^ mask[i & 3]);
            }
            f
        };

        let make_connect = |sid: u32, port: u16| -> Vec<u8> {
            let mut p = vec![crate::proto::wisp::PKT_CONNECT];
            p.extend_from_slice(&sid.to_le_bytes());
            p.push(crate::proto::wisp::STREAM_TCP);
            p.extend_from_slice(&port.to_le_bytes());
            p.extend_from_slice(b"127.0.0.1");
            p
        };

        let (mut cli, mut rbuf) = ws_connect();
        let (_, cont) = read_ws(&mut cli, &mut rbuf);
        assert_eq!(cont[0], crate::proto::wisp::PKT_CONTINUE);

        // 1. Fresh CONNECT to closed port (no DATA): SO_ERROR elision MUST still detect ECONNREFUSED -> 0x44.
        cli.write_all(&encode_masked(crate::proto::ws::OP_BIN, &make_connect(1, closed_port)))
            .unwrap();
        let (op, cl1) = read_ws(&mut cli, &mut rbuf);
        assert_eq!(op, crate::proto::ws::OP_BIN);
        assert_eq!(cl1[0], crate::proto::wisp::PKT_CLOSE);
        assert_eq!(u32::from_le_bytes(cl1[1..5].try_into().unwrap()), 1);
        assert_eq!(cl1[5], 0x44, "expected ECONNREFUSED -> 0x44");

        // 2. Coalesced CONNECT + DATA in one TCP write to closed port (optimistic send path -> 0x44).
        let mut combined = encode_masked(crate::proto::ws::OP_BIN, &make_connect(2, closed_port));
        let mut dp = vec![crate::proto::wisp::PKT_DATA];
        dp.extend_from_slice(&2u32.to_le_bytes());
        dp.extend_from_slice(b"opt-send-refused");
        combined.extend_from_slice(&encode_masked(crate::proto::ws::OP_BIN, &dp));
        cli.write_all(&combined).unwrap();
        let (op, cl2) = read_ws(&mut cli, &mut rbuf);
        assert_eq!(op, crate::proto::ws::OP_BIN);
        assert_eq!(cl2[0], crate::proto::wisp::PKT_CLOSE);
        assert_eq!(u32::from_le_bytes(cl2[1..5].try_into().unwrap()), 2);
        assert_eq!(cl2[5], 0x44, "expected optimistic send ECONNREFUSED -> 0x44");

        // 3. Banner-first target (CONNECT with zero DATA): must receive full banner.
        cli.write_all(&encode_masked(crate::proto::ws::OP_BIN, &make_connect(3, banner_port)))
            .unwrap();
        let (op, bp) = read_ws(&mut cli, &mut rbuf);
        assert_eq!(op, crate::proto::ws::OP_BIN);
        assert_eq!(bp[0], crate::proto::wisp::PKT_DATA);
        assert_eq!(u32::from_le_bytes(bp[1..5].try_into().unwrap()), 3);
        assert_eq!(&bp[5..], b"220 BANNER-OK\r\n");
        let mut close3 = vec![crate::proto::wisp::PKT_CLOSE];
        close3.extend_from_slice(&3u32.to_le_bytes());
        close3.push(crate::proto::wisp::CLOSE_VOLUNTARY);
        cli.write_all(&encode_masked(crate::proto::ws::OP_BIN, &close3)).unwrap();

        // 4. Warm same-dst echo pool (3 streams with coalesced CONNECT+DATA+CLOSE).
        for sid in 10u32..13 {
            let mut c_and_d = encode_masked(crate::proto::ws::OP_BIN, &make_connect(sid, echo_port));
            let mut dp = vec![crate::proto::wisp::PKT_DATA];
            dp.extend_from_slice(&sid.to_le_bytes());
            dp.extend_from_slice(b"echo-check");
            c_and_d.extend_from_slice(&encode_masked(crate::proto::ws::OP_BIN, &dp));
            cli.write_all(&c_and_d).unwrap();
            let (op, ep) = read_ws(&mut cli, &mut rbuf);
            assert_eq!(op, crate::proto::ws::OP_BIN);
            assert_eq!(ep[0], crate::proto::wisp::PKT_DATA);
            assert_eq!(&ep[5..], b"echo-check");
            let mut cp = vec![crate::proto::wisp::PKT_CLOSE];
            cp.extend_from_slice(&sid.to_le_bytes());
            cp.push(crate::proto::wisp::CLOSE_VOLUNTARY);
            cli.write_all(&encode_masked(crate::proto::ws::OP_BIN, &cp)).unwrap();
        }
        // Wait for echo_t to exit and close echo_l so echo_port becomes refused, then reconnect
        // using the recycled socket sitting in echo_port's bucket -> MUST return CLOSE 0x44!
        let _ = echo_t.join();
        thread::sleep(Duration::from_millis(15));
        cli.write_all(&encode_masked(crate::proto::ws::OP_BIN, &make_connect(14, echo_port)))
            .unwrap();
        let cl_recy = loop {
            let (op, p) = read_ws(&mut cli, &mut rbuf);
            assert_eq!(op, crate::proto::ws::OP_BIN);
            if p.len() >= 6
                && p[0] == crate::proto::wisp::PKT_CLOSE
                && u32::from_le_bytes(p[1..5].try_into().unwrap()) == 14
            {
                break p;
            }
        };
        assert_eq!(cl_recy[5], 0x44, "recycled socket to closed port must return ECONNREFUSED 0x44");

        // 5. Clean client WS OP_CLOSE (1000) -> exact 4-byte Close reply + clean TCP EOF (no RST).
        cli.write_all(&encode_masked(crate::proto::ws::OP_CLOSE, &1000u16.to_be_bytes()))
            .unwrap();
        let (op, cp) = read_ws(&mut cli, &mut rbuf);
        assert_eq!(op, crate::proto::ws::OP_CLOSE);
        assert_eq!(cp, 1000u16.to_be_bytes());
        let mut eof_buf = [0u8; 16];
        let n = cli.read(&mut eof_buf).unwrap();
        assert_eq!(n, 0, "expected clean TCP EOF after OP_CLOSE 1000");

        // 6. Invalid WS OP_CLOSE (1-byte payload) -> protocol error 1002 reply + CloseLinger sweep EOF.
        let (mut cli2, mut rbuf2) = ws_connect();
        let _ = read_ws(&mut cli2, &mut rbuf2);
        cli2.write_all(&encode_masked(crate::proto::ws::OP_CLOSE, &[0x03])).unwrap();
        let (op, cp2) = read_ws(&mut cli2, &mut rbuf2);
        assert_eq!(op, crate::proto::ws::OP_CLOSE);
        assert_eq!(cp2, 1002u16.to_be_bytes());
        // Leave cli2 open without sending FIN: 500 ms CloseLinger periodic sweep must close it.
        cli2.set_read_timeout(Some(Duration::from_millis(2500))).unwrap();
        let n2 = cli2.read(&mut eof_buf).unwrap();
        assert_eq!(n2, 0, "expected CloseLinger sweep to close invalid WS close peer");
        drop(cli2);

        stop.store(true, Ordering::Relaxed);
        srv_t.join().unwrap();
        let _ = banner_t.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bt_accept_watchdog_stall_emfile_dead_and_balance() {
        use crate::config::Config;
        use crate::core::worker::{AcceptCoordinator, Worker, WorkerControl};
        use crate::limits::Limits;
        use std::net::TcpListener;
        use std::os::unix::io::AsRawFd;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Instant;

        // Part A: AcceptCoordinator unit-level watchdog steal, EMFILE skip/recovery, DEAD skip.
        let mut eng0 = TestEngine::new().unwrap();
        let mut eng1 = TestEngine::new().unwrap();
        let eng2 = TestEngine::new().unwrap();
        let acc = AcceptCoordinator::new(vec![eng0.waker(), eng1.waker(), eng2.waker()], 10);
        let probe_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let probe_addr = probe_l.local_addr().unwrap();
        let _pending_cli = TcpStream::connect(probe_addr).unwrap();
        // Let kernel enqueue SYN/ACK on loopback.
        thread::sleep(Duration::from_millis(2));
        assert_eq!(acc.current_turn(), (1, 0));
        assert!(!acc.watchdog_tick(1, probe_l.as_raw_fd()), "first tick records pending_since");
        thread::sleep(Duration::from_millis(15));
        assert!(acc.watchdog_tick(1, probe_l.as_raw_fd()), "second tick after >=10ms steals token");
        assert_eq!(acc.current_turn(), (2, 1));
        let mut evs = Vec::new();
        eng1.poll(Some(Duration::from_millis(10)), &mut evs).unwrap();
        assert!(evs.iter().any(|r| r.slot == Slot::WAKE), "stolen-to worker must be woken");

        // EMFILE skips worker 2 until backoff expires; DEAD skips worker 0 permanently.
        acc.mark_emfile(2, 25);
        assert!(acc.handoff(1, 2));
        assert_eq!(acc.current_turn(), (3, 0), "EMFILE worker 2 must be skipped");
        acc.mark_dead(0);
        assert!(acc.handoff(0, 3));
        assert_eq!(acc.current_turn(), (4, 1), "DEAD worker 0 and EMFILE worker 2 skipped");
        thread::sleep(Duration::from_millis(30));
        assert!(acc.handoff(1, 4));
        assert_eq!(acc.current_turn(), (5, 2), "worker 2 must recover after EMFILE backoff");
        let _ = eng0.poll(Some(Duration::ZERO), &mut evs);
        drop(_pending_cli);
        drop(probe_l);

        // Part B: Real 3-worker server where worker 0 genuinely stalls for 150 ms holding epoch 1.
        let (lfd, addr) =
            sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 128).unwrap();
        let cfg = Arc::new(Config {
            listen: addr,
            workers: 3,
            accept_watchdog_ms: 10,
            allow_loopback: true,
            allow_private: true,
            ..Default::default()
        });
        let limits = Arc::new(Limits::new(&cfg, 1024));
        let mut engines = Vec::with_capacity(3);
        let mut wakers = Vec::with_capacity(3);
        let mut controls = Vec::with_capacity(3);
        for _ in 0..3 {
            let e = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
            wakers.push(e.waker());
            engines.push(e);
            controls.push(Arc::new(WorkerControl::new()));
        }
        let accept = Arc::new(AcceptCoordinator::new(wakers, cfg.accept_watchdog_ms));
        let stop = Arc::new(AtomicBool::new(false));
        let counts: Arc<[AtomicUsize; 3]> = Arc::new([
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
        ]);
        let w0_awake = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for (id, eng) in engines.into_iter().enumerate() {
            let (w_cfg, w_lim, w_ctrl, w_acc, w_stop, stop_c, counts_c, awake_c) = (
                Arc::clone(&cfg),
                Arc::clone(&limits),
                Arc::clone(&controls[id]),
                Arc::clone(&accept),
                Arc::clone(&stop),
                Arc::clone(&stop),
                Arc::clone(&counts),
                Arc::clone(&w0_awake),
            );
            handles.push(thread::spawn(move || {
                let mut w = Worker::new(id, eng, w_cfg, w_lim, w_ctrl, w_acc, w_stop, lfd).unwrap();
                // Worker 0 genuinely stalls 400 ms holding initial token (1, 0)!
                if id == 0 {
                    thread::sleep(Duration::from_millis(400));
                    awake_c.store(true, Ordering::Release);
                }
                while !stop_c.load(Ordering::Relaxed) {
                    let _ = w.step(Some(Duration::from_millis(5)));
                    counts_c[id].store(w.live_conns(), Ordering::Relaxed);
                }
                w.shutdown_all();
            }));
        }

        let ws_open = || -> TcpStream {
            let mut s = TcpStream::connect(addr).unwrap();
            s.set_nodelay(true).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(
                b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            )
            .unwrap();
            let mut buf = [0u8; 256];
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0 && buf.starts_with(b"HTTP/1.1 101"));
            s
        };

        // While worker 0 is stalled for 400 ms, 6 clients must complete in < 300 ms via workers 1 & 2.
        let t0 = Instant::now();
        let mut during_stall = Vec::new();
        for _ in 0..6 {
            during_stall.push(ws_open());
        }
        let stall_ms = t0.elapsed().as_millis();
        assert!(
            stall_ms < 300,
            "6 handshakes during 400 ms worker-0 stall took {stall_ms} ms (expected < 300 ms)"
        );
        drop(during_stall);

        // Wait deterministically for worker 0 to wake up and previous 6 connections to close.
        let dl = Instant::now() + Duration::from_secs(2);
        while (!w0_awake.load(Ordering::Acquire) || limits.live_conns() > 0) && Instant::now() < dl {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(w0_awake.load(Ordering::Acquire), "worker 0 did not wake up");
        assert_eq!(limits.live_conns(), 0);

        // Open 9 calm connections, waiting for each accept to register so strict token-one distributes [3, 3, 3].
        let mut calm = Vec::new();
        for i in 1..=9usize {
            calm.push(ws_open());
            let cdl = Instant::now() + Duration::from_secs(2);
            while counts.iter().map(|c| c.load(Ordering::Relaxed)).sum::<usize>() < i && Instant::now() < cdl {
                thread::sleep(Duration::from_millis(2));
            }
        }
        let dist = [
            counts[0].load(Ordering::Relaxed),
            counts[1].load(Ordering::Relaxed),
            counts[2].load(Ordering::Relaxed),
        ];
        assert_eq!(dist, [3, 3, 3], "calm 9 conns / 3w must distribute exactly [3, 3, 3]");
        drop(calm);

        stop.store(true, Ordering::Relaxed);
        for h in handles {
            h.join().unwrap();
        }
        unsafe { libc::close(lfd) };
    }
}

#[cfg(test)]
mod m2_tests {
    // Linux-only engines (epoll, splice pipes) are cfg-gated per test; keep the portable rest warning-free.
    #![cfg_attr(not(target_os = "linux"), allow(unused_imports, dead_code))]
    use crate::config::Config;
    use crate::core::conn::{
        aimd_next, frame_quantum, seqflags, PongSequencer, FRAME_FLOOR, FRAME_MAX, FRAME_MULTI,
        GATE_CAP_MS, PING_TAG,
    };
    use crate::core::worker::run_server;
    use crate::io::sock::PipeBudget;
    use crate::proto::wisp::{CLOSE_VOLUNTARY, PKT_CLOSE, PKT_CONNECT, PKT_CONTINUE, PKT_DATA, STREAM_TCP};
    use crate::proto::ws::{parse_ws_hdr, OP_BIN, OP_PING, OP_PONG};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    const T: Duration = Duration::from_secs(5);

    #[test]
    fn m2_aimd_dyn_quantum_and_gate_hold() {
        // Quantum: 512 KiB solo, 256 KiB with siblings, floor 64 KiB, never above the pipe.
        assert_eq!(frame_quantum(FRAME_MAX, false, 512 << 10), FRAME_MAX);
        assert_eq!(frame_quantum(FRAME_MAX, true, 512 << 10), FRAME_MULTI);
        assert_eq!(frame_quantum(1, false, 512 << 10), FRAME_FLOOR);
        assert_eq!(frame_quantum(FRAME_MAX, false, 128 << 10), 128 << 10);
        // AIMD: halve on a short frame down to the floor, double on a full quantum up to 512 KiB.
        let mut q = FRAME_MAX;
        for kib in [256, 128, 64, 64] {
            q = aimd_next(q, false, 1 << 20);
            assert_eq!(q, kib << 10);
        }
        for kib in [128, 256, 512, 512] {
            q = aimd_next(q, true, 1 << 20);
            assert_eq!(q, kib << 10);
        }
        assert_eq!(aimd_next(FRAME_FLOOR, true, 4096), FRAME_FLOOR, "a drained target never inflates q");
        assert_eq!(aimd_next(FRAME_MULTI, true, 64 * 1024), FRAME_MULTI, "short target splice (n < q/2) holds q steady");
        assert_eq!(aimd_next(FRAME_FLOOR, true, FRAME_FLOOR as usize), FRAME_FLOOR * 2, "full splice recovers q cleanly");

        // Pinggate admission on the unified PONG sequencer.
        let mut seq = PongSequencer::new();
        let (c1, p1) = seq.gate_hold(0, 0).unwrap();
        assert_eq!(p1, Some(c1), "idle sequencer pings at once");
        let (c2, p2) = seq.gate_hold(10, 10_000).unwrap();
        assert_eq!((c2, p2), (c1 + 1, None), "the in-flight PING predates the DATA: the next one covers it");
        assert_ne!(seq.flags & seqflags::GATE_WAIT, 0);
        assert_eq!(seq.maybe_next_ping(11, 11_000), None, "one PING in flight at a time");
        let mut pong = [0u8; 10];
        pong[..2].copy_from_slice(&PING_TAG);
        pong[2..].copy_from_slice(&(c1 as u64).to_le_bytes());
        assert_eq!(seq.on_pong(&pong, 20_000).map(|r| r.0), Some(c1));
        assert_eq!(seq.maybe_next_ping(21, 21_000), Some(c2), "GATE_WAIT issues the covering PING with no gap");
        // An unanswered PING older than GATE_CAP loses the gate until a matching PONG.
        assert!(seq.gate_hold(21 + GATE_CAP_MS, 0).is_none());
        assert_ne!(seq.flags & seqflags::GATE_LOST, 0);
        assert!(seq.gate_hold(22 + GATE_CAP_MS, 0).is_none());
        pong[2..].copy_from_slice(&(c2 as u64).to_le_bytes());
        assert!(seq.on_pong(&pong, 0).is_some());
        assert!(seq.gate_hold(23 + GATE_CAP_MS, 0).is_some(), "a matching PONG re-arms the gate");
    }

    fn pat(i: usize) -> u8 {
        (i.wrapping_mul(7) ^ (i >> 9)) as u8
    }

    fn sid_of(p: &[u8]) -> u32 {
        u32::from_le_bytes(p[1..5].try_into().unwrap())
    }

    /// Target that writes `n` pattern bytes to every accepted connection, then closes (DATA + FIN).
    fn source_target(n: usize) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let buf = Arc::new((0..n).map(pat).collect::<Vec<u8>>());
        thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let buf = Arc::clone(&buf);
                thread::spawn(move || {
                    let _ = s.write_all(&buf);
                });
            }
        });
        port
    }

    #[cfg(target_os = "linux")]
    fn start_server(pipes: usize) -> (SocketAddr, Arc<PipeBudget>, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let cfg = Config { listen: addr, workers: 1, allow_loopback: true, allow_private: true, ..Default::default() };
        let budget = PipeBudget::with_max(pipes);
        let (b2, stop) = (Arc::clone(&budget), Arc::new(AtomicBool::new(false)));
        let stop2 = Arc::clone(&stop);
        let h = thread::spawn(move || {
            run_server(cfg, stop2, move |_| crate::io::epoll::EpollEngine::new(Arc::clone(&b2))).unwrap();
        });
        (addr, budget, stop, h)
    }

    fn wait_until(what: &str, f: impl Fn() -> bool) {
        let dl = Instant::now() + T;
        while !f() {
            assert!(Instant::now() < dl, "timed out waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Minimal blocking Wisp v1 client: masked frames out, server frames parsed from `buf`.
    struct Cli {
        s: TcpStream,
        buf: Vec<u8>,
    }

    impl Cli {
        fn connect(addr: SocketAddr, origin: bool) -> Self {
            let s = loop {
                if let Ok(s) = TcpStream::connect(addr) {
                    break s;
                }
                thread::sleep(Duration::from_millis(5));
            };
            s.set_nodelay(true).unwrap();
            let mut c = Self { s, buf: Vec::new() };
            let o = if origin { "Origin: https://example.test\r\n" } else { "" };
            write!(c.s, "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{o}Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
            let end = loop {
                if let Some(p) = c.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
                c.fill(T).expect("101 response");
            };
            assert!(c.buf.starts_with(b"HTTP/1.1 101"));
            c.buf.drain(..end);
            let (op, p) = c.frame(T).expect("initial CONTINUE");
            assert_eq!((op, p[0]), (OP_BIN, PKT_CONTINUE));
            c
        }

        fn fill(&mut self, t: Duration) -> Option<()> {
            self.s.set_read_timeout(Some(t.max(Duration::from_millis(1)))).unwrap();
            let mut tmp = [0u8; 65536];
            match self.s.read(&mut tmp) {
                Ok(0) => panic!("server closed the connection"),
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    Some(())
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => None,
                Err(e) => panic!("client read: {e}"),
            }
        }

        /// Next server frame within `t`, or `None` on timeout.
        fn frame(&mut self, t: Duration) -> Option<(u8, Vec<u8>)> {
            let dl = Instant::now() + t;
            loop {
                if let Ok(Some(h)) = parse_ws_hdr(&self.buf) {
                    if self.buf.len() >= h.hdr_len + h.len {
                        let p = self.buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                        self.buf.drain(..h.hdr_len + h.len);
                        return Some((h.op, p));
                    }
                }
                self.fill(dl.checked_duration_since(Instant::now())?)?;
            }
        }

        fn send(&mut self, op: u8, payload: &[u8]) {
            let mask = [0x5a, 0x17, 0xc3, 0x09];
            let mut f = vec![0x80 | op];
            if payload.len() <= 125 {
                f.push(0x80 | payload.len() as u8);
            } else {
                f.push(0x80 | 126);
                f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            }
            f.extend_from_slice(&mask);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
            self.s.write_all(&f).unwrap();
        }

        fn wisp(&mut self, ptype: u8, sid: u32, body: &[u8]) {
            let mut p = vec![ptype];
            p.extend_from_slice(&sid.to_le_bytes());
            p.extend_from_slice(body);
            self.send(OP_BIN, &p);
        }

        fn open(&mut self, sid: u32, port: u16) {
            let mut b = vec![STREAM_TCP];
            b.extend_from_slice(&port.to_le_bytes());
            b.extend_from_slice(b"127.0.0.1");
            self.wisp(PKT_CONNECT, sid, &b);
        }

        /// Collect `sid`'s DATA up to the next server PING (no CLOSE may come first) -> PING payload.
        fn until_ping(&mut self, sid: u32, want: usize) -> Vec<u8> {
            let mut got = 0;
            loop {
                match self.frame(T).expect("DATA then PING") {
                    (OP_PING, p) => {
                        assert_eq!(got, want, "all DATA precedes the gate PING");
                        return p;
                    }
                    (OP_BIN, p) if p[0] == PKT_DATA && sid_of(&p) == sid => got += p.len() - 5,
                    (OP_BIN, p) if p[0] == PKT_CLOSE => panic!("CLOSE({}) before its PONG", sid_of(&p)),
                    _ => {}
                }
            }
        }

        /// Next Wisp frame, skipping PINGs -> (type, sid, body).
        fn next_wisp(&mut self, t: Duration) -> Option<(u8, u32, Vec<u8>)> {
            loop {
                match self.frame(t)? {
                    (OP_BIN, p) => return Some((p[0], sid_of(&p), p[5..].to_vec())),
                    _ => continue,
                }
            }
        }

        /// No stray frame is queued ahead of a fresh client PING's PONG.
        fn sentinel(&mut self) {
            self.send(OP_PING, b"sentinel");
            assert_eq!(self.frame(T), Some((OP_PONG, b"sentinel".to_vec())));
        }

        /// Download `sid` to its CLOSE, answering PINGs; checks every byte -> payload length.
        fn download(&mut self, sid: u32) -> usize {
            let mut off = 0usize;
            loop {
                match self.frame(T).expect("download frame") {
                    (OP_PING, p) => self.send(OP_PONG, &p),
                    (OP_BIN, p) if p[0] == PKT_DATA && sid_of(&p) == sid => {
                        for (k, &b) in p[5..].iter().enumerate() {
                            assert_eq!(b, pat(off + k), "byte {} corrupted", off + k);
                        }
                        off += p.len() - 5;
                    }
                    (OP_BIN, p) if p[0] == PKT_CLOSE && sid_of(&p) == sid => return off,
                    _ => {}
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m2_pinggate_native_hold_browser_exempt_cancel_expire() {
        let port = source_target(1000);
        let (addr, _budget, stop, h) = start_server(4);
        let quiet = Duration::from_millis(120);

        // 1. Native client (no Origin), DATA+FIN in one read: DATA, then a PING, and CLOSE only after its PONG.
        let mut n = Cli::connect(addr, false);
        n.open(1, port);
        let ping = n.until_ping(1, 1000);
        assert_eq!(n.frame(quiet), None, "CLOSE held until the PONG");
        n.send(OP_PONG, &ping);
        assert_eq!(n.next_wisp(T), Some((PKT_CLOSE, 1, vec![CLOSE_VOLUNTARY])));

        // 2. The client closing the stream cancels its held CLOSE.
        n.open(3, port);
        let ping = n.until_ping(3, 1000);
        n.wisp(PKT_CLOSE, 3, &[CLOSE_VOLUNTARY]);
        n.send(OP_PONG, &ping);
        n.sentinel();

        // 3. Reopening a sid cancels the old held CLOSE: the new stream gets exactly one CLOSE.
        n.open(5, port);
        let first = n.until_ping(5, 1000);
        n.open(5, port);
        n.send(OP_PONG, &first);
        let second = n.until_ping(5, 1000);
        n.send(OP_PONG, &second);
        assert_eq!(n.next_wisp(T), Some((PKT_CLOSE, 5, vec![CLOSE_VOLUNTARY])));
        n.sentinel();

        // 4. No PONG: the held CLOSE expires after GATE_CAP, then CLOSEs go out unheld until a PONG.
        let t0 = Instant::now();
        n.open(7, port);
        let _unanswered = n.until_ping(7, 1000);
        assert_eq!(n.next_wisp(T), Some((PKT_CLOSE, 7, vec![CLOSE_VOLUNTARY])));
        let waited = t0.elapsed();
        assert!(waited >= Duration::from_millis(GATE_CAP_MS as u64 - 10), "expired early: {waited:?}");
        n.open(9, port);
        assert_eq!(n.next_wisp(T).map(|w| (w.0, w.1)), Some((PKT_DATA, 9)));
        assert_eq!(n.next_wisp(Duration::from_millis(180)), Some((PKT_CLOSE, 9, vec![CLOSE_VOLUNTARY])), "gate lost: no hold");

        // 5. Browser client (Origin): DATA and CLOSE with no PING/PONG round trip.
        let mut b = Cli::connect(addr, true);
        b.open(1, port);
        assert_eq!(b.frame(T).map(|f| (f.0, f.1[0])), Some((OP_BIN, PKT_DATA)));
        assert_eq!(b.frame(T), Some((OP_BIN, [&[PKT_CLOSE, 1, 0, 0, 0][..], &[CLOSE_VOLUNTARY]].concat())));

        stop.store(true, Ordering::Relaxed);
        drop((n, b));
        h.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m2_splice_frozen_reader_pipe_close_and_quota_fallback() {
        let big = source_target(32 << 20);
        let small = source_target(4 << 20);
        let (addr, budget, stop, h) = start_server(1);

        // 1. A frozen reader's splice frame stalls holding the only pipe (non-empty).
        let mut a = Cli::connect(addr, false);
        a.open(1, big);
        wait_until("frozen reader to own the pipe", || budget.live() == 1);
        thread::sleep(Duration::from_millis(200));
        assert_eq!(budget.live(), 1);

        // 2. cap + 1: a second downloader falls back to the copy path, every byte intact, no deadlock.
        let mut b = Cli::connect(addr, false);
        b.open(1, small);
        assert_eq!(b.download(1), 4 << 20);
        assert_eq!(budget.live(), 1, "the frozen reader still owns the only pipe");

        // 3. Closing the frozen client closes its non-empty pipe instead of pooling it.
        drop(a);
        wait_until("non-empty pipe closed", || budget.live() == 0);

        stop.store(true, Ordering::Relaxed);
        drop(b);
        h.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m2_splice_frames_rotate_across_bulk_streams_on_a_slow_client() {
        let port = source_target(12 << 20);
        let (addr, _budget, stop, h) = start_server(4);
        let mut c = Cli::connect(addr, false);
        for sid in 1..=3 {
            c.open(sid, port);
        }
        // A reader slower than the server keeps the client socket backed up, so frames end short and
        // every frame owner re-parks: the waiting siblings must get the next frames, not the owner.
        let mut got = [0usize; 4];
        while got.iter().sum::<usize>() < 12 << 20 {
            thread::sleep(Duration::from_millis(1));
            match c.frame(T).expect("download frame") {
                (OP_PING, p) => c.send(OP_PONG, &p),
                (OP_BIN, p) if p[0] == PKT_DATA => got[sid_of(&p) as usize] += p.len() - 5,
                (OP_BIN, p) => panic!("unexpected wisp packet {} for sid {}", p[0], sid_of(&p)),
                _ => {}
            }
        }
        assert!(got[1..].iter().all(|&n| n >= 1 << 20), "a bulk stream starved: {:?}", &got[1..]);

        stop.store(true, Ordering::Relaxed);
        drop(c);
        h.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m2_review_pipe_budget_no_backoff_and_disconnect_wakes_pend_paused() {
        use crate::io::Engine;

        // 1. PipeBudget exhaustion (contention) must NOT arm the 1 s kernel-refusal backoff.
        let budget = PipeBudget::with_max(1);
        let mut e1 = crate::io::epoll::EpollEngine::new(Arc::clone(&budget)).unwrap();
        let mut e2 = crate::io::epoll::EpollEngine::new(Arc::clone(&budget)).unwrap();
        let p1 = e1.pipe_get().expect("first pipe");
        assert!(e2.pipe_get().is_none(), "budget full");
        // Release p1 back to budget (non-empty closes it immediately, freeing permit).
        e1.pipe_put(p1, false);
        assert_eq!(budget.live(), 0);
        let p2 = e2.pipe_get().expect("must succeed immediately without 1 s backoff");
        e2.pipe_put(p2, false);

        // 2. Worker-wide pend_paused connection must resume when the backlog-owning client disconnects.
        let stalled_target = TcpListener::bind("127.0.0.1:0").unwrap();
        let stalled_port = stalled_target.local_addr().unwrap().port();
        let echo_target = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_target.local_addr().unwrap().port();
        let echo_h = thread::spawn(move || {
            if let Ok((mut s, _)) = echo_target.accept() {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]);
                }
            }
        });
        // Hold stalled target's peer open without ever reading from it so server pend fills.
        let (tx_stalled, rx_stalled) = std::sync::mpsc::channel();
        let stalled_h = thread::spawn(move || {
            if let Ok((s, _)) = stalled_target.accept() {
                let _ = tx_stalled.send(s);
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = probe.local_addr().unwrap();
        drop(probe);
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let srv_h = thread::spawn(move || {
            let cfg = Config {
                listen: srv_addr,
                workers: 1,
                allow_loopback: true,
                pend_stream_cap: 2 * 1024 * 1024,
                pend_conn_cap: 2 * 1024 * 1024,
                pend_worker_cap: 128 * 1024,
                ..Default::default()
            };
            run_server(cfg, stop2, |_| {
                crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2))
            })
            .unwrap();
        });

        // Client A fills pend_worker_cap by uploading to the non-reading target.
        let mut a = Cli::connect(srv_addr, false);
        a.open(1, stalled_port);
        let _hold_peer = rx_stalled.recv_timeout(T).expect("stalled target accepted");
        let chunk = vec![0x55u8; 16384];
        for _ in 0..80 {
            let mut pkt = Vec::with_capacity(5 + chunk.len());
            pkt.push(PKT_DATA);
            pkt.extend_from_slice(&1u32.to_le_bytes());
            pkt.extend_from_slice(&chunk);
            a.send(OP_BIN, &pkt);
        }
        thread::sleep(Duration::from_millis(60));

        // Client B connects and tries to echo while worker is over pend_worker_cap -> MPAUSED.
        let mut b = Cli::connect(srv_addr, false);
        b.open(1, echo_port);
        let mut pkt = vec![PKT_DATA, 1, 0, 0, 0];
        pkt.extend_from_slice(b"wake-me");
        b.send(OP_BIN, &pkt);

        // Disconnect Client A: close_client must wake MPAUSED Client B immediately.
        drop(a);
        let mut got = Vec::new();
        while got.len() < b"wake-me".len() {
            match b.frame(T).expect("Client B must resume after Client A disconnects") {
                (OP_PING, p) => b.send(OP_PONG, &p),
                (OP_BIN, p) if p[0] == PKT_DATA && sid_of(&p) == 1 => got.extend_from_slice(&p[5..]),
                _ => {}
            }
        }
        assert_eq!(got, b"wake-me");

        stop.store(true, Ordering::Relaxed);
        drop(b);
        drop(_hold_peer);
        srv_h.join().unwrap();
        let _ = stalled_h.join();
        let _ = echo_h.join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m4_end_to_end_realip_ratelimit_policy_and_mem_hard_valve() {
        use crate::config::Config;
        use crate::core::worker::{ctrl, AcceptCoordinator, Worker, WorkerControl};
        use crate::io::sock::{self, PipeBudget};
        use crate::io::{Engine, EngineWake};
        use crate::limits::Limits;
        use crate::policy::{parse_host_rule, Cidr, PolicyConfig};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;
        use std::time::Duration;

        // Echo target.
        let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        let echo_stop = Arc::new(AtomicBool::new(false));
        let echo_stop2 = Arc::clone(&echo_stop);
        let _echo_h = thread::spawn(move || {
            echo_l.set_nonblocking(true).ok();
            while !echo_stop2.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = echo_l.accept() {
                    thread::spawn(move || {
                        let mut b = [0u8; 4096];
                        while let Ok(n) = s.read(&mut b) {
                            if n == 0 || s.write_all(&b[..n]).is_err() {
                                break;
                            }
                        }
                    });
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let mut cfg = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            workers: 1,
            allow_loopback: true,
            max_conns_per_ip: 2,
            stream_rate_per_ip: Some((2, 2)),
            trusted_proxies: vec![Cidr::parse("127.0.0.1/32").unwrap()],
            policy: PolicyConfig {
                allow_loopback: true,
                block_smtp: true,
                block_hosts: vec![parse_host_rule("blocked.test").unwrap()],
                ..Default::default()
            },
            mem_budget: Some(0),
            ..Default::default()
        };
        let prep = Limits::prepare(&mut cfg).unwrap();
        let (lfd, srv_addr) = sock::bind_tcp_listener(cfg.listen, 128).unwrap();
        let budget = PipeBudget::from_system_with_gate(4, prep.limits.fd_gate());
        let eng = crate::io::epoll::EpollEngine::new(budget).unwrap();
        let waker = eng.waker();
        let control = Arc::new(WorkerControl::new());
        let control2 = Arc::clone(&control);
        let accept = Arc::new(AcceptCoordinator::new(vec![waker.clone()], 10));
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let limits = prep.limits;
        let limits2 = Arc::clone(&limits);
        let cfg_arc = Arc::new(cfg);

        let srv_h = thread::spawn(move || {
            let mut w = Worker::new(0, eng, cfg_arc, limits2, control2, accept, stop2, lfd).unwrap();
            let _ = w.run();
            sock::close_raw_fd(lfd);
        });

        let upgrade = |xff: Option<&str>| -> Result<(TcpStream, Vec<u8>), String> {
            let mut s = TcpStream::connect(srv_addr).map_err(|e| e.to_string())?;
            s.set_nodelay(true).ok();
            s.set_read_timeout(Some(Duration::from_secs(2))).ok();
            let xh = xff.map(|v| format!("X-Forwarded-For: {v}\r\n")).unwrap_or_default();
            let req = format!(
                "GET / HTTP/1.1\r\nHost: x\r\n{xh}Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
            );
            s.write_all(req.as_bytes()).map_err(|_| "reset".to_string())?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let end = loop {
                let n = s.read(&mut tmp).map_err(|_| "reset".to_string())?;
                if n == 0 {
                    return Err("closed".into());
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
            };
            let head = std::str::from_utf8(&buf[..end]).unwrap();
            if !head.starts_with("HTTP/1.1 101") {
                return Err(head.lines().next().unwrap_or("").to_string());
            }
            buf.drain(..end);
            Ok((s, buf))
        };

        // 1. Real-IP re-keying: 2 conns for 5.5.5.5 admitted, 3rd returns HTTP 429!
        let (mut c1, mut b1) = upgrade(Some("5.5.5.5, 127.0.0.1")).unwrap();
        let (mut c2, mut b2) = upgrade(Some("1.1.1.1, 5.5.5.5")).unwrap();
        let err3 = upgrade(Some("5.5.5.5")).unwrap_err();
        assert!(err3.contains("429"), "expected HTTP 429 on 3rd conn for 5.5.5.5, got {err3}");

        let send_connect = |s: &mut TcpStream, sid: u32, port: u16, host: &str| {
            let mut p = vec![PKT_CONNECT];
            p.extend_from_slice(&sid.to_le_bytes());
            p.push(STREAM_TCP);
            p.extend_from_slice(&port.to_le_bytes());
            p.extend_from_slice(host.as_bytes());
            let mut f = Vec::with_capacity(6 + p.len());
            f.push(0x80 | OP_BIN);
            f.push(0x80 | p.len() as u8);
            f.extend_from_slice(&[0u8; 4]);
            f.extend_from_slice(&p);
            s.write_all(&f).unwrap();
        };
        let next_close = |s: &mut TcpStream, buf: &mut Vec<u8>, want_sid: u32| -> u8 {
            loop {
                while let Ok(Some(h)) = crate::proto::ws::parse_ws_hdr(buf) {
                    if buf.len() < h.hdr_len + h.len {
                        break;
                    }
                    let p = buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                    buf.drain(..h.hdr_len + h.len);
                    if h.op == OP_BIN
                        && p.len() >= 6
                        && p[0] == PKT_CLOSE
                        && u32::from_le_bytes(p[1..5].try_into().unwrap()) == want_sid
                    {
                        return p[5];
                    }
                }
                let mut tmp = [0u8; 512];
                let n = s.read(&mut tmp).unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
            }
        };

        // 2. Policy checks: --block-smtp (25) and --block-host (blocked.test) -> 0x48!
        send_connect(&mut c1, 10, 25, "127.0.0.1");
        assert_eq!(next_close(&mut c1, &mut b1, 10), 0x48);
        send_connect(&mut c1, 11, 80, "sub.BLOCKED.TEST.");
        assert_eq!(next_close(&mut c1, &mut b1, 11), 0x48);

        // 3. Shared lock-free GCRA stream rate (2/s burst 2 across c1 + c2 sharing 5.5.5.5 -> 3rd gets 0x49!).
        send_connect(&mut c1, 1, echo_port, "127.0.0.1");
        send_connect(&mut c2, 2, echo_port, "127.0.0.1");
        send_connect(&mut c1, 3, echo_port, "127.0.0.1");
        assert_eq!(next_close(&mut c1, &mut b1, 3), 0x49);

        // 4. MEM_HARD valve: new streams refused with 0x49, new conns RST at accept!
        control.set_and_wake(ctrl::MEM_HARD, &waker);
        let dl_h = Instant::now() + Duration::from_secs(2);
        while upgrade(Some("8.8.8.8")).is_ok() && Instant::now() < dl_h {
            thread::sleep(Duration::from_millis(10));
        }
        send_connect(&mut c2, 4, echo_port, "127.0.0.1");
        assert_eq!(next_close(&mut c2, &mut b2, 4), 0x49);
        assert!(upgrade(Some("8.8.8.8")).is_err(), "MEM_HARD must refuse new connections");

        // Clear MEM_HARD -> new connection succeeds again.
        control.clear(ctrl::MEM_HARD);
        waker.wake();
        let dl_c = Instant::now() + Duration::from_secs(2);
        let c3 = loop {
            match upgrade(Some("8.8.8.8")) {
                Ok((c, _)) => break c,
                Err(_) if Instant::now() < dl_c => thread::sleep(Duration::from_millis(10)),
                Err(e) => panic!("MEM_HARD clear did not resume accepts: {e}"),
            }
        };
        drop(c3);

        drop(c1);
        drop(c2);
        let dl_z = Instant::now() + Duration::from_secs(2);
        while (limits.live_conns() > 0 || limits.live_fds() > 0) && Instant::now() < dl_z {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(limits.live_conns(), 0);
        assert_eq!(limits.live_fds(), 0);

        stop.store(true, Ordering::Relaxed);
        waker.wake();
        srv_h.join().unwrap();
        echo_stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod m3_tests {
    // Linux-only engines (epoll, splice pipes) are cfg-gated per test; keep the portable rest warning-free.
    #![cfg_attr(not(target_os = "linux"), allow(unused_imports, dead_code))]
    use crate::config::Config;
    use crate::core::worker::run_server;
    use crate::io::sock::PipeBudget;
    use crate::proto::wisp::{self, PKT_CLOSE, PKT_CONNECT, PKT_CONTINUE, PKT_DATA, PKT_INFO, STREAM_TCP, STREAM_UDP};
    use crate::proto::ws::{parse_ws_hdr, OP_BIN, OP_CLOSE};
    use std::io::{ErrorKind, Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
    use crate::io::test_engine::TestEngine;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    const T: Duration = Duration::from_secs(5);

    /// Server on a free loopback port; `epoll` picks the Linux engine (else the portable poll fallback).
    fn serve(mut cfg: Config, epoll: bool) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.listen = probe.local_addr().unwrap();
        drop(probe);
        (cfg.workers, cfg.allow_loopback) = (1, true);
        let (stop, addr) = (Arc::new(AtomicBool::new(false)), cfg.listen);
        let stop2 = Arc::clone(&stop);
        let h = thread::spawn(move || {
            if epoll {
                run_epoll(cfg, stop2);
            } else {
                run_server(cfg, stop2, |_| crate::io::poll::PollEngine::new()).unwrap();
            }
        });
        (addr, stop, h)
    }

    #[cfg(target_os = "linux")]
    fn run_epoll(cfg: Config, stop: Arc<AtomicBool>) {
        let b = PipeBudget::with_max(16);
        run_server(cfg, stop, move |_| crate::io::epoll::EpollEngine::new(Arc::clone(&b))).unwrap();
    }

    #[cfg(not(target_os = "linux"))]
    fn run_epoll(cfg: Config, stop: Arc<AtomicBool>) {
        run_server(cfg, stop, |_| crate::io::poll::PollEngine::new()).unwrap();
    }

    fn halt(stop: Arc<AtomicBool>, h: thread::JoinHandle<()>) {
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    struct Cli {
        s: TcpStream,
        buf: Vec<u8>,
        head: String,
    }

    impl Cli {
        fn new_raw(addr: SocketAddr) -> TcpStream {
            let dl = Instant::now() + T;
            loop {
                match TcpStream::connect(addr) {
                    Ok(s) => return s,
                    Err(e) => assert!(Instant::now() < dl, "server never listened: {e}"),
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
        fn new(addr: SocketAddr, extra: &str) -> Self {
            let mut c = Self { s: Self::new_raw(addr), buf: Vec::new(), head: String::new() };
            write!(c.s, "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{extra}Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
            let end = loop {
                if let Some(p) = c.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break p + 4;
                }
                assert!(c.fill(T), "101 response");
            };
            c.head = String::from_utf8_lossy(&c.buf[..end]).into_owned();
            c.buf.drain(..end);
            c
        }
        fn fill(&mut self, t: Duration) -> bool {
            self.s.set_read_timeout(Some(t.max(Duration::from_millis(1)))).unwrap();
            let mut tmp = [0u8; 65536];
            match self.s.read(&mut tmp) {
                Ok(0) => false,
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    true
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => false,
                Err(e) => panic!("client read: {e}"),
            }
        }
        fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
            let dl = Instant::now() + T;
            loop {
                if let Ok(Some(h)) = parse_ws_hdr(&self.buf) {
                    if self.buf.len() >= h.hdr_len + h.len {
                        let p = self.buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                        self.buf.drain(..h.hdr_len + h.len);
                        return Some((h.op, p));
                    }
                }
                if Instant::now() > dl || !self.fill(dl - Instant::now()) {
                    return None;
                }
            }
        }
        fn frame_bytes(payload: &[u8]) -> Vec<u8> {
            let mask = [0x5a, 0x17, 0xc3, 0x09];
            let mut f = vec![0x80 | OP_BIN];
            match payload.len() {
                n if n <= 125 => f.push(0x80 | n as u8),
                n if n <= 65535 => {
                    f.push(0x80 | 126);
                    f.extend_from_slice(&(n as u16).to_be_bytes());
                }
                n => {
                    f.push(0x80 | 127);
                    f.extend_from_slice(&(n as u64).to_be_bytes());
                }
            }
            f.extend_from_slice(&mask);
            f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
            f
        }
        fn pkt(ptype: u8, sid: u32, body: &[u8]) -> Vec<u8> {
            Self::frame_bytes(&[&[ptype][..], &sid.to_le_bytes(), body].concat())
        }
        fn wisp(&mut self, ptype: u8, sid: u32, body: &[u8]) {
            self.s.write_all(&Self::pkt(ptype, sid, body)).unwrap();
        }
        fn connect_body(ty: u8, port: u16, host: &str) -> Vec<u8> {
            [&[ty][..], &port.to_le_bytes(), host.as_bytes()].concat()
        }
        /// Next Wisp packet -> (type, sid, body); WS close -> (0xff, code, []).
        fn next(&mut self) -> Option<(u8, u32, Vec<u8>)> {
            loop {
                match self.frame()? {
                    (OP_BIN, p) => return Some((p[0], u32::from_le_bytes(p[1..5].try_into().unwrap()), p[5..].to_vec())),
                    (OP_CLOSE, p) => return Some((0xff, u16::from_be_bytes([p[0], p[1]]) as u32, vec![])),
                    _ => {}
                }
            }
        }
    }

    fn pw(user: &str, pass: &str) -> Vec<u8> {
        [&[user.len() as u8][..], user.as_bytes(), pass.as_bytes()].concat()
    }

    fn rec(id: u8, meta: &[u8]) -> Vec<u8> {
        [&[id][..], &(meta.len() as u32).to_le_bytes(), meta].concat()
    }

    fn echo_tcp() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                thread::spawn(move || {
                    let mut b = [0u8; 4096];
                    while let Ok(n) = s.read(&mut b) {
                        if n == 0 || s.write_all(&b[..n]).is_err() {
                            break;
                        }
                    }
                });
            }
        });
        port
    }

    fn echo_udp() -> u16 {
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = u.local_addr().unwrap().port();
        thread::spawn(move || {
            let mut b = [0u8; 65536];
            while let Ok((n, from)) = u.recv_from(&mut b) {
                let _ = u.send_to(&b[..n], from);
            }
        });
        port
    }

    #[test]
    fn m3_v2_info_password_motd_and_handshake_rejects() {
        v2_info_scenario(true);
        v2_info_scenario(false);
    }

    fn v2_info_scenario(epoll: bool) {
        let creds = vec![wisp::credential_digest(&pw("bob", "pa:ss"))];
        let cfg = Config { auth: creds.clone(), motd: Some("hello".into()), ..Default::default() };
        let (addr, stop, h) = serve(cfg, epoll);
        let want_info = wisp::build_info(true, true, false, Some("hello")).0;
        assert_eq!(&want_info[..7], &[PKT_INFO, 0, 0, 0, 0, 2, 0]);
        let info = |body: &[u8]| [&[PKT_INFO, 0, 0, 0, 0, 2, 0][..], body].concat();

        // Right password (':' inside it) + an unknown record: CONTINUE(0, 128); the subprotocol is echoed.
        let mut c = Cli::new(addr, "Sec-WebSocket-Protocol: wisp-v2, other\r\n");
        assert!(c.head.contains("Sec-WebSocket-Protocol: wisp-v2\r\n"), "{}", c.head);
        assert_eq!(c.frame(), Some((OP_BIN, want_info.clone())), "server INFO: udp + password(required) + motd");
        c.s.write_all(&Cli::frame_bytes(&info(&[rec(9, &[7; 300]), rec(2, &pw("bob", "pa:ss"))].concat()))).unwrap();
        assert_eq!(c.next(), Some((PKT_CONTINUE, 0, 128u32.to_le_bytes().to_vec())));

        // Wrong password -> CLOSE(0, 0xc0) + WS close 1000; header-less clients get INFO too (auth on).
        let mut c = Cli::new(addr, "");
        assert_eq!(c.frame(), Some((OP_BIN, want_info.clone())));
        c.s.write_all(&Cli::frame_bytes(&info(&rec(2, &pw("bob", "nope"))))).unwrap();
        assert_eq!(c.next(), Some((PKT_CLOSE, 0, vec![wisp::CLOSE_BAD_PASSWORD])));
        assert_eq!(c.next(), Some((0xff, 1000, vec![])));

        // CONNECT before INFO -> 0xc2 (never dialed); INFO major 9 -> 0x04.
        let mut c = Cli::new(addr, "Sec-WebSocket-Protocol: wisp-v2\r\n");
        c.frame();
        c.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, 80, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 0, vec![wisp::CLOSE_AUTH_REQUIRED])));
        let mut c = Cli::new(addr, "Sec-WebSocket-Protocol: wisp-v2\r\n");
        c.frame();
        c.wisp(PKT_INFO, 0, &[9, 0]);
        assert_eq!(c.next(), Some((PKT_CLOSE, 0, vec![wisp::CLOSE_INCOMPATIBLE])));

        // check_info edge cases: duplicate / truncated records, no password, malformed password record.
        let (dup, cut) = ([rec(1, &[]), rec(1, &[])].concat(), vec![2u8, 5, 0, 0, 0]);
        let a = wisp::Auth { creds: &creds, keys: &[], challenge: &[] };
        assert_eq!(wisp::check_info(&[&[2, 0][..], &dup].concat(), &a), Err(wisp::CLOSE_INCOMPATIBLE));
        assert_eq!(wisp::check_info(&[&[2, 0][..], &cut].concat(), &a), Err(wisp::CLOSE_INCOMPATIBLE));
        assert_eq!(wisp::check_info(&[2, 0], &a), Err(wisp::CLOSE_AUTH_REQUIRED));
        assert_eq!(wisp::check_info(&[&[2, 0][..], &rec(2, &[9, b'x'])].concat(), &a), Err(wisp::CLOSE_BAD_PASSWORD));
        let none = wisp::Auth { creds: &[], keys: &[], challenge: &[] };
        assert_eq!(wisp::check_info(&[2, 0], &none), Ok(()), "no auth configured: records are not inspected");

        // Key auth (0x03): epoxy and spec forms, wrong challenge, unknown key, bad alg, short signature.
        use ring::signature::KeyPair;
        let kp = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let pk: [u8; 32] = kp.public_key().as_ref().try_into().unwrap();
        let keys = [(ring::digest::digest(&ring::digest::SHA256, &pk).as_ref().try_into().unwrap(), pk)];
        let ch = wisp::challenge(&[1; 32], 0, 1);
        assert_ne!(ch, wisp::challenge(&[1; 32], 0, 2), "the challenge differs per connection");
        let k = wisp::Auth { creds: &creds, keys: &keys, challenge: &ch };
        let body = |alg: u8, sig: &[u8]| [&[alg][..], &keys[0].0, sig].concat();
        let sig = kp.sign(&ch);
        let chk = |r: Vec<u8>| wisp::check_info(&[&[2, 0][..], &r].concat(), &k);
        assert_eq!(chk(rec(3, &body(1, sig.as_ref()))), Ok(()));
        assert_eq!(chk(rec(3, &[&[5u8][..], b"alice", &body(1, sig.as_ref())].concat())), Ok(()), "spec form");
        assert_eq!(chk(rec(3, &body(1, kp.sign(b"other").as_ref()))), Err(wisp::CLOSE_KEY_FAIL));
        assert_eq!(chk(rec(3, &body(2, sig.as_ref()))), Err(wisp::CLOSE_KEY_FAIL));
        assert_eq!(chk(rec(3, &body(1, &sig.as_ref()[..63]))), Err(wisp::CLOSE_KEY_FAIL));
        assert_eq!(chk(rec(2, &pw("bob", "pa:ss"))), Ok(()), "password still accepted when both are configured");
        let (info_k, off) = wisp::build_info(false, false, true, None);
        assert_eq!((&info_k[7..14], off, info_k.len()), (&[3u8, 66, 0, 0, 0, 1, 1][..], 14, 78));
        halt(stop, h);
    }

    fn udp_roundtrip(gso: bool, epoll: bool) {
        let (addr, stop, h) = serve(Config { udp_gso: gso, ..Default::default() }, epoll);
        let uport = echo_udp();
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        // CONNECT + a burst of datagrams in ONE write: staged in one bucket -> sendmmsg (or one GSO send).
        let sizes: Vec<usize> = if gso { vec![1200; 8] } else { vec![1, 1400, 0, 9000, 3] };
        let mut w = Cli::pkt(PKT_CONNECT, 7, &Cli::connect_body(STREAM_UDP, uport, "127.0.0.1"));
        for (i, &n) in sizes.iter().enumerate() {
            w.extend(Cli::pkt(PKT_DATA, 7, &vec![i as u8 + 1; n]));
        }
        c.s.write_all(&w).unwrap();
        let mut got = Vec::new();
        while got.len() < sizes.len() {
            let (t, sid, body) = c.next().expect("echoed datagram");
            assert_eq!((t, sid), (PKT_DATA, 7), "UDP streams get no CONTINUE / CLOSE");
            got.push(body);
        }
        got.sort_by_key(|b| b.first().copied().unwrap_or(0));
        let mut want: Vec<Vec<u8>> = sizes.iter().enumerate().map(|(i, &n)| vec![i as u8 + 1; n]).collect();
        want.sort_by_key(|b| b.first().copied().unwrap_or(0));
        assert_eq!(got, want, "datagram boundaries preserved");
        // An oversized datagram is dropped; the stream lives on. --no-udp style refusal is covered in compat.
        c.wisp(PKT_DATA, 7, &vec![0u8; 65_508]);
        c.wisp(PKT_DATA, 7, b"after");
        assert_eq!(c.next(), Some((PKT_DATA, 7, b"after".to_vec())));
        halt(stop, h);
    }

    #[test]
    fn m3_udp_batch_boundaries_and_oversize() {
        udp_roundtrip(false, true);
        udp_roundtrip(false, false);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn m3_udp_gso_uniform_burst() {
        udp_roundtrip(true, true);
        // Also verify default-ON UDP GSO preserves mixed + empty datagrams end-to-end.
        let (addr, stop, h) = serve(Config::default(), true);
        let uport = echo_udp();
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        let mut w = Cli::pkt(PKT_CONNECT, 8, &Cli::connect_body(STREAM_UDP, uport, "127.0.0.1"));
        for body in [vec![1u8; 1200], vec![2u8; 1200], Vec::new(), Vec::new()] {
            w.extend(Cli::pkt(PKT_DATA, 8, &body));
        }
        c.s.write_all(&w).unwrap();
        let mut lens = Vec::new();
        for _ in 0..4 {
            let (t, sid, body) = c.next().expect("echoed datagram");
            assert_eq!((t, sid), (PKT_DATA, 8));
            lens.push(body.len());
        }
        lens.sort();
        assert_eq!(lens, vec![0, 0, 1200, 1200], "GSO default must preserve empty and trailing-empty datagrams");
        halt(stop, h);
    }

    /// Fake DNS on 127.0.0.1 (UDP + TCP): A/AAAA by name, TC on UDP for "tc.test", NXDOMAIN otherwise.
    fn fake_dns(log: Arc<Mutex<Vec<(String, u16, bool)>>>) -> SocketAddr {
        fn answer(q: &[u8], tcp: bool, log: &Mutex<Vec<(String, u16, bool)>>) -> Vec<u8> {
            let mut off = 12;
            let mut labels = Vec::new();
            while q[off] != 0 {
                labels.push(String::from_utf8_lossy(&q[off + 1..off + 1 + q[off] as usize]).into_owned());
                off += 1 + q[off] as usize;
            }
            let (name, qt) = (labels.join("."), u16::from_be_bytes([q[off + 1], q[off + 2]]));
            log.lock().unwrap().push((name.clone(), qt, tcp));
            if name == "slow.test" {
                thread::sleep(Duration::from_millis(150));
            }
            let a: &[[u8; 4]] = match name.as_str() {
                "multi.test" | "slow.test" => &[[127, 0, 0, 1]],
                "tc.test" if tcp => &[[127, 0, 0, 1]],
                "fb.test" => &[[127, 0, 0, 2], [127, 0, 0, 1]],
                _ => &[],
            };
            let known = ["multi.test", "slow.test", "tc.test", "fb.test"].contains(&name.as_str());
            let mut r = q[..2].to_vec();
            let tc = name == "tc.test" && !tcp;
            r.extend_from_slice(&[0x81 | if tc { 2 } else { 0 }, if known { 0x80 } else { 0x83 }, 0, 1]);
            let ans: Vec<&[u8; 4]> = if qt == 1 && !tc { a.iter().collect() } else { vec![] };
            r.extend_from_slice(&(ans.len() as u16).to_be_bytes());
            r.extend_from_slice(&[0, 0, 0, 0]);
            r.extend_from_slice(&q[12..off + 5]);
            for ip in ans {
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                r.extend_from_slice(ip);
            }
            r
        }
        // Bind matching UDP + TCP ports with retries so parallel test threads holding a TCP ephemeral port cannot race.
        let (u, t, addr) = (0..64)
            .find_map(|_| {
                let u = UdpSocket::bind("127.0.0.1:0").ok()?;
                let addr = u.local_addr().ok()?;
                let t = TcpListener::bind(addr).ok()?;
                Some((u, t, addr))
            })
            .expect("bind matching UDP+TCP fake DNS port");
        let log2 = Arc::clone(&log);
        thread::spawn(move || {
            let mut b = [0u8; 1500];
            while let Ok((n, from)) = u.recv_from(&mut b) {
                let (q, u2, l) = (b[..n].to_vec(), u.try_clone().unwrap(), Arc::clone(&log2));
                thread::spawn(move || {
                    let _ = u2.send_to(&answer(&q, false, &l), from);
                });
            }
        });
        thread::spawn(move || {
            for mut c in t.incoming().flatten() {
                let mut l = [0u8; 2];
                if c.read_exact(&mut l).is_ok() {
                    let mut q = vec![0u8; u16::from_be_bytes(l) as usize];
                    if c.read_exact(&mut q).is_ok() {
                        let r = answer(&q, true, &log);
                        let _ = c.write_all(&[&(r.len() as u16).to_be_bytes()[..], &r].concat());
                    }
                }
            }
        });
        addr
    }

    #[test]
    fn m3_dns_coalescing_tc_tcp_fallback_queue_and_nxdomain() {
        dns_scenario(true);
        dns_scenario(false);
    }

    fn dns_scenario(epoll: bool) {
        let log = Arc::new(Mutex::new(Vec::new()));
        let dns = fake_dns(Arc::clone(&log));
        let (addr, stop, h) = serve(Config { dns_servers: vec![dns], ..Default::default() }, epoll);
        // Bind the echo on 127.0.0.1 only: 127.0.0.2 refuses, so "fb.test" must fall back to its 2nd address.
        let (port, uport) = (echo_tcp(), echo_udp());
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        let count = |n: &str, qt: u16| log.lock().unwrap().iter().filter(|x| x.0 == n && x.1 == qt).count();
        // Two streams for one name in one write: a single flight (one A query), both connect.
        let mut w = Cli::pkt(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, port, "Multi.Test."));
        w.extend(Cli::pkt(PKT_DATA, 1, b"one"));
        w.extend(Cli::pkt(PKT_CONNECT, 2, &Cli::connect_body(STREAM_TCP, port, "multi.test")));
        w.extend(Cli::pkt(PKT_DATA, 2, b"two"));
        c.s.write_all(&w).unwrap();
        let mut seen = vec![c.next().unwrap(), c.next().unwrap()];
        seen.sort();
        assert_eq!(seen, vec![(PKT_DATA, 1, b"one".to_vec()), (PKT_DATA, 2, b"two".to_vec())], "bytes held while resolving");
        assert_eq!(count("multi.test", 1), 1, "single-flight: one A query for two streams");
        // TC over UDP -> retried over TCP; sequential fallback past a refusing address.
        for (sid, name) in [(3u32, "tc.test"), (4, "fb.test")] {
            c.wisp(PKT_CONNECT, sid, &Cli::connect_body(STREAM_TCP, port, name));
            c.wisp(PKT_DATA, sid, name.as_bytes());
            assert_eq!(c.next(), Some((PKT_DATA, sid, name.as_bytes().to_vec())), "{name}");
        }
        assert!(log.lock().unwrap().iter().any(|x| x.0 == "tc.test" && x.2), "TCP query after TC");
        // UDP stream on a slow name: datagrams sent during the lookup go out in order once it resolves.
        let mut w = Cli::pkt(PKT_CONNECT, 5, &Cli::connect_body(STREAM_UDP, uport, "slow.test"));
        for i in 0..3u8 {
            w.extend(Cli::pkt(PKT_DATA, 5, &[b'q', i]));
        }
        c.s.write_all(&w).unwrap();
        for i in 0..3u8 {
            assert_eq!(c.next(), Some((PKT_DATA, 5, vec![b'q', i])));
        }
        // NXDOMAIN -> 0x42, then answered from the negative cache (no new query).
        for sid in [6u32, 7] {
            c.wisp(PKT_CONNECT, sid, &Cli::connect_body(STREAM_TCP, port, "nx.test"));
            assert_eq!(c.next(), Some((PKT_CLOSE, sid, vec![wisp::CLOSE_UNREACH])));
        }
        thread::sleep(Duration::from_millis(100)); // the fake logs from per-query threads
        assert_eq!(count("nx.test", 1) + count("nx.test", 28), 2, "negative cache: no new queries");
        // The cache answers "multi.test" without a query.
        let before = count("multi.test", 1);
        c.wisp(PKT_CONNECT, 8, &Cli::connect_body(STREAM_TCP, port, "multi.test"));
        c.wisp(PKT_DATA, 8, b"cached");
        assert_eq!(c.next(), Some((PKT_DATA, 8, b"cached".to_vec())));
        assert_eq!(count("multi.test", 1), before);
        halt(stop, h);
    }

    #[test]
    fn m3_wsproxy_raw_bytes_and_auth_403() {
        let (addr, stop, h) = serve(Config::default(), true);
        let port = echo_tcp();
        let mut c = Cli { s: Cli::new_raw(addr), buf: Vec::new(), head: String::new() };
        write!(c.s, "GET /proxy/127.0.0.1:{port} HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        while !c.buf.windows(4).any(|w| w == b"\r\n\r\n") {
            assert!(c.fill(T));
        }
        let end = c.buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        assert!(c.buf.starts_with(b"HTTP/1.1 101"));
        c.buf.drain(..end);
        c.s.write_all(&Cli::frame_bytes(b"raw bytes, no Wisp header")).unwrap();
        assert_eq!(c.frame(), Some((OP_BIN, b"raw bytes, no Wisp header".to_vec())));
        // Plain GET -> 200 banner; bad wsproxy target -> 400; any wsproxy with --auth-file -> 403.
        let up = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: a2V5\r\nSec-WebSocket-Version: 13\r\n\r\n";
        let ask = |addr: SocketAddr, req: String, want: &str| {
            let mut s = Cli::new_raw(addr);
            s.write_all(req.as_bytes()).unwrap();
            s.set_read_timeout(Some(T)).unwrap();
            let mut r = [0u8; 256];
            let n = s.read(&mut r).unwrap();
            assert!(r[..n].starts_with(want.as_bytes()), "{req:?} -> {:?}", String::from_utf8_lossy(&r[..n]));
        };
        ask(addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n".into(), "HTTP/1.1 200");
        ask(addr, format!("GET /p/nohost HTTP/1.1\r\nHost: t\r\n{up}"), "HTTP/1.1 400");
        halt(stop, h);
        let cfg = Config { auth: vec![wisp::credential_digest(&pw("u", "p"))], ..Default::default() };
        let (addr, stop, h) = serve(cfg, false);
        ask(addr, format!("GET /p/127.0.0.1:{port} HTTP/1.1\r\nHost: t\r\n{up}"), "HTTP/1.1 403");
        halt(stop, h);
    }

    #[test]
    fn m34_review_security_and_edge_fixes() {
        use crate::config::parse_size;
        use crate::limits::{extract_real_ip_from_http, RealIpOutcome};
        use crate::policy::{Cidr, Policy, PolicyConfig};
        use crate::proto::http::{parse_upgrade, HttpErr};
        use std::net::IpAddr;

        // 1. Non-ASCII Sec-WebSocket-Protocol must return BadRequest (never expand UTF-8 lossy & panic).
        let mut req = b"GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: ".to_vec();
        req.extend_from_slice(&[0xffu8; 64]);
        req.extend_from_slice(b"\r\n\r\n");
        assert_eq!(parse_upgrade(&req).unwrap_err(), HttpErr::BadRequest);

        // 2. >8 repeated X-Forwarded-For headers must still read the rightmost proxy-appended 10th header.
        let mut xff_req = String::from("GET / HTTP/1.1\r\nHost: t\r\n");
        for i in 1..=9 {
            xff_req.push_str(&format!("X-Forwarded-For: 198.51.100.{i}\r\n"));
        }
        xff_req.push_str("X-Forwarded-For: 203.0.113.42, 127.0.0.1\r\n\r\n");
        let trusted = [Cidr::parse("127.0.0.1/32").unwrap()];
        let (ip, out) = extract_real_ip_from_http(
            "127.0.0.1".parse().unwrap(),
            &trusted,
            "x-forwarded-for",
            xff_req.as_bytes(),
        );
        assert_eq!(out, RealIpOutcome::Header);
        assert_eq!(ip, "203.0.113.42".parse::<IpAddr>().unwrap());

        // 3. --allow-dest must NOT bypass allow_self=false for the server's own interface address.
        let mut pc = PolicyConfig::default();
        pc.allow_dests.push(Cidr::parse("10.0.0.0/8").unwrap());
        let pol = Policy::new(&pc, vec!["10.0.0.5".parse().unwrap()]);
        assert!(pol.check_ip(false, "10.0.0.5".parse().unwrap(), 80).is_err());
        assert!(pol.check_ip(false, "10.0.0.6".parse().unwrap(), 80).is_ok());

        // 4. Overflowing suffixed --mem-budget (2^34 * 2^30 = 2^64) must return None, never wrap to 0 ("off").
        assert_eq!(parse_size("17179869184G"), None);
        assert_eq!(parse_size("18446744073709551615K"), None);
        assert_eq!(parse_size("0"), Some(0));
        assert_eq!(parse_size("64M"), Some(64 * 1024 * 1024));

        // 5. wsproxy blocked by policy (direct IP and host rule) must return HTTP 403 BEFORE 101.
        let mut pol_cfg = PolicyConfig::default();
        pol_cfg.block_hosts.push(crate::policy::parse_host_rule("blocked.test").unwrap());
        let (addr, stop, h) = serve(Config { policy: pol_cfg, ..Default::default() }, false);
        for path in ["/p/169.254.169.254:80", "/p/blocked.test:80"] {
            let mut s = Cli::new_raw(addr);
            write!(s, "GET {path} HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
            s.set_read_timeout(Some(T)).unwrap();
            let mut resp = [0u8; 256];
            let n = s.read(&mut resp).unwrap();
            assert!(resp[..n].starts_with(b"HTTP/1.1 403"), "{path}: expected 403 before 101, got {:?}", String::from_utf8_lossy(&resp[..n]));
        }
        halt(stop, h);
    }

    fn serve_cfg(cfg: Config, epoll: bool) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        serve_eng(cfg, (!epoll).then(|| Arc::new(AtomicUsize::new(0))))
    }

    /// Serve `cfg` on `epoll` (`ev = None`) or on the portable `poll(2)` engine (via the `TestEngine` wrapper),
    /// adding every readiness event it delivers to `ev`: a level-triggered spin shows up as thousands per second.
    fn serve_eng(mut cfg: Config, ev: Option<Arc<AtomicUsize>>) -> (SocketAddr, Arc<AtomicBool>, thread::JoinHandle<()>) {
        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.listen = probe.local_addr().unwrap();
        drop(probe);
        let (stop, addr) = (Arc::new(AtomicBool::new(false)), cfg.listen);
        let stop2 = Arc::clone(&stop);
        let h = thread::spawn(move || match ev {
            None => run_epoll(cfg, stop2),
            Some(ev) => run_server(cfg, stop2, move |_| TestEngine::with_counter(Arc::clone(&ev))).unwrap(),
        });
        (addr, stop, h)
    }

    fn ws_upgrade_io<S: Read + Write>(s: &mut S, pre: &[u8], extra: &str) -> Result<(String, Vec<u8>), String> {
        if !pre.is_empty() {
            s.write_all(pre).map_err(|e| format!("write:{e}"))?;
        }
        write!(
            s,
            "GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{extra}\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        )
        .map_err(|e| format!("write:{e}"))?;
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
        let end = loop {
            match s.read(&mut tmp) {
                Ok(0) => return Err("closed".into()),
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break p + 4;
                    }
                }
                Err(e) => return Err(format!("err:{e:?}")),
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        buf.drain(..end);
        if !head.starts_with("HTTP/1.1 101") {
            return Err(head.lines().next().unwrap_or("").to_string());
        }
        Ok((head, buf))
    }

    fn read_wisp_io<S: Read>(s: &mut S, buf: &mut Vec<u8>) -> Option<(u8, u32, Vec<u8>)> {
        let dl = Instant::now() + T;
        let mut tmp = [0u8; 4096];
        loop {
            if let Ok(Some(h)) = parse_ws_hdr(buf) {
                if buf.len() >= h.hdr_len + h.len {
                    let p = buf[h.hdr_len..h.hdr_len + h.len].to_vec();
                    buf.drain(..h.hdr_len + h.len);
                    if h.op == OP_BIN && p.len() >= 5 {
                        return Some((p[0], u32::from_le_bytes(p[1..5].try_into().unwrap()), p[5..].to_vec()));
                    }
                    continue;
                }
            }
            if Instant::now() > dl {
                return None;
            }
            match s.read(&mut tmp) {
                Ok(0) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(_) => return None,
            }
        }
    }

    #[test]
    fn m5b_upstream_socks5_http_and_socks5h() {
        upstream_scenario(true);
        upstream_scenario(false);
    }

    fn upstream_scenario(epoll: bool) {
        let echo_port = echo_tcp();
        let bye_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let bye_port = bye_l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in bye_l.incoming().flatten() {
                let _ = s.write_all(b"221 bye\r\n");
            }
        });

        // Fake SOCKS5 proxy: optional auth, optional delay, combine reply+banner, REP override, logs connects.
        let s5_log = Arc::new(Mutex::new(Vec::<(u8, String, u16)>::new()));
        let s5_log_ref = Arc::clone(&s5_log);
        let s5_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let s5_port = s5_l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut c in s5_l.incoming().flatten() {
                let log = Arc::clone(&s5_log_ref);
                thread::spawn(move || {
                    let mut h = [0u8; 2];
                    if c.read_exact(&mut h).is_err() { return; }
                    let mut meths = vec![0u8; h[1] as usize];
                    if c.read_exact(&mut meths).is_err() { return; }
                    if meths.contains(&2) {
                        let _ = c.write_all(&[5, 2]);
                        let mut ah = [0u8; 2];
                        if c.read_exact(&mut ah).is_err() { return; }
                        let mut u = vec![0u8; ah[1] as usize];
                        if c.read_exact(&mut u).is_err() { return; }
                        let mut pl = [0u8; 1];
                        if c.read_exact(&mut pl).is_err() { return; }
                        let mut p = vec![0u8; pl[0] as usize];
                        if c.read_exact(&mut p).is_err() { return; }
                        if u != b"us er" || p != b"p@ss" { let _ = c.write_all(&[1, 1]); return; }
                        let _ = c.write_all(&[1, 0]);
                    } else {
                        let _ = c.write_all(&[5, 0]);
                    }
                    let mut req = [0u8; 4];
                    if c.read_exact(&mut req).is_err() { return; }
                    let dest = match req[3] {
                        1 => { let mut a = [0u8; 4]; if c.read_exact(&mut a).is_err() { return; } std::net::Ipv4Addr::from(a).to_string() }
                        3 => { let mut l = [0u8; 1]; if c.read_exact(&mut l).is_err() { return; } let mut n = vec![0u8; l[0] as usize]; if c.read_exact(&mut n).is_err() { return; } String::from_utf8_lossy(&n).into_owned() }
                        4 => { let mut a = [0u8; 16]; if c.read_exact(&mut a).is_err() { return; } std::net::Ipv6Addr::from(a).to_string() }
                        _ => return,
                    };
                    let mut pb = [0u8; 2];
                    if c.read_exact(&mut pb).is_err() { return; }
                    let port = u16::from_be_bytes(pb);
                    log.lock().unwrap().push((req[3], dest.clone(), port));
                    if port == 4444 { let _ = c.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]); return; }
                    if port == 5555 { let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]); return; }
                    let Ok(mut t) = TcpStream::connect(("127.0.0.1", port)) else { let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]); return; };
                    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
                    if port == bye_port {
                        let mut first = [0u8; 64];
                        if let Ok(n) = t.read(&mut first) { reply.extend_from_slice(&first[..n]); }
                        let _ = c.write_all(&reply);
                        return;
                    }
                    thread::sleep(Duration::from_millis(60));
                    let _ = c.write_all(&reply);
                    let (mut c2, mut t2) = (c.try_clone().unwrap(), t.try_clone().unwrap());
                    let j = thread::spawn(move || { let _ = std::io::copy(&mut c2, &mut t2); let _ = t2.shutdown(std::net::Shutdown::Write); });
                    let _ = std::io::copy(&mut t, &mut c);
                    let _ = c.shutdown(std::net::Shutdown::Write);
                    let _ = j.join();
                });
            }
        });

        // 1. SOCKS5 with percent-decoded creds: early DATA, combined banner+FIN, policy block, UDP block, REP codes.
        let mut cfg = Config {
            workers: 1, allow_loopback: true, upstream: Some(format!("socks5://us%20er:p%40ss@127.0.0.1:{s5_port}")),
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_cfg(cfg, epoll);
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        c.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, echo_port, "127.0.0.1"));
        c.wisp(PKT_DATA, 1, b"early-1");
        c.wisp(PKT_DATA, 1, b"early-2");
        let mut got = Vec::new();
        while got.len() < 14 {
            let (ty, sid, b) = c.next().expect("echo");
            assert_eq!((ty, sid), (PKT_DATA, 1));
            got.extend_from_slice(&b);
        }
        assert_eq!(got, b"early-1early-2");
        // Combined reply + banner + FIN must deliver DATA before CLOSE.
        c.wisp(PKT_CONNECT, 2, &Cli::connect_body(STREAM_TCP, bye_port, "127.0.0.1"));
        let (mut bye_data, mut bye_closed) = (Vec::new(), false);
        while !bye_closed {
            let (ty, sid, b) = c.next().expect("bye");
            if sid == 2 && ty == PKT_DATA { bye_data.extend_from_slice(&b); }
            if sid == 2 && ty == PKT_CLOSE { bye_closed = true; }
        }
        assert_eq!(bye_data, b"221 bye\r\n");
        // Policy blocks 10.1.2.3 before touching proxy; UDP returns 0x48; REP 0x02 -> 0x48, REP 0x05 -> 0x44.
        let n0 = s5_log.lock().unwrap().len();
        c.wisp(PKT_CONNECT, 3, &Cli::connect_body(STREAM_TCP, 80, "10.1.2.3"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 3, vec![wisp::CLOSE_BLOCKED])));
        assert_eq!(s5_log.lock().unwrap().len(), n0, "policy refusal must not reach proxy");
        c.wisp(PKT_CONNECT, 4, &Cli::connect_body(STREAM_UDP, echo_port, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 4, vec![wisp::CLOSE_BLOCKED])));
        c.wisp(PKT_CONNECT, 5, &Cli::connect_body(STREAM_TCP, 4444, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 5, vec![wisp::CLOSE_BLOCKED])));
        c.wisp(PKT_CONNECT, 6, &Cli::connect_body(STREAM_TCP, 5555, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 6, vec![wisp::CLOSE_REFUSED])));
        drop(c);
        halt(stop, h);

        // 2. SOCKS5h + --upstream-trust-dns without --allow-loopback: ATYP 3 dot rules + loopback/inet_aton block.
        let cfg = Config {
            workers: 1, upstream: Some(format!("socks5h://127.0.0.1:{s5_port}")), upstream_trust_dns: true,
            ..Default::default()
        };
        let (addr, stop, h) = serve_cfg(cfg, epoll);
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        for bad in ["localhost", "a.localhost", "127.1", "0x7f000001"] {
            c.wisp(PKT_CONNECT, 10, &Cli::connect_body(STREAM_TCP, echo_port, bad));
            assert_eq!(c.next(), Some((PKT_CLOSE, 10, vec![wisp::CLOSE_BLOCKED])), "{bad}");
        }
        c.wisp(PKT_CONNECT, 11, &Cli::connect_body(STREAM_TCP, echo_port, "expyuzz4wqqyqhjn.onion."));
        c.wisp(PKT_DATA, 11, b"tor");
        assert_eq!(c.next(), Some((PKT_DATA, 11, b"tor".to_vec())));
        assert_eq!(s5_log.lock().unwrap().last().cloned(), Some((3, "expyuzz4wqqyqhjn.onion".into(), echo_port)));
        c.wisp(PKT_CONNECT, 12, &Cli::connect_body(STREAM_TCP, echo_port, "example.com"));
        c.wisp(PKT_DATA, 12, b"ok");
        assert_eq!(c.next(), Some((PKT_DATA, 12, b"ok".to_vec())));
        assert_eq!(s5_log.lock().unwrap().last().cloned(), Some((3, "example.com.".into(), echo_port)));
        drop(c);
        halt(stop, h);

        // 3. HTTP CONNECT proxy: Basic auth, byte-by-byte dribble, 403/504 mapping.
        let hp_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let hp_port = hp_l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut c in hp_l.incoming().flatten() {
                thread::spawn(move || {
                    let (mut head, mut tmp) = (Vec::new(), [0u8; 1024]);
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = c.read(&mut tmp) else { return };
                        if n == 0 { return; }
                        head.extend_from_slice(&tmp[..n]);
                    }
                    let s = String::from_utf8_lossy(&head);
                    if !s.contains("Proxy-Authorization: Basic YTpiOmM=\r\n") {
                        let _ = c.write_all(b"HTTP/1.1 407 Auth\r\nContent-Length: 0\r\n\r\n"); return;
                    }
                    let dest = s.lines().next().unwrap().split_whitespace().nth(1).unwrap();
                    let port: u16 = dest.rsplit(':').next().unwrap().parse().unwrap();
                    if port == 4443 { let _ = c.write_all(b"HTTP/1.1 403 No\r\n\r\n"); return; }
                    if port == 5554 { let _ = c.write_all(b"HTTP/1.1 504 Late\r\n\r\n"); return; }
                    let Ok(mut t) = TcpStream::connect(("127.0.0.1", port)) else { return };
                    for b in b"HTTP/1.1 200 Connection established\r\n\r\n" {
                        let _ = c.write_all(&[*b]);
                        thread::sleep(Duration::from_millis(2));
                    }
                    let (mut c2, mut t2) = (c.try_clone().unwrap(), t.try_clone().unwrap());
                    let j = thread::spawn(move || { let _ = std::io::copy(&mut c2, &mut t2); let _ = t2.shutdown(std::net::Shutdown::Write); });
                    let _ = std::io::copy(&mut t, &mut c);
                    let _ = j.join();
                });
            }
        });
        let mut cfg = Config {
            workers: 1, allow_loopback: true, upstream: Some(format!("http://a:b%3Ac@127.0.0.1:{hp_port}")),
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_cfg(cfg, epoll);
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        c.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, echo_port, "127.0.0.1"));
        c.wisp(PKT_DATA, 1, b"http-ok");
        assert_eq!(c.next(), Some((PKT_DATA, 1, b"http-ok".to_vec())));
        c.wisp(PKT_CONNECT, 2, &Cli::connect_body(STREAM_TCP, 4443, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 2, vec![wisp::CLOSE_BLOCKED])));
        c.wisp(PKT_CONNECT, 3, &Cli::connect_body(STREAM_TCP, 5554, "127.0.0.1"));
        assert_eq!(c.next(), Some((PKT_CLOSE, 3, vec![wisp::CLOSE_TIMEOUT])));
        drop(c);
        halt(stop, h);
    }

    #[test]
    fn m5b_proxy_protocol_tcp_unix_and_xff() {
        proxy_proto_scenario(true);
        proxy_proto_scenario(false);
    }

    fn proxy_proto_scenario(epoll: bool) {
        use crate::config::ProxyProtoMode;
        use crate::policy::Cidr;
        use std::os::unix::net::UnixStream;

        let echo_port = echo_tcp();
        let pp1 = |src: &str| format!("PROXY TCP4 {src} 127.0.0.1 40000 443\r\n").into_bytes();
        let pp2_v4_tlv = |src: [u8; 4]| {
            let mut b = b"\r\n\r\n\x00\r\nQUIT\n\x21\x11".to_vec();
            let tlv = b"\xEA\x00\x05\x01vpce";
            b.extend_from_slice(&((12 + tlv.len()) as u16).to_be_bytes());
            b.extend_from_slice(&src);
            b.extend_from_slice(&[127, 0, 0, 1]);
            b.extend_from_slice(&40000u16.to_be_bytes());
            b.extend_from_slice(&443u16.to_be_bytes());
            b.extend_from_slice(tlv);
            b
        };
        let pp2_local = b"\r\n\r\n\x00\r\nQUIT\n\x20\x00\x00\x00";

        let mut cfg = Config {
            workers: 1,
            allow_loopback: true,
            proxy_protocol: Some(ProxyProtoMode::Tcp),
            proxy_protocol_from: vec![Cidr::parse("127.0.0.1/32").unwrap()],
            trusted_proxies: vec![Cidr::parse("10.0.0.0/8").unwrap()],
            max_conns_per_ip: 1,
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_cfg(cfg, epoll);

        // v1 TCP4 works; 2nd conn with same header source hits per-IP limit and resets.
        let mut s1 = Cli::new_raw(addr);
        s1.set_read_timeout(Some(T)).unwrap();
        let (_, mut b1) = ws_upgrade_io(&mut s1, &pp1("1.1.1.1"), "").unwrap();
        assert_eq!(read_wisp_io(&mut s1, &mut b1).map(|p| p.0), Some(PKT_CONTINUE));
        s1.write_all(&Cli::pkt(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, echo_port, "127.0.0.1"))).unwrap();
        s1.write_all(&Cli::pkt(PKT_DATA, 1, b"pp1")).unwrap();
        assert_eq!(read_wisp_io(&mut s1, &mut b1), Some((PKT_DATA, 1, b"pp1".to_vec())));
        let mut s1_dup = Cli::new_raw(addr);
        s1_dup.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut s1_dup, &pp1("1.1.1.1"), "").is_err());

        // v2 with TLV works; split v1 works; plain HTTP without header fails.
        let mut s2 = Cli::new_raw(addr);
        s2.set_read_timeout(Some(T)).unwrap();
        let (_, mut b2) = ws_upgrade_io(&mut s2, &pp2_v4_tlv([2, 2, 2, 2]), "").unwrap();
        assert_eq!(read_wisp_io(&mut s2, &mut b2).map(|p| p.0), Some(PKT_CONTINUE));

        let mut split = Cli::new_raw(addr);
        split.set_read_timeout(Some(T)).unwrap();
        let h_bytes = pp1("3.3.3.3");
        split.write_all(&h_bytes[..9]).unwrap();
        thread::sleep(Duration::from_millis(50));
        let (_, mut bs) = ws_upgrade_io(&mut split, &h_bytes[9..], "").unwrap();
        assert_eq!(read_wisp_io(&mut split, &mut bs).map(|p| p.0), Some(PKT_CONTINUE));

        let mut raw = Cli::new_raw(addr);
        raw.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut raw, b"", "").is_err());

        // v2 LOCAL uses real peer (127.0.0.1); v1 UNKNOWN also uses 127.0.0.1 and hits limit 1.
        let mut sloc = Cli::new_raw(addr);
        sloc.set_read_timeout(Some(T)).unwrap();
        let (_, mut bloc) = ws_upgrade_io(&mut sloc, pp2_local, "").unwrap();
        assert_eq!(read_wisp_io(&mut sloc, &mut bloc).map(|p| p.0), Some(PKT_CONTINUE));
        let mut sunk = Cli::new_raw(addr);
        sunk.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut sunk, b"PROXY UNKNOWN\r\n", "").is_err());

        // Trusted header source 10.1.1.1 walks XFF (9.9.9.9); second edge 10.1.1.2 with XFF 9.9.9.9 gets 429.
        let mut st1 = Cli::new_raw(addr);
        st1.set_read_timeout(Some(T)).unwrap();
        let _ = ws_upgrade_io(&mut st1, &pp1("10.1.1.1"), "X-Forwarded-For: 9.9.9.9\r\n").unwrap();
        let mut st2 = Cli::new_raw(addr);
        st2.set_read_timeout(Some(T)).unwrap();
        let e429 = ws_upgrade_io(&mut st2, &pp1("10.1.1.2"), "X-Forwarded-For: 9.9.9.9\r\n").unwrap_err();
        assert!(e429.contains("429"), "expected 429, got {e429}");

        // Untrusted header source 6.6.6.6 ignores XFF and charges 6.6.6.6 directly.
        let mut su1 = Cli::new_raw(addr);
        su1.set_read_timeout(Some(T)).unwrap();
        let _ = ws_upgrade_io(&mut su1, &pp1("6.6.6.6"), "X-Forwarded-For: 7.7.7.7\r\n").unwrap();
        let mut su2 = Cli::new_raw(addr);
        su2.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut su2, &pp1("6.6.6.6"), "X-Forwarded-For: 8.8.8.8\r\n").is_err());
        drop((s1, s2, split, sloc, st1, su1));
        halt(stop, h);

        // Unix listener with --proxy-protocol unix: LOCAL trusts Unix peer (XFF walked), non-LOCAL untrusted ignores XFF.
        let dir = std::env::temp_dir().join(format!("fw-m5b-pp-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sock_path = dir.join("pp.sock");
        let mut cfg = Config {
            workers: 1,
            allow_loopback: true,
            listen_unix: Some(sock_path.to_string_lossy().into_owned()),
            proxy_protocol: Some(ProxyProtoMode::Unix),
            max_conns_per_ip: 1,
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_cfg(cfg, epoll);
        let mut u1 = loop { if let Ok(s) = UnixStream::connect(&sock_path) { break s; } thread::sleep(Duration::from_millis(5)); };
        u1.set_read_timeout(Some(T)).unwrap();
        let _ = ws_upgrade_io(&mut u1, &pp1("6.6.6.6"), "X-Forwarded-For: 7.7.7.7\r\n").unwrap();
        let mut u2 = UnixStream::connect(&sock_path).unwrap();
        u2.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut u2, &pp1("6.6.6.6"), "X-Forwarded-For: 1.2.3.4\r\n").is_err());
        let mut uloc = UnixStream::connect(&sock_path).unwrap();
        uloc.set_read_timeout(Some(T)).unwrap();
        let _ = ws_upgrade_io(&mut uloc, pp2_local, "X-Forwarded-For: 5.5.5.5\r\n").unwrap();
        let mut uloc2 = UnixStream::connect(&sock_path).unwrap();
        uloc2.set_read_timeout(Some(T)).unwrap();
        let e429 = ws_upgrade_io(&mut uloc2, pp2_local, "X-Forwarded-For: 5.5.5.5\r\n").unwrap_err();
        assert!(e429.contains("429"), "expected 429 for duplicate LOCAL+XFF, got {e429}");
        // TCP listener needs no header when --proxy-protocol unix.
        let mut tc = Cli::new(addr, "");
        assert_eq!(tc.next().map(|p| p.0), Some(PKT_CONTINUE));
        drop((u1, uloc, tc));
        halt(stop, h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn m5b_listen_unix_lifecycle_permissions_and_sentinel() {
        unix_scenario(true);
        unix_scenario(false);
    }

    fn unix_scenario(epoll: bool) {
        use crate::limits::{Limits, UNIX_PEER};
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::net::{UnixListener, UnixStream};

        let dir = std::env::temp_dir().join(format!("fw-m5b-u-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("fw.sock");

        // Regular file refusal (must NOT unlink regular file).
        std::fs::write(&sock_path, b"keep").unwrap();
        let e = crate::io::sock::listen_unix(&sock_path, 0o660).err().unwrap();
        assert!(e.to_string().contains("not a socket"), "{e}");
        assert!(sock_path.exists());
        std::fs::remove_file(&sock_path).unwrap();

        // Live foreign socket refusal (must NOT unlink live socket).
        let foreign = UnixListener::bind(&sock_path).unwrap();
        let e = crate::io::sock::listen_unix(&sock_path, 0o660).err().unwrap();
        assert!(e.to_string().contains("a server is accepting on it"), "{e}");
        assert!(sock_path.exists());
        drop(foreign);

        // Stale socket left by drop(foreign) is cleanly replaced with requested mode 0600, flock blocks 2nd instance,
        // and graceful shutdown removes socket file while keeping .lock.
        let echo_port = echo_tcp();
        let mut cfg = Config {
            workers: 2,
            allow_loopback: true,
            listen_unix: Some(sock_path.to_string_lossy().into_owned()),
            unix_mode: Some(0o600),
            max_conns_per_ip: 1,
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_cfg(cfg, epoll);
        let mut u1 = loop { if let Ok(s) = UnixStream::connect(&sock_path) { break s; } thread::sleep(Duration::from_millis(5)); };
        u1.set_read_timeout(Some(T)).unwrap();
        assert_eq!(std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777, 0o600);
        // Second listen_unix while running fails with flock error.
        let e = crate::io::sock::listen_unix(&sock_path, 0o600).err().unwrap();
        assert!(e.to_string().contains("another finalwisp holds this path"), "{e}");

        // Echo over Unix + XFF per-IP limit (429 on duplicate XFF) + fail-open without header + concurrent TCP.
        let (_, mut ub1) = ws_upgrade_io(&mut u1, b"", "X-Forwarded-For: 9.9.9.9\r\n").unwrap();
        assert_eq!(read_wisp_io(&mut u1, &mut ub1).map(|p| p.0), Some(PKT_CONTINUE));
        u1.write_all(&Cli::pkt(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, echo_port, "127.0.0.1"))).unwrap();
        u1.write_all(&Cli::pkt(PKT_DATA, 1, b"unix-echo")).unwrap();
        assert_eq!(read_wisp_io(&mut u1, &mut ub1), Some((PKT_DATA, 1, b"unix-echo".to_vec())));
        let mut u_dup = UnixStream::connect(&sock_path).unwrap();
        u_dup.set_read_timeout(Some(T)).unwrap();
        assert!(ws_upgrade_io(&mut u_dup, b"", "X-Forwarded-For: 9.9.9.9\r\n").unwrap_err().contains("429"));
        let mut u_nohdr = UnixStream::connect(&sock_path).unwrap();
        u_nohdr.set_read_timeout(Some(T)).unwrap();
        let _ = ws_upgrade_io(&mut u_nohdr, b"", "").unwrap();
        let mut tc = Cli::new(addr, "");
        assert_eq!(tc.next().map(|p| p.0), Some(PKT_CONTINUE));
        drop((u1, u_nohdr, tc));
        halt(stop, h);
        assert!(!sock_path.exists(), "socket file must be unlinked on graceful shutdown");
        assert!(dir.join("fw.sock.lock").exists(), ".lock file must remain");
        let _ = std::fs::remove_dir_all(&dir);

        // Sentinel unit check: TCP peer 100:: rejected when --listen-unix + per-IP limit, allowed for ::1 / 100::1 and when unix alone.
        let mut c1 = Config { listen_unix: Some("/tmp/x.sock".into()), max_conns_per_ip: 5, ..Default::default() };
        let l1 = Limits::prepare(&mut c1).unwrap().limits;
        assert!(l1.admit_accept_ex(SocketAddr::new(UNIX_PEER, 1234), false, false).is_err());
        assert_eq!(l1.unix_counters().1, 1);
        assert_eq!(l1.live_conns(), 0);
        let rs = l1.admit_accept_ex(SocketAddr::new("100::1".parse().unwrap(), 1234), false, false).unwrap();
        l1.release_conn(rs);
        let mut c2 = Config { listen_unix: Some("/tmp/x.sock".into()), ..Default::default() };
        let l2 = Limits::prepare(&mut c2).unwrap().limits;
        let rs2 = l2.admit_accept_ex(SocketAddr::new(UNIX_PEER, 1234), false, false).unwrap();
        l2.release_conn(rs2);
        assert_eq!(l2.unix_counters().1, 0);
    }

    /// Readiness events the `poll(2)` engine may deliver while a split header or proxy reply sits half-read:
    /// a level-triggered spin delivers thousands in the 300 ms window, a correct engine a handful.
    const SPIN_MAX: usize = 20;

    /// Events counted over a 300 ms quiet window that starts once the server has seen the partial bytes.
    fn quiet_events(ev: &AtomicUsize) -> usize {
        thread::sleep(Duration::from_millis(60));
        let before = ev.load(Ordering::Relaxed);
        thread::sleep(Duration::from_millis(300));
        ev.load(Ordering::Relaxed) - before
    }

    /// Fake upstream proxy for one connection that acts as the target too: it sends `head` of its CONNECT reply,
    /// reports on `ready`, waits for `go`, then sends `tail` + "BANNER" in one write and echoes what follows.
    fn dribble_proxy(socks: bool, head: &'static [u8], tail: &'static [u8]) -> (u16, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ((ready_tx, ready_rx), (go_tx, go_rx)) = (mpsc::channel(), mpsc::channel::<()>());
        thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            if socks {
                let mut greet = [0u8; 3];
                c.read_exact(&mut greet).unwrap();
                c.write_all(&[5, 0]).unwrap();
                let mut req = [0u8; 10];
                c.read_exact(&mut req).unwrap();
            } else {
                let (mut head_in, mut b) = (Vec::new(), [0u8; 512]);
                while !head_in.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = c.read(&mut b).unwrap();
                    assert!(n > 0, "proxy client hung up");
                    head_in.extend_from_slice(&b[..n]);
                }
            }
            c.write_all(head).unwrap();
            ready_tx.send(()).unwrap();
            go_rx.recv().unwrap();
            c.write_all(&[tail, b"BANNER"].concat()).unwrap();
            let mut b = [0u8; 4096];
            while let Ok(n) = c.read(&mut b) {
                if n == 0 || c.write_all(&b[..n]).is_err() {
                    break;
                }
            }
        });
        (port, ready_rx, go_tx)
    }

    /// M6: split PROXY v1/v2 headers and split SOCKS5 / HTTP CONNECT replies complete on both engines, never
    /// lose the bytes that follow them, and leave the level-triggered `poll(2)` engine idle (zero spin) while
    /// the rest is still on the wire.
    #[test]
    fn m6_split_proxy_header_and_upstream_reply_zero_spin() {
        for epoll in [true, false] {
            split_proxy_header_scenario(epoll);
            for socks in [true, false] {
                split_upstream_reply_scenario(epoll, socks);
            }
        }
    }

    fn split_proxy_header_scenario(epoll: bool) {
        use crate::config::ProxyProtoMode;
        use crate::policy::Cidr;
        let ev = Arc::new(AtomicUsize::new(0));
        let cfg = Config {
            workers: 1,
            proxy_protocol: Some(ProxyProtoMode::Tcp),
            proxy_protocol_from: vec![Cidr::parse("127.0.0.1/32").unwrap()],
            ..Default::default()
        };
        let (addr, stop, h) = serve_eng(cfg, (!epoll).then(|| Arc::clone(&ev)));
        let v1 = b"PROXY TCP4 192.0.2.7 127.0.0.1 40000 443\r\n".to_vec();
        let mut v2 = b"\r\n\r\n\x00\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
        v2.extend_from_slice(&[198, 51, 100, 9, 127, 0, 0, 1, 0x9c, 0x40, 0x01, 0xbb]);
        // v1 in two parts; v2 in three (inside the signature, then inside the address block).
        for (hdr, cuts) in [(v1, vec![20]), (v2, vec![7, 20])] {
            let mut s = Cli::new_raw(addr);
            s.set_read_timeout(Some(T)).unwrap();
            let mut at = 0;
            for &cut in &cuts {
                s.write_all(&hdr[at..cut]).unwrap();
                at = cut;
                let n = quiet_events(&ev);
                assert!(epoll || n <= SPIN_MAX, "poll engine spun on a split PROXY header: {n} events in 300 ms");
            }
            // The rest of the header and the HTTP upgrade usually land together: only the header may be consumed.
            let (_, mut b) = ws_upgrade_io(&mut s, &hdr[at..], "").unwrap();
            assert_eq!(read_wisp_io(&mut s, &mut b).map(|p| p.0), Some(PKT_CONTINUE));
        }
        halt(stop, h);
    }

    fn split_upstream_reply_scenario(epoll: bool, socks: bool) {
        let (head, tail): (&'static [u8], &'static [u8]) = if socks {
            (&[5, 0, 0, 1, 127], &[0, 0, 1, 0, 0])
        } else {
            (b"HTTP/1.1 200 Connection established\r\n", b"\r\n")
        };
        let (pport, ready, go) = dribble_proxy(socks, head, tail);
        let ev = Arc::new(AtomicUsize::new(0));
        let scheme = if socks { "socks5" } else { "http" };
        let mut cfg = Config { workers: 1, allow_loopback: true, upstream: Some(format!("{scheme}://127.0.0.1:{pport}")), ..Default::default() };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve_eng(cfg, (!epoll).then(|| Arc::clone(&ev)));
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
        c.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, 9, "127.0.0.1"));
        ready.recv_timeout(T).expect("proxy saw the CONNECT");
        let n = quiet_events(&ev);
        assert!(epoll || n <= SPIN_MAX, "poll engine spun on a split {scheme} reply: {n} events in 300 ms");
        go.send(()).unwrap();
        // The target's first bytes arrived glued to the end of the reply: they must reach the client intact.
        assert_eq!(c.next(), Some((PKT_DATA, 1, b"BANNER".to_vec())), "{scheme} epoll={epoll}");
        c.wisp(PKT_DATA, 1, b"after");
        assert_eq!(c.next(), Some((PKT_DATA, 1, b"after".to_vec())));
        halt(stop, h);
    }

    #[test]
    fn p5_fullreview_poll_listener_zero_leak_and_wsproxy_zero_data() {
        use crate::io::{Engine, Slot, SlotKind};
        // 1. PollEngine::listener_arm across 100 distinct epochs must update in place (no pollfd leak).
        let mut eng = crate::io::poll::PollEngine::new().unwrap();
        let (lfd, _) = crate::io::sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 16).unwrap();
        eng.listener_add(lfd, Slot::new(SlotKind::Listener, 0, 0)).unwrap();
        let base_len = eng.poll_fds_len();
        for ep in 1u32..=100 {
            eng.listener_arm(lfd, Slot::new(SlotKind::Listener, 0, ep)).unwrap();
        }
        assert_eq!(eng.poll_fds_len(), base_len, "listener_arm leaked pollfd entries across epochs");
        crate::io::sock::close_raw_fd(lfd);

        // 2. Zero-pipelined-data wsproxy upgrade must arm EPOLLOUT and deliver target banner promptly.
        let tl = TcpListener::bind("127.0.0.1:0").unwrap();
        let tport = tl.local_addr().unwrap().port();
        let th = thread::spawn(move || {
            if let Ok((mut s, _)) = tl.accept() {
                let _ = s.write_all(b"HELLO_WSPROXY");
                let _ = s.shutdown(std::net::Shutdown::Write);
            }
        });
        let mut cfg = Config { workers: 1, allow_loopback: true, ..Default::default() };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve(cfg, true);
        let mut s = Cli::new_raw(addr);
        s.set_read_timeout(Some(T)).unwrap();
        let req = format!(
            "GET /p/127.0.0.1:{tport} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        let mut got = Vec::new();
        let mut tmp = [0u8; 512];
        while !got.windows(13).any(|w| w == b"HELLO_WSPROXY") {
            let n = s.read(&mut tmp).expect("zero-data wsproxy must receive banner promptly");
            assert!(n > 0, "unexpected EOF before banner");
            got.extend_from_slice(&tmp[..n]);
        }
        drop(s);
        let _ = th.join();
        halt(stop, h);
    }

    #[test]
    fn p5_credit_pace_park_released_backpressure() {
        // Multi-stream full-duplex echo with splice=false and tight out_copy_cap forces streams to
        // park and unpark via Park::Released; credit_pace must hold uploads while re-parked and
        // deliver every echoed byte cleanly without stalling or blowing pend caps.
        let echo_port = echo_tcp();
        let mut cfg = Config {
            workers: 1,
            splice: false,
            allow_loopback: true,
            out_copy_cap: 64 * 1024,
            initial_credit: 16,
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve(cfg, true);
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().unwrap().0, PKT_CONTINUE);
        for sid in 1u32..=4 {
            c.wisp(PKT_CONNECT, sid, &Cli::connect_body(STREAM_TCP, echo_port, "127.0.0.1"));
        }
        let chunk = vec![0x5au8; 8192];
        let mut sent = [0usize; 5];
        let mut recv = [0usize; 5];
        let mut credit = [16u32; 5];
        let want_pkts = 40usize;
        // Fill client receive buffer first without reading to trigger Park::Parked -> Park::Released.
        for _ in 0..8 {
            for sid in 1u32..=4 {
                c.wisp(PKT_DATA, sid, &chunk);
                sent[sid as usize] += 1;
                credit[sid as usize] -= 1;
            }
        }
        thread::sleep(Duration::from_millis(40));
        while (1..=4).any(|i| recv[i] < want_pkts * chunk.len()) {
            for sid in 1u32..=4 {
                while sent[sid as usize] < want_pkts && credit[sid as usize] > 0 {
                    c.wisp(PKT_DATA, sid, &chunk);
                    sent[sid as usize] += 1;
                    credit[sid as usize] -= 1;
                }
            }
            let (t, sid, p) = c.next().expect("echo progress under Park::Released");
            match t {
                PKT_DATA => {
                    assert!(p.iter().all(|&b| b == 0x5a));
                    recv[sid as usize] += p.len();
                }
                PKT_CONTINUE => {
                    credit[sid as usize] = u32::from_le_bytes(p[..4].try_into().unwrap());
                }
                other => panic!("unexpected packet type {other} on stream {sid}"),
            }
        }
        halt(stop, h);
    }

    #[test]
    fn p5_single_worker_hk_delivers_mem_hard_transition() {
        // Regression test for single-worker + fw-hk (metrics/TLS): fw-hk must not consume and
        // discard MemoryValve transitions before Worker 0 sees MEM_HARD.
        let mut cfg = Config {
            workers: 1,
            allow_loopback: true,
            metrics_interval_s: 1,
            mem_budget: Some(1),
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve(cfg, true);
        // Wait up to 4 s for fw-hk's 1 Hz tick to deliver MEM_HARD to Worker 0.
        let dl = Instant::now() + Duration::from_millis(4000);
        let mut refused = false;
        while Instant::now() < dl {
            if let Ok(mut s) = TcpStream::connect(addr) {
                let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
                let mut b = [0u8; 32];
                match s.read(&mut b) {
                    Ok(0) | Err(_) => {
                        refused = true;
                        break;
                    }
                    Ok(_) => {}
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        halt(stop, h);
        assert!(refused, "single-worker server with fw-hk must enforce MEM_HARD on accept");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wall_d_pipe_budget_full_never_latches_fd_admission() {
        use crate::io::sock::PipeBudget;
        use crate::limits::FdGate;
        // usable=16 -> admit_high=14, admit_low=13. Hold 11 fds + 1 pipe (2 fds) = 13 < 14 (unpaused).
        let gate = Arc::new(FdGate::new_for_workers(16, true, 4));
        assert!(gate.acquire(11));
        let budget = PipeBudget::from_system_with_gate(1, &gate);
        assert!(budget.try_acquire(), "first pipe fits");
        assert_eq!(gate.live_fds(), 13);
        assert!(!gate.admission_paused());
        // Repeated BudgetFull retries must check pipe budget BEFORE FdGate so live_fds never spikes to 15.
        for _ in 0..8 {
            assert!(!budget.try_acquire());
            assert!(!gate.admission_paused(), "BudgetFull must not latch --fd-admission off");
            assert_eq!(gate.live_fds(), 13);
        }
        budget.release();
        gate.release(11);
        assert_eq!(gate.live_fds(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn wall_d_pipe_cache_64w_cap_and_idle_eviction() {
        use crate::io::sock::PipeBudget;
        use crate::io::Engine;
        assert_eq!(PipeBudget::with_max_workers(128, 64).cache_cap(), 1);
        assert_eq!(PipeBudget::with_max_workers(128, 32).cache_cap(), 1);
        assert_eq!(PipeBudget::with_max_workers(128, 16).cache_cap(), 2);
        assert_eq!(PipeBudget::with_max_workers(128, 4).cache_cap(), 2);

        let budget = PipeBudget::with_max_workers(128, 64);
        let mut eng = crate::io::epoll::EpollEngine::new(Arc::clone(&budget)).unwrap();
        let p1 = eng.pipe_get().unwrap();
        let p2 = eng.pipe_get().unwrap();
        assert_eq!(budget.live(), 2);
        eng.pipe_put(p1, true); // cached (cap=1)
        eng.pipe_put(p2, true); // exceeds cap=1 -> closed immediately
        assert_eq!(budget.live(), 1);
        // Idle eviction after >=250 ms frees cached pipe even with max=0 sockets.
        thread::sleep(Duration::from_millis(270));
        let mut evs = Vec::new();
        eng.poll(Some(Duration::ZERO), &mut evs).unwrap();
        assert_eq!(eng.pool_evict(0, 0), 0);
        assert_eq!(budget.live(), 0, "idle cached pipe must be evicted on sweep");
    }

    #[test]
    fn wall_d_accept_global_epoch_flood_trigger() {
        use crate::core::worker::AcceptCoordinator;
        use crate::io::Engine;
        let wakers: Vec<_> = (0..64).map(|_| TestEngine::new().unwrap().waker()).collect();
        let acc = AcceptCoordinator::new(wakers, 10);
        assert!(!acc.in_flood(5));
        acc.note_accept_epoch(5, 1);
        acc.note_accept_epoch(10, 16); // < 32 accepts -> stays in round-robin token-one
        assert!(!acc.in_flood(10));
        // Long idle gap (60 s) with >=32 cumulative accepts must NOT falsely trigger flood mode.
        acc.note_accept_epoch(60_005, 50);
        assert!(!acc.in_flood(60_010));
        // >= 32 global accepts within 20 ms triggers flood even at 64w.
        acc.note_accept_epoch(60_015, 83);
        assert!(acc.in_flood(60_020));
    }

    #[test]
    fn cat_a_pipe_budget_privileged_and_defer_accept() {
        use crate::io::sock::{self, PipeBudget, PRIV_PIPE_CAP};
        assert_eq!(PipeBudget::resolve_pipe_quota(false, 100_000, 128), 128);
        assert_eq!(PipeBudget::resolve_pipe_quota(true, 100_000, 128), PRIV_PIPE_CAP);
        assert_eq!(PipeBudget::resolve_pipe_quota(true, 0, 128), PRIV_PIPE_CAP);
        assert_eq!(PipeBudget::resolve_pipe_quota(true, 256, 128), 256);
        let init_map = "         0          0 4294967295\n";
        let rootless_map = "         0     100000      65536\n";
        assert!(PipeBudget::parse_init_pipe_cap("CapEff:\t0000000001000000\n", init_map), "CAP_SYS_RESOURCE in init_user_ns");
        assert!(PipeBudget::parse_init_pipe_cap("CapEff:\t0000000000200000\n", init_map), "CAP_SYS_ADMIN in init_user_ns");
        assert!(!PipeBudget::parse_init_pipe_cap("CapEff:\t00000000a80425fb\n", init_map), "default Docker root lacks cap 21/24");
        assert!(!PipeBudget::parse_init_pipe_cap("CapEff:\t000001ffffffffff\n", rootless_map), "rootless userns must stay capped");

        let (lfd, _) = sock::bind_tcp_listener("127.0.0.1:0".parse().unwrap(), 8).unwrap();
        #[cfg(target_os = "linux")]
        {
            let mut val: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc = unsafe { libc::getsockopt(lfd, libc::IPPROTO_TCP, libc::TCP_DEFER_ACCEPT, &mut val as *mut _ as *mut libc::c_void, &mut len) };
            assert_eq!(rc, 0);
            assert!(val >= 1, "TCP_DEFER_ACCEPT should be >= 1 s, got {val}");
        }
        sock::close_raw_fd(lfd);
    }

    #[test]
    fn cat_a_swr_dns_refresh_and_dedup() {
        use crate::core::timers::TimerWheel;
        use crate::dns::{Lookup, Resolver, ResolverConf};
        use crate::io::Engine;
        use crate::limits::FdGate;
        use std::net::UdpSocket;
        use std::sync::atomic::AtomicUsize;

        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_addr = sock.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let q_c = Arc::clone(&queries);
        let (tx_go, rx_go) = mpsc::channel::<()>();
        let th = thread::spawn(move || {
            let mut buf = [0u8; 512];
            for round in 0..2 {
                // Each flight sends AAAA + A (2 queries). Wait for release gate on round 1 so dedup can be asserted.
                for _ in 0..2 {
                    let (n, peer) = sock.recv_from(&mut buf).unwrap();
                    q_c.fetch_add(1, Ordering::Relaxed);
                    if round == 1 && q_c.load(Ordering::Relaxed) == 3 {
                        rx_go.recv_timeout(T).unwrap();
                    }
                    let qend = 12 + buf[12..n].iter().position(|&b| b == 0).unwrap() + 1 + 4;
                    let qtype = u16::from_be_bytes([buf[qend - 4], buf[qend - 3]]);
                    let mut r = buf[..2].to_vec();
                    let is_a = qtype == 1;
                    r.extend_from_slice(&[0x81, 0x80, 0, 1, 0, u8::from(is_a), 0, 0, 0, 0]);
                    r.extend_from_slice(&buf[12..qend]);
                    if is_a {
                        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
                        r.extend_from_slice(&2u32.to_be_bytes()); // TTL = 2 s -> swr_at at 1600 ms
                        r.extend_from_slice(&[0, 4, 127, 0, 0, if round == 0 { 2 } else { 3 }]);
                    }
                    let _ = sock.send_to(&r, peer);
                }
            }
        });

        let conf = ResolverConf::parse("", "", &[dns_addr], false);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(128, false)));
        let mut eng = TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();
        assert!(matches!(res.lookup("hot.test", (1, 1), 0, &mut eng, &mut tw), Lookup::Wait(_)));
        while res.live_flights() > 0 {
            eng.poll(Some(Duration::from_millis(20)), &mut evs).unwrap();
            for e in evs.drain(..) { res.on_ready(e.slot, 10, &mut eng, &mut tw); }
        }
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        // 3 hits after 80% TTL (1600 ms) must NOT trigger SWR (hits < 4).
        for _ in 0..3 {
            let Lookup::Done(a, _) = res.lookup("hot.test", (2, 1), 1700, &mut eng, &mut tw) else { panic!("expected cache hit") };
            assert_eq!(a.ip[0], Some("127.0.0.2".parse().unwrap()));
            assert_eq!(res.live_flights(), 0);
        }
        // 4th hit at >= 80% TTL serves cached 127.0.0.2 immediately AND starts 1 deduplicated background refresh.
        let Lookup::Done(a, _) = res.lookup("hot.test", (3, 1), 1700, &mut eng, &mut tw) else { panic!("expected immediate SWR hit") };
        assert_eq!(a.ip[0], Some("127.0.0.2".parse().unwrap()));
        assert_eq!(res.live_flights(), 1, "SWR must launch one background flight");
        // Additional hits while refresh is live must stay deduplicated (still 1 flight, immediate cached hit).
        for _ in 0..4 {
            let Lookup::Done(a, _) = res.lookup("hot.test", (4, 1), 1710, &mut eng, &mut tw) else { panic!("expected cached hit") };
            assert_eq!(a.ip[0], Some("127.0.0.2".parse().unwrap()));
            assert_eq!(res.live_flights(), 1);
        }
        tx_go.send(()).unwrap();
        while res.live_flights() > 0 {
            eng.poll(Some(Duration::from_millis(20)), &mut evs).unwrap();
            for e in evs.drain(..) { res.on_ready(e.slot, 1720, &mut eng, &mut tw); }
        }
        assert_eq!(queries.load(Ordering::Relaxed), 4, "exactly one background refresh (A+AAAA)");
        let Lookup::Done(a, _) = res.lookup("hot.test", (5, 1), 1730, &mut eng, &mut tw) else { panic!("expected refreshed cache hit") };
        assert_eq!(a.ip[0], Some("127.0.0.3".parse().unwrap()), "cache must reflect refreshed IP");
        res.shutdown(&mut eng);
        th.join().unwrap();
    }

    #[test]
    fn cat_a_socks5_pipeline_auth_and_split_replies() {
        for epoll in [false, true] {
            let pl = TcpListener::bind("127.0.0.1:0").unwrap();
            let pport = pl.local_addr().unwrap().port();
            let (ready_tx, ready_rx) = mpsc::channel();
            let (go_tx, go_rx) = mpsc::channel();
            let ph = thread::spawn(move || {
                let (mut s, _) = pl.accept().unwrap();
                s.set_read_timeout(Some(T)).unwrap();
                s.set_nodelay(true).unwrap();
                // Pipelined request MUST arrive in one stream without waiting for server replies:
                // [5, 1, 2] + [1, 3, "bob", 4, "pass"] + [5, 1, 0, 1, 127, 0, 0, 1, 0, 9] = 23 bytes.
                let mut req = [0u8; 23];
                s.read_exact(&mut req).unwrap();
                assert_eq!(&req[..3], &[5, 1, 2], "pipelined auth must offer only method 2");
                assert_eq!(&req[3..13], b"\x01\x03bob\x04pass");
                assert_eq!(&req[13..], &[5, 1, 0, 1, 127, 0, 0, 1, 0, 9]);
                // Send partial first byte of method reply and hold to test zero-spin on PollEngine.
                s.write_all(&[5]).unwrap();
                ready_tx.send(()).unwrap();
                go_rx.recv_timeout(T).unwrap();
                // Drip remaining replies (method + auth + CONNECT + glued banner) in tiny splits.
                let rest = [2, 1, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0, b'O', b'K'];
                for chunk in rest.chunks(3) {
                    s.write_all(chunk).unwrap();
                    thread::sleep(Duration::from_millis(5));
                }
                let mut b = [0u8; 16];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 { break; }
                    let _ = s.write_all(&b[..n]);
                }
            });
            let mut cfg = Config {
                workers: 1, allow_loopback: true,
                upstream: Some(format!("socks5://bob:pass@127.0.0.1:{pport}")),
                upstream_pipeline: true, ..Default::default()
            };
            cfg.policy.allow_loopback = true;
            let ev = Arc::new(AtomicUsize::new(0));
            let (addr, stop, h) = serve_eng(cfg, (!epoll).then(|| Arc::clone(&ev)));
            let mut c = Cli::new(addr, "");
            assert_eq!(c.next().map(|p| p.0), Some(PKT_CONTINUE));
            c.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, 9, "127.0.0.1"));
            ready_rx.recv_timeout(T).expect("proxy saw full pipelined request");
            let n = quiet_events(&ev);
            assert!(epoll || n <= SPIN_MAX, "poll engine spun on split pipelined SOCKS5 reply: {n}");
            go_tx.send(()).unwrap();
            assert_eq!(c.next(), Some((PKT_DATA, 1, b"OK".to_vec())));
            c.wisp(PKT_DATA, 1, b"ping");
            assert_eq!(c.next(), Some((PKT_DATA, 1, b"ping".to_vec())));
            drop(c);
            halt(stop, h);
            let _ = ph.join();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cat_a_sni_split_clienthello_zero_spin_on_poll_engine() {
        use crate::config::SniTarget;
        use crate::core::worker::{run_server_ext, ServerExtras};
        use crate::limits::Limits;
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!("fw_sni_spin_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cert = dir.join("c.pem");
        let key = dir.join("k.pem");
        let st = Command::new("openssl")
            .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                   "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
                   "-subj", "/CN=wisp.test", "-addext", "subjectAltName=DNS:wisp.test", "-days", "1"])
            .output().expect("openssl");
        assert!(st.status.success(), "openssl failed: {}", String::from_utf8_lossy(&st.stderr));

        let backend = TcpListener::bind("127.0.0.1:0").unwrap();
        let baddr = backend.local_addr().unwrap();
        let mut cfg = Config {
            workers: 1, listen: "127.0.0.1:0".parse().unwrap(),
            tls_cert: vec![cert.to_string_lossy().into()], tls_key: vec![key.to_string_lossy().into()],
            sni_passthrough: Some(SniTarget::Tcp(baddr)), ..Default::default()
        };
        let tls = Arc::new(crate::tls::TlsServer::new(&cfg).expect("TlsServer::new"));
        let stop = Arc::new(AtomicBool::new(false));
        let ev = Arc::new(AtomicUsize::new(0));
        let lprobe = TcpListener::bind("127.0.0.1:0").unwrap();
        cfg.listen = lprobe.local_addr().unwrap();
        let addr = cfg.listen;
        drop(lprobe);
        let prep = Limits::prepare(&mut cfg).unwrap();
        let (stop_c, ev_c) = (Arc::clone(&stop), Arc::clone(&ev));
        let h = thread::spawn(move || {
            let _ = run_server_ext(cfg, prep, stop_c, move |_| TestEngine::with_counter(Arc::clone(&ev_c)), ServerExtras { tls: Some(tls), metrics: None });
        });
        // Build a valid ClientHello for `web.test` and send only the first 12 bytes to hold in SniPeek.
        let mut sni_val = vec![0, 11, 0, 0, 8];
        sni_val.extend_from_slice(b"web.test");
        let mut exts = vec![0, 0, 0, sni_val.len() as u8];
        exts.extend_from_slice(&sni_val);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x11; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut ch = vec![0x16, 0x03, 0x01, 0, (4 + body.len()) as u8, 1, 0, 0, body.len() as u8];
        ch.extend_from_slice(&body);

        let mut cli = loop {
            if let Ok(s) = TcpStream::connect(addr) { break s; }
            thread::sleep(Duration::from_millis(10));
        };
        cli.set_nodelay(true).unwrap();
        cli.set_read_timeout(Some(T)).unwrap();
        cli.write_all(&ch[..12]).unwrap();
        let spin = quiet_events(&ev);
        assert!(spin <= SPIN_MAX, "PollEngine spun on split ClientHello in SniPeek: {spin} events in 300 ms");
        // Send the rest of the ClientHello + payload; backend must receive PROXY v2 + full ClientHello + payload.
        let ch_c = ch.clone();
        let bh = thread::spawn(move || {
            let (mut bs, _) = backend.accept().unwrap();
            bs.set_read_timeout(Some(T)).unwrap();
            let mut got = vec![0u8; 28 + ch_c.len() + 4];
            bs.read_exact(&mut got).unwrap();
            let crate::proto::proxyproto::Parse::Done { len, src } = crate::proto::proxyproto::parse(&got) else { panic!("bad PROXY v2") };
            assert_eq!(len, 28);
            assert!(src.is_some());
            assert_eq!(&got[28..28 + ch_c.len()], &ch_c[..], "split ClientHello must be reassembled verbatim");
            assert_eq!(&got[28 + ch_c.len()..], b"PING");
            bs.write_all(b"PONG").unwrap();
        });
        cli.write_all(&ch[12..]).unwrap();
        cli.write_all(b"PING").unwrap();
        let mut resp = [0u8; 4];
        cli.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, b"PONG");
        drop(cli);
        bh.join().unwrap();
        halt(stop, h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t0_target_release_wmem_queued_downgrades_to_closed() {
        use crate::io::{Engine, Family, Release, Released};
        use std::net::Ipv4Addr;

        // LingerAbort and Recycle MUST downgrade to GracefulClose (Released::Closed) when kernel TX queue
        // has unsent bytes (wmem_queued > 0), while keeping SO_LINGER fast-reclaim when wmem_queued == 0.
        for how in [Release::LingerAbort, Release::Recycle] {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let key = (Ipv4Addr::LOCALHOST, port);
            let mut eng = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
            if how == Release::Recycle {
                // Warm `key` into a hot pool bucket so Release::Recycle exercises its cached SO_MEMINFO path.
                for _ in 0..3 {
                    let wt = eng.target_open(Family::V4, Some(key)).unwrap();
                    let _ = crate::io::sock::connect_nonblocking(wt.fd(), SocketAddr::from((key.0, key.1))).unwrap();
                    let (_p, _) = l.accept().unwrap();
                    let _ = eng.target_release(wt, Release::Recycle);
                }
            }
            let t = eng.target_open(Family::V4, Some(key)).unwrap();
            let _ = crate::io::sock::connect_nonblocking(t.fd(), SocketAddr::from((key.0, key.1))).unwrap();
            let (mut peer, _) = l.accept().unwrap();
            peer.set_read_timeout(Some(T)).unwrap();
            let chunk = [0x5au8; 32 * 1024];
            let mut sent = 0usize;
            while let Ok(Some(n)) = crate::io::sock::send_flags(t.fd(), &chunk, 0) {
                sent += n;
                if sent >= 8 << 20 { break; }
            }
            assert!(sent > 0 && !crate::io::sock::tx_queue_empty(t.fd()), "expected wmem_queued > 0");
            assert_eq!(eng.target_release(t, how), Released::Closed, "{how:?} must downgrade to Closed when wmem_queued > 0");
            let mut got = Vec::new();
            peer.read_to_end(&mut got).expect("peer must receive clean EOF without ECONNRESET");
            assert_eq!(got.len(), sent, "{how:?} truncated kernel TX tail: got {} != {sent}", got.len());
            assert!(got.iter().all(|&b| b == 0x5a));
        }
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let mut eng = crate::io::epoll::EpollEngine::new(PipeBudget::with_max(2)).unwrap();
        let t = eng.target_open(Family::V4, None).unwrap();
        let _ = crate::io::sock::connect_nonblocking(t.fd(), SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap();
        let (_peer, _) = l.accept().unwrap();
        assert_eq!(eng.target_release(t, Release::LingerAbort), Released::Aborted);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t0_upload_tail_4mib_immediate_close_no_rst_truncation() {
        // Real-socket 4 MiB upload + immediate Wisp CLOSE to a slow-reading target,
        // both without and with --graceful-close, covering cold (1st) and hot (2nd) IPv4 streams.
        const TOTAL: usize = 4 * 1024 * 1024;
        const CHUNK: usize = 16 * 1024;
        let payload: Vec<u8> = (0..TOTAL).map(|i| ((i.wrapping_mul(31) ^ (i >> 8)) & 0xff) as u8).collect();
        for graceful_close in [false, true] {
            let tl = TcpListener::bind("127.0.0.1:0").unwrap();
            let tport = tl.local_addr().unwrap().port();
            let (tx_res, rx_res) = mpsc::channel();
            let expect_c = payload.clone();
            let th = thread::spawn(move || {
                for _ in 0..2 {
                    let (mut s, _) = tl.accept().unwrap();
                    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
                    let mut got = Vec::with_capacity(TOTAL);
                    let mut buf = [0u8; 32 * 1024];
                    let mut err = None;
                    // Drain first 2.5 MiB quickly so loopback TCP autotunes SO_SNDBUF (server Stream::pend
                    // empties cleanly), then slow-read the remaining 1.5 MiB so kernel wmem_queued / peer
                    // SO_RCVBUF hold the tail when client immediately sends Wisp CLOSE.
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                got.extend_from_slice(&buf[..n]);
                                if got.len() >= 2_560 * 1024 {
                                    thread::sleep(Duration::from_millis(3));
                                }
                            }
                            Err(e) => { err = Some(e); break; }
                        }
                    }
                    let ok = err.is_none() && got.len() == TOTAL && got == expect_c;
                    let _ = tx_res.send((ok, got.len(), err.map(|e| e.to_string())));
                }
            });

            let mut cfg = Config {
                workers: 1, allow_loopback: true, graceful_close, ..Default::default()
            };
            cfg.policy.allow_loopback = true;
            let (addr, stop, h) = serve(cfg, true);
            let mut c = Cli::new(addr, "");
            assert_eq!(c.next().unwrap().0, PKT_CONTINUE);

            for sid in 1u32..=2 {
                c.wisp(PKT_CONNECT, sid, &Cli::connect_body(STREAM_TCP, tport, "127.0.0.1"));
                let mut off = 0usize;
                let mut cred = 128u32;
                while off < TOTAL {
                    while cred == 0 {
                        match c.next().expect("CONTINUE while uploading 4 MiB") {
                            (PKT_CONTINUE, s, p) if s == sid => cred = u32::from_le_bytes(p[..4].try_into().unwrap()),
                            (PKT_CLOSE, s, p) if s == sid => panic!("unexpected server CLOSE {:?} at off={off}", p),
                            _ => {}
                        }
                    }
                    let take = CHUNK.min(TOTAL - off);
                    c.wisp(PKT_DATA, sid, &payload[off..off + take]);
                    off += take;
                    cred -= 1;
                }
                // Immediately send Wisp CLOSE right after the last 4 MiB DATA frame.
                c.wisp(PKT_CLOSE, sid, &[0x02]);
                let (ok, got_len, err) = rx_res.recv_timeout(Duration::from_secs(15)).expect("target result");
                assert!(
                    ok,
                    "4 MiB upload truncated (graceful_close={graceful_close}, sid={sid}): got {got_len}/{TOTAL}, err={err:?}"
                );
            }
            drop(c);
            halt(stop, h);
            th.join().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn t0_blackholed_first_addr_recovers_under_1s() {
        use std::os::fd::FromRawFd;

        // Working IPv4 echo target.
        let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let echo_port = echo_l.local_addr().unwrap().port();
        let echo_stop = Arc::new(AtomicBool::new(false));
        let echo_stop2 = Arc::clone(&echo_stop);
        let echo_h = thread::spawn(move || {
            let _ = echo_l.set_nonblocking(true);
            while !echo_stop2.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = echo_l.accept() {
                    let _ = s.set_nonblocking(false);
                    let mut b = [0u8; 256];
                    if let Ok(n) = s.read(&mut b) {
                        let _ = s.write_all(&b[..n]);
                    }
                } else {
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });

        // Create a local SYN-dropping blackhole on [::1]:echo_port (or 127.0.0.2:echo_port if IPv6 disabled):
        // listen(fd, 0) + 1 unaccepted connection fills sk_ack_backlog so every subsequent SYN is silently dropped.
        let make_blackhole = |sa: SocketAddr| -> Option<(std::os::fd::OwnedFd, TcpStream)> {
            let fam = if sa.is_ipv6() { libc::AF_INET6 } else { libc::AF_INET };
            let fd = unsafe { libc::socket(fam, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 { return None; }
            let one: libc::c_int = 1;
            unsafe {
                libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const libc::c_void, 4);
                if sa.is_ipv6() {
                    libc::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &one as *const _ as *const libc::c_void, 4);
                }
            }
            let (st, slen) = crate::io::sock::sockaddr_from(sa);
            if unsafe { libc::bind(fd, &st as *const _ as *const libc::sockaddr, slen) } < 0
                || unsafe { libc::listen(fd, 0) } < 0
            {
                unsafe { libc::close(fd) };
                return None;
            }
            let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
            // 1 unaccepted connect fills backlog=0 (max 1 pending); further SYNs drop silently.
            let filler = TcpStream::connect_timeout(&sa, Duration::from_secs(1)).ok()?;
            Some((owned, filler))
        };
        let (bh_v6, _bh_keep) = if let Some(bh) = make_blackhole(SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1u16], echo_port))) {
            (true, bh)
        } else {
            (false, make_blackhole(SocketAddr::from(([127, 0, 0, 2], echo_port))).expect("IPv4 blackhole"))
        };

        // Local mock DNS server returning 4 dead AAAA (::1) + 1 working A (127.0.0.1), with 20 ms split on A for
        // the 2nd name to verify dns_deliver interleaving + active Connecting deadline clamping too.
        let dns_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let dns_stop = Arc::new(AtomicBool::new(false));
        let dns_stop2 = Arc::clone(&dns_stop);
        let dns_h = thread::spawn(move || {
            let _ = dns_sock.set_read_timeout(Some(Duration::from_millis(50)));
            let mut buf = [0u8; 512];
            while !dns_stop2.load(Ordering::Relaxed) {
                let Ok((n, peer)) = dns_sock.recv_from(&mut buf) else { continue };
                let Some(z) = buf[12..n].iter().position(|&b| b == 0) else { continue };
                let qend = 12 + z + 1 + 4;
                if qend > n { continue; }
                let qtype = u16::from_be_bytes([buf[qend - 4], buf[qend - 3]]);
                let is_split = buf[12..12 + z].windows(5).any(|w| w == b"split");
                let is_single = buf[12..12 + z].windows(6).any(|w| w == b"single");
                if is_split && qtype == 1 {
                    thread::sleep(Duration::from_millis(25));
                }
                let mut r = buf[..2].to_vec();
                let mut ans = Vec::new();
                let mut nans = 0u16;
                if is_single {
                    if bh_v6 && qtype == 28 {
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
                        ans.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                        nans = 1;
                    } else if !bh_v6 && qtype == 1 {
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 2]);
                        nans = 1;
                    }
                } else if bh_v6 {
                    if qtype == 28 {
                        // For split test return 1 AAAA so initial attempt gets full 10 s and late A exercises dns_deliver clamp.
                        let cnt = if is_split { 1 } else { 4 };
                        for _ in 0..cnt {
                            ans.extend_from_slice(&[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 30, 0, 16]);
                            ans.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
                            nans += 1;
                        }
                    } else if qtype == 1 {
                        ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
                        nans = 1;
                    }
                } else if qtype == 1 {
                    ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 2]);
                    ans.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
                    nans = 2;
                }
                r.extend_from_slice(&[0x81, 0x80, 0, 1]);
                r.extend_from_slice(&nans.to_be_bytes());
                r.extend_from_slice(&[0, 0, 0, 0]);
                r.extend_from_slice(&buf[12..qend]);
                r.extend_from_slice(&ans);
                let _ = dns_sock.send_to(&r, peer);
            }
        });

        let mut cfg = Config {
            workers: 1,
            allow_loopback: true,
            connect_timeout_ms: 10_000,
            dns_servers: vec![dns_addr],
            ..Default::default()
        };
        cfg.policy.allow_loopback = true;
        let (addr, stop, h) = serve(cfg, true);
        let mut c = Cli::new(addr, "");
        assert_eq!(c.next().unwrap().0, PKT_CONTINUE);

        for (sid, host) in [(1u32, "bh-both.test"), (2u32, "bh-split.test")] {
            let t0 = Instant::now();
            c.wisp(PKT_CONNECT, sid, &Cli::connect_body(STREAM_TCP, echo_port, host));
            c.wisp(PKT_DATA, sid, b"u1-recovered");
            let got = loop {
                match c.next().expect("echo response on working fallback addr") {
                    (PKT_DATA, s, p) if s == sid => break p,
                    (PKT_CLOSE, s, p) if s == sid => panic!("unexpected CLOSE {p:?} for {host}"),
                    _ => {}
                }
            };
            assert_eq!(got, b"u1-recovered");
            let dt = t0.elapsed();
            eprintln!("u1 recovery ({host}, v6={bh_v6}): {dt:?}");
            assert!(
                dt < Duration::from_secs(1),
                "blackholed first addr ({host}, v6={bh_v6}) took {dt:?} (expected < 1 s instead of 10-40 s)"
            );
        }

        drop(c);
        halt(stop, h);

        // Single blackholed candidate must keep full connect_timeout_ms (not clamped to 400 ms).
        let mut cfg_single = Config {
            workers: 1,
            allow_loopback: true,
            connect_timeout_ms: 1_200,
            dns_servers: vec![dns_addr],
            ..Default::default()
        };
        cfg_single.policy.allow_loopback = true;
        let (addr2, stop2, h2) = serve(cfg_single, true);
        let mut c2 = Cli::new(addr2, "");
        assert_eq!(c2.next().unwrap().0, PKT_CONTINUE);
        let t0 = Instant::now();
        c2.wisp(PKT_CONNECT, 1, &Cli::connect_body(STREAM_TCP, echo_port, "bh-single.test"));
        let close = loop {
            if let (PKT_CLOSE, 1, p) = c2.next().expect("CLOSE_TIMEOUT for single blackholed addr") {
                break p;
            }
        };
        let dt_single = t0.elapsed();
        eprintln!("u1 single blackhole timeout: {dt_single:?}, close={close:?}");
        assert_eq!(close, vec![crate::proto::wisp::CLOSE_TIMEOUT], "single blackholed addr must close with CLOSE_TIMEOUT (0x43)");
        assert!(
            dt_single >= Duration::from_millis(1_000),
            "single candidate must keep full connect_timeout_ms (1200ms), timed out too early at {dt_single:?}"
        );
        drop(c2);
        halt(stop2, h2);

        dns_stop.store(true, Ordering::Relaxed);
        echo_stop.store(true, Ordering::Relaxed);
        let _ = dns_h.join();
        let _ = echo_h.join();
    }
}
