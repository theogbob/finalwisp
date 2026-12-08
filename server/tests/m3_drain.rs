//! M3 graceful drain against the real binary: SIGTERM shuts the listener, idle connections get WS 1001,
//! live streams keep working until they finish or `--drain-timeout` expires, a second signal exits at once.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const T: Duration = Duration::from_secs(5);
const CONNECT: u8 = 1;
const DATA: u8 = 2;
const CONTINUE: u8 = 3;
const CLOSE: u8 = 4;

fn echo_target() -> u16 {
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

fn spawn(drain_secs: &str) -> (Child, u16) {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let child = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args(["--listen", &format!("127.0.0.1:{port}"), "--threads", "1", "--allow-loopback"])
        .args(["--drain-timeout", drain_secs])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    (child, port)
}

fn signal(child: &Child) {
    // SAFETY: plain kill(2) on our own child's pid.
    assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) }, 0);
}

/// Wait for exit (killing on timeout); returns (success, elapsed, stderr).
fn finish(mut child: Child) -> (bool, Duration, String) {
    let t0 = Instant::now();
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        if t0.elapsed() > T * 2 {
            let _ = child.kill();
            panic!("server did not exit");
        }
        thread::sleep(Duration::from_millis(10));
    };
    let mut log = String::new();
    child.stderr.take().unwrap().read_to_string(&mut log).unwrap();
    (status.success(), t0.elapsed(), log)
}

/// Minimal Wisp v1 client (zero mask key, control-sized frames).
struct Ws {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Ws {
    fn open(port: u16) -> Ws {
        let dl = Instant::now() + T;
        let s = loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(s) => break s,
                Err(e) if Instant::now() > dl => panic!("server never listened: {e}"),
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        };
        s.set_read_timeout(Some(T)).unwrap();
        let mut w = Ws { s, buf: Vec::new() };
        w.s.write_all(b"GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let end = loop {
            if let Some(p) = w.buf.windows(4).position(|x| x == b"\r\n\r\n") {
                break p + 4;
            }
            assert!(w.fill(), "101 response");
        };
        assert!(w.buf.starts_with(b"HTTP/1.1 101"));
        w.buf.drain(..end);
        assert_eq!(w.wisp().map(|p| p.0), Some(CONTINUE), "initial CONTINUE");
        w
    }

    fn fill(&mut self) -> bool {
        let mut t = [0u8; 4096];
        match self.s.read(&mut t) {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&t[..n]);
                true
            }
        }
    }

    /// Next Wisp packet as (type, sid, body), skipping stream CONTINUEs; a WS close is (0xff, code, []).
    fn wisp(&mut self) -> Option<(u8, u32, Vec<u8>)> {
        loop {
            let b = &self.buf;
            let hdr = match (b.len(), b.get(1).map(|x| x & 0x7f)) {
                (_, Some(l)) if l < 126 => Some((2, l as usize)),
                (n, Some(126)) if n >= 4 => Some((4, u16::from_be_bytes([b[2], b[3]]) as usize)),
                _ => None,
            };
            if let Some((hl, len)) = hdr.filter(|&(hl, len)| b.len() >= hl + len) {
                let (op, p) = (b[0] & 0x0f, b[hl..hl + len].to_vec());
                self.buf.drain(..hl + len);
                match op {
                    8 => return Some((0xff, u16::from_be_bytes([p[0], p[1]]) as u32, vec![])),
                    2 if p[0] == CONTINUE && p[1..5] != [0; 4] => continue,
                    2 => return Some((p[0], u32::from_le_bytes(p[1..5].try_into().unwrap()), p[5..].to_vec())),
                    _ => continue,
                }
            }
            if !self.fill() {
                return None;
            }
        }
    }

    fn send(&mut self, ptype: u8, sid: u32, body: &[u8]) {
        let p = [&[ptype][..], &sid.to_le_bytes(), body].concat();
        let mut f = vec![0x82, 0x80 | p.len() as u8, 0, 0, 0, 0];
        f.extend_from_slice(&p);
        self.s.write_all(&f).unwrap();
    }

    fn open_echo(&mut self, sid: u32, port: u16) {
        self.send(CONNECT, sid, &[&[1u8][..], &port.to_le_bytes(), b"127.0.0.1"].concat());
        self.roundtrip(sid, b"hello");
    }

    fn roundtrip(&mut self, sid: u32, msg: &[u8]) {
        self.send(DATA, sid, msg);
        assert_eq!(self.wisp(), Some((DATA, sid, msg.to_vec())));
    }
}

#[test]
fn m3_drain_finishes_live_streams_then_exits_clean() {
    let echo = echo_target();
    let (child, port) = spawn("10");
    let mut live = Ws::open(port);
    live.open_echo(1, echo);
    let mut idle = Ws::open(port);
    signal(&child);
    assert_eq!(idle.wisp(), Some((0xff, 1001, vec![])), "a connection with no stream gets 1001 at once");
    let refused = TcpStream::connect(("127.0.0.1", port)).err().map(|e| e.kind());
    assert_eq!(refused, Some(std::io::ErrorKind::ConnectionRefused), "listener is shut while draining");
    live.roundtrip(1, b"still served while draining");
    live.send(CLOSE, 1, &[2]);
    assert_eq!(live.wisp(), Some((0xff, 1001, vec![])), "its last stream gone, the connection is closed");
    let (ok, took, log) = finish(child);
    assert!(ok && took < T, "exit 0 soon after the last connection: {log}");
    assert!(log.contains("SIGTERM: shutting down (drain up to 10 s)"), "{log}");
    assert!(log.contains("no connection left, exiting"), "{log}");
    assert!(!log.contains("panicked"), "{log}");
}

#[test]
fn m3_drain_timeout_and_second_signal() {
    let echo = echo_target();
    // --drain-timeout 2: a stream that never finishes is cut with 1001 after ~2 s (gives room under CI load).
    let (child, port) = spawn("2");
    let mut live = Ws::open(port);
    live.open_echo(1, echo);
    let t0 = Instant::now();
    signal(&child);
    live.roundtrip(1, b"inside the window");
    assert_eq!(live.wisp(), Some((0xff, 1001, vec![])));
    let cut = t0.elapsed();
    assert!(cut >= Duration::from_millis(1600) && cut < Duration::from_secs(6), "cut after {cut:?}");
    let (ok, _, log) = finish(child);
    assert!(ok && log.contains("drain timeout (2 s): closing every connection"), "{log}");

    // A second signal exits at once, live stream or not.
    let (child, port) = spawn("30");
    let mut live = Ws::open(port);
    live.open_echo(1, echo);
    signal(&child);
    live.roundtrip(1, b"draining");
    signal(&child);
    let (ok, took, log) = finish(child);
    assert!(ok && took < Duration::from_secs(5), "second signal: exit 0 at once ({took:?}): {log}");
    assert!(log.contains("SIGTERM: exiting now"), "{log}");
}
