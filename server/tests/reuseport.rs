#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn wait_listen(addr: SocketAddr, child: &mut std::process::Child) {
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl {
        if let Some(st) = child.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() { let _ = s.read_to_string(&mut err); }
            panic!("finalwisp exited early with {st}: {err}");
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timeout waiting for {addr}");
}

fn count_listen_sockets_on(port: u16) -> usize {
    let hex = format!(":{port:04X} ");
    std::fs::read_to_string("/proc/net/tcp")
        .unwrap_or_default()
        .lines()
        .filter(|l| l.contains(&hex) && l.split_whitespace().nth(3) == Some("0A"))
        .count()
}

fn verify_reuseport_case(extra_args: &[&str], threads: &str, expect_listeners: usize, conns: usize) {
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut args = vec!["--listen".to_string(), addr.to_string(), "--threads".into(), threads.into(), "--drain-timeout".into(), "5".into(), "--log-level".into(), "error".into()];
    args.extend(extra_args.iter().map(|s| s.to_string()));
    let mut child = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args(&args)
        .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    wait_listen(addr, &mut child);
    let dl = Instant::now() + Duration::from_secs(3);
    while count_listen_sockets_on(port) < expect_listeners && Instant::now() < dl {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(count_listen_sockets_on(port), expect_listeners, "args={extra_args:?} threads={threads}: expected {expect_listeners} listening sockets");
    for _ in 0..conns {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let (mut resp, mut buf) = (Vec::new(), [0u8; 256]);
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "EOF before 101 response");
            resp.extend_from_slice(&buf[..n]);
        }
        assert!(resp.starts_with(b"HTTP/1.1 101 "));
    }
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM); }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(st.success(), "reuseport SIGTERM drain failed: {st}");
            break;
        }
        assert!(Instant::now() < deadline, "reuseport SIGTERM drain hung");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn reuseport_multiworker_binds_all_serves_and_drains() {
    verify_reuseport_case(&["--reuseport"], "4", 4, 16);
}

#[test]
fn reuseport_auto_threshold_and_no_reuseport_override() {
    verify_reuseport_case(&[], "4", 1, 4);
    verify_reuseport_case(&[], "16", 16, 8);
    verify_reuseport_case(&["--no-reuseport"], "16", 1, 4);
}

#[test]
fn reuseport_auto_refuses_duplicate_bind_loudly() {
    // Auto SO_REUSEPORT (>=16 workers) must never silently share a port with an existing listener.
    let port = free_port();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let mut first = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args(["--listen", &addr.to_string(), "--threads", "16", "--drain-timeout", "5", "--log-level", "error"])
        .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    wait_listen(addr, &mut first);
    let dl = Instant::now() + Duration::from_secs(3);
    while count_listen_sockets_on(port) < 16 && Instant::now() < dl {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(count_listen_sockets_on(port), 16);

    let dup = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args(["--listen", &addr.to_string(), "--threads", "16", "--drain-timeout", "5", "--log-level", "error"])
        .output().unwrap();
    assert!(!dup.status.success(), "duplicate auto-reuseport start must fail with EADDRINUSE");
    let stderr = String::from_utf8_lossy(&dup.stderr);
    assert!(stderr.contains("in use") || stderr.contains("EADDRINUSE"), "expected address-in-use error, got: {stderr}");

    unsafe { libc::kill(first.id() as libc::pid_t, libc::SIGTERM); }
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(st) = first.try_wait().unwrap() {
            assert!(st.success(), "first auto-reuseport server drain failed: {st}");
            break;
        }
        assert!(Instant::now() < deadline, "first auto-reuseport server drain hung");
        thread::sleep(Duration::from_millis(20));
    }
}
