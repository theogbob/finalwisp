//! Real-binary end-to-end integration test for `:443` SNI front with zero-copy L4 `splice()` passthrough + PROXY v2.
//! Covers:
//! 1. Matching Wisp SNI (`wisp.test`, both 1-shot and split ClientHello) -> pure-userspace TLS + Wisp tunnel echo.
//! 2. Non-matching SNI (`web.test`) -> TCP and Unix `--sni-passthrough` with verified PROXY v2 header + bidirectional relay.
//! 3. `NoSni` ClientHello -> passthrough backend with PROXY v2 header.
//! 4. `NotTls` (`GET / HTTP/1.1`) -> closed cleanly without dialing backend.

#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, StreamOwned};

const T: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct NoVerify;
impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn build_client_hello(sni: Option<&[u8]>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(h) = sni {
        let mut v = Vec::new();
        v.extend_from_slice(&((3 + h.len()) as u16).to_be_bytes());
        v.push(0);
        v.extend_from_slice(&(h.len() as u16).to_be_bytes());
        v.extend_from_slice(h);
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&(v.len() as u16).to_be_bytes());
        exts.extend_from_slice(&v);
    }
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x42; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    if !exts.is_empty() {
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
    }
    let mut hs = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn wait_listen(addr: SocketAddr, child: &mut Child) {
    let dl = Instant::now() + T;
    while Instant::now() < dl {
        if let Some(st) = child.try_wait().unwrap() {
            panic!("finalwisp exited early: {st}");
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(50)).is_ok() {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("server did not start on {addr}");
}

fn send_ws_masked(io: &mut impl Write, payload: &[u8]) {
    let mut hdr = vec![0x82];
    if payload.len() < 126 {
        hdr.push(0x80 | payload.len() as u8);
    } else {
        hdr.push(0x80 | 126);
        hdr.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    let mask = [0x12, 0x34, 0x56, 0x78];
    hdr.extend_from_slice(&mask);
    let masked: Vec<u8> = payload.iter().enumerate().map(|(i, &b)| b ^ mask[i & 3]).collect();
    io.write_all(&hdr).unwrap();
    io.write_all(&masked).unwrap();
}

fn read_ws_frame(io: &mut impl Read) -> Vec<u8> {
    let mut h = [0u8; 2];
    io.read_exact(&mut h).unwrap();
    let len = match h[1] & 0x7f {
        126 => { let mut b = [0u8; 2]; io.read_exact(&mut b).unwrap(); u16::from_be_bytes(b) as usize }
        n => n as usize,
    };
    let mut p = vec![0u8; len];
    io.read_exact(&mut p).unwrap();
    p
}

#[test]
fn cat_a_sni_front_e2e_wisp_tls_and_passthrough_proxyv2() {
    let dir = std::env::temp_dir().join(format!("fw_sni_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("wisp.pem");
    let key = dir.join("wisp.key");
    let st = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
               "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
               "-subj", "/CN=wisp.test", "-addext", "subjectAltName=DNS:wisp.test,DNS:*.wisp.test", "-days", "1"])
        .output().expect("openssl");
    assert!(st.status.success());

    // Local TCP echo target for the Wisp tunnel.
    let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_l.local_addr().unwrap().port();
    let _echo_h = thread::spawn(move || {
        for s in echo_l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 { break; }
                    if s.write_all(&b[..n]).is_err() { break; }
                }
            });
        }
    });

    // Mock `--sni-passthrough` backend (TCP) that verifies PROXY v2 header + echoes payload.
    let pass_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let pass_addr = pass_l.local_addr().unwrap();
    let srv_port = free_port();
    let srv_addr: SocketAddr = format!("127.0.0.1:{srv_port}").parse().unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr.to_string(),
            "--workers", "1",
            "--allow-loopback",
            "--tls-cert", cert.to_str().unwrap(),
            "--tls-key", key.to_str().unwrap(),
            "--sni-passthrough", &pass_addr.to_string(),
            "--log-level", "error",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn finalwisp");
    wait_listen(srv_addr, &mut child);

    // 1. Wisp SNI (`wisp.test` and wildcard `sub.wisp.test`): pure-userspace TLS + Wisp tunnel echo.
    let tls_cfg = Arc::new(
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth(),
    );
    for (host, split_mode) in [("wisp.test", 0u8), ("edge.wisp.test", 0), ("wisp.test", 1), ("wisp.test", 2)] {
        let mut tcp = TcpStream::connect(srv_addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let mut conn = ClientConnection::new(Arc::clone(&tls_cfg), ServerName::try_from(host).unwrap().to_owned()).unwrap();
        if split_mode == 1 {
            // Exercise `Handshake::with_prefix`: drip the first 12 bytes of ClientHello so SniPeek holds them.
            let mut ch = Vec::new();
            conn.write_tls(&mut ch).unwrap();
            assert!(ch.len() > 20);
            tcp.write_all(&ch[..12]).unwrap();
            thread::sleep(Duration::from_millis(20));
            tcp.write_all(&ch[12..]).unwrap();
        } else if split_mode == 2 {
            // Fragment the ClientHello across two TLS handshake records right through the middle of `wisp.test`.
            let mut ch = Vec::new();
            conn.write_tls(&mut ch).unwrap();
            let hs = &ch[5..];
            let cut = hs.windows(4).position(|w| w == b"wisp").unwrap() + 2;
            let mut r1 = vec![0x16, 0x03, 0x01];
            r1.extend_from_slice(&(cut as u16).to_be_bytes());
            r1.extend_from_slice(&hs[..cut]);
            let mut r2 = vec![0x16, 0x03, 0x01];
            r2.extend_from_slice(&((hs.len() - cut) as u16).to_be_bytes());
            r2.extend_from_slice(&hs[cut..]);
            tcp.write_all(&r1).unwrap();
            tcp.write_all(&r2[..7]).unwrap();
            thread::sleep(Duration::from_millis(20));
            tcp.write_all(&r2[7..]).unwrap();
        }
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: wisp.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut b).unwrap();
            resp.push(b[0]);
        }
        assert!(resp.starts_with(b"HTTP/1.1 101"), "expected 101 for {host}");
        let cont = read_ws_frame(&mut tls);
        assert_eq!(cont[0], 0x03, "initial CONTINUE");
        let mut connect = vec![0x01, 1, 0, 0, 0, 0x01];
        connect.extend_from_slice(&echo_port.to_le_bytes());
        connect.extend_from_slice(b"127.0.0.1");
        send_ws_masked(&mut tls, &connect);
        send_ws_masked(&mut tls, &[&[0x02, 1, 0, 0, 0][..], b"hello-ktls-sni"].concat());
        let data = read_ws_frame(&mut tls);
        assert_eq!(&data[5..], b"hello-ktls-sni", "Wisp echo over kTLS SNI front for {host}");
    }

    // 2. Non-matching SNI (`web.test`) -> passthrough with verified PROXY v2 header + bidirectional splice relay.
    let ch_web = build_client_hello(Some(b"web.test"));
    let bulk_up = vec![0x5au8; 96 * 1024];
    let bulk_dn = vec![0xa5u8; 96 * 1024];
    let ch_web_c = ch_web.clone();
    let up_c = bulk_up.clone();
    let dn_c = bulk_dn.clone();
    let bh = thread::spawn(move || {
        let (mut bs, _) = pass_l.accept().unwrap();
        bs.set_read_timeout(Some(T)).unwrap();
        let mut hdr = [0u8; 28];
        bs.read_exact(&mut hdr).unwrap();
        let finalwisp::proto::proxyproto::Parse::Done { len, src } = finalwisp::proto::proxyproto::parse(&hdr) else { panic!("bad PROXY v2") };
        assert_eq!(len, 28);
        let (sip, sport) = src.expect("PROXY v2 must carry client IP/port");
        assert_eq!(sip, "127.0.0.1".parse::<std::net::IpAddr>().unwrap());
        assert!(sport > 0);
        assert_eq!(u16::from_be_bytes([hdr[26], hdr[27]]), srv_port, "PROXY v2 dst port must be server listen port");
        let mut got_ch = vec![0u8; ch_web_c.len()];
        bs.read_exact(&mut got_ch).unwrap();
        assert_eq!(got_ch, ch_web_c, "ClientHello must pass through untouched");
        let mut got_up = vec![0u8; up_c.len()];
        bs.read_exact(&mut got_up).unwrap();
        assert_eq!(got_up, up_c);
        bs.write_all(&dn_c).unwrap();
        bs.shutdown(Shutdown::Write).unwrap();
        // Also verify NoSni routes to passthrough!
        let (mut bs2, _) = pass_l.accept().unwrap();
        bs2.set_read_timeout(Some(T)).unwrap();
        let mut h2 = [0u8; 28];
        bs2.read_exact(&mut h2).unwrap();
        assert!(matches!(finalwisp::proto::proxyproto::parse(&h2), finalwisp::proto::proxyproto::Parse::Done { len: 28, src: Some(_) }));
        bs2.write_all(b"NOSNI_OK").unwrap();
        bs2.shutdown(Shutdown::Write).unwrap();
    });

    let mut c_web = TcpStream::connect(srv_addr).unwrap();
    c_web.set_read_timeout(Some(T)).unwrap();
    c_web.write_all(&ch_web).unwrap();
    c_web.write_all(&bulk_up).unwrap();
    let mut got_dn = vec![0u8; bulk_dn.len()];
    c_web.read_exact(&mut got_dn).unwrap();
    assert_eq!(got_dn, bulk_dn);
    drop(c_web);

    // 3. NoSni ClientHello -> routed to passthrough backend.
    let mut c_nosni = TcpStream::connect(srv_addr).unwrap();
    c_nosni.set_read_timeout(Some(T)).unwrap();
    c_nosni.write_all(&build_client_hello(None)).unwrap();
    let mut ns_resp = [0u8; 8];
    c_nosni.read_exact(&mut ns_resp).unwrap();
    assert_eq!(&ns_resp, b"NOSNI_OK");
    drop(c_nosni);
    bh.join().unwrap();

    // 4. NotTls -> closed cleanly.
    let mut c_plain = TcpStream::connect(srv_addr).unwrap();
    c_plain.set_read_timeout(Some(T)).unwrap();
    c_plain.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    let mut z = [0u8; 16];
    assert!(matches!(c_plain.read(&mut z), Ok(0) | Err(_)), "NotTls must close cleanly");

    let _ = child.kill();
    let _ = child.wait();

    // 5. Unix `--sni-passthrough unix:/path` smoke test.
    let upath = dir.join("backend.sock");
    let ul = UnixListener::bind(&upath).unwrap();
    let srv_port2 = free_port();
    let srv_addr2: SocketAddr = format!("127.0.0.1:{srv_port2}").parse().unwrap();
    let mut child2 = Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr2.to_string(), "--workers", "1",
            "--tls-cert", cert.to_str().unwrap(), "--tls-key", key.to_str().unwrap(),
            "--sni-passthrough", &format!("unix:{}", upath.display()), "--log-level", "error",
        ])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    wait_listen(srv_addr2, &mut child2);
    let ch_u = build_client_hello(Some(b"unix.test"));
    let ch_uc = ch_u.clone();
    let uh = thread::spawn(move || {
        let (mut us, _) = ul.accept().unwrap();
        us.set_read_timeout(Some(T)).unwrap();
        let mut buf = vec![0u8; 28 + ch_uc.len()];
        us.read_exact(&mut buf).unwrap();
        assert!(matches!(finalwisp::proto::proxyproto::parse(&buf[..28]), finalwisp::proto::proxyproto::Parse::Done { len: 28, src: Some(_) }));
        assert_eq!(&buf[28..], &ch_uc[..]);
        us.write_all(b"UNIX_OK").unwrap();
    });
    let mut cu = TcpStream::connect(srv_addr2).unwrap();
    cu.set_read_timeout(Some(T)).unwrap();
    cu.write_all(&ch_u).unwrap();
    let mut uresp = [0u8; 7];
    cu.read_exact(&mut uresp).unwrap();
    assert_eq!(&uresp, b"UNIX_OK");
    uh.join().unwrap();
    let _ = child2.kill();
    let _ = child2.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

struct KillChild(Child);
impl Drop for KillChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn accept_timeout(l: &TcpListener, timeout: Duration) -> TcpStream {
    l.set_nonblocking(true).unwrap();
    let dl = Instant::now() + timeout;
    while Instant::now() < dl {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).unwrap();
                return s;
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("accept failed: {e}"),
        }
    }
    panic!("timed out waiting for backend accept after {timeout:?}");
}

#[test]
fn cat_a_sni_alpn_split_e2e() {
    let dir = std::env::temp_dir().join(format!("fw_alpn_e2e_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let cert = dir.join("site.pem");
    let key = dir.join("site.key");
    let st = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
               "-keyout", key.to_str().unwrap(), "-out", cert.to_str().unwrap(),
               "-subj", "/CN=site.test", "-addext", "subjectAltName=DNS:site.test,DNS:*.site.test", "-days", "1"])
        .output().expect("openssl");
    assert!(st.status.success());

    let echo_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_l.local_addr().unwrap().port();
    let _echo_h = thread::spawn(move || {
        for s in echo_l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut b = [0u8; 4096];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(&b[..n]).is_err() { break; }
                }
            });
        }
    });

    let make_tls_cfg = |alpns: &[&[u8]]| -> Arc<ClientConfig> {
        let mut c = ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions().unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        c.alpn_protocols = alpns.iter().map(|p| p.to_vec()).collect();
        Arc::new(c)
    };

    let split_ch_two_records = |ch: &[u8], needle: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let hs = &ch[5..];
        let cut = hs.windows(needle.len()).position(|w| w == needle).unwrap() + needle.len() / 2;
        let mut r1 = vec![0x16, 0x03, 0x01];
        r1.extend_from_slice(&(cut as u16).to_be_bytes());
        r1.extend_from_slice(&hs[..cut]);
        let mut r2 = vec![0x16, 0x03, 0x01];
        r2.extend_from_slice(&((hs.len() - cut) as u16).to_be_bytes());
        r2.extend_from_slice(&hs[cut..]);
        (r1, r2)
    };

    // --- Part A: `--sni-alpn-split` ON + `--listen-unix` (M4/M5/M6/L1) ---
    let pass_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let pass_addr = pass_l.local_addr().unwrap();
    let srv_port = free_port();
    let srv_addr: SocketAddr = format!("127.0.0.1:{srv_port}").parse().unwrap();
    let unix_path = dir.join("fallback.sock");
    let mut child = KillChild(Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr.to_string(),
            "--listen-unix", unix_path.to_str().unwrap(),
            "--workers", "1",
            "--allow-loopback",
            "--tls-cert", cert.to_str().unwrap(),
            "--tls-key", key.to_str().unwrap(),
            "--sni-passthrough", &pass_addr.to_string(),
            "--sni-alpn-split",
            "--log-level", "error",
        ])
        .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().expect("spawn finalwisp"));
    wait_listen(srv_addr, &mut child.0);

    // Expect 7 connections spliced to backend:
    // h2+http1.1 (1-shot), h2+http1.1 (fragmented), acme-tls/1, http1.1+custom,
    // foreign SNI with http/1.1, GREASE-only ALPN, and NoSni (IP literal) with http/1.1.
    type SpliceCase<'a> = (&'a str, &'a [&'a [u8]], Option<&'a [u8]>);
    let splice_cases: &[SpliceCase<'_>] = &[
        ("site.test", &[b"h2", b"http/1.1"], None),
        ("site.test", &[b"h2", b"http/1.1"], Some(b"http/1.1")),
        ("site.test", &[b"acme-tls/1"], None),
        ("site.test", &[b"http/1.1", b"custom-proto"], None),
        ("other.test", &[b"http/1.1"], None),
        ("site.test", &[b"\x2a\x2a"], None),
        ("127.0.0.1", &[b"http/1.1"], None),
    ];
    let mut expected_wire: Vec<Vec<u8>> = Vec::new();
    let mut split_wire: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for &(host, alpns, frag) in splice_cases {
        let mut conn = ClientConnection::new(make_tls_cfg(alpns), ServerName::try_from(host).unwrap().to_owned()).unwrap();
        let mut ch = Vec::new();
        conn.write_tls(&mut ch).unwrap();
        if let Some(needle) = frag {
            let (r1, r2) = split_ch_two_records(&ch, needle);
            let mut full = r1.clone();
            full.extend_from_slice(&r2);
            expected_wire.push(full);
            split_wire.push((r1, Some(r2)));
        } else {
            expected_wire.push(ch.clone());
            split_wire.push((ch, None));
        }
    }
    let bh = thread::spawn(move || {
        for (i, want_ch) in expected_wire.iter().enumerate() {
            let mut bs = accept_timeout(&pass_l, T);
            bs.set_read_timeout(Some(T)).unwrap();
            let mut hdr = [0u8; 28];
            bs.read_exact(&mut hdr).unwrap();
            let finalwisp::proto::proxyproto::Parse::Done { len: 28, src: Some(_) } =
                finalwisp::proto::proxyproto::parse(&hdr) else { panic!("splice {i}: bad PROXY v2") };
            assert_eq!(u16::from_be_bytes([hdr[26], hdr[27]]), srv_port);
            let mut got = vec![0u8; want_ch.len()];
            bs.read_exact(&mut got).unwrap();
            assert_eq!(&got, want_ch, "splice {i}: ClientHello must pass through byte-for-byte");
            bs.write_all(format!("PASS_{i}").as_bytes()).unwrap();
            bs.shutdown(Shutdown::Write).unwrap();
        }
    });

    // 1. Matching SNI + ["http/1.1"] (1-shot & fragmented), GREASE+http/1.1, and no-ALPN -> terminate locally + Wisp echo.
    type LocalCase<'a> = (&'a [&'a [u8]], Option<&'a [u8]>);
    let local_cases: &[LocalCase<'_>] = &[
        (&[b"http/1.1"], None),
        (&[b"http/1.1"], Some(b"http/1.1")),
        (&[b"\x0a\x0a", b"http/1.1"], None),
        (&[], None),
    ];
    for &(alpns, frag_needle) in local_cases {
        let mut tcp = TcpStream::connect(srv_addr).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let mut conn = ClientConnection::new(make_tls_cfg(alpns), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        if let Some(needle) = frag_needle {
            let mut ch = Vec::new();
            conn.write_tls(&mut ch).unwrap();
            let (r1, r2) = split_ch_two_records(&ch, needle);
            tcp.write_all(&r1).unwrap();
            thread::sleep(Duration::from_millis(15));
            tcp.write_all(&r2).unwrap();
        }
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET /wisp/ HTTP/1.1\r\nHost: site.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let mut b = [0u8; 1];
        while !resp.ends_with(b"\r\n\r\n") {
            tls.read_exact(&mut b).unwrap();
            resp.push(b[0]);
        }
        assert!(resp.starts_with(b"HTTP/1.1 101"), "expected 101 for {alpns:?}");
        if !alpns.is_empty() {
            assert_eq!(tls.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
        }
        let cont = read_ws_frame(&mut tls);
        assert_eq!(cont[0], 0x03);
        let mut connect = vec![0x01, 1, 0, 0, 0, 0x01];
        connect.extend_from_slice(&echo_port.to_le_bytes());
        connect.extend_from_slice(b"127.0.0.1");
        send_ws_masked(&mut tls, &connect);
        send_ws_masked(&mut tls, &[&[0x02, 1, 0, 0, 0][..], b"alpn-wisp-ok"].concat());
        let data = read_ws_frame(&mut tls);
        assert_eq!(&data[5..], b"alpn-wisp-ok");
    }

    // 2. Non-WS HTTP/1.1 GET on TLS (both http/1.1 ALPN and no-ALPN) -> RFC 9110 426 with Connection: Upgrade, close.
    for alpns in [&[&b"http/1.1"[..]][..], &[][..]] {
        let tcp = TcpStream::connect(srv_addr).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let conn = ClientConnection::new(make_tls_cfg(alpns), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.starts_with("HTTP/1.1 426 Upgrade Required\r\n")
                && text.contains("Upgrade: websocket\r\n")
                && text.contains("Connection: Upgrade, close\r\n"),
            "expected RFC 9110 426 for {alpns:?}, got {text:?}"
        );
    }

    // 2b. Non-GET / HTTP 1.0 over TLS under --sni-alpn-split -> 400 Bad Request.
    for req in [
        &b"HEAD / HTTP/1.1\r\nHost: site.test\r\n\r\n"[..],
        &b"POST /api HTTP/1.1\r\nHost: site.test\r\nContent-Length: 0\r\n\r\n"[..],
        &b"GET / HTTP/1.0\r\nHost: site.test\r\n\r\n"[..],
    ] {
        let tcp = TcpStream::connect(srv_addr).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let conn = ClientConnection::new(make_tls_cfg(&[b"http/1.1"]), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(req).unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "expected 400 for {:?}, got {text:?}", String::from_utf8_lossy(req));
    }

    // 2c. Plain --listen-unix non-WS GET (e.g. Caddy fallback healthcheck) still gets 200 OK (M4).
    {
        let mut u = UnixStream::connect(&unix_path).unwrap();
        u.set_read_timeout(Some(T)).unwrap();
        u.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = u.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "--listen-unix must return 200, got {text:?}");
    }

    // 3. Malformed ALPN ClientHello (even with matching SNI) -> closed cleanly without dialing backend
    // (runs BEFORE splice_cases so any erroneous backend dial would immediately fail `bh`'s byte check).
    {
        let sni_site = [0, 0, 0, 14, 0, 12, 0, 0, 9, b's', b'i', b't', b'e', b'.', b't', b'e', b's', b't'];
        let bad_alpn = [0x00u8, 0x10, 0x00, 0x02, 0x00, 0x00];
        let mut exts = Vec::new();
        exts.extend_from_slice(&sni_site);
        exts.extend_from_slice(&bad_alpn);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x42; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![1, 0, 0, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut bad_ch = vec![0x16, 0x03, 0x01, 0, hs.len() as u8];
        bad_ch.extend_from_slice(&hs);
        let mut c = TcpStream::connect(srv_addr).unwrap();
        c.set_read_timeout(Some(T)).unwrap();
        c.write_all(&bad_ch).unwrap();
        let mut z = [0u8; 8];
        assert!(matches!(c.read(&mut z), Ok(0) | Err(_)), "malformed ALPN must close cleanly");
    }

    // 4. Spliced cases (7 total).
    for (idx, (p1, p2)) in split_wire.iter().enumerate() {
        let mut tcp = TcpStream::connect(srv_addr).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        tcp.write_all(p1).unwrap();
        if let Some(rest) = p2 {
            thread::sleep(Duration::from_millis(15));
            tcp.write_all(rest).unwrap();
        }
        let mut resp = [0u8; 6];
        tcp.read_exact(&mut resp).unwrap();
        assert_eq!(&resp, format!("PASS_{idx}").as_bytes(), "case {idx} must splice");
    }

    bh.join().unwrap();
    drop(child);

    // --- Part B: `--sni-alpn-split` + `--proxy-protocol tcp` preserves client IP on splice & local TLS ---
    let pass_lp = TcpListener::bind("127.0.0.1:0").unwrap();
    let pass_addr_p = pass_lp.local_addr().unwrap();
    let srv_port_p = free_port();
    let srv_addr_p: SocketAddr = format!("127.0.0.1:{srv_port_p}").parse().unwrap();
    let mut child_p = KillChild(Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr_p.to_string(),
            "--workers", "1",
            "--allow-loopback",
            "--tls-cert", cert.to_str().unwrap(),
            "--tls-key", key.to_str().unwrap(),
            "--proxy-protocol", "tcp",
            "--proxy-protocol-from", "127.0.0.1/32",
            "--sni-passthrough", &pass_addr_p.to_string(),
            "--sni-alpn-split",
            "--log-level", "error",
        ])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    wait_listen(srv_addr_p, &mut child_p.0);

    let fake_src: std::net::IpAddr = "203.0.113.42".parse().unwrap();
    let mut pp_in = [0u8; 52];
    let pp_len = finalwisp::proto::proxyproto::encode_v2(
        Some((fake_src, 54321)),
        Some((srv_addr_p.ip(), srv_port_p)),
        &mut pp_in,
    );
    let mut ch_h2_conn = ClientConnection::new(make_tls_cfg(&[b"h2", b"http/1.1"]), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
    let mut ch_h2 = Vec::new();
    ch_h2_conn.write_tls(&mut ch_h2).unwrap();
    let ch_h2_want = ch_h2.clone();
    let bhp = thread::spawn(move || {
        let mut bs = accept_timeout(&pass_lp, T);
        bs.set_read_timeout(Some(T)).unwrap();
        let mut hdr = [0u8; 28];
        bs.read_exact(&mut hdr).unwrap();
        let finalwisp::proto::proxyproto::Parse::Done { len: 28, src: Some((ip, port)) } =
            finalwisp::proto::proxyproto::parse(&hdr) else { panic!("bad PROXY v2 after inbound PROXY") };
        assert_eq!((ip, port), (fake_src, 54321), "outgoing PROXY v2 must preserve inbound PROXY client identity");
        let mut got = vec![0u8; ch_h2_want.len()];
        bs.read_exact(&mut got).unwrap();
        assert_eq!(got, ch_h2_want);
        bs.write_all(b"PP_OK").unwrap();
        bs.shutdown(Shutdown::Write).unwrap();
    });
    // h2 after inbound PROXY v2 -> spliced to backend with preserved client IP.
    {
        let mut c = TcpStream::connect(srv_addr_p).unwrap();
        c.set_read_timeout(Some(T)).unwrap();
        c.write_all(&pp_in[..pp_len]).unwrap();
        c.write_all(&ch_h2).unwrap();
        let mut out = [0u8; 5];
        c.read_exact(&mut out).unwrap();
        assert_eq!(&out, b"PP_OK");
    }
    bhp.join().unwrap();
    // http/1.1 after inbound PROXY v2 -> terminates locally in finalwisp.
    {
        let mut tcp = TcpStream::connect(srv_addr_p).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        tcp.write_all(&pp_in[..pp_len]).unwrap();
        let conn = ClientConnection::new(make_tls_cfg(&[b"http/1.1"]), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 426 Upgrade Required\r\n"));
    }
    drop(child_p);

    // --- Part C: `--sni-alpn-split` OFF preserves legacy `--sni-passthrough` behavior ---
    let pass_l2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let pass_addr2 = pass_l2.local_addr().unwrap();
    let srv_port2 = free_port();
    let srv_addr2: SocketAddr = format!("127.0.0.1:{srv_port2}").parse().unwrap();
    let mut child2 = KillChild(Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr2.to_string(),
            "--workers", "1",
            "--tls-cert", cert.to_str().unwrap(),
            "--tls-key", key.to_str().unwrap(),
            "--sni-passthrough", &pass_addr2.to_string(),
            "--log-level", "error",
        ])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    wait_listen(srv_addr2, &mut child2.0);

    // Matching SNI + ["h2", "http/1.1"] with --sni-alpn-split OFF still terminates locally & returns 200 on GET /.
    {
        let tcp = TcpStream::connect(srv_addr2).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let conn = ClientConnection::new(make_tls_cfg(&[b"h2", b"http/1.1"]), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "legacy mode must terminate h2+http1.1 locally and return 200, got {text:?}");
        assert_eq!(tls.conn.alpn_protocol(), Some(&b"http/1.1"[..]));
    }

    drop(child2);

    // --- Part D: `--tls-crypto ring` full handshake + classical X25519-only client ---
    let srv_port3 = free_port();
    let srv_addr3: SocketAddr = format!("127.0.0.1:{srv_port3}").parse().unwrap();
    let mut child3 = KillChild(Command::new(env!("CARGO_BIN_EXE_finalwisp"))
        .args([
            "--listen", &srv_addr3.to_string(),
            "--workers", "1",
            "--tls-cert", cert.to_str().unwrap(),
            "--tls-key", key.to_str().unwrap(),
            "--tls-crypto", "ring",
            "--log-level", "error",
        ])
        .stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    wait_listen(srv_addr3, &mut child3.0);
    {
        let mut prov = rustls::crypto::aws_lc_rs::default_provider();
        prov.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
        let mut c = ClientConfig::builder_with_provider(Arc::new(prov))
            .with_safe_default_protocol_versions().unwrap()
            .dangerous().with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth();
        c.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(srv_addr3).unwrap();
        tcp.set_read_timeout(Some(T)).unwrap();
        let conn = ClientConnection::new(Arc::new(c), ServerName::try_from("site.test").unwrap().to_owned()).unwrap();
        let mut tls = StreamOwned::new(conn, tcp);
        tls.write_all(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n").unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "--tls-crypto ring + X25519 client must return 200, got {text:?}");
    }
    drop(child3);
    let _ = std::fs::remove_dir_all(&dir);
}
