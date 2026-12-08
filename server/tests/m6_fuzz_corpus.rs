//! M6: replay every v2 fuzz target (`fuzz/targets.rs`) over the v1 seed corpora (`server/fuzz/regress/`, ~20k
//! inputs the v1 campaigns kept) and adversarial boundary inputs. Any panic or broken invariant fails the test and
//! names the target and the input.

#[path = "../fuzz/targets.rs"]
mod targets;

use std::path::Path;
use std::time::Instant;

/// Seed files larger than this are cut (every v2 parser caps its input far below it).
const MAX_INPUT: usize = 128 * 1024;

fn ws_frame(b0: u8, len: u64, masked: bool) -> Vec<u8> {
    let m = if masked { 0x80 } else { 0 };
    let mut f = vec![b0];
    match len {
        0..=125 => f.push(m | len as u8),
        126..=0xffff => {
            f.push(m | 126);
            f.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            f.push(m | 127);
            f.extend_from_slice(&len.to_be_bytes());
        }
    }
    if masked {
        f.extend_from_slice(&[1, 2, 3, 4]);
    }
    f
}

fn pp2(ver_cmd: u8, fam: u8, body_len: usize) -> Vec<u8> {
    let mut b = b"\r\n\r\n\x00\r\nQUIT\n".to_vec();
    b.extend_from_slice(&[ver_cmd, fam]);
    b.extend_from_slice(&(body_len as u16).to_be_bytes());
    b.resize(16 + body_len, 7);
    b
}

fn upgrade(extra: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n{extra}Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n").into_bytes()
}

/// DNS reply header for `example.com` A with `ancount` answers, followed by `tail`.
fn dns_reply(txid: [u8; 2], ancount: u16, tail: &[u8]) -> Vec<u8> {
    let mut m = txid.to_vec();
    m.extend_from_slice(&[0x81, 0x80, 0, 1]);
    m.extend_from_slice(&ancount.to_be_bytes());
    m.extend_from_slice(&[0, 0, 0, 0]);
    m.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    m.extend_from_slice(tail);
    m
}

/// Boundary inputs for every parser: limits, off-by-one lengths, loops, and hostile repetition.
fn adversarial() -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = vec![("empty".into(), vec![])];
    v.extend((0..=255u8).map(|b| (format!("byte {b:#04x}"), vec![b])));
    for (b, n) in [(0xffu8, 70_000), (0, 70_000), (b'a', 16 * 1024 + 1), (b'\n', 9000), (0x01, 4096)] {
        v.push((format!("{n} x {b:#04x}"), vec![b; n]));
    }
    // WebSocket: 16-bit / 64-bit lengths, the 16 MiB cap +-1, high bit set, oversized and fragmented control frames.
    for (name, len) in [("ws len 126", 126), ("ws len 65535", 65535), ("ws len 65536", 65536), ("ws 16MiB", 16 << 20), ("ws 16MiB+1", (16 << 20) + 1), ("ws 2^63", 1 << 63), ("ws u64 max", u64::MAX)] {
        v.push((name.into(), ws_frame(0x82, len, true)));
        v.push((format!("{name} unmasked"), ws_frame(0x82, len, false)));
    }
    v.push(("ws ping 126".into(), ws_frame(0x89, 126, true)));
    v.push(("ws ping no fin".into(), ws_frame(0x09, 5, true)));
    v.push(("ws rsv bits".into(), ws_frame(0xf2, 5, true)));
    v.push(("ws close 1 byte".into(), [ws_frame(0x88, 1, true), vec![3]].concat()));
    // Wisp: CONNECT with port 0, 255 / 256-byte hosts, bracketed v6, mapped v4, bad UTF-8; INFO records at limits.
    let connect = |port: u16, host: &[u8]| [&[1u8, 1, 0, 0, 0, 1][..], &port.to_le_bytes(), host].concat();
    v.push(("connect port 0".into(), connect(0, b"a.test")));
    v.push(("connect host 255".into(), connect(80, &[b'h'; 255])));
    v.push(("connect host 256".into(), connect(80, &[b'h'; 256])));
    v.push(("connect [::ffff:127.0.0.1]".into(), connect(80, b"[::ffff:127.0.0.1]")));
    v.push(("connect bad utf8".into(), connect(80, &[0xc3, 0x28])));
    v.push(("connect [] (fuzz crash df842efd)".into(), connect(80, b"[]")));
    v.push(("info record len u32 max".into(), [&[2u8, 0, 2][..], &u32::MAX.to_le_bytes()].concat()));
    v.push(("info duplicate records".into(), [&[2u8, 0][..], &[2, 0, 0, 0, 0], &[2, 0, 0, 0, 0]].concat()));
    v.push(("info key record 97".into(), [&[2u8, 0, 3, 97, 0, 0, 0, 1][..], &[9; 32], &[0; 64]].concat()));
    // PROXY v1 at 106 / 107 / 108 bytes, stray CR/LF, unusable sources; v2 at the 4096-byte cap +-1, unix, LOCAL.
    for n in [106, 107, 108] {
        let mut b = b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2".to_vec();
        b.resize(n - 2, b' ');
        b.extend_from_slice(b"\r\n");
        v.push((format!("proxy v1 {n} bytes"), b));
    }
    for h in ["PROXY TCP4 1.2.3.4\r5.6.7.8 1 2\r\n", "PROXY TCP4 0.0.0.0 1.1.1.1 1 2\r\n", "PROXY TCP6 100::1 ::1 1 2\r\n", "PROXY TCP6 ::ffff:1.2.3.4 ::1 1 2\r\n", "PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n", "PROXY UNKNOWN\r\n", "PROXY \r"] {
        v.push((format!("proxy v1 {h:?}"), h.as_bytes().to_vec()));
    }
    for (name, vc, fam, len) in [("v2 cap", 0x21, 0x11, 4080), ("v2 cap+1", 0x21, 0x11, 4081), ("v2 unix", 0x21, 0x31, 216), ("v2 local", 0x20, 0, 0), ("v2 ver1", 0x11, 0x11, 12), ("v2 cmd2", 0x22, 0x11, 12), ("v2 short tcp6", 0x21, 0x21, 35)] {
        v.push((format!("proxy {name}"), pp2(vc, fam, len)));
    }
    // HTTP: subprotocol at the 64-byte echo cap +-1, non-ASCII, 70 headers, the 16 KiB cap, a 1000-hop XFF.
    for n in [64, 65, 300] {
        v.push((format!("http protocol {n}"), upgrade(&format!("Sec-WebSocket-Protocol: {}\r\n", "p".repeat(n)))));
    }
    v.push(("http protocol non-ascii".into(), [upgrade(""), b"Sec-WebSocket-Protocol: \xff\xfe\r\n\r\n".to_vec()].concat()));
    v.push(("http 70 headers".into(), upgrade(&"X-A: b\r\n".repeat(70))));
    v.push(("http 16KiB+1".into(), upgrade(&format!("X-Pad: {}\r\n", "a".repeat(16 * 1024)))));
    let hops: Vec<String> = (0..1000).map(|i| format!("10.0.{}.{}", i / 250, i % 250)).collect();
    v.push(("http xff 1000 hops".into(), upgrade(&format!("X-Forwarded-For: 203.0.113.9, {}\r\n", hops.join(", ")))));
    v.push(("http xff mapped".into(), upgrade("X-Forwarded-For: [::ffff:1.2.3.4]:80, ::ffff:5.6.7.8\r\nX-Real-IP: ::ffff:9.9.9.9\r\n")));
    v.push(("wsproxy path".into(), b"GET /p/%5b::1%5d:0 HTTP/1.1\r\nHost: t\r\n\r\n".to_vec()));
    // DNS: a compression pointer to itself, a 2-cycle, ancount 65535, label 63 / 64, a 9-deep CNAME chain, rdlen past end.
    v.push(("dns pointer self-loop".into(), dns_reply([0, 0], 1, &[0xc0, 29, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])));
    v.push(("dns pointer 2-cycle".into(), dns_reply([0, 0], 1, &[0xc0, 31, 0xc0, 29])));
    v.push(("dns ancount 65535".into(), dns_reply([0, 0], 65535, &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4])));
    v.push(("dns label 63".into(), dns_reply([0, 0], 1, &[&[63][..], &[b'a'; 63], &[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 1, 1, 1]].concat())));
    v.push(("dns label 64".into(), dns_reply([0, 0], 1, &[&[64][..], &[b'a'; 64], &[0]].concat())));
    let mut chain = Vec::new();
    for _ in 0..9 {
        chain.extend_from_slice(&[0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 12]);
    }
    v.push(("dns cname loop x9".into(), dns_reply([0, 0], 9, &chain)));
    v.push(("dns rdlen past end".into(), dns_reply([0, 0], 1, &[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0xff, 0xff, 1])));
    v.push(("resolv.conf".into(), b"nameserver 1.1.1.1%eth0\nnameserver ::1\nnameserver 9.9.9.9\nnameserver 8.8.8.8\noptions timeout:999999999999 attempts:0\n127.0.0.1 a b # c\n".to_vec()));
    // Upstream: SOCKS5 replies at the 262-byte cap, short, bad ATYP; HTTP CONNECT replies at the 8 KiB head cap.
    v.push(("socks atyp3 255".into(), [&[5u8, 0, 0, 3, 255][..], &[b'n'; 255], &[0, 80]].concat()));
    v.push(("socks atyp3 partial".into(), [&[5u8, 0, 0, 3, 255][..], &[b'n'; 200]].concat()));
    v.push(("socks atyp4".into(), [&[5u8, 0, 0, 4][..], &[0; 18], b"banner"].concat()));
    v.push(("socks atyp9".into(), vec![5, 0, 0, 9, 0, 0, 0, 0, 0, 0]));
    v.push(("http connect 8191 partial".into(), [b"HTTP/1.1 200 OK\r\nX: ".to_vec(), vec![b'a'; 8191 - 20]].concat()));
    v.push(("http connect over cap".into(), [b"HTTP/1.1 200 OK\r\nX: ".to_vec(), vec![b'a'; 9000]].concat()));
    v.push(("http connect + banner".into(), b"HTTP/1.1 200 Connection established\r\n\r\n220 hi\r\n".to_vec()));
    // Config / CLI: overflowing numbers, `--x=y` forms, presets, every list flag, an over-long config file.
    for a in ["--threads\x0099999999999999999999", "--max-conns\x0018446744073709551616", "--mem-budget\x0017179869184G", "--mem-budget=18446744073709551615K", "--listen\x00[::1]:0", "--public\x00--tls-rx-no-pad", "--conn-rate\x000/0", "--upstream\x00socks5h://u:p@[::1", "--proxy-protocol\x00tcp", "--unix-mode\x00888", "--dns-server\x001.1.1.1\x00--dns-server\x002.2.2.2\x00--dns-server\x003.3.3.3\x00--dns-server\x004.4.4.4"] {
        v.push((format!("cli {a:?}"), a.as_bytes().to_vec()));
    }
    v.push(("config file".into(), b"# c\nport 99999\npublic\nthreads 0\nmotd \xff\xfe\nblock-host *.\nallow-dest 10.0.0.0/33\n".to_vec()));
    v.push(("config oversize".into(), [b"motd ".to_vec(), vec![b'x'; 2 << 20]].concat()));
    // TLS ClientHello SNI + ALPN boundary inputs: valid h2/http1.1/acme-tls/1, fragmented, malformed ALPN, duplicate exts.
    let tls_ch = |exts: &[u8]| {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0x55; 32]);
        body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut hs = vec![1, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    };
    let sni_a = [0, 0, 0, 11, 0, 9, 0, 0, 6, b'a', b'.', b't', b'e', b's', b't'];
    let alpn_h2_11 = [0, 0x10, 0, 14, 0, 12, 2, b'h', b'2', 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    let alpn_acme = [0, 0x10, 0, 13, 0, 11, 10, b'a', b'c', b'm', b'e', b'-', b't', b'l', b's', b'/', b'1'];
    let alpn_grease = [0, 0x10, 0, 14, 0, 12, 2, 0x0a, 0x0a, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'];
    v.push(("tls sni+alpn h2".into(), tls_ch(&[&sni_a[..], &alpn_h2_11[..]].concat())));
    v.push(("tls sni+alpn grease+h1".into(), tls_ch(&[&sni_a[..], &alpn_grease[..]].concat())));
    v.push(("tls alpn+sni acme".into(), tls_ch(&[&alpn_acme[..], &sni_a[..]].concat())));
    v.push(("tls alpn dup".into(), tls_ch(&[&sni_a[..], &alpn_h2_11[..], &alpn_acme[..]].concat())));
    v.push(("tls alpn empty".into(), tls_ch(&[&sni_a[..], &[0, 0x10, 0, 2, 0, 0]].concat())));
    v.push(("tls alpn zero plen".into(), tls_ch(&[&sni_a[..], &[0, 0x10, 0, 4, 0, 2, 0, b'x']].concat())));
    v.push(("tls alpn overrun".into(), tls_ch(&[&sni_a[..], &[0, 0x10, 0, 5, 0, 3, 9, b'h', b'2']].concat())));
    // Policy and URLs.
    for s in ["*.", "*.*.a", "::ffff:127.0.0.1/129", "10.0.0.0/33", "0/0", "tcp:0-65535", "udp:5-4", "socks5://[::1", "http://u:%@h", "socks5://a:b@h:0", "xn--.test", "a..b", "localhost.", "0x7f.1"] {
        v.push((format!("str {s:?}"), s.as_bytes().to_vec()));
    }
    v.push(("host 300".into(), vec![b'a'; 300]));
    v
}

#[test]
fn m6_fuzz_corpus_replay_zero_panics() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/regress");
    let mut inputs = adversarial();
    let n_adv = inputs.len();
    let mut dirs: Vec<_> = std::fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("seed corpus {} (server/fuzz/regress): {e}", root.display()))
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in &dirs {
        let mut files: Vec<_> = std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()).collect();
        files.sort();
        for f in files {
            let mut data = std::fs::read(&f).unwrap();
            data.truncate(MAX_INPUT);
            inputs.push((f.strip_prefix(&root).unwrap().display().to_string(), data));
        }
    }
    let seeds = inputs.len() - n_adv;
    assert!(seeds >= 10_000, "expected the v1 seed corpora (~20k files), found {seeds} under {}", root.display());

    let t0 = Instant::now();
    let mut fails = Vec::new();
    for (name, data) in &inputs {
        for (target, f) in targets::ALL {
            if std::panic::catch_unwind(|| f(data)).is_err() {
                fails.push(format!("{target} <- {name}"));
            }
        }
    }
    eprintln!(
        "m6 fuzz replay: {} inputs ({seeds} seeds from {} corpora + {n_adv} adversarial) x {} targets in {:.1?}, {} failures",
        inputs.len(),
        dirs.len(),
        targets::ALL.len(),
        t0.elapsed(),
        fails.len()
    );
    assert!(fails.is_empty(), "{} target/input failures:\n{}", fails.len(), fails.join("\n"));
}
