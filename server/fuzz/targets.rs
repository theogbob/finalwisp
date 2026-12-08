//! Fuzz target bodies for every v2 parser of untrusted input (v2 architecture spec §7 M6).
//!
//! Shared by the cargo-fuzz binaries (`fuzz_targets/*.rs`) and the deterministic replay test
//! (`tests/m6_fuzz_corpus.rs`, which includes this file with `#[path]`). Every target must accept any bytes
//! without panicking, and asserts the invariants the worker builds on: a header or reply that is still
//! incomplete (`Partial` / `Need`) never contains bytes past its end, because the worker takes those bytes off
//! the socket and holds them (zero spin on the level-triggered `poll(2)` engine).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use finalwisp::config::{self, CliAction, Config};
use finalwisp::dns::{self, Answer, ResolverConf};
use finalwisp::limits::extract_real_ip_from_http;
use finalwisp::policy::{self, Cidr, Policy, PolicyConfig, PortRule};
use finalwisp::proto::{http, proxyproto, sni, wisp, ws};
use finalwisp::upstream::{self, Parsed};

/// A named target body.
pub type Target = (&'static str, fn(&[u8]));

/// Every target by name, in the order the replay test runs them.
pub const ALL: [Target; 9] = [
    ("ws", fuzz_ws),
    ("wisp", fuzz_wisp),
    ("http", fuzz_http),
    ("proxyproto", fuzz_proxyproto),
    ("sni", fuzz_sni),
    ("config", fuzz_config),
    ("dns", fuzz_dns),
    ("upstream", fuzz_upstream),
    ("policy", fuzz_policy),
];

fn lossy(d: &[u8]) -> String {
    String::from_utf8_lossy(d).into_owned()
}

/// Prefix lengths 0, n/16, 2n/16 .. n: the worker re-parses each time more bytes arrive.
fn prefixes(n: usize) -> impl Iterator<Item = usize> {
    (0..=16).map(move |i| n * i / 16)
}

/// WebSocket frame header, close payload, and the runtime-dispatched (AVX-512 / AVX2 / scalar) unmask.
pub fn fuzz_ws(d: &[u8]) {
    match ws::parse_ws_hdr(d) {
        Ok(Some(h)) => {
            assert!((2..=14).contains(&h.hdr_len) && h.hdr_len <= d.len(), "{h:?}");
            assert!(h.len <= ws::MAX_FRAME, "{h:?}");
            assert!(h.op < 8 || (h.fin && h.len <= ws::MAX_CTRL_LEN), "control frame rules: {h:?}");
            assert_eq!(ws::parse_ws_hdr(&d[..h.hdr_len]), Ok(Some(h)), "the header alone parses the same");
        }
        Ok(None) => assert!(d.len() < 14, "a complete 14-byte header never needs more"),
        Err(_) => {}
    }
    if let Ok(code) = ws::validate_close_payload(d) {
        assert!(d.len() < 2 || code == u16::from_be_bytes([d[0], d[1]]));
    }
    if d.len() > 4 {
        let (mask, body) = ([d[0], d[1], d[2], d[3]], &d[4..]);
        let off = d[0] as usize % body.len().min(64);
        let mut got = body.to_vec();
        ws::unmask_in_place(&mut got[off..], mask);
        for (i, (&g, &b)) in got[off..].iter().zip(&body[off..]).enumerate() {
            assert_eq!(g, b ^ mask[i & 3], "SIMD unmask differs from scalar at byte {i} (offset {off})");
        }
    }
}

fn auth_sets() -> &'static [wisp::Auth<'static>; 2] {
    static CREDS: OnceLock<[[u8; 20]; 1]> = OnceLock::new();
    static AUTH: OnceLock<[wisp::Auth<'static>; 2]> = OnceLock::new();
    const KEYS: [([u8; 32], [u8; 32]); 1] = [([9; 32], [7; 32])];
    let creds = CREDS.get_or_init(|| [wisp::credential_digest(b"\x03bobpass")]);
    AUTH.get_or_init(|| {
        [
            wisp::Auth { creds: &[], keys: &[], challenge: &[] },
            wisp::Auth { creds, keys: &KEYS, challenge: &[5; 64] },
        ]
    })
}

/// Wisp CONNECT packet and INFO extension records (password 0x02, ed25519 key 0x03).
pub fn fuzz_wisp(d: &[u8]) {
    if let Some(c) = wisp::parse_connect(d) {
        assert!(d.len() >= 8 && d[0] == wisp::PKT_CONNECT);
        match c.target {
            wisp::ConnectTarget::Host(h, port) => {
                // "[]" strips to "": accepted here, refused CLOSE_INVALID downstream like any malformed name (fuzz find).
                assert!(port != 0 && (!h.is_empty() || &d[8..] == b"[]") && h.len() <= 255);
                assert!(h.parse::<IpAddr>().is_err(), "an IP literal is never a host name: {h:?}");
            }
            wisp::ConnectTarget::Addr(sa) => assert!(sa.port() != 0 && sa.ip() == sa.ip().to_canonical()),
        }
    }
    for auth in auth_sets() {
        match wisp::check_info(d, auth) {
            Ok(()) => assert!(d.len() >= 2 && d[0] == 2),
            Err(code) => assert!(
                [wisp::CLOSE_INCOMPATIBLE, wisp::CLOSE_BAD_PASSWORD, wisp::CLOSE_KEY_FAIL, wisp::CLOSE_AUTH_REQUIRED].contains(&code),
                "unexpected INFO close code {code:#x}"
            ),
        }
    }
}

/// HTTP upgrade request, 101 response formatting, legacy wsproxy path, and real-IP header extraction.
pub fn fuzz_http(d: &[u8]) {
    match http::parse_upgrade(d) {
        Ok(Some(r)) => {
            assert!(r.consumed > 0 && r.consumed <= d.len());
            assert!(r.protocol.as_deref().is_none_or(|p| p.is_ascii()), "subprotocol is ASCII");
            let mut out = [0u8; 320];
            for sh in [true, false] {
                let n = http::format_101_response(&r.accept_key, r.protocol.as_deref(), sh, &mut out);
                assert!(out[..n].starts_with(b"HTTP/1.1 101 ") && out[..n].ends_with(b"\r\n\r\n"));
            }
            if let Some(w) = &r.wsproxy {
                let _ = http::parse_wsproxy(w);
            }
        }
        Ok(None) => assert!(d.len() <= http::MAX_HTTP_REQ),
        Err(_) => {}
    }
    if let Some((_, port)) = http::parse_wsproxy(&lossy(d)) {
        assert_ne!(port, 0);
    }
    let trusted = [Cidr::parse("127.0.0.0/8").unwrap(), Cidr::parse("10.0.0.0/8").unwrap()];
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for hdr in ["x-forwarded-for", "x-real-ip", "cf-connecting-ip"] {
        let (ip, _) = extract_real_ip_from_http(peer, &trusted, hdr, d);
        assert_eq!(ip, ip.to_canonical(), "real IP is canonical");
    }
}

/// PROXY protocol v1/v2: a `Done` lies within the bytes, its source is usable, and answers are monotonic as
/// bytes arrive (a `Partial` prefix is all header: the worker holds it, so the header must end after it).
pub fn fuzz_proxyproto(d: &[u8]) {
    use proxyproto::{parse, Parse, MAX_HEADER};
    let b = &d[..d.len().min(MAX_HEADER)];
    let full = parse(b);
    if let Parse::Done { len, src } = full {
        assert!(len > 0 && len <= b.len() && len <= MAX_HEADER);
        if let Some((ip, _)) = src {
            assert!(!ip.is_unspecified() && ip == ip.to_canonical());
            assert!(!matches!(ip, IpAddr::V6(a) if a.segments()[..4] == [0x100, 0, 0, 0]), "never the unix sentinel");
        }
        assert_eq!(parse(&b[..len]), full, "the header alone parses the same");
    }
    let mut seen: Option<Parse> = None;
    for k in prefixes(b.len()) {
        let r = parse(&b[..k]);
        match (seen, r) {
            (None, Parse::Partial) => {
                assert!(k < MAX_HEADER, "Partial on a full peek buffer could never finish");
                if let Parse::Done { len, .. } = full {
                    assert!(len > k, "Partial on {k} bytes but the header ends at {len}");
                }
            }
            (None, r) => seen = Some(r),
            (Some(s), r) => assert_eq!(r, s, "prefix {k}: changed after a final answer"),
        }
    }
    if let Some(s) = seen {
        assert_eq!(s, full);
    }
}

/// TLS ClientHello SNI + ALPN parser: zero panics, prefix monotonicity, valid ASCII hostname,
/// and consistent ALPN flag invariants across single and multi-record inputs.
pub fn fuzz_sni(d: &[u8]) {
    use sni::{parse_client_hello_sni, AlpnFlags, SniParse, MAX_SNI_PEEK};
    let b = &d[..d.len().min(MAX_SNI_PEEK)];
    let check_alpn = |a: AlpnFlags| {
        let any = a.has_h2() || a.has_http11() || a.has_acme_tls1() || a.has_other() || a.has_grease();
        assert_eq!(a.is_present(), any, "ALPN PRESENT bit must match parsed protocol flags: {a:?}");
        if a.has_h2() || a.has_acme_tls1() || a.has_other() || (a.is_present() && !a.has_http11()) {
            assert!(!a.is_wisp_local(), "non-http/1.1 ALPN must never route locally: {a:?}");
        }
    };
    let mut full_host = [0u8; 255];
    let full = parse_client_hello_sni(b, &mut full_host);
    match full {
        SniParse::Host { len, alpn } => {
            assert!((1..=255).contains(&len));
            assert!(full_host[..len].iter().all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_')));
            check_alpn(alpn);
        }
        SniParse::NoSni { alpn } => check_alpn(alpn),
        SniParse::NeedMore | SniParse::NotTls => {}
    }
    let mut seen: Option<(SniParse, [u8; 255])> = None;
    for k in prefixes(b.len()) {
        let mut h = [0u8; 255];
        let r = parse_client_hello_sni(&b[..k], &mut h);
        match (seen, r) {
            (None, SniParse::NeedMore) => {}
            (None, r) => seen = Some((r, h)),
            (Some((s, sh)), r) => {
                assert_eq!(r, s, "prefix {k}: changed after final answer");
                if let SniParse::Host { len, .. } = s {
                    assert_eq!(&h[..len], &sh[..len], "prefix {k}: hostname changed");
                }
            }
        }
    }
    if let Some((s, sh)) = seen {
        assert_eq!(s, full);
        if let SniParse::Host { len, .. } = s {
            assert_eq!(&full_host[..len], &sh[..len]);
        }
    }
}

fn flags() -> &'static [String] {
    static F: OnceLock<Vec<String>> = OnceLock::new();
    F.get_or_init(|| {
        let mut v: Vec<String> = Config::render_help_all()
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|w| w.starts_with("--") && w.len() > 2)
            .map(|w| w.trim_end_matches(['=', '.']).to_string())
            .collect();
        v.sort();
        v.dedup();
        v
    })
}

/// Flags that read files are dropped: the target stays hermetic (no `/dev/zero`, no secrets).
fn hermetic(a: &str) -> bool {
    let name = a.split_once('=').map_or(a, |(n, _)| n);
    !matches!(name, "--config" | "--auth-file" | "--password" | "--cert-auth-key")
}

fn check_cli(args: Vec<String>) {
    match Config::parse_cli(args) {
        Ok(CliAction::Run(c)) => {
            c.validate_runtime().expect("an accepted config validates again");
            assert!(c.workers >= 1, "workers >= 1");
            assert!(!c.render_show_config().is_empty());
        }
        Ok(CliAction::PrintAndExit(t)) => assert!(!t.is_empty()),
        Err(e) => assert!(!e.is_empty(), "errors are never empty"),
    }
}

/// CLI argv (NUL-separated tokens; a token starting with a byte 0x01..=0x1f becomes a known flag so every value
/// parser is reached), the same bytes as a flat `--config` file, and the size / rate / auth-file value parsers.
pub fn fuzz_config(d: &[u8]) {
    let fl = flags();
    let tok = |t: &[u8]| match t {
        [b @ 1..=0x1f, ..] => fl[(*b as usize - 1 + 31 * (t.len() - 1)) % fl.len()].clone(),
        _ => lossy(t),
    };
    let argv = std::iter::once("finalwisp".to_string()).chain(d.split(|&b| b == 0).map(tok).filter(|a| hermetic(a)));
    check_cli(argv.collect());
    let safe_conf: Vec<u8> = d
        .split(|&b| b == b'\n')
        .filter(|line| {
            let trimmed = line.iter().copied().skip_while(|b| b.is_ascii_whitespace()).collect::<Vec<_>>();
            let word = trimmed.split(|b| b.is_ascii_whitespace()).next().unwrap_or(&[]);
            std::str::from_utf8(word).map_or(true, |w| hermetic(&format!("--{w}")))
        })
        .collect::<Vec<_>>()
        .join(&b'\n');
    if let Ok(pairs) = config::parse_config_bytes("fuzz.conf", &safe_conf) {
        let mut argv = vec!["finalwisp".to_string()];
        for (flag, val) in pairs.into_iter().filter(|(f, _)| hermetic(f)) {
            argv.push(flag);
            argv.extend(val);
        }
        check_cli(argv);
    }
    let s = lossy(d);
    let _ = config::parse_size(&s);
    if let Ok(Some((n, per))) = config::parse_rate_pair("--conn-rate", &s, true) {
        assert!(n > 0 && per > 0, "{n}/{per}");
    }
    if let Err(e) = config::parse_auth_file(&s) {
        assert!(e.starts_with("--auth-file"), "{e}");
    }
}

/// DNS replies (compression, CNAME chains, record bounds) for A and AAAA, query building, resolv.conf + hosts.
pub fn fuzz_dns(d: &[u8]) {
    static QNAME: OnceLock<Vec<u8>> = OnceLock::new();
    let qname = QNAME.get_or_init(|| dns::encode_name("example.com").unwrap());
    let txid = u16::from_be_bytes([d.first().copied().unwrap_or(0), d.get(1).copied().unwrap_or(0)]);
    for qtype in [1u16, 28] {
        if let Some(Answer::Data(ips, n, _ttl)) = dns::parse_reply(d, txid, qname, qtype) {
            assert!(n <= ips.len());
            for ip in ips[..n].iter() {
                let ip = ip.expect("the first n slots are filled");
                assert!(qtype != 1 || ip.is_ipv4(), "an A answer is IPv4");
                assert_eq!(ip, ip.to_canonical(), "answers are canonical (a mapped AAAA becomes IPv4)");
            }
        }
    }
    let s = lossy(d);
    if let Some(q) = dns::encode_name(&s) {
        assert!(q.len() <= 255 && q.last() == Some(&0), "wire name ends with the root label");
        let msg = dns::build_query(txid, &q, 28, true);
        assert!(msg.len() >= 12 + q.len() + 4);
    }
    let rc = ResolverConf::parse(&s, &s, &[], false);
    assert!(!rc.servers.is_empty() && rc.servers.len() <= 3 && (1..=3).contains(&rc.tries));
}

type ReplyParser = fn(&[u8]) -> Parsed;

/// Upstream SOCKS5 / HTTP CONNECT replies within the worker's peek caps (a `Need` prefix is all reply: the
/// worker holds it, so the reply must end after it, and `Need` never fills the cap), plus URL and socks5h names.
pub fn fuzz_upstream(d: &[u8]) {
    let parsers: [(ReplyParser, usize); 5] = [
        (|b| upstream::socks_method(b, false), 262),
        (|b| upstream::socks_method(b, true), 262),
        (upstream::socks_auth_reply, 262),
        (upstream::socks_reply, 262),
        (upstream::http_reply, upstream::HTTP_HEAD_MAX),
    ];
    for (parse, cap) in parsers {
        let b = &d[..d.len().min(cap)];
        let full = parse(b);
        if let Parsed::Done { len, .. } = full {
            assert!(len > 0 && len <= b.len());
        }
        let mut seen: Option<Parsed> = None;
        for k in prefixes(b.len()) {
            match (seen, parse(&b[..k])) {
                (None, Parsed::Need) => {
                    assert!(k < cap, "Need on a full peek buffer could never finish");
                    if let Parsed::Done { len, .. } = full {
                        assert!(len > k, "Need on {k} bytes but the reply ends at {len}");
                    }
                }
                (None, r) => seen = Some(r),
                (Some(s), r) => assert_eq!(r, s, "prefix {k}: changed after a final answer"),
            }
        }
    }
    let s = lossy(d);
    if let Ok(u) = upstream::parse_url(&s) {
        assert!(u.port != 0 && !u.host.is_empty());
        assert!(!u.has_creds || u.shown.contains("***@"), "credentials are redacted");
    }
    for allow_loopback in [false, true] {
        if let Ok(n) = upstream::prepare_socks5h_name(&s, allow_loopback) {
            assert!(!n.is_empty() && n.len() <= 255);
        }
    }
}

fn policy_under_test() -> &'static Policy {
    static P: OnceLock<Policy> = OnceLock::new();
    P.get_or_init(|| {
        let mut pc = PolicyConfig { block_smtp: true, ..PolicyConfig::default() };
        pc.block_hosts = vec!["evil.test".into(), "*.bad.test".into()];
        pc.block_dests = vec![Cidr::parse("203.0.113.0/24").unwrap()];
        pc.block_ports = vec![PortRule::parse("udp:5000-5100").unwrap()];
        Policy::new(&pc, vec!["10.0.0.5".parse().unwrap()])
    })
}

/// CIDR / port / host rules, and a CONNECT target (host + port) against a policy with every rule kind.
pub fn fuzz_policy(d: &[u8]) {
    let s = lossy(d);
    if let Some(c) = Cidr::parse(&s) {
        let _ = c.contains(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    if let Some(r) = PortRule::parse(&s) {
        assert!(r.lo != 0 && r.lo <= r.hi);
    }
    if let Ok(rule) = policy::parse_host_rule(&s) {
        assert!(!rule.is_empty() && rule == rule.to_ascii_lowercase());
    }
    let _ = (policy::valid_host(&s), policy::is_ip_literal(&s));
    let p = policy_under_test();
    let port = u16::from_le_bytes([d.first().copied().unwrap_or(80), d.get(1).copied().unwrap_or(0)]);
    if !s.is_empty() && s.len() <= 255 {
        for udp in [false, true] {
            let _ = p.check_request(udp, &s, port);
        }
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        let _ = p.check_ip(false, ip, port);
    }
    assert!(p.check_ip(false, "203.0.113.9".parse().unwrap(), 443).is_err(), "blocked destination stays blocked");
}
