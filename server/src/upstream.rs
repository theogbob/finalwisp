//! Upstream SOCKS5 (RFC 1928/1929) and HTTP CONNECT (RFC 9110 §9.3.6) proxy support
//! (v2 architecture spec §4 & §7 M5B).

use std::fmt;
use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::policy;
use crate::proto::wisp::{CLOSE_BLOCKED, CLOSE_INVALID, CLOSE_NETWORK, CLOSE_REFUSED, CLOSE_TIMEOUT, CLOSE_UNREACH};

pub const HTTP_HEAD_MAX: usize = 8192;
pub const PROXY_TRIES: usize = 4;
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const LOOPBACK_NAMES: [&str; 6] = [
    "localhost", "localhost.localdomain", "localhost6",
    "localhost6.localdomain6", "ip6-localhost", "ip6-loopback",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Socks5, Http }

/// Immutable snapshot of proxy host addresses, refreshed every 30 s when proxy host is a name.
pub struct ProxyAddrs {
    gen: AtomicU64,
    list: Mutex<Arc<Vec<IpAddr>>>,
    pub ok_at_ms: AtomicU64,
    pub fails: AtomicU64,
}

impl ProxyAddrs {
    pub fn new(list: Vec<IpAddr>) -> Self {
        Self { gen: AtomicU64::new(0), list: Mutex::new(Arc::new(list)), ok_at_ms: AtomicU64::new(0), fails: AtomicU64::new(0) }
    }
    #[inline] pub fn gen(&self) -> u64 { self.gen.load(Ordering::Acquire) }
    pub fn snapshot(&self) -> (u64, Arc<Vec<IpAddr>>) {
        let g = self.list.lock().unwrap();
        (self.gen.load(Ordering::Relaxed), Arc::clone(&g))
    }
    pub fn publish(&self, r: Result<Vec<IpAddr>, String>, now_ms: u64) {
        match r {
            Ok(a) if !a.is_empty() => {
                let mut l = self.list.lock().unwrap();
                if **l != a { *l = Arc::new(a); self.gen.fetch_add(1, Ordering::Release); }
                self.ok_at_ms.store(now_ms, Ordering::Relaxed);
            }
            _ => { self.fails.fetch_add(1, Ordering::Relaxed); }
        }
    }
}

/// Parsed upstream proxy config (no derived `Debug`: credentials are never formatted).
pub struct Upstream {
    pub kind: Kind,
    pub remote_dns: bool,
    pub host: String,
    pub port: u16,
    pub addrs: Arc<ProxyAddrs>,
    pub socks_auth: Option<Vec<u8>>,
    pub http_auth: Option<String>,
    pub has_creds: bool,
    pub shown: String,
    pub ok_count: AtomicU64,
    pub fail_count: AtomicU64,
}

impl fmt::Debug for Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.shown) }
}

impl Upstream {
    pub fn is_named_host(&self) -> bool { self.host.parse::<IpAddr>().is_err() }
    #[inline] pub fn note_ok(&self) { self.ok_count.fetch_add(1, Ordering::Relaxed); }
    #[inline] pub fn note_fail(&self) { self.fail_count.fetch_add(1, Ordering::Relaxed); }
}

pub fn resolve(host: &str, port: u16) -> Result<Vec<IpAddr>, String> {
    let mut out = Vec::new();
    match host.parse::<IpAddr>() {
        Ok(ip) => out.push(ip.to_canonical()),
        Err(_) => {
            for a in (host, port).to_socket_addrs().map_err(|e| format!("--upstream: proxy host has no address ({e})"))? {
                let ip = a.ip().to_canonical();
                if !out.contains(&ip) { out.push(ip); }
            }
        }
    }
    if out.is_empty() { return Err("--upstream: proxy host has no address".into()); }
    let (v6, v4): (Vec<_>, Vec<_>) = out.drain(..).partition(IpAddr::is_ipv6);
    let (mut i6, mut i4) = (v6.into_iter(), v4.into_iter());
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => { out.push(a); out.push(b); }
            (Some(a), None) | (None, Some(a)) => out.push(a),
            (None, None) => break,
        }
    }
    Ok(out)
}

/// Spawn `"upstream-dns"` refresh thread ONLY when the proxy host is a hostname (not an IP literal).
pub fn spawn_refresh(
    up: &Arc<Upstream>,
    start: Instant,
    stop: Arc<AtomicBool>,
    sig: Arc<(Mutex<bool>, Condvar)>,
) -> std::io::Result<Option<std::thread::JoinHandle<()>>> {
    if !up.is_named_host() { return Ok(None); }
    let (host, port, addrs) = (up.host.clone(), up.port, Arc::clone(&up.addrs));
    std::thread::Builder::new().name("upstream-dns".into()).spawn(move || {
        let (lock, cv) = &*sig;
        let mut done = lock.lock().unwrap();
        while !*done && !stop.load(Ordering::Relaxed) {
            done = cv.wait_timeout(done, REFRESH_INTERVAL).unwrap().0;
            if *done || stop.load(Ordering::Relaxed) { break; }
            drop(done);
            addrs.publish(resolve(&host, port), start.elapsed().as_millis() as u64);
            done = lock.lock().unwrap();
        }
    }).map(Some)
}

fn pct_decode(s: &str) -> Result<Vec<u8>, ()> {
    let (b, mut out, mut i) = (s.as_bytes(), Vec::with_capacity(s.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1).and_then(|&c| (c as char).to_digit(16)).ok_or(())? as u8;
            let l = b.get(i + 2).and_then(|&c| (c as char).to_digit(16)).ok_or(())? as u8;
            out.push((h << 4) | l);
            i += 3;
        } else { out.push(b[i]); i += 1; }
    }
    Ok(out)
}

fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for c in input.chunks(3) {
        let v = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        out.push(T[((v >> 18) & 63) as usize] as char);
        out.push(T[((v >> 12) & 63) as usize] as char);
        out.push(if c.len() > 1 { T[((v >> 6) & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(v & 63) as usize] as char } else { '=' });
    }
    out
}

/// Parse `--upstream` URL. Errors never echo userinfo or passwords.
pub fn parse_url(url: &str) -> Result<Upstream, String> {
    let (scheme, rest) = url.split_once("://").ok_or("--upstream: not a URL (scheme://host[:port])")?;
    let scheme = scheme.to_ascii_lowercase();
    let (kind, remote_dns, dport) = match scheme.as_str() {
        "socks5" => (Kind::Socks5, false, 1080),
        "socks5h" => (Kind::Socks5, true, 1080),
        "http" => (Kind::Http, false, 80),
        "https" => return Err("--upstream: https:// (TLS to the proxy) is not supported; use http:// or socks5://".into()),
        _ => return Err("--upstream: scheme must be socks5, socks5h or http".into()),
    };
    if rest.contains(['/', '?', '#']) { return Err("--upstream: no path, query or fragment".into()); }
    let (userinfo, hostport) = match rest.rsplit_once('@') { Some((u, h)) => (Some(u), h), None => (None, rest) };
    let (host, port_s) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or("--upstream: unclosed [")?;
        (h, if after.is_empty() { None } else { Some(after.strip_prefix(':').ok_or("--upstream: junk after ]")?) })
    } else {
        match hostport.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => return Err("--upstream: an IPv6 address goes in brackets ([::1]:1080)".into()),
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    let port = match port_s { None => dport, Some(p) => p.parse::<u16>().ok().filter(|&p| p != 0).ok_or("--upstream: bad port")? };
    if host.is_empty() || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b)) {
        return Err("--upstream: bad host".into());
    }
    if hostport.starts_with('[') && host.parse::<Ipv6Addr>().is_err() { return Err("--upstream: [..] must hold an IPv6 address".into()); }
    let creds = match userinfo {
        None => None,
        Some(u) => {
            let (us, ps) = u.split_once(':').unwrap_or((u, ""));
            let user = pct_decode(us).map_err(|_| "--upstream: bad %-escape in user name")?;
            let pass = pct_decode(ps).map_err(|_| "--upstream: bad %-escape in password")?;
            if user.is_empty() || user.len() > 255 || pass.len() > 255 { return Err("--upstream: user name 1-255 bytes, password up to 255 bytes".into()); }
            if kind == Kind::Http && user.contains(&b':') { return Err("--upstream: HTTP Basic user name cannot hold ':'".into()); }
            Some((user, pass))
        }
    };
    let socks_auth = creds.as_ref().filter(|_| kind == Kind::Socks5).map(|(u, p)| {
        let mut m = Vec::with_capacity(3 + u.len() + p.len());
        m.extend_from_slice(&[1, u.len() as u8]); m.extend_from_slice(u); m.push(p.len() as u8); m.extend_from_slice(p); m
    });
    let http_auth = creds.as_ref().filter(|_| kind == Kind::Http).map(|(u, p)| {
        format!("Proxy-Authorization: Basic {}\r\n", base64_encode(&[u.as_slice(), b":", p.as_slice()].concat()))
    });
    let shown_host = if host.contains(':') { format!("[{host}]") } else { host.to_string() };
    let has_creds = creds.is_some();
    let shown = format!("{scheme}://{}{shown_host}:{port}", if has_creds { "***@" } else { "" });
    Ok(Upstream {
        kind, remote_dns, host: host.to_string(), port, addrs: Arc::new(ProxyAddrs::new(Vec::new())),
        socks_auth, http_auth, has_creds, shown, ok_count: AtomicU64::new(0), fail_count: AtomicU64::new(0),
    })
}

pub fn check_trust(remote_dns: Option<bool>, trust_dns: bool) -> Result<(), String> {
    match (remote_dns, trust_dns) {
        (Some(true), false) => Err("--upstream socks5h://: proxy resolves names so address checks cannot see them; add --upstream-trust-dns, or use socks5://".into()),
        (Some(false), true) | (None, true) => Err("--upstream-trust-dns: only with --upstream socks5h://...".into()),
        _ => Ok(()),
    }
}

/// Validate a hostname for `socks5h://` + `--upstream-trust-dns` and format ATYP 3 name.
pub fn prepare_socks5h_name(raw: &str, allow_loopback: bool) -> Result<String, u8> {
    let host = raw.strip_suffix('.').unwrap_or(raw);
    if host.is_empty() || host.split('.').any(str::is_empty) { return Err(CLOSE_INVALID); }
    if policy::is_ip_literal(host) { return Err(CLOSE_BLOCKED); }
    let lower = host.to_ascii_lowercase();
    if !allow_loopback && (LOOPBACK_NAMES.contains(&lower.as_str()) || lower.ends_with(".localhost")) { return Err(CLOSE_BLOCKED); }
    if !host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) { return Err(CLOSE_INVALID); }
    let mut out = host.to_string();
    let n = out.len();
    if !(n > 6 && out.as_bytes()[n - 6..].eq_ignore_ascii_case(b".onion")) { out.push('.'); }
    if out.len() > 255 { Err(CLOSE_UNREACH) } else { Ok(out) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parsed { Need, Done { len: usize, val: u8 }, Fail { reason: u8, retry: bool } }
#[inline] fn fail(reason: u8) -> Parsed { Parsed::Fail { reason, retry: false } }

pub fn socks_greeting(auth: bool) -> &'static [u8] { if auth { &[5, 2, 0, 2] } else { &[5, 1, 0] } }
pub fn socks_method(b: &[u8], auth: bool) -> Parsed {
    if b.len() < 2 { return Parsed::Need; }
    match (b[0], b[1]) { (5, 0) => Parsed::Done { len: 2, val: 0 }, (5, 2) if auth => Parsed::Done { len: 2, val: 2 }, _ => fail(CLOSE_NETWORK) }
}
pub fn socks_auth_reply(b: &[u8]) -> Parsed {
    if b.len() < 2 { return Parsed::Need; }
    if (b[0] == 1 || b[0] == 5) && b[1] == 0 { Parsed::Done { len: 2, val: 0 } } else { fail(CLOSE_NETWORK) }
}

pub enum Dest<'a> { Ip(IpAddr), Name(&'a str) }
pub fn socks_request(d: Dest<'_>, port: u16) -> Vec<u8> {
    let mut m = vec![5, 1, 0];
    match d {
        Dest::Ip(ip) => match ip.to_canonical() {
            IpAddr::V4(v4) => { m.push(1); m.extend_from_slice(&v4.octets()); }
            IpAddr::V6(v6) => { m.push(4); m.extend_from_slice(&v6.octets()); }
        },
        Dest::Name(n) => { m.push(3); m.push(n.len() as u8); m.extend_from_slice(n.as_bytes()); }
    }
    m.extend_from_slice(&port.to_be_bytes());
    m
}

/// Pipelined SOCKS5 write: `[greeting][RFC 1929 auth if configured][CONNECT]`.
/// Offers only method 2 when auth is configured so the server cannot skip auth and desync the stream.
pub fn socks_pipeline_request(auth: Option<&[u8]>, d: Dest<'_>, port: u16) -> Vec<u8> {
    let req = socks_request(d, port);
    let mut m = Vec::with_capacity(3 + auth.map_or(0, <[u8]>::len) + req.len());
    if let Some(a) = auth {
        m.extend_from_slice(&[5, 1, 2]);
        m.extend_from_slice(a);
    } else {
        m.extend_from_slice(&[5, 1, 0]);
    }
    m.extend_from_slice(&req);
    m
}

pub fn socks_reply(b: &[u8]) -> Parsed {
    if b.len() < 2 { return Parsed::Need; }
    if b[0] != 5 { return fail(CLOSE_NETWORK); }
    if b[1] != 0 {
        let (reason, retry) = match b[1] {
            0x02 => (CLOSE_BLOCKED, false), 0x03 | 0x04 => (CLOSE_UNREACH, true),
            0x05 => (CLOSE_REFUSED, true), 0x06 => (CLOSE_TIMEOUT, true), _ => (CLOSE_NETWORK, false),
        };
        return Parsed::Fail { reason, retry };
    }
    if b.len() < 5 { return Parsed::Need; }
    if b[2] != 0 { return fail(CLOSE_NETWORK); }
    let len = match b[3] { 1 => 10, 4 => 22, 3 => 7 + b[4] as usize, _ => return fail(CLOSE_NETWORK) };
    if b.len() < len { Parsed::Need } else { Parsed::Done { len, val: 0 } }
}

pub fn http_request(ip: IpAddr, port: u16, auth: Option<&str>) -> Vec<u8> {
    let a = match ip.to_canonical() { IpAddr::V4(v4) => format!("{v4}:{port}"), IpAddr::V6(v6) => format!("[{v6}]:{port}") };
    format!("CONNECT {a} HTTP/1.1\r\nHost: {a}\r\n{}\r\n", auth.unwrap_or("")).into_bytes()
}

pub fn http_reply(b: &[u8]) -> Parsed {
    let mut hs = [httparse::EMPTY_HEADER; 64];
    let mut r = httparse::Response::new(&mut hs);
    match r.parse(b) {
        Ok(httparse::Status::Complete(len)) => match r.code {
            Some(c) if (200..300).contains(&c) => Parsed::Done { len, val: 0 },
            Some(c) => {
                let (reason, retry) = match c {
                    403 => (CLOSE_BLOCKED, false), 500 | 502 | 503 => (CLOSE_NETWORK, true),
                    504 => (CLOSE_TIMEOUT, true), _ => (CLOSE_NETWORK, false),
                };
                Parsed::Fail { reason, retry }
            }
            None => fail(CLOSE_NETWORK),
        },
        Ok(httparse::Status::Partial) if b.len() < HTTP_HEAD_MAX => Parsed::Need,
        _ => fail(CLOSE_NETWORK),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_parsing_redaction_and_trust() {
        let u = parse_url("socks5://127.0.0.1:9050").unwrap();
        assert_eq!((u.kind, u.remote_dns, u.port, u.has_creds), (Kind::Socks5, false, 9050, false));
        let u = parse_url("SOCKS5H://us%20er:p%40ss@[::1]").unwrap();
        assert_eq!((u.remote_dns, u.port, u.host.as_str()), (true, 1080, "::1"));
        assert_eq!(u.socks_auth.as_deref(), Some(&b"\x01\x05us er\x04p@ss"[..]));
        assert_eq!(u.shown, "socks5h://***@[::1]:1080");
        assert_eq!(format!("{u:?}"), "socks5h://***@[::1]:1080");
        let u = parse_url("http://a:b%3Ac@proxy.lan").unwrap();
        assert_eq!(u.http_auth.as_deref(), Some("Proxy-Authorization: Basic YTpiOmM=\r\n"));
        assert_eq!(u.port, 80);
        assert!(parse_url("https://u:hunter2@127.0.0.1:1").unwrap_err().contains("not supported"));
        assert!(parse_url("socks5://u:hunter2@::1:1080").unwrap_err().contains("brackets"));
        for bad in ["https://u:hunter2@h", "socks5://u:hunter2@::1:1080", "http://h:3128/", "http://h:0", "http://:p@h", "socks5://u:%zz@h"] {
            let e = parse_url(bad).unwrap_err();
            assert!(!e.contains("hunter2") && !e.contains("%zz") && !e.contains(":p@"), "{e}");
        }
        assert!(check_trust(Some(true), false).unwrap_err().contains("--upstream-trust-dns"));
        assert!(check_trust(Some(false), true).unwrap_err().contains("only with"));
        assert!(check_trust(None, true).unwrap_err().contains("only with"));
        assert!(check_trust(Some(true), true).is_ok());
    }

    #[test]
    fn socks5_and_http_reply_parsers() {
        assert_eq!(socks_method(&[5], true), Parsed::Need);
        assert_eq!(socks_method(&[5, 2], true), Parsed::Done { len: 2, val: 2 });
        assert_eq!(socks_method(&[5, 2], false), fail(CLOSE_NETWORK));
        assert_eq!(socks_method(&[5, 0xff], true), fail(CLOSE_NETWORK));
        assert_eq!(socks_auth_reply(&[1, 0, 9]), Parsed::Done { len: 2, val: 0 });
        assert_eq!(socks_auth_reply(&[1, 1]), fail(CLOSE_NETWORK));
        let ok4 = [5, 0, 0, 1, 1, 2, 3, 4, 0, 80, b'2', b'2', b'0'];
        assert_eq!(socks_reply(&ok4[..9]), Parsed::Need);
        assert_eq!(socks_reply(&ok4), Parsed::Done { len: 10, val: 0 });
        assert_eq!(socks_reply(&[5, 4]), Parsed::Fail { reason: CLOSE_UNREACH, retry: true });
        assert_eq!(socks_reply(&[5, 2]), Parsed::Fail { reason: CLOSE_BLOCKED, retry: false });
        assert_eq!(socks_reply(&[5, 0, 1, 1, 1, 2, 3, 4, 0, 80]), fail(CLOSE_NETWORK));
        assert_eq!(prepare_socks5h_name("expyuzz4wqqyqhjn.onion", false).unwrap(), "expyuzz4wqqyqhjn.onion");
        assert_eq!(prepare_socks5h_name("EXPYUZZ4WQQYQHJN.Onion.", false).unwrap(), "EXPYUZZ4WQQYQHJN.Onion");
        assert_eq!(prepare_socks5h_name("onion.example.com", false).unwrap(), "onion.example.com.");
        assert_eq!(prepare_socks5h_name("localhost", true).unwrap(), "localhost.");
        assert_eq!(prepare_socks5h_name("localhost", false), Err(CLOSE_BLOCKED));
        assert_eq!(prepare_socks5h_name("a.localhost", false), Err(CLOSE_BLOCKED));
        assert_eq!(prepare_socks5h_name("localhost..", false), Err(CLOSE_INVALID));
        assert_eq!(prepare_socks5h_name("evil.com..", false), Err(CLOSE_INVALID));
        assert_eq!(prepare_socks5h_name("a..b.com", false), Err(CLOSE_INVALID));
        assert_eq!(prepare_socks5h_name("127.1", true), Err(CLOSE_BLOCKED));
        assert_eq!(prepare_socks5h_name("0x7f000001", true), Err(CLOSE_BLOCKED));
        assert_eq!(http_reply(b"HTTP/1.1 200 Connection established\r\n"), Parsed::Need);
        assert_eq!(http_reply(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n220 hi"), Parsed::Done { len: 25, val: 0 });
        assert_eq!(http_reply(b"HTTP/1.1 403 Forbidden\r\n\r\n"), fail(CLOSE_BLOCKED));
        assert_eq!(http_reply(b"HTTP/1.1 504 Timeout\r\n\r\n"), Parsed::Fail { reason: CLOSE_TIMEOUT, retry: true });
        let big = [b"HTTP/1.1 200 OK\r\n".as_slice(), &vec![b'a'; HTTP_HEAD_MAX]].concat();
        assert_eq!(http_reply(&big), fail(CLOSE_NETWORK));
        let p_noauth = socks_pipeline_request(None, Dest::Ip("127.0.0.1".parse().unwrap()), 80);
        assert_eq!(p_noauth, vec![5, 1, 0, 5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
        let p_auth = socks_pipeline_request(Some(&[1, 1, b'u', 1, b'p']), Dest::Name("a.test."), 443);
        assert_eq!(p_auth, [&[5, 1, 2, 1, 1, b'u', 1, b'p', 5, 1, 0, 3, 7][..], b"a.test.", &[1, 0xbb]].concat());
    }
}
