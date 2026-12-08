//! Destination allow/block policy (v2 architecture spec §4, §7 M4).
//!
//! Pre-DNS `check_request(udp, host, port)` and post-DNS `check_ip(udp, ip, port)` return exact
//! Wisp close codes: `0x41` (`CLOSE_INVALID`) or `0x48` (`CLOSE_BLOCKED`). Zero `libc`/`#[cfg]`.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub use crate::proto::wisp::{CLOSE_BLOCKED, CLOSE_INVALID};
pub const MAX_HOST: usize = 255;
#[cfg(test)]
pub const SMTP_PORTS: [u16; 3] = [25, 465, 587];

const CLS_LOOP: u8 = 1 << 0;
const CLS_PRIV: u8 = 1 << 1;
const CLS_EMB: u8 = 1 << 2;

#[inline]
pub fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= MAX_HOST && h.bytes().all(|b| b > b' ' && b != 0x7f)
}

/// True for IPv4, IPv6 (including `%scope`), or WHATWG numeric/hex/octal `inet_aton` forms.
pub fn is_ip_literal(h: &str) -> bool {
    let h = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(h);
    if h.contains(':') || h.parse::<IpAddr>().is_ok() {
        return true;
    }
    let last = h.strip_suffix('.').unwrap_or(h).rsplit('.').next().unwrap_or("");
    match last.strip_prefix("0x").or_else(|| last.strip_prefix("0X")) {
        Some(hex) => !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// IPv4 or IPv6 CIDR (explicit family; IPv4-mapped IPv6 `/96..=128` canonicalizes to `V4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cidr { V4(u32, u8), V6(u128, u8) }

#[inline] const fn mask32(len: u8) -> u32 { if len == 0 { 0 } else { !0u32 << (32 - len as u32) } }
#[inline] const fn mask128(len: u8) -> u128 { if len == 0 { 0 } else { !0u128 << (128 - len as u32) } }

impl Cidr {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (ip, prefix) = match s.split_once('/') {
            Some((a, l)) => (a.parse::<IpAddr>().ok()?, Some(l.parse::<u8>().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        match (ip, prefix) {
            (IpAddr::V4(v4), None) => Some(Self::V4(u32::from(v4), 32)),
            (IpAddr::V4(v4), Some(l)) if l <= 32 => Some(Self::V4(u32::from(v4) & mask32(l), l)),
            (IpAddr::V6(v6), p) if p.is_none_or(|l| l <= 128) => {
                let l = p.unwrap_or(128);
                if let Some(v4) = (l >= 96).then(|| v6.to_ipv4_mapped()).flatten() {
                    return Some(Self::V4(u32::from(v4) & mask32(l - 96), l - 96));
                }
                Some(Self::V6(u128::from(v6) & mask128(l), l))
            }
            _ => None,
        }
    }

    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip.to_canonical()) {
            (Self::V4(net, len), IpAddr::V4(v4)) => (u32::from(v4) & mask32(len)) == net,
            (Self::V6(net, len), IpAddr::V6(v6)) => (u128::from(v6) & mask128(len)) == net,
            _ => false,
        }
    }

    #[inline] pub const fn is_wildcard(&self) -> bool { matches!(*self, Self::V4(_, 0) | Self::V6(_, 0)) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRule {
    pub tcp: bool,
    pub udp: bool,
    pub lo: u16,
    pub hi: u16,
}

impl PortRule {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        let (tcp, udp, rest) = match s.split_once(':') {
            Some(("tcp", r)) => (true, false, r),
            Some(("udp", r)) => (false, true, r),
            Some(_) => return None,
            None => (true, true, s),
        };
        let (lo, hi) = match rest.split_once('-') {
            Some((a, b)) => (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?),
            None => {
                let p = rest.parse::<u16>().ok()?;
                (p, p)
            }
        };
        (lo != 0 && lo <= hi).then_some(Self { tcp, udp, lo, hi })
    }
}

/// Normalize a host rule: exact/subdomain (`example.com`) or wildcard-subdomain (`*.example.com`).
pub fn parse_host_rule(s: &str) -> Result<String, &'static str> {
    let raw = s.trim().strip_suffix('.').unwrap_or(s.trim()).to_ascii_lowercase();
    let (wild, body) = match raw.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, raw.as_str()),
    };
    if body.is_empty() || body.len() > MAX_HOST || body.split('.').any(|l| l.is_empty()) {
        return Err("not a valid host name");
    }
    if body.parse::<IpAddr>().is_ok() || is_ip_literal(body) {
        return Err("an IP address: use --allow-dest / --block-dest");
    }
    if !body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.') {
        return Err("invalid host characters (use ASCII or punycode xn--)");
    }
    Ok(if wild { format!("*.{body}") } else { body.to_string() })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyConfig {
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub allow_self: bool,
    pub block_smtp: bool,
    pub direct_ip: bool,
    pub ipv6_targets: bool,
    pub disable_udp: bool,
    pub allow_dests: Vec<Cidr>,
    pub block_dests: Vec<Cidr>,
    pub allow_hosts: Vec<String>,
    pub block_hosts: Vec<String>,
    pub allow_ports: Vec<PortRule>,
    pub block_ports: Vec<PortRule>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allow_loopback: false, allow_private: false, allow_self: false, block_smtp: false,
            direct_ip: true, ipv6_targets: true, disable_udp: false,
            allow_dests: Vec::new(), block_dests: Vec::new(),
            allow_hosts: Vec::new(), block_hosts: Vec::new(),
            allow_ports: Vec::new(), block_ports: Vec::new(),
        }
    }
}

#[derive(Default)]
struct HostMatcher {
    exact_or_sub: HashSet<Box<str>>,
    wild_only: HashSet<Box<str>>,
}

impl HostMatcher {
    fn from_rules(rules: &[String]) -> Self {
        let mut m = Self::default();
        for r in rules {
            match r.strip_prefix("*.") {
                Some(rest) => { m.wild_only.insert(rest.into()); }
                None => { m.exact_or_sub.insert(r.as_str().into()); }
            }
        }
        m
    }
    #[inline] fn is_empty(&self) -> bool { self.exact_or_sub.is_empty() && self.wild_only.is_empty() }
    fn matches(&self, lower: &str) -> bool {
        (!self.exact_or_sub.is_empty() && any_suffix(&self.exact_or_sub, lower))
            || (!self.wild_only.is_empty()
                && lower.find('.').is_some_and(|d| any_suffix(&self.wild_only, &lower[d + 1..])))
    }
}

#[inline]
fn any_suffix(set: &HashSet<Box<str>>, mut name: &str) -> bool {
    loop {
        if set.contains(name) { return true; }
        match name.find('.') { Some(i) => name = &name[i + 1..], None => return false }
    }
}

fn set_port_bits(map: &mut [u64; 1024], lo: u16, hi: u16, on: bool) {
    for p in lo..=hi {
        let (w, b) = (p as usize / 64, 1u64 << (p % 64));
        if on { map[w] |= b; } else { map[w] &= !b; }
    }
}

/// Compiled read-only destination policy shared across workers (zero locks).
pub struct Policy {
    ports: Option<[Box<[u64; 1024]>; 2]>,
    allow_hosts: HostMatcher,
    block_hosts: HostMatcher,
    allow_dests: Box<[Cidr]>,
    block_dests: Box<[Cidr]>,
    own_addrs: Box<[IpAddr]>,
    allow_loopback: bool,
    allow_private: bool,
    allow_self: bool,
    block_smtp: bool,
    direct_ip: bool,
    ipv6_targets: bool,
    disable_udp: bool,
    has_host_rules: bool,
    summary_text: String,
}

impl Policy {
    pub fn new(cfg: &PolicyConfig, own_addrs: Vec<IpAddr>) -> Self {
        let ports = (!cfg.allow_ports.is_empty() || !cfg.block_ports.is_empty()).then(|| {
            let mut maps = [Box::new([0u64; 1024]), Box::new([0u64; 1024])];
            for (idx, map) in maps.iter_mut().enumerate() {
                let is_udp = idx == 1;
                let ok = |r: &&PortRule| if is_udp { r.udp } else { r.tcp };
                if cfg.allow_ports.iter().any(|r| ok(&r)) {
                    set_port_bits(map, 0, u16::MAX, true);
                    for r in cfg.allow_ports.iter().filter(ok) { set_port_bits(map, r.lo, r.hi, false); }
                }
                for r in cfg.block_ports.iter().filter(ok) { set_port_bits(map, r.lo, r.hi, true); }
            }
            maps
        });
        let allow_hosts = HostMatcher::from_rules(&cfg.allow_hosts);
        let block_hosts = HostMatcher::from_rules(&cfg.block_hosts);
        let has_host_rules = !allow_hosts.is_empty() || !block_hosts.is_empty();
        let own_filtered: Vec<IpAddr> = own_addrs.into_iter().map(|ip| ip.to_canonical()).filter(|&ip| !is_loopback_class(ip)).collect();
        let mut parts = Vec::new();
        if has_host_rules { parts.push(format!("hosts +{} -{}", cfg.allow_hosts.len(), cfg.block_hosts.len())); }
        if !cfg.allow_ports.is_empty() || !cfg.block_ports.is_empty() { parts.push(format!("ports +{} -{}", cfg.allow_ports.len(), cfg.block_ports.len())); }
        if cfg.block_smtp { parts.push("no smtp".into()); }
        if !cfg.direct_ip { parts.push("no direct IP".into()); }
        if !cfg.ipv6_targets { parts.push("no IPv6 targets".into()); }
        if cfg.disable_udp { parts.push("no udp".into()); }
        if !cfg.allow_self { parts.push(format!("own addresses blocked ({})", own_filtered.len())); }
        Self {
            ports, allow_hosts, block_hosts,
            allow_dests: cfg.allow_dests.clone().into_boxed_slice(),
            block_dests: cfg.block_dests.clone().into_boxed_slice(),
            own_addrs: own_filtered.into_boxed_slice(),
            allow_loopback: cfg.allow_loopback, allow_private: cfg.allow_private,
            allow_self: cfg.allow_self, block_smtp: cfg.block_smtp, direct_ip: cfg.direct_ip,
            ipv6_targets: cfg.ipv6_targets, disable_udp: cfg.disable_udp,
            has_host_rules, summary_text: parts.join(", "),
        }
    }

    pub fn summary(&self) -> &str { &self.summary_text }

    #[inline]
    pub fn needs_raw_host_check(&self) -> bool { !self.direct_ip || !self.ipv6_targets || self.has_host_rules }

    #[inline]
    pub fn port_blocked(&self, udp: bool, port: u16) -> bool {
        (!udp && self.block_smtp && matches!(port, 25 | 465 | 587))
            || self.ports.as_ref().is_some_and(|m| (m[udp as usize][port as usize / 64] & (1u64 << (port % 64))) != 0)
    }

    /// Stage 1 (pre-DNS): host/port/UDP/direct-IP/IPv6-literal/domain check (`0x41` or `0x48`).
    #[inline]
    pub fn check_request(&self, udp: bool, host: &str, port: u16) -> Result<(), u8> {
        if port == 0 || !valid_host(host) { return Err(CLOSE_INVALID); }
        if (udp && self.disable_udp) || self.port_blocked(udp, port) { return Err(CLOSE_BLOCKED); }
        if self.direct_ip && self.ipv6_targets && !self.has_host_rules { return Ok(()); }
        self.check_request_slow(host)
    }

    #[cold]
    fn check_request_slow(&self, host: &str) -> Result<(), u8> {
        let h = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
        let strict_ip = h.parse::<IpAddr>().ok();
        if strict_ip.is_some() || is_ip_literal(h) {
            if !self.direct_ip { return Err(CLOSE_BLOCKED); }
            if !self.ipv6_targets {
                let is_v6 = strict_ip.map_or_else(
                    || h.contains(':') && !matches!(h.split('%').next().unwrap_or("").parse::<IpAddr>(), Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some()),
                    |ip| ip.to_canonical().is_ipv6(),
                );
                if is_v6 { return Err(CLOSE_BLOCKED); }
            }
            if strict_ip.is_some() { return Ok(()); }
        }
        if !self.has_host_rules { return Ok(()); }
        let mut buf = [0u8; MAX_HOST];
        let b = h.as_bytes().strip_suffix(b".").unwrap_or(h.as_bytes());
        let n = b.len().min(MAX_HOST);
        for (d, s) in buf.iter_mut().zip(&b[..n]) { *d = s.to_ascii_lowercase(); }
        let Ok(name) = std::str::from_utf8(&buf[..n]) else { return Err(CLOSE_BLOCKED); };
        if self.block_hosts.matches(name) || (!self.allow_hosts.is_empty() && !self.allow_hosts.matches(name)) {
            return Err(CLOSE_BLOCKED);
        }
        Ok(())
    }

    /// Stage 2 (post-DNS / literal IP): canonical IPv4/IPv6 CIDR, SSRF class, and own-addr check.
    #[inline]
    pub fn check_ip(&self, udp: bool, ip: IpAddr, port: u16) -> Result<(), u8> {
        if port == 0 { return Err(CLOSE_INVALID); }
        if (udp && self.disable_udp) || self.port_blocked(udp, port) { return Err(CLOSE_BLOCKED); }
        let ip = ip.to_canonical();
        if let IpAddr::V4(v4) = ip {
            if self.block_dests.is_empty() && v4.is_loopback() && self.allow_loopback {
                return Ok(());
            }
        }
        let emb = match ip { IpAddr::V6(v6) => embedded_v4(v6).map(IpAddr::V4), IpAddr::V4(_) => None };
        if !self.block_dests.is_empty() && self.block_dests.iter().any(|c| c.contains(ip) || emb.is_some_and(|e| c.contains(e))) {
            return Err(CLOSE_BLOCKED);
        }
        if !self.ipv6_targets && ip.is_ipv6() { return Err(CLOSE_BLOCKED); }
        // Own-interface SSRF guard runs before `--allow-dest` unless `--allow-self` is explicitly set.
        if !self.allow_self && self.own_addrs.iter().any(|o| *o == ip || Some(*o) == emb) {
            return Err(CLOSE_BLOCKED);
        }
        if !self.allow_dests.is_empty() && self.allow_dests.iter().any(|c| c.contains(ip)) { return Ok(()); }
        let cls = addr_class(ip);
        if ((cls & CLS_LOOP) != 0 && !self.allow_loopback) || ((cls & CLS_PRIV) != 0 && !self.allow_private) || (cls & CLS_EMB) != 0 {
            return Err(CLOSE_BLOCKED);
        }
        Ok(())
    }
}

#[inline]
pub fn is_loopback_class(ip: IpAddr) -> bool { (addr_class(ip.to_canonical()) & CLS_LOOP) != 0 }

#[inline]
fn v4_class(v4: Ipv4Addr) -> u8 {
    let [a, b, c, _] = v4.octets();
    let lp = v4.is_loopback() || a == 0;
    let pr = v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast()
        || v4.is_documentation() || (a == 100 && (b & 0xc0) == 64)
        || (a == 192 && b == 0 && c == 0) || (a == 198 && (b & 0xfe) == 18) || a >= 240;
    (u8::from(lp) * CLS_LOOP) | (u8::from(pr) * CLS_PRIV)
}

#[inline]
fn v6_class(v6: Ipv6Addr) -> u8 {
    if let Some(v4) = v6.to_ipv4_mapped() { return v4_class(v4); }
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| v4_class(Ipv4Addr::from(((hi as u32) << 16) | (lo as u32)));
    if s[..6] == [0; 6] {
        return if s[6] == 0 && s[7] <= 1 { CLS_LOOP } else { CLS_EMB | v4(s[6], s[7]) };
    }
    if s[0] == 0x2002 { return CLS_EMB | v4(s[1], s[2]); }
    if s[..6] == [0, 0, 0, 0, 0xffff, 0] { return CLS_EMB | v4(s[6], s[7]); }
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] { return v4(s[6], s[7]); }
    if (s[0] == 0x64 && s[1] == 0xff9b) || (s[0] == 0x2001 && s[1] == 0) { return CLS_EMB | CLS_PRIV; }
    let lp = v6.is_loopback() || v6.is_unspecified();
    let pr = (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0
        || (s[0] & 0xff00) == 0xff00 || (s[0] == 0x2001 && s[1] == 0x0db8) || s[..3] == [0x2001, 2, 0]
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0) || s[..4] == [0x100, 0, 0, 0];
    (u8::from(lp) * CLS_LOOP) | (u8::from(pr) * CLS_PRIV)
}

#[inline]
fn addr_class(ip: IpAddr) -> u8 {
    match ip { IpAddr::V4(v4) => v4_class(v4), IpAddr::V6(v6) => v6_class(v6) }
}

#[inline]
fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let v4 = |hi: u16, lo: u16| Some(Ipv4Addr::from(((hi as u32) << 16) | (lo as u32)));
    if let Some(v) = v6.to_ipv4_mapped() { Some(v) }
    else if (s[..6] == [0; 6] && !(s[6] == 0 && s[7] <= 1)) || s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] || s[..6] == [0, 0, 0, 0, 0xffff, 0] { v4(s[6], s[7]) }
    else if s[0] == 0x2002 { v4(s[1], s[2]) }
    else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_cidr_and_canonical_v6_mapped() {
        let c = Cidr::parse("10.1.2.3/8").unwrap();
        assert!(c.contains("10.255.0.1".parse().unwrap()));
        assert!(c.contains("::ffff:10.9.8.7".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains("2001:db8:abcd::1".parse().unwrap()));
        assert!(!v6.contains("2001:db9::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.1/33").is_none());
        assert!(Cidr::parse("2001:db8::1/129").is_none());
    }

    #[test]
    fn policy_host_exact_subdomain_and_wildcard() {
        let cfg = PolicyConfig {
            allow_hosts: vec![parse_host_rule("example.com").unwrap(), parse_host_rule("*.allowed.org").unwrap()],
            block_hosts: vec![parse_host_rule("bad.example.com").unwrap(), parse_host_rule("*.evil.allowed.org").unwrap()],
            ..Default::default()
        };
        let p = Policy::new(&cfg, Vec::new());
        assert_eq!(p.check_request(false, "example.com", 443), Ok(()));
        assert_eq!(p.check_request(false, "sub.EXAMPLE.COM.", 443), Ok(()));
        assert_eq!(p.check_request(false, "bad.example.com", 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(false, "x.bad.example.com", 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(false, "notexample.com", 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(false, "allowed.org", 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(false, "a.allowed.org", 443), Ok(()));
        assert_eq!(p.check_request(false, "evil.allowed.org", 443), Ok(()));
        assert_eq!(p.check_request(false, "sub.evil.allowed.org", 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(false, "", 443), Err(CLOSE_INVALID));
        assert_eq!(p.check_request(false, "example.com", 0), Err(CLOSE_INVALID));
        assert_eq!(p.check_request(false, "a b.com", 443), Err(CLOSE_INVALID));
    }

    #[test]
    fn policy_ports_smtp_direct_ip_and_ssrf_classes() {
        let cfg = PolicyConfig {
            allow_loopback: false,
            allow_private: false,
            block_smtp: true,
            direct_ip: false,
            block_ports: vec![PortRule::parse("tcp:8080-8090").unwrap()],
            allow_dests: vec![Cidr::parse("127.0.0.2/32").unwrap()],
            block_dests: vec![Cidr::parse("1.1.1.0/24").unwrap()],
            ..Default::default()
        };
        let p = Policy::new(&cfg, vec!["198.51.100.5".parse().unwrap(), "127.0.0.1".parse().unwrap()]);
        for port in SMTP_PORTS {
            assert_eq!(p.check_request(false, "mail.example.com", port), Err(CLOSE_BLOCKED));
            assert_eq!(p.check_request(true, "mail.example.com", port), Ok(()));
        }
        assert_eq!(p.check_request(false, "example.com", 8085), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_request(true, "example.com", 8085), Ok(()));
        for lit in ["127.0.0.1", "127.1", "2130706433", "0x7f000001", "0177.0.0.1", "::ffff:127.0.0.1", "::1%1"] {
            assert_eq!(p.check_request(false, lit, 443), Err(CLOSE_BLOCKED), "{lit}");
        }
        assert_eq!(p.check_ip(false, "127.0.0.2".parse().unwrap(), 443), Ok(()));
        for blocked in ["127.0.0.1", "::ffff:127.0.0.1", "0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0", "1.1.1.1", "64:ff9b::1.1.1.1", "198.51.100.5"] {
            assert_eq!(p.check_ip(false, blocked.parse().unwrap(), 443), Err(CLOSE_BLOCKED), "{blocked}");
        }
        assert_eq!(p.check_ip(false, "8.8.8.8".parse().unwrap(), 443), Ok(()));
    }

    #[test]
    fn policy_legacy_inet_aton_must_pass_host_rules() {
        let cfg = PolicyConfig {
            direct_ip: true,
            allow_hosts: vec![parse_host_rule("example.com").unwrap()],
            ..Default::default()
        };
        let p = Policy::new(&cfg, Vec::new());
        // Strict IpAddr literals bypass host rules (routed without DNS to Stage 2 check_ip).
        assert_eq!(p.check_request(false, "127.0.0.1", 443), Ok(()));
        assert_eq!(p.check_request(false, "[2001:db8::1]", 443), Ok(()));
        // Legacy inet_aton and scoped forms go to DNS and must satisfy allow_hosts / block_hosts.
        for dns_form in ["12345", "0x7f000001", "127.1", "0177.0.0.1", "127.0.0.1.", "::1%1", "foo.123"] {
            assert_eq!(p.check_request(false, dns_form, 443), Err(CLOSE_BLOCKED), "{dns_form}");
        }
        assert_eq!(p.check_request(false, "example.com", 443), Ok(()));
        // Block-host rules also apply when direct_ip == true.
        let bcfg = PolicyConfig {
            direct_ip: true,
            block_hosts: vec!["foo.123".into(), "127.1".into()],
            ..Default::default()
        };
        let bp = Policy::new(&bcfg, Vec::new());
        assert_eq!(bp.check_request(false, "foo.123", 443), Err(CLOSE_BLOCKED));
        assert_eq!(bp.check_request(false, "127.1", 443), Err(CLOSE_BLOCKED));
        // --no-direct-ip still blocks all legacy inet_aton forms.
        let nd = Policy::new(&PolicyConfig { direct_ip: false, ..Default::default() }, Vec::new());
        for lit in ["12345", "0x7f000001", "127.1", "127.0.0.1", "::1%1"] {
            assert_eq!(nd.check_request(false, lit, 443), Err(CLOSE_BLOCKED), "{lit}");
        }
    }

    #[test]
    fn policy_cidr_family_isolation_and_wildcard() {
        let v6_any = Cidr::parse("::/0").unwrap();
        let v6_64 = Cidr::parse("::/64").unwrap();
        let v6_96 = Cidr::parse("2001:db8::/96").unwrap();
        let v4_any = Cidr::parse("0.0.0.0/0").unwrap();
        let mapped_any = Cidr::parse("::ffff:0.0.0.0/96").unwrap();
        let mapped_10 = Cidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert!(!v6_any.contains("127.0.0.1".parse().unwrap()));
        assert!(!v6_any.contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!v6_64.contains("127.0.0.1".parse().unwrap()));
        assert!(v6_any.contains("2001:db8::1".parse().unwrap()));
        assert!(v4_any.contains("127.0.0.1".parse().unwrap()));
        assert!(v4_any.contains("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!v4_any.contains("2001:db8::1".parse().unwrap()));
        assert_eq!(mapped_any, v4_any);
        assert!(mapped_10.contains("10.1.2.3".parse().unwrap()));
        assert!(mapped_10.contains("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!mapped_10.contains("11.0.0.1".parse().unwrap()));
        assert!(v6_any.is_wildcard() && v4_any.is_wildcard() && mapped_any.is_wildcard());
        assert!(!v6_64.is_wildcard() && !v6_96.is_wildcard());
    }

    #[test]
    fn policy_rfc2765_5180_9637_v6_classes() {
        let p = Policy::new(&PolicyConfig {
            block_dests: vec![Cidr::parse("1.1.1.0/24").unwrap()],
            allow_dests: vec![Cidr::parse("::ffff:0:0:0/96").unwrap()],
            ..Default::default()
        }, vec!["198.51.100.5".parse().unwrap()]);
        // Embedded v4 in RFC 2765 ::ffff:0:0:0/96 triggers block_dests and own_addrs even when allowed.
        assert_eq!(embedded_v4("::ffff:0:127.0.0.1".parse().unwrap()), Some(Ipv4Addr::new(127, 0, 0, 1)));
        assert_eq!(p.check_ip(false, "::ffff:0:1.1.1.1".parse().unwrap(), 443), Err(CLOSE_BLOCKED));
        assert_eq!(p.check_ip(false, "::ffff:0:198.51.100.5".parse().unwrap(), 443), Err(CLOSE_BLOCKED));
        // Default policy blocks RFC 2765, RFC 5180 (2001:2::/48), and RFC 9637 (3fff::/20).
        let def = Policy::new(&PolicyConfig::default(), Vec::new());
        for blocked in ["::ffff:0:127.0.0.1", "::ffff:0:8.8.8.8", "2001:2::1", "2001:2:0:ffff::1", "3fff::1", "3fff:0fff::1"] {
            assert_eq!(def.check_ip(false, blocked.parse().unwrap(), 443), Err(CLOSE_BLOCKED), "{blocked}");
        }
        // Adjacent non-reserved prefixes remain allowed.
        for ok in ["2001:2:1::1", "3fff:1000::1", "2606:4700:4700::1111"] {
            assert_eq!(def.check_ip(false, ok.parse().unwrap(), 443), Ok(()), "{ok}");
        }
        // --allow-private permits RFC 5180 and RFC 9637, but not RFC 2765 (CLS_EMB).
        let priv_ok = Policy::new(&PolicyConfig { allow_private: true, ..Default::default() }, Vec::new());
        assert_eq!(priv_ok.check_ip(false, "2001:2::1".parse().unwrap(), 443), Ok(()));
        assert_eq!(priv_ok.check_ip(false, "3fff::1".parse().unwrap(), 443), Ok(()));
        assert_eq!(priv_ok.check_ip(false, "::ffff:0:8.8.8.8".parse().unwrap(), 443), Err(CLOSE_BLOCKED));
    }
}
