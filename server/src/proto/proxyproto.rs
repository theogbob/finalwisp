//! Pure, zero-allocation PROXY protocol v1 (text) and v2 (binary) parser
//! (v2 architecture spec §4 & §7 M5B).
//! Invariant: zero `libc::`, zero `#[cfg]` (other than `cfg(test)`), zero `dyn`, zero heap alloc.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_HEADER: usize = 4096;
const V1_MAX: usize = 107;
const V1_SIG: &[u8] = b"PROXY ";
const V2_SIG: [u8; 12] = [0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Parse {
    Partial,
    Bad,
    Done { len: usize, src: Option<(IpAddr, u16)> },
}

pub fn parse(b: &[u8]) -> Parse {
    let n2 = b.len().min(V2_SIG.len());
    if b[..n2] == V2_SIG[..n2] {
        return if b.len() < 16 { Parse::Partial } else { parse_v2(b) };
    }
    let n1 = b.len().min(V1_SIG.len());
    if b[..n1] == V1_SIG[..n1] {
        return if b.len() < V1_SIG.len() { Parse::Partial } else { parse_v1(b) };
    }
    Parse::Bad
}

fn parse_v2(b: &[u8]) -> Parse {
    let (ver, cmd) = (b[12] >> 4, b[12] & 0x0f);
    let len = 16 + u16::from_be_bytes([b[14], b[15]]) as usize;
    if ver != 2 || cmd > 1 || len > MAX_HEADER { return Parse::Bad; }
    if b.len() < len { return Parse::Partial; }
    if cmd == 0 { return Parse::Done { len, src: None }; }
    let a = &b[16..len];
    let src = match b[13] {
        0x00 => None,
        0x11 if a.len() >= 12 => Some((IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3])), u16::from_be_bytes([a[8], a[9]]))),
        0x21 if a.len() >= 36 => Some((IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&a[..16]).unwrap())), u16::from_be_bytes([a[32], a[33]]))),
        0x31 if a.len() >= 216 => None,
        _ => return Parse::Bad,
    };
    Parse::Done { len, src: src.and_then(|(ip, p)| usable(ip).map(|ip| (ip, p))) }
}

fn parse_v1(b: &[u8]) -> Parse {
    let head = &b[..b.len().min(V1_MAX)];
    let Some(end) = head.windows(2).position(|w| w == b"\r\n") else {
        let stray = head.iter().enumerate().any(|(i, &c)| c == b'\n' || (c == b'\r' && i + 1 < head.len()));
        return if stray || b.len() >= V1_MAX { Parse::Bad } else { Parse::Partial };
    };
    if b[..end].iter().any(|&c| c == b'\r' || c == b'\n') { return Parse::Bad; }
    let Ok(line) = std::str::from_utf8(&b[V1_SIG.len()..end]) else { return Parse::Bad };
    let (len, mut it) = (end + 2, line.split(' '));
    let Some(fam) = it.next() else { return Parse::Bad };
    if fam == "UNKNOWN" { return Parse::Done { len, src: None }; }
    let (Some(s), Some(d), Some(sp), Some(dp), None) = (it.next(), it.next(), it.next(), it.next(), it.next()) else { return Parse::Bad };
    let port = |p: &str| (!p.is_empty() && p.len() <= 5 && p.bytes().all(|c| c.is_ascii_digit()) && (p.len() == 1 || !p.starts_with('0'))).then(|| p.parse::<u16>().ok()).flatten();
    let (Some(sport), Some(_)) = (port(sp), port(dp)) else { return Parse::Bad };
    let ip = match fam {
        "TCP4" => match (s.parse::<Ipv4Addr>(), d.parse::<Ipv4Addr>()) { (Ok(a), Ok(_)) => IpAddr::V4(a), _ => return Parse::Bad },
        "TCP6" => match (s.parse::<Ipv6Addr>(), d.parse::<Ipv6Addr>()) { (Ok(a), Ok(_)) => IpAddr::V6(a), _ => return Parse::Bad },
        _ => return Parse::Bad,
    };
    Parse::Done { len, src: usable(ip).map(|ip| (ip, sport)) }
}

/// Reject unspecified (`0.0.0.0`, `::`) and Unix sentinel `100::/64` so wire input never spoofs Unix peer.
#[inline]
fn usable(ip: IpAddr) -> Option<IpAddr> {
    let ip = ip.to_canonical();
    let sentinel = matches!(ip, IpAddr::V6(v6) if v6.segments()[..4] == [0x0100, 0, 0, 0]);
    (!ip.is_unspecified() && !sentinel).then_some(ip)
}

/// Encode a PROXY protocol v2 binary header into `out` (`<= 52` B, zero alloc).
pub fn encode_v2(src: Option<(IpAddr, u16)>, dst: Option<(IpAddr, u16)>, out: &mut [u8; 52]) -> usize {
    out[..12].copy_from_slice(&V2_SIG);
    let (Some((sip, sport)), Some((dip, dport))) = (src, dst) else {
        out[12..16].copy_from_slice(&[0x20, 0, 0, 0]);
        return 16;
    };
    match (sip.to_canonical(), dip.to_canonical()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            out[12..16].copy_from_slice(&[0x21, 0x11, 0, 12]);
            out[16..20].copy_from_slice(&s.octets()); out[20..24].copy_from_slice(&d.octets());
            out[24..26].copy_from_slice(&sport.to_be_bytes()); out[26..28].copy_from_slice(&dport.to_be_bytes());
            28
        }
        (s, d) => {
            let to6 = |ip| match ip { IpAddr::V6(v) => v, IpAddr::V4(v) => v.to_ipv6_mapped() };
            out[12..16].copy_from_slice(&[0x21, 0x21, 0, 36]);
            out[16..32].copy_from_slice(&to6(s).octets()); out[32..48].copy_from_slice(&to6(d).octets());
            out[48..50].copy_from_slice(&sport.to_be_bytes()); out[50..52].copy_from_slice(&dport.to_be_bytes());
            52
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str, p: u16) -> Option<(IpAddr, u16)> { Some((s.parse().unwrap(), p)) }
    fn v2h(cmd: u8, fam: u8, addr: &[u8], tlv: &[u8]) -> Vec<u8> {
        let mut v = V2_SIG.to_vec();
        v.extend([0x20 | cmd, fam]);
        v.extend(((addr.len() + tlv.len()) as u16).to_be_bytes());
        v.extend(addr);
        v.extend(tlv);
        v
    }

    #[test]
    fn v1_valid_partial_and_rejected() {
        let h = b"PROXY TCP4 192.0.2.1 198.51.100.2 56324 443\r\nGET / HTTP/1.1\r\n";
        assert_eq!(parse(h), Parse::Done { len: 45, src: ip("192.0.2.1", 56324) });
        assert_eq!(parse(b"PROXY TCP6 2001:db8::1 ::1 1 2\r\n"), Parse::Done { len: 32, src: ip("2001:db8::1", 1) });
        assert_eq!(parse(b"PROXY TCP6 ::ffff:1.2.3.4 ::1 1 2\r\n"), Parse::Done { len: 35, src: ip("1.2.3.4", 1) });
        assert_eq!(parse(b"PROXY UNKNOWN\r\n"), Parse::Done { len: 15, src: None });
        assert_eq!(parse(b"PROXY UNKNOWN ffff::1 ::1 1 2\r\n"), Parse::Done { len: 31, src: None });
        assert_eq!(parse(b"PROXY TCP4 0.0.0.0 1.2.3.4 1 2\r\n"), Parse::Done { len: 32, src: None });
        assert_eq!(parse(b"PROXY TCP6 :: ::1 1 2\r\n"), Parse::Done { len: 23, src: None });
        assert_eq!(parse(b"PROXY TCP6 100::5 ::1 1 2\r\n"), Parse::Done { len: 27, src: None });
        assert_eq!(parse(b"PROXY TCP4 1.2.3.4 5.6.7.8 0 65535\r\n"), Parse::Done { len: 36, src: ip("1.2.3.4", 0) });
        for p in [&b""[..], b"P", b"PROXY", b"PROXY ", b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2", b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\r"] {
            assert_eq!(parse(p), Parse::Partial);
        }
        for bad in [
            &b"GET / HTTP/1.1\r\n"[..], b"\x16\x03\x01", b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2\rx\n", b"PROXY UNKNOWN \n-\r\n", b"PROXY UNKNOWN \rx\r\n",
            b"PROXY TCP4 ::1 5.6.7.8 1 2\r\n", b"PROXY TCP6 1.2.3.4 ::1 1 2\r\n", b"PROXY TCP4 01.2.3.4 5.6.7.8 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 5.6.7.8 01 2\r\n", b"PROXY TCP4 1.2.3.4 5.6.7.8 65536 2\r\n",
            b"PROXY TCP4 1.2.3.4  5.6.7.8 1 2\r\n", b"PROXY TCP4 1.2.3.4 5.6.7.8 1 2 x\r\n",
            b"PROXY UDP4 1.2.3.4 5.6.7.8 1 2\r\n", b"proxy TCP4 1.2.3.4 5.6.7.8 1 2\r\n", b"PROXY \r\n",
        ] {
            assert_eq!(parse(bad), Parse::Bad, "{:?}", String::from_utf8_lossy(bad));
        }
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(V1_MAX - 2, b'a');
        line.extend(b"\r\n");
        assert_eq!(parse(&line), Parse::Done { len: V1_MAX, src: None });
        line.insert(20, b'a');
        assert_eq!(parse(&line), Parse::Bad);
    }

    #[test]
    fn v2_valid_tlv_bounds_and_sentinel() {
        let a4 = [192, 0, 2, 1, 198, 51, 100, 2, 0xdc, 0x04, 0x01, 0xbb];
        let h = v2h(1, 0x11, &a4, &[]);
        assert_eq!(parse(&h), Parse::Done { len: 28, src: ip("192.0.2.1", 0xdc04) });
        for i in 0..h.len() { assert_eq!(parse(&h[..i]), Parse::Partial); }
        let tlv = [&[0xEA, 0x00, 0x05, 0x01][..], b"vpce", &[0x04, 0x00, 0x00]].concat();
        assert_eq!(parse(&v2h(1, 0x11, &a4, &tlv)), Parse::Done { len: 28 + tlv.len(), src: ip("192.0.2.1", 0xdc04) });
        let mut a6 = [0u8; 36];
        a6[..16].copy_from_slice(&"2001:db8::7".parse::<Ipv6Addr>().unwrap().octets());
        a6[32..34].copy_from_slice(&4444u16.to_be_bytes());
        assert_eq!(parse(&v2h(1, 0x21, &a6, &[])), Parse::Done { len: 52, src: ip("2001:db8::7", 4444) });
        assert_eq!(parse(&v2h(0, 0x00, &[], &[])), Parse::Done { len: 16, src: None });
        assert_eq!(parse(&v2h(0, 0x11, &a4, &[])), Parse::Done { len: 28, src: None });
        assert_eq!(parse(&v2h(1, 0x00, &[], &[])), Parse::Done { len: 16, src: None });
        assert_eq!(parse(&v2h(1, 0x31, &[0u8; 216], &[])), Parse::Done { len: 232, src: None });
        assert_eq!(parse(&v2h(1, 0x12, &a4, &[])), Parse::Bad);
        assert_eq!(parse(&v2h(1, 0x11, &a4[..8], &[])), Parse::Bad);
        assert_eq!(parse(&v2h(2, 0x11, &a4, &[])), Parse::Bad);
        let fit = v2h(1, 0x11, &a4, &vec![0x04; MAX_HEADER - 16 - 12]);
        assert_eq!(parse(&fit), Parse::Done { len: MAX_HEADER, src: ip("192.0.2.1", 0xdc04) });
        assert_eq!(parse(&fit[..MAX_HEADER - 1]), Parse::Partial);
        let over = v2h(1, 0x11, &a4, &vec![0x04; MAX_HEADER - 16 - 12 + 1]);
        assert_eq!(parse(&over[..16]), Parse::Bad);
        let mut sent = [0u8; 36];
        sent[..16].copy_from_slice(&"100::1:2:3:4".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(parse(&v2h(1, 0x21, &sent, &[])), Parse::Done { len: 52, src: None });
        let mut out_sent = [0u8; 36];
        out_sent[..16].copy_from_slice(&"100:0:0:1::".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(parse(&v2h(1, 0x21, &out_sent, &[])), Parse::Done { len: 52, src: ip("100:0:0:1::", 0) });
    }

    #[test]
    fn v2_encode_roundtrip() {
        let mut buf = [0u8; 52];
        let n4 = encode_v2(Some(("192.0.2.9".parse().unwrap(), 43210)), Some(("127.0.0.1".parse().unwrap(), 443)), &mut buf);
        assert_eq!(n4, 28);
        assert_eq!(parse(&buf[..n4]), Parse::Done { len: 28, src: ip("192.0.2.9", 43210) });

        let n6 = encode_v2(Some(("2001:db8::9".parse().unwrap(), 5555)), Some(("::1".parse().unwrap(), 443)), &mut buf);
        assert_eq!(n6, 52);
        assert_eq!(parse(&buf[..n6]), Parse::Done { len: 52, src: ip("2001:db8::9", 5555) });

        let nm = encode_v2(Some(("198.51.100.7".parse().unwrap(), 1234)), Some(("::1".parse().unwrap(), 443)), &mut buf);
        assert_eq!(nm, 52);
        assert_eq!(parse(&buf[..nm]), Parse::Done { len: 52, src: ip("198.51.100.7", 1234) });

        let nl = encode_v2(None, None, &mut buf);
        assert_eq!(nl, 16);
        assert_eq!(parse(&buf[..nl]), Parse::Done { len: 16, src: None });
    }
}
