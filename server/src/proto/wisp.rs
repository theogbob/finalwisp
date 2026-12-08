//! Wisp v1 packet wire format (`proto/` — zero `libc`, zero `#[cfg]`).

use std::net::{IpAddr, SocketAddr};

use super::ws::{write_ws_hdr, OP_BIN};

pub const PKT_CONNECT: u8 = 0x01;
pub const PKT_DATA: u8 = 0x02;
pub const PKT_CONTINUE: u8 = 0x03;
pub const PKT_CLOSE: u8 = 0x04;
pub const PKT_INFO: u8 = 0x05;

pub const STREAM_TCP: u8 = 0x01;
pub const STREAM_UDP: u8 = 0x02;

pub const CLOSE_VOLUNTARY: u8 = 0x02;
pub const CLOSE_NETWORK: u8 = 0x03;
pub const CLOSE_INCOMPATIBLE: u8 = 0x04;
pub const CLOSE_INVALID: u8 = 0x41;
pub const CLOSE_UNREACH: u8 = 0x42;
pub const CLOSE_TIMEOUT: u8 = 0x43;
pub const CLOSE_REFUSED: u8 = 0x44;
pub const CLOSE_BLOCKED: u8 = 0x48;
pub const CLOSE_THROTTLED: u8 = 0x49;
pub const CLOSE_BAD_PASSWORD: u8 = 0xc0;
pub const CLOSE_KEY_FAIL: u8 = 0xc1;
pub const CLOSE_AUTH_REQUIRED: u8 = 0xc2;

pub const EXT_UDP: u8 = 0x01;
pub const EXT_PASSWORD: u8 = 0x02;
pub const EXT_KEY: u8 = 0x03;
pub const EXT_MOTD: u8 = 0x04;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectTarget<'a> {
    Addr(SocketAddr),
    Host(&'a str, u16),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WispConnect<'a> {
    pub sid: u32,
    pub stream_type: u8,
    pub target: ConnectTarget<'a>,
}

/// Parse a Wisp CONNECT packet (`type(1) | sid(4) | stream_type(1) | port(2) | host(...)`).
pub fn parse_connect(msg: &[u8]) -> Option<WispConnect<'_>> {
    if msg.len() < 8 || msg[0] != PKT_CONNECT {
        return None;
    }
    let sid = u32::from_le_bytes([msg[1], msg[2], msg[3], msg[4]]);
    let stream_type = msg[5];
    let port = u16::from_le_bytes([msg[6], msg[7]]);
    if sid == 0 || port == 0 {
        return None;
    }
    let host_raw = std::str::from_utf8(&msg[8..]).ok()?;
    let host = host_raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host_raw);
    if host.is_empty() || host_raw.len() > 255 {
        return None;
    }
    let target = if let Ok(ip) = host.parse::<IpAddr>() {
        ConnectTarget::Addr(SocketAddr::new(ip.to_canonical(), port))
    } else {
        ConnectTarget::Host(host, port)
    };
    Some(WispConnect { sid, stream_type, target })
}

/// Encode a small Wisp control frame (`CONTINUE` / `CLOSE`) wrapped in a FIN `OP_BIN` WS frame
/// directly into a 24-byte stack buffer (zero heap allocation).
#[inline]
pub fn encode_ctrl_ws(dst: &mut [u8; 24], ptype: u8, sid: u32, body: &[u8]) -> usize {
    debug_assert!(body.len() <= 8);
    let plen = 5 + body.len();
    let mut wh = [0u8; 10];
    let hl = write_ws_hdr(&mut wh, OP_BIN, plen);
    dst[..hl].copy_from_slice(&wh[..hl]);
    dst[hl] = ptype;
    dst[hl + 1..hl + 5].copy_from_slice(&sid.to_le_bytes());
    dst[hl + 5..hl + 5 + body.len()].copy_from_slice(body);
    hl + plen
}

/// Wisp v2 server INFO payload (`05 | sid 0 | 2.0 | records`), records in id order (v1.6.0 bytes). `key` adds the key
/// auth record (required, ed25519) with a zeroed 64-byte challenge; the second value is its offset (0 = none).
pub fn build_info(udp: bool, password: bool, key: bool, motd: Option<&str>) -> (Vec<u8>, usize) {
    fn rec(v: &mut Vec<u8>, id: u8, meta: &[u8]) {
        v.push(id);
        v.extend_from_slice(&(meta.len() as u32).to_le_bytes());
        v.extend_from_slice(meta);
    }
    let mut v = vec![PKT_INFO, 0, 0, 0, 0, 2, 0];
    if udp {
        rec(&mut v, EXT_UDP, &[]);
    }
    if password {
        rec(&mut v, EXT_PASSWORD, &[1]); // required = 1 (no optional mode, as v1.6.0)
    }
    if key {
        rec(&mut v, EXT_KEY, &[[1u8, 1].as_slice(), &[0; 64]].concat()); // required, algorithms: ed25519
    }
    let ch = if key { v.len() - 64 } else { 0 };
    if let Some(m) = motd {
        rec(&mut v, EXT_MOTD, m.as_bytes());
    }
    (v, ch)
}

/// Per-connection key-auth challenge: SHA-512 of a per-process random secret and a non-wrapping
/// `(worker, 64-bit monotonic connection nonce)` tag so challenges never repeat.
pub fn challenge(secret: &[u8; 32], worker: u32, nonce: u64) -> [u8; 64] {
    let mut m = [0u8; 44];
    m[..32].copy_from_slice(secret);
    m[32..36].copy_from_slice(&worker.to_le_bytes());
    m[36..44].copy_from_slice(&nonce.to_le_bytes());
    ring::digest::digest(&ring::digest::SHA512, &m).as_ref().try_into().unwrap()
}

/// The server's credentials: password digests, ed25519 keys as `(sha256(public key), public key)`, and this
/// connection's challenge.
pub struct Auth<'a> {
    pub creds: &'a [[u8; 20]],
    pub keys: &'a [([u8; 32], [u8; 32])],
    pub challenge: &'a [u8],
}

impl Auth<'_> {
    pub fn is_empty(&self) -> bool {
        self.creds.is_empty() && self.keys.is_empty()
    }
}

/// SHA-1 of a password record's wire form (`u8 user_len | user | password`): the stored credential.
pub fn credential_digest(meta: &[u8]) -> [u8; 20] {
    sha1_smol::Sha1::from(meta).digest().bytes()
}

/// Check a client INFO body (after the 5-byte packet header) against the server's credentials.
/// Without credentials nothing is inspected; duplicate or truncated records -> 0x04; a key record (when keys are
/// configured) wins over a password record; a bad key record -> 0xc1, a bad password record -> 0xc0 (digest compared
/// in constant time), neither -> 0xc2.
pub fn check_info(body: &[u8], auth: &Auth) -> Result<(), u8> {
    if body.len() < 2 || body[0] != 2 {
        return Err(CLOSE_INCOMPATIBLE);
    }
    if auth.is_empty() {
        return Ok(());
    }
    let (mut data, mut seen, mut password, mut key) = (&body[2..], [0u64; 4], None, None);
    while !data.is_empty() {
        if data.len() < 5 {
            return Err(CLOSE_INCOMPATIBLE);
        }
        let (id, len) = (data[0], u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize);
        if data.len() - 5 < len || seen[(id >> 6) as usize] & (1 << (id & 63)) != 0 {
            return Err(CLOSE_INCOMPATIBLE);
        }
        seen[(id >> 6) as usize] |= 1 << (id & 63);
        match id {
            EXT_PASSWORD => password = Some(&data[5..5 + len]),
            EXT_KEY => key = Some(&data[5..5 + len]),
            _ => {}
        }
        data = &data[5 + len..];
    }
    match (key.filter(|_| !auth.keys.is_empty()), password.filter(|_| !auth.creds.is_empty())) {
        (Some(k), _) => check_key(k, auth),
        (None, Some(p)) => check_password(p, auth.creds),
        (None, None) => Err(CLOSE_AUTH_REQUIRED),
    }
}

/// Key record: epoxy form `alg | sha256(pub) | sig` (97 bytes) or spec form `ulen | user | alg | sha256(pub) | sig`;
/// alg must be ed25519 (1) and the signature must cover this connection's challenge.
fn check_key(m: &[u8], auth: &Auth) -> Result<(), u8> {
    let m = match m.len() {
        97 => m,
        n if n >= 98 && m[0] as usize + 98 == n => &m[1 + m[0] as usize..],
        _ => return Err(CLOSE_KEY_FAIL),
    };
    let pk = auth.keys.iter().find(|(h, _)| h[..] == m[1..33]).map(|k| &k.1[..]);
    let ed = |pk| ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, pk).verify(auth.challenge, &m[33..]).is_ok();
    if m[0] == 1 && pk.is_some_and(ed) { Ok(()) } else { Err(CLOSE_KEY_FAIL) }
}

fn check_password(meta: &[u8], creds: &[[u8; 20]]) -> Result<(), u8> {
    if meta.is_empty() || meta[0] as usize > meta.len() - 1 {
        return Err(CLOSE_BAD_PASSWORD);
    }
    let d = credential_digest(meta);
    let mut hit = 0u8;
    for c in creds {
        let x = c.iter().zip(d.iter()).fold(0u8, |a, (p, q)| a | (p ^ q));
        hit |= (std::hint::black_box(x) == 0) as u8;
    }
    if hit == 1 {
        Ok(())
    } else {
        Err(CLOSE_BAD_PASSWORD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_connect(sid: u32, stype: u8, port: u16, host: &str) -> Vec<u8> {
        let mut v = vec![PKT_CONNECT];
        v.extend_from_slice(&sid.to_le_bytes());
        v.push(stype);
        v.extend_from_slice(&port.to_le_bytes());
        v.extend_from_slice(host.as_bytes());
        v
    }

    #[test]
    fn parse_connect_rejects_sid_zero_and_empty_brackets() {
        assert_eq!(parse_connect(&mk_connect(0, STREAM_TCP, 443, "example.com")), None);
        assert_eq!(parse_connect(&mk_connect(1, STREAM_TCP, 0, "example.com")), None);
        assert_eq!(parse_connect(&mk_connect(1, STREAM_TCP, 443, "")), None);
        assert_eq!(parse_connect(&mk_connect(1, STREAM_TCP, 443, "[]")), None);
        assert_eq!(parse_connect(&mk_connect(1, STREAM_TCP, 443, &"a".repeat(256))), None);

        let v6_pkt = mk_connect(2, STREAM_TCP, 443, "[::1]");
        let v6 = parse_connect(&v6_pkt).unwrap();
        assert_eq!(v6.sid, 2);
        assert_eq!(v6.target, ConnectTarget::Addr("[::1]:443".parse().unwrap()));

        let host_pkt = mk_connect(3, STREAM_UDP, 53, "dns.example");
        let host = parse_connect(&host_pkt).unwrap();
        assert_eq!(host.sid, 3);
        assert_eq!(host.stream_type, STREAM_UDP);
        assert_eq!(host.target, ConnectTarget::Host("dns.example", 53));
    }
}
