//! RFC 6455 HTTP/1.1 WebSocket upgrade parser (`httparse` + `sha1_smol`).

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const MAX_HTTP_REQ: usize = 16 * 1024;

#[derive(Debug)]
pub struct UpgradeRequest {
    pub consumed: usize,
    pub accept_key: [u8; 28],
    pub is_browser: bool,
    /// First offered `Sec-WebSocket-Protocol` (echoed in the 101; its presence selects Wisp v2).
    pub protocol: Option<String>,
    /// Path without the query when it does not end in '/' (legacy wsproxy `/prefix/host:port`).
    pub wsproxy: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpErr {
    BadRequest,
    TooLarge,
    /// A complete GET without a WebSocket upgrade (answered 200 with a one-line banner).
    NotUpgrade,
}

/// Parse an HTTP/1.1 WebSocket Upgrade request.
/// Returns `Ok(None)` if headers are incomplete, `Ok(Some(UpgradeRequest))` when ready.
pub fn parse_upgrade(buf: &[u8]) -> Result<Option<UpgradeRequest>, HttpErr> {
    if buf.len() > MAX_HTTP_REQ {
        return Err(HttpErr::TooLarge);
    }
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    let consumed = match req.parse(buf) {
        Ok(httparse::Status::Partial) => return Ok(None),
        Ok(httparse::Status::Complete(n)) => n,
        Err(_) => return Err(HttpErr::BadRequest),
    };
    if req.method != Some("GET") || req.version != Some(1) {
        return Err(HttpErr::BadRequest);
    }
    let mut protocol = None;
    let mut ws_key: Option<&[u8]> = None;
    let mut has_upgrade = false;
    let mut has_conn_upgrade = false;
    let mut is_browser = false;

    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("sec-websocket-key") {
            ws_key = Some(trim_ows(h.value));
        } else if h.name.eq_ignore_ascii_case("upgrade") {
            if contains_token_ignore_case(h.value, b"websocket") {
                has_upgrade = true;
            }
        } else if h.name.eq_ignore_ascii_case("connection") {
            if contains_token_ignore_case(h.value, b"upgrade") {
                has_conn_upgrade = true;
            }
        } else if h.name.eq_ignore_ascii_case("origin") {
            is_browser = true;
        } else if h.name.eq_ignore_ascii_case("sec-websocket-protocol") && protocol.is_none() {
            let first = h.value.split(|&b| b == b',').next().map(trim_ows).unwrap_or(b"");
            if !first.is_empty() && first.len() <= 64 && first.iter().all(|&b| is_http_tchar(b)) {
                protocol = Some(std::str::from_utf8(first).unwrap().to_owned());
            } else {
                return Err(HttpErr::BadRequest);
            }
        }
    }

    if !has_upgrade && ws_key.is_none() {
        return Err(HttpErr::NotUpgrade);
    }
    let Some(key) = ws_key else {
        return Err(HttpErr::BadRequest);
    };
    if key.is_empty() || !has_upgrade || !has_conn_upgrade {
        return Err(HttpErr::BadRequest);
    }

    let mut sha = sha1_smol::Sha1::new();
    sha.update(key);
    sha.update(WS_GUID);
    let digest = sha.digest().bytes();
    let accept_key = base64_20(&digest);

    let path = req.path.unwrap_or("/");
    let path = path.split('?').next().unwrap_or("/");
    let wsproxy = (!path.ends_with('/')).then(|| path.to_string());
    Ok(Some(UpgradeRequest { consumed, accept_key, is_browser, protocol, wsproxy }))
}

pub const SERVER_HDR: &str = concat!("Server: finalwisp/", env!("CARGO_PKG_VERSION"), "\r\n");
const _: () = assert!(34 + SERVER_HDR.len() + 63 + 28 + 26 + 64 + 4 <= 320);
const _: () = assert!(119 + SERVER_HDR.len() + env!("CARGO_PKG_VERSION").len() <= 256);

/// Write HTTP 101 Switching Protocols response into `out` (stack buffer, zero heap allocation);
/// a non-empty offered subprotocol (<= 64 B) is echoed, else browsers abort the socket.
pub fn format_101_response(accept_key: &[u8; 28], protocol: Option<&str>, server_header: bool, out: &mut [u8; 320]) -> usize {
    const START: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n";
    const REST: &[u8] = b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ";
    const SUFFIX: &[u8] = b"\r\n\r\n";
    let mut off = 0;
    let mut put = |s: &[u8]| { out[off..off + s.len()].copy_from_slice(s); off += s.len(); };
    put(START);
    if server_header { put(SERVER_HDR.as_bytes()); }
    put(REST);
    put(accept_key);
    if let Some(p) = protocol.filter(|p| !p.is_empty() && p.len() <= 64 && p.is_ascii()) {
        put(b"\r\nSec-WebSocket-Protocol: ");
        put(p.as_bytes());
    }
    put(SUFFIX);
    off
}

/// Write HTTP 200 plain-GET banner into `out` (computes exact `Content-Length` at runtime).
pub fn format_200_response(server_header: bool, out: &mut [u8; 256]) -> usize {
    use std::io::Write as _;
    const BODY_VER: &str = concat!("finalwisp/", env!("CARGO_PKG_VERSION"), ": this is a Wisp server\n");
    const BODY_PLAIN: &str = "finalwisp: this is a Wisp server\n";
    let (hdr, body) = if server_header { (SERVER_HDR, BODY_VER) } else { ("", BODY_PLAIN) };
    let mut cur = std::io::Cursor::new(&mut out[..]);
    write!(
        cur,
        "HTTP/1.1 200 OK\r\n{hdr}Content-Type: text/plain\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("200 response fits in 256 B");
    cur.position() as usize
}

#[inline]
fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

/// Static HTTP error/refusal response for status `400`, `403`, `426`, or `429`.
pub const fn http_status(code: u16, server_header: bool) -> &'static [u8] {
    match (code, server_header) {
        (403, true) => concat!("HTTP/1.1 403 Forbidden\r\nServer: finalwisp/", env!("CARGO_PKG_VERSION"), "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        (403, false) => b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        (426, true) => concat!("HTTP/1.1 426 Upgrade Required\r\nServer: finalwisp/", env!("CARGO_PKG_VERSION"), "\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        (426, false) => b"HTTP/1.1 426 Upgrade Required\r\nUpgrade: websocket\r\nConnection: Upgrade, close\r\nContent-Length: 0\r\n\r\n",
        (429, true) => concat!("HTTP/1.1 429 Too Many Requests\r\nServer: finalwisp/", env!("CARGO_PKG_VERSION"), "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        (429, false) => b"HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        (_, true) => concat!("HTTP/1.1 400 Bad Request\r\nServer: finalwisp/", env!("CARGO_PKG_VERSION"), "\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").as_bytes(),
        (_, false) => b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    }
}

/// Legacy wsproxy target from the last path segment (`/prefix/host:port`, host percent-decoded, `[v6]` allowed).
pub fn parse_wsproxy(path: &str) -> Option<(String, u16)> {
    let (h, p) = path.rsplit('/').next()?.rsplit_once(':')?;
    let port = p.parse::<u16>().ok().filter(|&p| p != 0)?;
    let h = h.strip_prefix('[').and_then(|x| x.strip_suffix(']')).unwrap_or(h);
    let (b, mut out, mut i) = (h.as_bytes(), Vec::with_capacity(h.len()), 0);
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(h.get(i + 1..i + 3)?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let ok = |c: &u8| c.is_ascii_alphanumeric() || b".-_:".contains(c);
    (!out.is_empty() && out.len() <= 255 && out.iter().all(ok)).then(|| (String::from_utf8(out).ok().unwrap_or_default(), port))
}

/// Strip leading and trailing RFC 9110 OWS (`SP` / `HTAB`).
#[inline]
pub(crate) fn trim_ows(mut b: &[u8]) -> &[u8] {
    while b.first().is_some_and(|&c| c == b' ' || c == b'\t') { b = &b[1..]; }
    while b.last().is_some_and(|&c| c == b' ' || c == b'\t') { b = &b[..b.len() - 1]; }
    b
}

fn contains_token_ignore_case(val: &[u8], tok: &[u8]) -> bool {
    val.split(|&b| b == b',').any(|part| trim_ows(part).eq_ignore_ascii_case(tok))
}

fn base64_20(input: &[u8; 20]) -> [u8; 28] {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = [b'='; 28];
    for (c, dst) in input.chunks(3).zip(out.as_chunks_mut::<4>().0) {
        let v = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        dst[0] = T[((v >> 18) & 63) as usize];
        dst[1] = T[((v >> 12) & 63) as usize];
        if c.len() > 1 { dst[2] = T[((v >> 6) & 63) as usize]; }
        if c.len() > 2 { dst[3] = T[(v & 63) as usize]; }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_header_list_token_and_short_key_compat() {
        let req_list = b"GET / HTTP/1.1\r\nHost: t\r\nUpgrade: h2c, WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert!(parse_upgrade(req_list).unwrap().is_some());

        let req_short_key = b"GET /p/127.0.0.1:80 HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: a2V5\r\n\r\n";
        let up = parse_upgrade(req_short_key).unwrap().unwrap();
        assert_eq!(up.wsproxy.as_deref(), Some("/p/127.0.0.1:80"));

        let req_bad_tok = b"GET / HTTP/1.1\r\nHost: t\r\nUpgrade: websocket2\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        assert_eq!(parse_upgrade(req_bad_tok).unwrap_err(), HttpErr::BadRequest);
    }
}
