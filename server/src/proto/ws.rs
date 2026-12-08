//! RFC 6455 WebSocket framing & unmasking helpers (`proto/` — zero `libc`, zero `#[cfg]`).

pub use crate::io::sock::unmask_in_place;

pub const OP_CONT: u8 = 0x0;
pub const OP_TEXT: u8 = 0x1;
pub const OP_BIN: u8 = 0x2;
pub const OP_CLOSE: u8 = 0x8;
pub const OP_PING: u8 = 0x9;
pub const OP_PONG: u8 = 0xa;

pub const MAX_FRAME: usize = 16 * 1024 * 1024;
pub const MAX_CTRL_LEN: usize = 125;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WsHdr {
    pub fin: bool,
    pub op: u8,
    pub masked: bool,
    pub mask: [u8; 4],
    pub hdr_len: usize,
    pub len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WsErr {
    Protocol, // 1002
    TooBig,   // 1009
}

#[inline(always)]
pub const fn rot_mask(mask: [u8; 4], shift: usize) -> [u8; 4] {
    match shift & 3 {
        0 => mask,
        1 => [mask[1], mask[2], mask[3], mask[0]],
        2 => [mask[2], mask[3], mask[0], mask[1]],
        _ => [mask[3], mask[0], mask[1], mask[2]],
    }
}

#[inline]
pub fn parse_ws_hdr(b: &[u8]) -> Result<Option<WsHdr>, WsErr> {
    if b.len() < 2 {
        return Ok(None);
    }
    let b0 = b[0];
    let b1 = b[1];
    if (b0 & 0x70) != 0 {
        return Err(WsErr::Protocol);
    }
    let fin = (b0 & 0x80) != 0;
    let op = b0 & 0x0f;
    match op {
        OP_CONT | OP_TEXT | OP_BIN | OP_CLOSE | OP_PING | OP_PONG => {}
        _ => return Err(WsErr::Protocol),
    }
    let masked = (b1 & 0x80) != 0;
    let mut len = (b1 & 0x7f) as usize;
    if op >= 0x8 && (!fin || len > MAX_CTRL_LEN) {
        return Err(WsErr::Protocol);
    }
    let mut hl = 2usize;
    if len == 126 {
        if b.len() < 4 {
            return Ok(None);
        }
        len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if len < 126 { return Err(WsErr::Protocol); }
        hl = 4;
    } else if len == 127 {
        if b.len() < 10 {
            return Ok(None);
        }
        let l64 = u64::from_be_bytes(b[2..10].try_into().unwrap());
        if (l64 >> 63) != 0 || l64 <= 65_535 {
            return Err(WsErr::Protocol);
        }
        if l64 > MAX_FRAME as u64 {
            return Err(WsErr::TooBig);
        }
        len = l64 as usize;
        hl = 10;
    }
    let mut mask = [0u8; 4];
    if masked {
        if b.len() < hl + 4 {
            return Ok(None);
        }
        mask.copy_from_slice(&b[hl..hl + 4]);
        hl += 4;
    }
    Ok(Some(WsHdr { fin, op, masked, mask, hdr_len: hl, len }))
}

#[inline]
pub fn write_ws_hdr(dst: &mut [u8; 10], op: u8, len: usize) -> usize {
    dst[0] = 0x80 | op;
    if len <= 125 {
        dst[1] = len as u8;
        2
    } else if len <= 65_535 {
        dst[1] = 126;
        dst[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        4
    } else {
        dst[1] = 127;
        dst[2..10].copy_from_slice(&(len as u64).to_be_bytes());
        10
    }
}

/// Validate RFC 6455 CLOSE frame payload (0 bytes, or >= 2 bytes with valid status code + UTF-8).
/// Returns `Ok(reply_code)` or `Err(protocol_err_code)`.
pub fn validate_close_payload(payload: &[u8]) -> Result<u16, u16> {
    if payload.is_empty() {
        return Ok(1000);
    }
    if payload.len() == 1 {
        return Err(1002);
    }
    let code = u16::from_be_bytes([payload[0], payload[1]]);
    let valid_code = matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999);
    if !valid_code {
        return Err(1002);
    }
    if std::str::from_utf8(&payload[2..]).is_err() {
        return Err(1007);
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ws_hdr_ctrl_extended_and_non_minimal_lengths() {
        // Extended-length control frames must fail immediately with 1002 (Protocol), never NeedMore or TooBig.
        for op in [OP_CLOSE, OP_PING, OP_PONG] {
            assert_eq!(parse_ws_hdr(&[0x80 | op, 126]), Err(WsErr::Protocol));
            assert_eq!(parse_ws_hdr(&[0x80 | op, 126, 0, 10]), Err(WsErr::Protocol));
            assert_eq!(parse_ws_hdr(&[0x80 | op, 126, 0, 126]), Err(WsErr::Protocol));
            assert_eq!(parse_ws_hdr(&[0x80 | op, 127]), Err(WsErr::Protocol));
            // Huge 64-bit length (> MAX_FRAME) on a control frame is Protocol (1002), not TooBig (1009).
            let mut huge_ctrl = [0u8; 10];
            huge_ctrl[0] = 0x80 | op;
            huge_ctrl[1] = 127;
            huge_ctrl[2..10].copy_from_slice(&((MAX_FRAME as u64) + 1).to_be_bytes());
            assert_eq!(parse_ws_hdr(&huge_ctrl), Err(WsErr::Protocol));
            // Fragmented control frame -> Protocol.
            assert_eq!(parse_ws_hdr(&[op, 0]), Err(WsErr::Protocol));
            // Max valid control frame length (125).
            let h = parse_ws_hdr(&[0x80 | op, 125]).unwrap().unwrap();
            assert_eq!((h.fin, h.op, h.hdr_len, h.len), (true, op, 2, 125));
        }

        // Non-minimal 16-bit extended length (< 126) -> Protocol.
        for bad16 in [0u16, 1, 125] {
            let mut b = [0x80 | OP_BIN, 126, 0, 0];
            b[2..4].copy_from_slice(&bad16.to_be_bytes());
            assert_eq!(parse_ws_hdr(&b), Err(WsErr::Protocol), "bad16={bad16}");
        }
        for ok16 in [126u16, 65_535] {
            let mut b = [0x80 | OP_BIN, 126, 0, 0];
            b[2..4].copy_from_slice(&ok16.to_be_bytes());
            let h = parse_ws_hdr(&b).unwrap().unwrap();
            assert_eq!((h.hdr_len, h.len), (4, ok16 as usize));
        }

        // Non-minimal 64-bit extended length (<= 65_535) and MSB set -> Protocol.
        for bad64 in [0u64, 125, 126, 65_535, 1u64 << 63] {
            let mut b = [0u8; 10];
            b[0] = 0x80 | OP_BIN;
            b[1] = 127;
            b[2..10].copy_from_slice(&bad64.to_be_bytes());
            assert_eq!(parse_ws_hdr(&b), Err(WsErr::Protocol), "bad64={bad64}");
        }
        // Valid 64-bit boundaries and > MAX_FRAME -> TooBig.
        for ok64 in [65_536u64, MAX_FRAME as u64] {
            let mut b = [0u8; 10];
            b[0] = 0x80 | OP_BIN;
            b[1] = 127;
            b[2..10].copy_from_slice(&ok64.to_be_bytes());
            let h = parse_ws_hdr(&b).unwrap().unwrap();
            assert_eq!((h.hdr_len, h.len), (10, ok64 as usize));
        }
        let mut too_big = [0u8; 10];
        too_big[0] = 0x80 | OP_BIN;
        too_big[1] = 127;
        too_big[2..10].copy_from_slice(&((MAX_FRAME as u64) + 1).to_be_bytes());
        assert_eq!(parse_ws_hdr(&too_big), Err(WsErr::TooBig));
    }

    #[test]
    fn validate_close_payload_accepts_iana_1012_to_1014() {
        assert_eq!(validate_close_payload(&[]), Ok(1000));
        assert_eq!(validate_close_payload(&[0x03]), Err(1002));
        for code in [1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999] {
            let mut p = code.to_be_bytes().to_vec();
            assert_eq!(validate_close_payload(&p), Ok(code), "code={code}");
            p.extend_from_slice(b"reason");
            assert_eq!(validate_close_payload(&p), Ok(code), "code={code} with reason");
        }
        for bad in [0u16, 999, 1004, 1005, 1006, 1015, 1016, 2999, 5000] {
            assert_eq!(validate_close_payload(&bad.to_be_bytes()), Err(1002), "bad={bad}");
        }
        assert_eq!(validate_close_payload(&[0x03, 0xf4, 0xff]), Err(1007)); // 1012 + invalid UTF-8
    }
}
