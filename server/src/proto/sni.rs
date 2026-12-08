//! Pure, zero-allocation TLS ClientHello SNI + ALPN parser for `:443` passthrough & ALPN-split.
//! Invariant: zero `libc::`, zero `#[cfg]` (other than `cfg(test)`), zero `dyn`, zero heap alloc.

pub const MAX_SNI_RECORD: usize = 16 * 1024;
pub const MAX_SNI_PEEK: usize = 4 + MAX_SNI_RECORD + MAX_SNI_RECORDS * 5;
const MAX_SNI_RECORDS: usize = 32;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AlpnFlags(u8);

impl AlpnFlags {
    pub const NONE: Self = Self(0);
    pub const PRESENT: u8 = 1 << 0;
    pub const H2: u8 = 1 << 1;
    pub const HTTP11: u8 = 1 << 2;
    pub const ACME_TLS1: u8 = 1 << 3;
    pub const OTHER: u8 = 1 << 4;
    pub const GREASE: u8 = 1 << 5;

    #[inline] pub const fn is_present(self) -> bool { (self.0 & Self::PRESENT) != 0 }
    #[inline] pub const fn has_h2(self) -> bool { (self.0 & Self::H2) != 0 }
    #[inline] pub const fn has_http11(self) -> bool { (self.0 & Self::HTTP11) != 0 }
    #[inline] pub const fn has_acme_tls1(self) -> bool { (self.0 & Self::ACME_TLS1) != 0 }
    #[inline] pub const fn has_other(self) -> bool { (self.0 & Self::OTHER) != 0 }
    #[inline] pub const fn has_grease(self) -> bool { (self.0 & Self::GREASE) != 0 }
    /// True iff safe to terminate locally under `--sni-alpn-split`: absent ALPN or strictly `["http/1.1"]`
    /// (ignoring RFC 8701 GREASE ALPN values `{0x?A, 0x?A}`).
    #[inline] pub const fn is_wisp_local(self) -> bool {
        !self.is_present() || (self.has_http11() && (self.0 & (Self::H2 | Self::ACME_TLS1 | Self::OTHER)) == 0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniParse {
    Host { len: usize, alpn: AlpnFlags },
    NoSni { alpn: AlpnFlags },
    NeedMore,
    NotTls,
}

#[inline] fn be16(b: &[u8], off: usize) -> usize { u16::from_be_bytes([b[off], b[off + 1]]) as usize }

struct HsReader<'a> { b: &'a [u8], off: usize, rem: usize, pos: usize }

impl<'a> HsReader<'a> {
    fn new(b: &'a [u8]) -> Self { Self { b, off: 0, rem: 0, pos: 0 } }
    #[inline] fn next_u8(&mut self) -> u8 {
        if self.rem == 0 { self.rem = be16(self.b, self.off + 3); self.off += 5; }
        let v = self.b[self.off];
        self.off += 1; self.rem -= 1; self.pos += 1;
        v
    }
    #[inline] fn next_u16(&mut self) -> usize { ((self.next_u8() as usize) << 8) | (self.next_u8() as usize) }
    #[inline] fn skip(&mut self, mut n: usize) {
        while n > 0 {
            if self.rem == 0 { self.rem = be16(self.b, self.off + 3); self.off += 5; }
            let take = n.min(self.rem);
            self.off += take; self.rem -= take; self.pos += take; n -= take;
        }
    }
}

/// Parse SNI `host_name` (`0x0000`) and ALPN (`0x0010`) from a TLS ClientHello (single or multi-record) into `out`.
pub fn parse_client_hello_sni(b: &[u8], out: &mut [u8; 255]) -> SniParse {
    let (mut off, mut logical, mut recs, mut have_hdr, mut hs_len) = (0usize, 0usize, 0usize, 0usize, 0usize);
    let mut hdr = [0u8; 4];
    loop {
        if off >= b.len() { return SniParse::NeedMore; }
        if b[off] != 0x16 { return SniParse::NotTls; }
        if off + 3 > b.len() { return SniParse::NeedMore; }
        if b[off + 1] != 0x03 || b[off + 2] > 0x04 { return SniParse::NotTls; }
        if off + 5 > b.len() { return SniParse::NeedMore; }
        let rec_len = be16(b, off + 3);
        if !(1..=MAX_SNI_RECORD).contains(&rec_len) { return SniParse::NotTls; }
        recs += 1;
        if recs > MAX_SNI_RECORDS { return SniParse::NotTls; }
        off += 5;
        let avail = (b.len() - off).min(rec_len);
        if have_hdr < 4 {
            let take = avail.min(4 - have_hdr);
            hdr[have_hdr..have_hdr + take].copy_from_slice(&b[off..off + take]);
            have_hdr += take;
            if have_hdr >= 1 && hdr[0] != 0x01 { return SniParse::NotTls; }
            if have_hdr == 4 {
                hs_len = ((hdr[1] as usize) << 16) | ((hdr[2] as usize) << 8) | (hdr[3] as usize);
                if !(38..=MAX_SNI_RECORD).contains(&hs_len) { return SniParse::NotTls; }
            }
        }
        logical += avail;
        if have_hdr == 4 && logical >= 4 + hs_len { break; }
        if avail < rec_len { return SniParse::NeedMore; }
        off += rec_len;
    }
    let (mut r, end) = (HsReader::new(b), 4 + hs_len);
    r.skip(4);
    if r.next_u8() != 0x03 { return SniParse::NotTls; }
    r.skip(33); // client_version[1] (1) + random (32)
    let sid_len = r.next_u8() as usize;
    if sid_len > 32 || r.pos + sid_len + 2 > end { return SniParse::NotTls; }
    r.skip(sid_len);
    let cs_len = r.next_u16();
    if cs_len < 2 || (cs_len & 1) != 0 || r.pos + cs_len + 1 > end { return SniParse::NotTls; }
    r.skip(cs_len);
    let cm_len = r.next_u8() as usize;
    if cm_len == 0 || r.pos + cm_len > end { return SniParse::NotTls; }
    r.skip(cm_len);
    if r.pos == end { return SniParse::NoSni { alpn: AlpnFlags::NONE }; }
    if r.pos + 2 > end { return SniParse::NotTls; }
    let ext_total = r.next_u16();
    if r.pos + ext_total != end { return SniParse::NotTls; }
    let (mut seen_sni, mut sni_len, mut alpn) = (false, None::<usize>, 0u8);
    while r.pos < end {
        if r.pos + 4 > end { return SniParse::NotTls; }
        let (et, el) = (r.next_u16(), r.next_u16());
        if r.pos + el > end { return SniParse::NotTls; }
        if et == 0x0000 {
            if seen_sni || el < 3 || 2 + r.next_u16() != el { return SniParse::NotTls; }
            seen_sni = true;
            let lend = r.pos + el - 2;
            while r.pos < lend {
                if r.pos + 3 > lend { return SniParse::NotTls; }
                let (nt, nl) = (r.next_u8(), r.next_u16());
                if r.pos + nl > lend { return SniParse::NotTls; }
                if nt == 0x00 {
                    if sni_len.is_some() || !(1..=255).contains(&nl) { return SniParse::NotTls; }
                    for byte in &mut out[..nl] {
                        let c = r.next_u8();
                        if !(c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_')) { return SniParse::NotTls; }
                        *byte = c;
                    }
                    sni_len = Some(nl);
                } else {
                    r.skip(nl);
                }
            }
        } else if et == 0x0010 {
            if (alpn & AlpnFlags::PRESENT) != 0 || el < 4 { return SniParse::NotTls; }
            let list_len = r.next_u16();
            if list_len < 2 || 2 + list_len != el { return SniParse::NotTls; }
            alpn |= AlpnFlags::PRESENT;
            let aend = r.pos + list_len;
            let mut tmp = [0u8; 10];
            while r.pos < aend {
                let plen = r.next_u8() as usize;
                if plen == 0 || r.pos + plen > aend { return SniParse::NotTls; }
                if plen <= tmp.len() {
                    for byte in &mut tmp[..plen] { *byte = r.next_u8(); }
                    alpn |= match &tmp[..plen] {
                        b"h2" => AlpnFlags::H2,
                        b"http/1.1" => AlpnFlags::HTTP11,
                        b"acme-tls/1" => AlpnFlags::ACME_TLS1,
                        [a, b] if a == b && (a & 0x0f) == 0x0a => AlpnFlags::GREASE,
                        _ => AlpnFlags::OTHER,
                    };
                } else {
                    r.skip(plen);
                    alpn |= AlpnFlags::OTHER;
                }
            }
        } else {
            r.skip(el);
        }
    }
    let alpn = AlpnFlags(alpn);
    match sni_len {
        Some(len) => SniParse::Host { len, alpn },
        None => SniParse::NoSni { alpn },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sni_ext(host: &[u8]) -> Vec<u8> {
        let mut sni_val = Vec::new();
        sni_val.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_val.push(0);
        sni_val.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_val.extend_from_slice(host);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni_val.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_val);
        ext
    }

    fn build_alpn_ext(protos: &[&[u8]]) -> Vec<u8> {
        let mut list = Vec::new();
        for p in protos {
            list.push(p.len() as u8);
            list.extend_from_slice(p);
        }
        let mut val = Vec::new();
        val.extend_from_slice(&(list.len() as u16).to_be_bytes());
        val.extend_from_slice(&list);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0x0010u16.to_be_bytes());
        ext.extend_from_slice(&(val.len() as u16).to_be_bytes());
        ext.extend_from_slice(&val);
        ext
    }

    fn build_ch_exts(exts: &[u8]) -> Vec<u8> {
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0xaa; 32]);
        body.push(0);
        body.extend_from_slice(&[0, 2, 0x13, 0x01]);
        body.extend_from_slice(&[1, 0]);
        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(exts);
        }
        let mut hs = vec![0x01, (body.len() >> 16) as u8, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_ch(sni: Option<&[u8]>, extra_ext: &[u8]) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(host) = sni { exts.extend_from_slice(&build_sni_ext(host)); }
        exts.extend_from_slice(extra_ext);
        build_ch_exts(&exts)
    }

    fn split_records(ch: &[u8], cuts: &[usize]) -> Vec<u8> {
        let hs = &ch[5..];
        let mut out = Vec::new();
        let mut prev = 0;
        for &cut in cuts.iter().chain(std::iter::once(&hs.len())) {
            let chunk = &hs[prev..cut];
            out.extend_from_slice(&[0x16, 0x03, 0x01]);
            out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            out.extend_from_slice(chunk);
            prev = cut;
        }
        out
    }

    #[test]
    fn sni_valid_split_missing_and_malformed() {
        let mut host = [0u8; 255];
        let ch = build_ch(Some(b"wisp.example.com"), &[0x00, 0x17, 0x00, 0x00]);
        for i in 0..ch.len() {
            assert_eq!(parse_client_hello_sni(&ch[..i], &mut host), SniParse::NeedMore, "cut at {i}");
        }
        let SniParse::Host { len: n, alpn } = parse_client_hello_sni(&ch, &mut host) else { panic!("expected Host") };
        assert_eq!(&host[..n], b"wisp.example.com");
        assert_eq!(alpn, AlpnFlags::NONE);
        assert!(alpn.is_wisp_local());

        // Multi-record fragmented ClientHello: split inside handshake header and right across the SNI hostname.
        let hs_len = ch.len() - 5;
        let host_mid = ch.windows(4).position(|w| w == b"exam").unwrap() - 5 + 2;
        for cuts in [&[2usize][..], &[20][..], &[host_mid][..], &[2, 20, host_mid][..]] {
            assert!(cuts.iter().all(|&c| c < hs_len));
            let frag = split_records(&ch, cuts);
            for i in 0..frag.len() {
                assert_eq!(parse_client_hello_sni(&frag[..i], &mut host), SniParse::NeedMore, "frag {cuts:?} cut at {i}");
            }
            let SniParse::Host { len: fn_len, alpn } = parse_client_hello_sni(&frag, &mut host) else { panic!("expected Host for {cuts:?}") };
            assert_eq!(&host[..fn_len], b"wisp.example.com");
            assert_eq!(alpn, AlpnFlags::NONE);
        }

        assert_eq!(parse_client_hello_sni(&build_ch(None, &[]), &mut host), SniParse::NoSni { alpn: AlpnFlags::NONE });
        assert_eq!(parse_client_hello_sni(&build_ch(None, &[0x00, 0x17, 0x00, 0x00]), &mut host), SniParse::NoSni { alpn: AlpnFlags::NONE });
        assert_eq!(parse_client_hello_sni(b"GET / HTTP/1.1\r\n\r\n", &mut host), SniParse::NotTls);
        assert_eq!(parse_client_hello_sni(&[0x16, 0x02, 0x00, 0x00, 0x10], &mut host), SniParse::NotTls);
        assert_eq!(parse_client_hello_sni(&[0x16, 0x03, 0x01, 0x40, 0x01], &mut host), SniParse::NotTls);
        assert_eq!(parse_client_hello_sni(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x02], &mut host), SniParse::NotTls);
        assert_eq!(parse_client_hello_sni(&build_ch(Some(b"bad host\x00"), &[]), &mut host), SniParse::NotTls);
        assert_eq!(parse_client_hello_sni(&build_ch(Some(b""), &[]), &mut host), SniParse::NotTls);
    }

    #[test]
    fn alpn_flags_ordering_fragmentation_and_malformed() {
        let mut host = [0u8; 255];
        // 1. Strictly http/1.1 (with GREASE + GREASE ECH 0xfe0d, and ALPN before SNI like Chrome extension permutation).
        let mut perm_exts = Vec::new();
        perm_exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]); // GREASE
        perm_exts.extend_from_slice(&build_alpn_ext(&[b"http/1.1"]));
        perm_exts.extend_from_slice(&[0xfe, 0x0d, 0x00, 0x04, 0, 1, 2, 3]); // GREASE ECH
        perm_exts.extend_from_slice(&build_sni_ext(b"site.example.com"));
        let ch_perm = build_ch_exts(&perm_exts);
        let SniParse::Host { len, alpn } = parse_client_hello_sni(&ch_perm, &mut host) else { panic!("expected Host") };
        assert_eq!(&host[..len], b"site.example.com");
        assert!(alpn.is_present() && alpn.has_http11() && !alpn.has_h2() && !alpn.has_acme_tls1() && !alpn.has_other());
        assert!(alpn.is_wisp_local(), "strictly http/1.1 + GREASE ECH must terminate locally");

        // 2. Browser page load ["h2", "http/1.1"] -> forwarded to backend.
        let ch_h2 = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[b"h2", b"http/1.1"]));
        let SniParse::Host { len, alpn } = parse_client_hello_sni(&ch_h2, &mut host) else { panic!("expected Host") };
        assert_eq!(&host[..len], b"site.example.com");
        assert!(alpn.is_present() && alpn.has_h2() && alpn.has_http11() && !alpn.has_acme_tls1() && !alpn.has_other());
        assert!(!alpn.is_wisp_local());

        // 3. TLS-ALPN-01 ["acme-tls/1"] (and adversarial ["acme-tls/1", "http/1.1"]) -> ALWAYS forwarded.
        for protos in [&[&b"acme-tls/1"[..]][..], &[&b"acme-tls/1"[..], &b"http/1.1"[..]][..]] {
            let ch = build_ch(Some(b"site.example.com"), &build_alpn_ext(protos));
            let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch, &mut host) else { panic!() };
            assert!(alpn.is_present() && alpn.has_acme_tls1() && !alpn.is_wisp_local());
        }

        // 4. Other ALPN (short "h3" and >10-byte protocol name) -> forwarded.
        for protos in [&[&b"h3"[..]][..], &[&b"http/1.1"[..], &b"custom-proto-v2"[..]][..]] {
            let ch = build_ch(Some(b"site.example.com"), &build_alpn_ext(protos));
            let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch, &mut host) else { panic!() };
            assert!(alpn.is_present() && alpn.has_other() && !alpn.is_wisp_local());
        }

        // 4b. RFC 8701 GREASE ALPN ({0x?A, 0x?A}): ignored alongside http/1.1, forwarded when alone or with h2.
        let ch_g_ok = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[b"\x0a\x0a", b"http/1.1", b"\xfa\xfa"]));
        let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch_g_ok, &mut host) else { panic!() };
        assert!(alpn.is_present() && alpn.has_grease() && alpn.has_http11() && !alpn.has_other() && alpn.is_wisp_local());
        let ch_g_only = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[b"\x2a\x2a"]));
        let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch_g_only, &mut host) else { panic!() };
        assert!(alpn.is_present() && alpn.has_grease() && !alpn.has_http11() && !alpn.is_wisp_local());
        let ch_g_h2 = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[b"\x1a\x1a", b"h2", b"http/1.1"]));
        let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch_g_h2, &mut host) else { panic!() };
        assert!(alpn.has_grease() && alpn.has_h2() && !alpn.is_wisp_local());
        // Non-matching 2-byte values (e.g. 0x0a 0x1a or 0x0b 0x0b) are OTHER, not GREASE.
        for bad_g in [&b"\x0a\x1a"[..], &b"\x0b\x0b"[..]] {
            let ch = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[bad_g, b"http/1.1"]));
            let SniParse::Host { alpn, .. } = parse_client_hello_sni(&ch, &mut host) else { panic!() };
            assert!(!alpn.has_grease() && alpn.has_other() && !alpn.is_wisp_local());
        }

        // 5. NoSni still surfaces ALPN flags.
        let ch_nosni = build_ch(None, &build_alpn_ext(&[b"acme-tls/1"]));
        let SniParse::NoSni { alpn } = parse_client_hello_sni(&ch_nosni, &mut host) else { panic!() };
        assert!(alpn.is_present() && alpn.has_acme_tls1() && !alpn.is_wisp_local());

        // 6. Multi-record fragmentation directly across SNI and mid-"acme-tls/1" ALPN.
        let ch_acme = build_ch(Some(b"site.example.com"), &build_alpn_ext(&[b"acme-tls/1"]));
        let sni_mid = ch_acme.windows(4).position(|w| w == b"exam").unwrap() - 5 + 2;
        let alpn_mid = ch_acme.windows(4).position(|w| w == b"tls/").unwrap() - 5 + 2;
        let frag = split_records(&ch_acme, &[2, sni_mid, alpn_mid - 6, alpn_mid]);
        for i in 0..frag.len() {
            assert_eq!(parse_client_hello_sni(&frag[..i], &mut host), SniParse::NeedMore, "acme frag cut {i}");
        }
        let SniParse::Host { len, alpn } = parse_client_hello_sni(&frag, &mut host) else { panic!() };
        assert_eq!(&host[..len], b"site.example.com");
        assert!(alpn.has_acme_tls1() && !alpn.is_wisp_local());

        // 7. Malformed ALPN & duplicate extension smuggling -> fail closed (NotTls).
        let bad_exts: &[&[u8]] = &[
            &[0x00, 0x10, 0x00, 0x00],                                     // empty ALPN ext (el=0)
            &[0x00, 0x10, 0x00, 0x02, 0x00, 0x00],                         // empty protocol_name_list (list_len=0)
            &[0x00, 0x10, 0x00, 0x03, 0x00, 0x01, 0x00],                   // el=3 too short
            &[0x00, 0x10, 0x00, 0x04, 0x00, 0x02, 0x00, b'a'],             // zero-length ProtocolName
            &[0x00, 0x10, 0x00, 0x05, 0x00, 0x02, 0x01, b'a', 0x00],       // list_len != el - 2
            &[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x05, b'h', b'2'],       // plen overruns list
            &[0x00, 0x10, 0x00, 0x06, 0x00, 0x04, 0x02, b'h', b'2', 0x00], // trailing zero plen
            &[0x00, 0x00, 0x00, 0x02, 0x00, 0x00],                         // empty SNI list
        ];
        for bad in bad_exts {
            assert_eq!(parse_client_hello_sni(&build_ch(Some(b"a.test"), bad), &mut host), SniParse::NotTls, "bad ext {bad:02x?}");
        }
        // Duplicate ALPN extension (smuggling http/1.1 then h2) -> NotTls.
        let mut dup_alpn = build_alpn_ext(&[b"http/1.1"]);
        dup_alpn.extend_from_slice(&build_alpn_ext(&[b"h2"]));
        assert_eq!(parse_client_hello_sni(&build_ch(Some(b"a.test"), &dup_alpn), &mut host), SniParse::NotTls);
        // Duplicate SNI extension -> NotTls.
        let mut dup_sni = build_sni_ext(b"a.test");
        dup_sni.extend_from_slice(&build_sni_ext(b"b.test"));
        assert_eq!(parse_client_hello_sni(&build_ch_exts(&dup_sni), &mut host), SniParse::NotTls);
        // Truncated extension after SNI -> NotTls.
        assert_eq!(parse_client_hello_sni(&build_ch(Some(b"a.test"), &[0x00, 0x17, 0x00, 0x05, 0x01]), &mut host), SniParse::NotTls);
    }

    #[test]
    fn max_sni_peek_covers_16k_multi_record_client_hello() {
        let sni_ext = build_sni_ext(b"max-frag.example.com");
        // Base ClientHello body (before extensions): 2 (ver) + 32 (rand) + 1 (sid) + 4 (cs) + 2 (cm) + 2 (ext_len) = 43 bytes.
        // Add a padding extension (0x0015) so hs_len == MAX_SNI_RECORD (16384), logical size == 4 + 16384 = 16388.
        let pad_len = MAX_SNI_RECORD - 43 - sni_ext.len() - 4;
        let mut exts = sni_ext;
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&(pad_len as u16).to_be_bytes());
        exts.resize(exts.len() + pad_len, 0);
        let ch = build_ch_exts(&exts);
        assert_eq!(ch.len() - 5, 4 + MAX_SNI_RECORD);

        // Split across MAX_SNI_RECORDS (32) TLS records -> wire len == MAX_SNI_PEEK (> 5 + MAX_SNI_RECORD).
        let cuts: Vec<usize> = (1..MAX_SNI_RECORDS).map(|i| i * 512).collect();
        let frag = split_records(&ch, &cuts);
        assert_eq!(frag.len(), MAX_SNI_PEEK);
        assert!(frag.len() > 5 + MAX_SNI_RECORD);

        let mut host = [0u8; 255];
        let SniParse::Host { len, alpn } = parse_client_hello_sni(&frag, &mut host) else {
            panic!("expected Host for 16 KiB 32-record ClientHello");
        };
        assert_eq!(&host[..len], b"max-frag.example.com");
        assert_eq!(alpn, AlpnFlags::NONE);

        // 33 records exceeds MAX_SNI_RECORDS -> NotTls.
        let too_many_cuts: Vec<usize> = (1..=MAX_SNI_RECORDS).map(|i| i * 500).collect();
        let frag33 = split_records(&ch, &too_many_cuts);
        assert_eq!(parse_client_hello_sni(&frag33, &mut host), SniParse::NotTls);
    }
}
