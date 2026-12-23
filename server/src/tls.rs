//! Built-in pure-userspace TLS (v2 architecture spec §2.6):
//! `rustls 0.23` (`aws-lc-rs` provider: TLS 1.3 + PQ `X25519MLKEM768` + TLS 1.2, stateless tickets),
//! then in-place userspace record AEAD via CPU-matched `aws-lc-rs` (512-bit VAES-AVX512 / ARM64)
//! or `ring` (256-bit VAES-AVX2 on non-AVX512 x86_64), overridable via `--tls-crypto`.
//! Zero `tls.ko` / kTLS dependency; works on Linux 5.15+/6.8+/7.0+, Docker, macOS, and BSD.
//! Also here: SNI over several certificate pairs, SIGHUP reload, TLS 1.3 KeyUpdate, close_notify.

use std::io;
use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, RwLock};

use aws_lc_rs::aead as aws_aead;
use ring::aead as ring_aead;
use rustls::crypto::{aws_lc_rs as tls_provider, CryptoProvider};
use rustls::kernel::KernelConnection;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{
    ClientHello, NoServerSessionStorage, ParsedCertificate, ResolvesServerCert, ServerConnectionData,
    UnbufferedServerConnection,
};
use rustls::sign::CertifiedKey;
use rustls::unbuffered::{ConnectionState, EncodeError, EncodeTlsData};
use rustls::{ConnectionTrafficSecrets, HandshakeKind, ProtocolVersion, ServerConfig, SupportedCipherSuite};

use crate::config::{CipherOrder, Config, TlsCrypto, TlsTxZc};
use crate::core::blocks::{BlockChain, NIL_BLK};
use crate::core::stream::NIL;
use crate::io::sock::{self, ReadOutcome};

pub const REC_ALERT: u8 = 21;
pub const REC_HANDSHAKE: u8 = 22;
pub const REC_APPDATA: u8 = 23;
pub const TLS_MAX_PLAIN: usize = 16_384;
pub const TLS_MAX_WIRE_13: usize = 16_384 + 256;
pub const SMALL_CARRY_CAP: usize = 512;
pub const TLS_TX_SLOT_MAX: usize = 16_416;
pub const ALERT_UNEXPECTED_MSG: u8 = 10;
pub const ALERT_BAD_RECORD_MAC: u8 = 20;
pub const ALERT_RECORD_OVERFLOW: u8 = 22;
pub const ALERT_DECODE_ERROR: u8 = 50;
pub const ALERT_PROTOCOL_VERSION: u8 = 70;

const TLS_1_2: u16 = 0x0303;
const TLS_1_3: u16 = 0x0304;
const HEADER: usize = 5;
const MAX_RECORD: usize = 16_384 + 2048;
/// Socket reads per handshake step before yielding.
const READS_PER_STEP: usize = 16;
/// Stateless TLS 1.3 session tickets per full handshake (`aws-lc-rs` `Ticketer`; no server-side cache).
const TICKETS: usize = 2;

/// Connections closed after hitting `KEYUPDATE_BURST_CAP`.
pub static KEYUPDATE_CLOSES: AtomicU64 = AtomicU64::new(0);
/// `[successful SIGHUP reloads, failed reloads (old set kept)]`.
pub static RELOADS: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

fn record_len(h: &[u8]) -> Option<usize> {
    let len = u16::from_be_bytes([h[3], h[4]]) as usize;
    ((20..=23).contains(&h[0]) && h[1] == 3 && len <= MAX_RECORD).then_some(len)
}

fn cipher_rank(s: &SupportedCipherSuite) -> Option<usize> {
    let name = format!("{:?}", s.suite());
    ["AES_128_GCM", "AES_256_GCM", "CHACHA20_POLY1305"].iter().position(|n| name.contains(n))
}

fn proto_version(v: ProtocolVersion) -> Option<u16> {
    match v {
        ProtocolVersion::TLSv1_2 => Some(TLS_1_2),
        ProtocolVersion::TLSv1_3 => Some(TLS_1_3),
        _ => None,
    }
}

/// Read one DER TLV `(tag, value, rest)`. Rejects indefinite length and truncated input.
fn der_tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, r) = b.split_first()?;
    let (&b0, r) = r.split_first()?;
    let (len, r) = if b0 < 0x80 {
        (b0 as usize, r)
    } else {
        let n = (b0 & 0x7f) as usize;
        if n == 0 || n > 4 || r.len() < n {
            return None;
        }
        (r[..n].iter().fold(0usize, |a, &x| (a << 8) | x as usize), &r[n..])
    };
    (r.len() >= len).then(|| (tag, &r[..len], &r[len..]))
}

/// Extract lowercase DNS names from an end-entity X.509 DER cert once at load time.
/// Returns `(names, is_san)` so SAN certs always take precedence over CN-only certs.
fn extract_cert_names(der: &[u8]) -> (Vec<String>, bool) {
    let push = |out: &mut Vec<String>, b: &[u8]| {
        if let Some(s) = std::str::from_utf8(b).ok().map(|s| s.trim_end_matches('.')).filter(|s| !s.is_empty()) {
            out.push(s.to_ascii_lowercase());
        }
    };
    let Some((0x30, cert, _)) = der_tlv(der) else { return (Vec::new(), false) };
    let Some((0x30, tbs, _)) = der_tlv(cert) else { return (Vec::new(), false) };
    let Some((tag, _, mut rest)) = der_tlv(tbs) else { return (Vec::new(), false) };
    if tag == 0xA0 {
        let Some((_, _, r)) = der_tlv(rest) else { return (Vec::new(), false) };
        rest = r;
    }
    let mut subject = None;
    for i in 0..5 {
        let Some((t, v, r)) = der_tlv(rest) else { return (Vec::new(), false) };
        if i == 3 && t == 0x30 {
            subject = Some(v); // signature, issuer, validity, subject, spki
        }
        rest = r;
    }
    let mut out = Vec::new();
    while let Some((t, v, r)) = der_tlv(rest) {
        rest = r;
        let Some((0x30, mut exts, _)) = (t == 0xA3).then(|| der_tlv(v)).flatten() else { continue };
        while let Some((0x30, ext, er)) = der_tlv(exts) {
            exts = er;
            let Some((0x06, [0x55, 0x1D, 0x11], er2)) = der_tlv(ext) else { continue }; // OID 2.5.29.17 SAN
            let Some((et, ev, er3)) = der_tlv(er2) else { continue };
            let ev = if et == 0x01 {
                match der_tlv(er3) {
                    Some((0x04, v2, _)) => v2,
                    _ => continue,
                }
            } else if et == 0x04 {
                ev
            } else {
                continue;
            };
            let Some((0x30, mut gns, _)) = der_tlv(ev) else { continue };
            while let Some((gt, gv, gr)) = der_tlv(gns) {
                gns = gr;
                if gt == 0x82 {
                    push(&mut out, gv);
                }
            }
        }
    }
    if !out.is_empty() {
        return (out, true);
    }
    let Some(mut sub) = subject else { return (out, false) };
    while let Some((0x31, mut rdn, sr)) = der_tlv(sub) {
        sub = sr;
        while let Some((0x30, ava, rr)) = der_tlv(rdn) {
            rdn = rr;
            if let Some((0x06, [0x55, 0x04, 0x03], vr)) = der_tlv(ava) {
                if let Some((vt, vv, _)) = der_tlv(vr) {
                    if matches!(vt, 0x0C | 0x13 | 0x16) {
                        push(&mut out, vv);
                    }
                }
            }
        }
    }
    (out, false)
}

/// Case-insensitive exact or single-label wildcard DNS match (zero allocation).
fn dns_matches(pattern: &str, sni: &str) -> bool {
    let sni = sni.trim_end_matches('.');
    let Some(suffix) = pattern.strip_prefix("*.") else { return sni.eq_ignore_ascii_case(pattern) };
    if !suffix.contains('.') || sni.len() <= suffix.len() + 1 {
        return false;
    }
    let (split, b) = (sni.len() - suffix.len() - 1, sni.as_bytes());
    b[split] == b'.' && b[split + 1..].eq_ignore_ascii_case(suffix.as_bytes()) && !b[..split].contains(&b'.')
}

#[derive(Debug)]
struct CertEntry {
    key: Arc<CertifiedKey>,
    names: Vec<String>,
    is_san: bool,
}

fn load_pair(cert: &str, key: &str, provider: &CryptoProvider) -> Result<CertEntry, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .and_then(|it| it.collect::<Result<_, _>>())
        .map_err(|e| format!("--tls-cert {cert}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("--tls-cert {cert}: no certificate found"));
    }
    let der = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("--tls-key {key}: {e}"))?;
    let ck = CertifiedKey::from_der(certs, der, provider).map_err(|e| format!("--tls-cert {cert} / --tls-key {key}: {e}"))?;
    let ee = ck.end_entity_cert().map_err(|e| format!("--tls-cert {cert}: {e}"))?;
    ParsedCertificate::try_from(ee).map_err(|e| format!("--tls-cert {cert}: {e}"))?;
    let (names, is_san) = extract_cert_names(ee.as_ref());
    Ok(CertEntry { key: Arc::new(ck), names, is_san })
}

/// The certificate set, one pair per `--tls-cert`/`--tls-key` in flag order, swapped whole on SIGHUP.
#[derive(Debug)]
struct Certs(RwLock<Vec<CertEntry>>);

impl ResolvesServerCert for Certs {
    /// Single-cert fast path skips SNI/X.509 work; multi-cert prefers pre-cached SAN over CN fallback, else first pair.
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let set = self.0.read().unwrap_or_else(|e| e.into_inner());
        if set.len() > 1 {
            if let Some(sni) = hello.server_name() {
                let hit = |san: bool| set.iter().find(|e| e.is_san == san && e.names.iter().any(|p| dns_matches(p, sni)));
                if let Some(e) = hit(true).or_else(|| hit(false)) {
                    return Some(Arc::clone(&e.key));
                }
            }
        }
        set.first().map(|e| Arc::clone(&e.key))
    }
}

/// Resolved per-record AEAD backend selected once at startup by `--tls-crypto`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadBackend { AwsLc, Ring }

impl AeadBackend {
    pub const fn as_str(self) -> &'static str {
        match self { Self::AwsLc => "aws-lc", Self::Ring => "ring" }
    }
}

/// Resolve `--tls-crypto auto|aws-lc|ring` against runtime CPU features.
/// `aws-lc-sys 0.47` enables 512-bit VAES only when F+DQ+BW+VL+VAES+VPCLMULQDQ are all present and lacks a
/// 256-bit VAES-AVX2 kernel, so x86_64 CPUs with VAES+VPCLMULQDQ+AVX2 but incomplete/absent AVX-512 (e.g.
/// Zen 3 Milan, Alder/Raptor/Arrow Lake) select `ring`'s VAES-AVX2 kernel; all other hosts select `aws-lc`.
/// Re-measure when bumping `aws-lc-sys` (upstream VAES-AVX2 tracking: aws/aws-lc#2283).
pub fn resolve_aead_backend(mode: TlsCrypto) -> AeadBackend {
    match mode {
        TlsCrypto::AwsLc => AeadBackend::AwsLc,
        TlsCrypto::Ring => AeadBackend::Ring,
        TlsCrypto::Auto => {
            #[cfg(target_arch = "x86_64")]
            if std::is_x86_feature_detected!("vaes")
                && std::is_x86_feature_detected!("vpclmulqdq")
                && std::is_x86_feature_detected!("avx2")
                && !(std::is_x86_feature_detected!("avx512f")
                    && std::is_x86_feature_detected!("avx512dq")
                    && std::is_x86_feature_detected!("avx512bw")
                    && std::is_x86_feature_detected!("avx512vl"))
            {
                return AeadBackend::Ring;
            }
            AeadBackend::AwsLc
        }
    }
}

/// Static two-backend AEAD key (zero `dyn`, zero hot-path allocations; preserved across TLS 1.3 KeyUpdate).
pub enum AeadKey {
    AwsLc(aws_aead::LessSafeKey),
    Ring(Box<ring_aead::LessSafeKey>),
}

impl AeadKey {
    #[inline(always)]
    pub fn backend(&self) -> AeadBackend {
        match self { Self::AwsLc(_) => AeadBackend::AwsLc, Self::Ring(_) => AeadBackend::Ring }
    }

    #[inline(always)]
    fn seal_separate(&self, nonce: [u8; 12], aad: &[u8], in_out: &mut [u8]) -> Option<[u8; 16]> {
        match self {
            Self::AwsLc(k) => k.seal_in_place_separate_tag(aws_aead::Nonce::assume_unique_for_key(nonce), aws_aead::Aad::from(aad), in_out).ok().and_then(|t| t.as_ref().try_into().ok()),
            Self::Ring(k) => k.seal_in_place_separate_tag(ring_aead::Nonce::assume_unique_for_key(nonce), ring_aead::Aad::from(aad), in_out).ok().and_then(|t| t.as_ref().try_into().ok()),
        }
    }

    #[inline(always)]
    fn open<'a>(&self, nonce: [u8; 12], aad: &[u8], in_out: &'a mut [u8]) -> Option<&'a [u8]> {
        match self {
            Self::AwsLc(k) => k.open_in_place(aws_aead::Nonce::assume_unique_for_key(nonce), aws_aead::Aad::from(aad), in_out).ok().map(|p| &*p),
            Self::Ring(k) => k.open_in_place(ring_aead::Nonce::assume_unique_for_key(nonce), ring_aead::Aad::from(aad), in_out).ok().map(|p| &*p),
        }
    }
}

/// Process-wide TLS state, shared by every worker.
pub struct TlsServer {
    pub config: Arc<ServerConfig>,
    pub aead: AeadBackend,
    pairs: Vec<(String, String)>,
    provider: Arc<CryptoProvider>,
    certs: Arc<Certs>,
    passthrough: bool,
    /// Startup banner lines for the TLS subsystem.
    pub banner: String,
}

impl TlsServer {
    /// Load every certificate pair and build the pure-userspace TLS server configuration.
    /// Err = operator message (exit 1).
    pub fn new(cfg: &Config) -> Result<Self, String> {
        let mut provider = tls_provider::default_provider();
        let aead = resolve_aead_backend(cfg.tls_crypto);
        let pairs: Vec<_> = cfg.tls_cert.iter().cloned().zip(cfg.tls_key.iter().cloned()).collect();
        let set = pairs.iter().map(|(c, k)| load_pair(c, k, &provider)).collect::<Result<Vec<_>, _>>()?;
        provider.cipher_suites.retain(|s| proto_version(s.version().version).is_some() && cipher_rank(s).is_some());
        let server_order = cfg.tls_cipher_order == CipherOrder::Server;
        if server_order {
            // AES-128-GCM > AES-256-GCM > ChaCha20: AES-GCM runs ~1.7-2x ChaCha20, AES-128 slightly ahead.
            provider.cipher_suites.sort_by_key(cipher_rank);
        }
        let any_names = set.iter().any(|e| !e.names.is_empty());
        let provider = Arc::new(provider);
        let certs = Arc::new(Certs(RwLock::new(set)));
        let mut sc = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| format!("tls: {e}"))?
            .with_no_client_auth()
            .with_cert_resolver(certs.clone());
        sc.ignore_client_order = server_order;
        sc.alpn_protocols = vec![b"http/1.1".to_vec()];
        sc.enable_secret_extraction = true;
        sc.send_tls13_tickets = TICKETS;
        sc.ticketer = tls_provider::Ticketer::new().map_err(|e| format!("tls: ticketer: {e}"))?;
        sc.session_storage = Arc::new(NoServerSessionStorage {});
        let suites = provider.cipher_suites.iter().map(|s| format!("{:?}", s.suite())).collect::<Vec<_>>().join(",");
        let mut banner = format!(
            "  tls           userspace (aead={}, mode={}), {} pair(s), {} cipher order: {suites}",
            aead.as_str(),
            cfg.tls_crypto.as_str(),
            pairs.len(),
            if server_order { "server" } else { "client" }
        );
        if cfg.sni_passthrough.is_some() && !any_names {
            banner.push_str("\nwarning: tls: --sni-passthrough enabled but loaded cert(s) have no DNS SAN/CN: all clients will be forwarded");
        }
        Ok(Self { config: Arc::new(sc), aead, pairs, provider, certs, passthrough: cfg.sni_passthrough.is_some(), banner })
    }

    /// Re-read every pair. All or nothing: on any error the current set stays. Ok = pairs now in use.
    pub fn reload(&self) -> Result<usize, String> {
        let r = self.pairs.iter().map(|(c, k)| load_pair(c, k, &self.provider)).collect::<Result<Vec<_>, _>>();
        RELOADS[r.is_err() as usize].fetch_add(1, Relaxed);
        let set = r?;
        let n = set.len();
        if self.passthrough && !set.iter().any(|e| !e.names.is_empty()) {
            crate::log!(crate::log::Level::Warn, "tls reload: --sni-passthrough enabled but loaded cert(s) have no DNS SAN/CN");
        }
        *self.certs.0.write().unwrap_or_else(|e| e.into_inner()) = set;
        Ok(n)
    }

    /// True iff `sni` matches any configured cert's cached SAN or CN pattern (exact or single-label wildcard).
    pub fn matches_sni(&self, sni: &str) -> bool {
        let set = self.certs.0.read().unwrap_or_else(|e| e.into_inner());
        set.iter().any(|e| e.names.iter().any(|p| dns_matches(p, sni)))
    }
}

/// Conservative per-key AES-GCM TX record budget (RFC 8446 §5.5: 2^24 records minus 4096 margin).
pub const AES_GCM_TX_LIMIT: u64 = (1 << 24) - 4096;
/// Max client TLS 1.3 KeyUpdates without `KEYUPDATE_MIN_DATA` bytes of intervening application data.
pub const KEYUPDATE_BURST_CAP: u8 = 4;
pub const KEYUPDATE_MIN_DATA: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsProto {
    Tls13,
    Tls12Gcm,
    Tls12ChaCha,
}

impl TlsProto {
    #[inline(always)]
    pub const fn tx_hdr_len(self) -> usize {
        match self { Self::Tls13 | Self::Tls12ChaCha => 5, Self::Tls12Gcm => 13 }
    }
    #[inline(always)]
    pub const fn tx_trl_len(self) -> usize {
        match self { Self::Tls13 => 17, Self::Tls12Gcm | Self::Tls12ChaCha => 16 }
    }
    #[inline(always)]
    pub const fn tx_slot_stride(self) -> usize {
        self.tx_hdr_len() + TLS_MAX_PLAIN + self.tx_trl_len()
    }
}

#[inline(always)]
fn xor_nonce(mut iv: [u8; 12], seq: u64) -> [u8; 12] {
    for (d, b) in iv[4..12].iter_mut().zip(seq.to_be_bytes()) { *d ^= b; }
    iv
}

#[inline(always)]
fn write_rec_hdr(slot: &mut [u8], typ: u8, wire_len: usize) {
    slot[..5].copy_from_slice(&[typ, 0x03, 0x03, (wire_len >> 8) as u8, wire_len as u8]);
}

#[inline(always)]
fn tls12_aad(seq: u64, hdr3: [u8; 3], plain_len: usize) -> [u8; 13] {
    let mut aad = [0u8; 13];
    aad[..8].copy_from_slice(&seq.to_be_bytes());
    aad[8..11].copy_from_slice(&hdr3);
    aad[11..13].copy_from_slice(&(plain_len as u16).to_be_bytes());
    aad
}

#[inline]
fn decode_alert(b: &[u8]) -> RxRecord {
    if b.len() != 2 { RxRecord::Fatal { alert: Some(ALERT_DECODE_ERROR) } }
    else if b[0] == 1 && b[1] == 0 { RxRecord::CloseNotify }
    else { RxRecord::Abort }
}

fn make_aead_key(backend: AeadBackend, alg_id: u8, key_b: &[u8]) -> io::Result<AeadKey> {
    let err = || io::Error::new(io::ErrorKind::InvalidInput, "TLS key length");
    match backend {
        AeadBackend::AwsLc => {
            let alg = match alg_id { 0 => &aws_aead::AES_128_GCM, 1 => &aws_aead::AES_256_GCM, 2 => &aws_aead::CHACHA20_POLY1305, _ => return Err(err()) };
            Ok(AeadKey::AwsLc(aws_aead::LessSafeKey::new(aws_aead::UnboundKey::new(alg, key_b).map_err(|_| err())?)))
        }
        AeadBackend::Ring => {
            let alg = match alg_id { 0 => &ring_aead::AES_128_GCM, 1 => &ring_aead::AES_256_GCM, 2 => &ring_aead::CHACHA20_POLY1305, _ => return Err(err()) };
            Ok(AeadKey::Ring(Box::new(ring_aead::LessSafeKey::new(ring_aead::UnboundKey::new(alg, key_b).map_err(|_| err())?))))
        }
    }
}

fn make_key_iv(backend: AeadBackend, version: u16, s: &ConnectionTrafficSecrets) -> io::Result<(AeadKey, [u8; 12], TlsProto, bool)> {
    let (alg_id, key_b, iv_b, proto, aes_gcm) = match s {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (0u8, key.as_ref(), iv.as_ref(), if version == TLS_1_3 { TlsProto::Tls13 } else { TlsProto::Tls12Gcm }, true),
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (1u8, key.as_ref(), iv.as_ref(), if version == TLS_1_3 { TlsProto::Tls13 } else { TlsProto::Tls12Gcm }, true),
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (2u8, key.as_ref(), iv.as_ref(), if version == TLS_1_3 { TlsProto::Tls13 } else { TlsProto::Tls12ChaCha }, false),
        _ => return Err(io::Error::new(io::ErrorKind::Unsupported, "cipher not supported")),
    };
    let iv: [u8; 12] = iv_b.try_into().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "TLS iv length"))?;
    Ok((make_aead_key(backend, alg_id, key_b)?, iv, proto, aes_gcm))
}

/// Validate a 5-byte post-handshake TLS outer record header. Returns `Ok(wire_len)` or `Err(alert_code)`.
#[inline(always)]
pub fn validate_rx_hdr(h: &[u8; 5], proto: TlsProto) -> Result<usize, u8> {
    if h[1] != 0x03 || h[2] != 0x03 {
        return Err(ALERT_PROTOCOL_VERSION);
    }
    let wire_len = u16::from_be_bytes([h[3], h[4]]) as usize;
    match proto {
        TlsProto::Tls13 => {
            if h[0] != REC_APPDATA { return Err(ALERT_UNEXPECTED_MSG); }
            if wire_len > TLS_MAX_WIRE_13 { return Err(ALERT_RECORD_OVERFLOW); }
            if wire_len < 17 { return Err(ALERT_DECODE_ERROR); }
            Ok(wire_len)
        }
        TlsProto::Tls12Gcm | TlsProto::Tls12ChaCha => {
            if !matches!(h[0], REC_ALERT | REC_HANDSHAKE | REC_APPDATA) { return Err(ALERT_UNEXPECTED_MSG); }
            let overhead = if proto == TlsProto::Tls12Gcm { 24 } else { 16 };
            if wire_len < overhead { return Err(ALERT_DECODE_ERROR); }
            if wire_len > TLS_MAX_PLAIN + overhead { return Err(ALERT_RECORD_OVERFLOW); }
            Ok(wire_len)
        }
    }
}

/// Outcome of decrypting one complete TLS record in place.
#[derive(Debug, PartialEq, Eq)]
pub enum RxRecord {
    AppData { off: usize, end: usize },
    KeyUpdate { owe: bool },
    CloseNotify,
    Abort,
    Fatal { alert: Option<u8> },
}

/// Userspace TLS RX state, including partial-record carry and `SO_RCVLOWAT` tracking.
pub struct UserRx {
    pub key: AeadKey,
    pub iv: [u8; 12],
    pub seq: u64,
    pub proto: TlsProto,
    pub ct_small: u32,
    pub ct_blk: u32,
    pub ct_have: u16,
    pub ct_need: u16,
    pub ct_since_ms: u32,
    pub partial_wakeups: u8,
    pub rcvlowat_val: u16,
    pub kernel_hold: bool,
}

impl UserRx {
    fn new(key: AeadKey, iv: [u8; 12], seq: u64, proto: TlsProto) -> Self {
        Self {
            key, iv, seq, proto, ct_small: NIL, ct_blk: NIL_BLK, ct_have: 0, ct_need: 0,
            ct_since_ms: 0, partial_wakeups: 0, rcvlowat_val: 1, kernel_hold: false,
        }
    }
}

/// One in-flight `MSG_ZEROCOPY` TX buffer awaiting its `sk_zckey` completion via `MSG_ERRQUEUE`.
pub struct ZcInflight { pub id: u32, pub sent_ms: u64, pub buf: sock::ZcBuf }

/// Per-connection `MSG_ZEROCOPY` TX tracker (0 heap bytes when unused/empty).
#[derive(Default)]
pub struct ZcTx { pub inflight: Vec<ZcInflight>, pub next_id: u32, pub sends_since_drain: u8, pub copied_streak: u8 }

impl ZcTx {
    /// Reclaim every in-flight buffer whose `id` lies in wrapping range `lo..=hi` (preserving FIFO order).
    pub fn complete_range(&mut self, lo: u32, hi: u32, mut on_done: impl FnMut(sock::ZcBuf)) -> usize {
        let span = hi.wrapping_sub(lo);
        if span >= 0x8000_0000 { return 0; }
        let (mut done, mut i) = (0usize, 0usize);
        while i < self.inflight.len() {
            if self.inflight[i].id.wrapping_sub(lo) <= span { on_done(self.inflight.remove(i).buf); done += 1; }
            else { i += 1; }
        }
        done
    }

    /// Track consecutive `SO_EE_CODE_ZEROCOPY_COPIED` completions; returns `true` once `limit` is reached.
    #[inline]
    pub fn record_completion(&mut self, copied: bool, done: usize, limit: u8) -> bool {
        if copied {
            self.copied_streak = self.copied_streak.saturating_add(done.max(1).min(u8::MAX as usize) as u8);
            self.copied_streak >= limit
        } else {
            self.copied_streak = 0;
            false
        }
    }
}

/// Startup resolution of `--tls-tx-zerocopy auto|on|off` against engine, kernel, memory budget, and `RLIMIT_MEMLOCK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZcResolution { pub enabled: bool, pub worker_slots: usize, pub warn: Option<&'static str> }

/// Minimum per-worker slot count for scaled finite-memlock `auto` `MSG_ZEROCOPY`.
const ZC_AUTO_MIN_SLOTS: usize = 4;

/// Pure startup gate for `MSG_ZEROCOPY` (`auto` silently disables whenever unsafe or tight; `on` warns).
#[allow(clippy::too_many_arguments)]
pub fn resolve_tls_tx_zc(
    mode: TlsTxZc, engine_zc: bool, so_zc_ok: bool, cap_ipc_lock: bool,
    memlock_soft: u64, workers: usize, worker_slots: usize, slot_bytes: usize,
) -> ZcResolution {
    let off = ZcResolution { enabled: false, worker_slots: 0, warn: None };
    if mode == TlsTxZc::Off { return off; }
    if !engine_zc { return ZcResolution { warn: (mode == TlsTxZc::On).then_some("--tls-tx-zerocopy on ignored: requires Linux epoll engine"), ..off }; }
    if !so_zc_ok { return ZcResolution { warn: (mode == TlsTxZc::On).then_some("--tls-tx-zerocopy on ignored: kernel rejected SO_ZEROCOPY"), ..off }; }
    if worker_slots == 0 { return ZcResolution { warn: (mode == TlsTxZc::On).then_some("--tls-tx-zerocopy on ignored: memory budget per worker too small"), ..off }; }
    const MEMLOCK_FLOOR: u64 = 16 * 1024 * 1024;
    let per_slot_all = (workers.max(1) as u64).saturating_mul((slot_bytes as u64).saturating_add(65_536)).saturating_mul(2);
    let need = per_slot_all.saturating_mul(worker_slots as u64).max(MEMLOCK_FLOOR);
    if cap_ipc_lock || memlock_soft == u64::MAX || memlock_soft >= need {
        ZcResolution { enabled: true, worker_slots, warn: None }
    } else if mode == TlsTxZc::Auto {
        if memlock_soft < MEMLOCK_FLOOR { return off; }
        let scaled = (memlock_soft / per_slot_all).min(worker_slots as u64) as usize;
        if scaled >= ZC_AUTO_MIN_SLOTS { ZcResolution { enabled: true, worker_slots: scaled, warn: None } } else { off }
    } else {
        ZcResolution { enabled: true, worker_slots, warn: Some("--tls-tx-zerocopy on: RLIMIT_MEMLOCK is tight; may fall back via ENOBUFS (raise LimitMEMLOCK or --ulimit memlock=-1)") }
    }
}

/// Userspace TLS TX state with RFC 8446 §5.5 AES-GCM record budget and partial-send ciphertext tail.
pub struct UserTx {
    pub key: AeadKey,
    pub iv: [u8; 12],
    pub seq: u64,
    pub explicit_ctr: u64,
    pub proto: TlsProto,
    pub aes_gcm: bool,
    pub tx_left: u64,
    pub ct_tail: BlockChain,
    pub zc: ZcTx,
}

impl UserTx {
    fn new(key: AeadKey, iv: [u8; 12], seq: u64, proto: TlsProto, aes_gcm: bool) -> Self {
        let explicit_ctr = u64::from_be_bytes(iv[4..12].try_into().unwrap()).wrapping_add(seq);
        Self { key, iv, seq, explicit_ctr, proto, aes_gcm, tx_left: AES_GCM_TX_LIMIT, ct_tail: BlockChain::EMPTY, zc: ZcTx::default() }
    }

    /// True when TLS 1.3 AES-GCM approaches its RFC 8446 §5.5 record limit and should emit a server KeyUpdate(0).
    #[inline]
    pub fn needs_tx_rekey(&self) -> bool {
        self.proto == TlsProto::Tls13 && self.aes_gcm && self.tx_left <= (1 << 20)
    }

    /// Encrypt `plain_len` bytes sitting at `slot[hdr_len..hdr_len + plain_len]` strictly in place.
    /// Returns `Some(total_wire_len)` or `None` if AES-GCM TX record budget or seq limit exhausted.
    #[inline]
    pub fn seal_slot(&mut self, typ: u8, slot: &mut [u8], plain_len: usize) -> Option<usize> {
        debug_assert!(plain_len <= TLS_MAX_PLAIN);
        if self.aes_gcm {
            if self.tx_left == 0 {
                return None;
            }
            self.tx_left -= 1;
        }
        let next_seq = self.seq.checked_add(1)?;
        let wire_len = match self.proto {
            TlsProto::Tls13 => {
                let wire_len = plain_len + 1 + 16;
                write_rec_hdr(slot, REC_APPDATA, wire_len);
                slot[5 + plain_len] = typ;
                let (hdr, body) = slot.split_at_mut(5);
                let tag = self.key.seal_separate(xor_nonce(self.iv, self.seq), hdr, &mut body[..plain_len + 1])?;
                body[plain_len + 1..wire_len].copy_from_slice(&tag);
                wire_len
            }
            TlsProto::Tls12Gcm | TlsProto::Tls12ChaCha => {
                let gcm = self.proto == TlsProto::Tls12Gcm;
                let (off, wire_len) = if gcm { (13usize, 8 + plain_len + 16) } else { (5, plain_len + 16) };
                write_rec_hdr(slot, typ, wire_len);
                let nonce_b = if gcm {
                    let exp = self.explicit_ctr.to_be_bytes();
                    self.explicit_ctr = self.explicit_ctr.wrapping_add(1);
                    slot[5..13].copy_from_slice(&exp);
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(&self.iv[..4]);
                    n[4..12].copy_from_slice(&exp);
                    n
                } else {
                    xor_nonce(self.iv, self.seq)
                };
                let aad = tls12_aad(self.seq, [typ, 0x03, 0x03], plain_len);
                let tag = self.key.seal_separate(nonce_b, &aad, &mut slot[off..off + plain_len])?;
                slot[off + plain_len..off + plain_len + 16].copy_from_slice(&tag);
                wire_len
            }
        };
        self.seq = next_seq;
        Some(5 + wire_len)
    }
}

/// Active pure-userspace TLS session living off `Conn` in `Worker::tls_sess`.
pub struct UserSession {
    pub kernel: Option<Box<KernelConnection<ServerConnectionData>>>,
    pub rx: UserRx,
    pub tx: UserTx,
    pub ku_burst: u8,
    pub rx_since_ku: u64,
}

impl UserSession {
    /// Decrypt one complete wire TLS record `rec[0..5 + wire_len]` strictly in place.
    #[inline]
    pub fn decrypt_record(&mut self, rec: &mut [u8]) -> RxRecord {
        let hdr: [u8; 5] = rec[..5].try_into().unwrap();
        let wire_len = rec.len() - 5;
        let Some(next_seq) = self.rx.seq.checked_add(1) else {
            return RxRecord::Fatal { alert: None };
        };
        match self.rx.proto {
            TlsProto::Tls13 => {
                let Some(plain) = self.rx.key.open(xor_nonce(self.rx.iv, self.rx.seq), &hdr, &mut rec[5..]) else {
                    return RxRecord::Fatal { alert: Some(ALERT_BAD_RECORD_MAC) };
                };
                self.rx.seq = next_seq;
                // RFC 8446 §5.4: TLSInnerPlaintext (content + content_type + zeros) MUST NOT exceed 2^14 + 1.
                if plain.len() > TLS_MAX_PLAIN + 1 {
                    return RxRecord::Fatal { alert: Some(ALERT_RECORD_OVERFLOW) };
                }
                let mut end = plain.len();
                while end > 0 && plain[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 {
                    return RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) };
                }
                let inner_type = plain[end - 1];
                let content_len = end - 1;
                match inner_type {
                    REC_APPDATA => RxRecord::AppData { off: 5, end: 5 + content_len },
                    REC_HANDSHAKE => {
                        if content_len == 5 && plain[..4] == [24, 0, 0, 1] && plain[4] <= 1 {
                            if self.ku_burst >= KEYUPDATE_BURST_CAP {
                                KEYUPDATE_CLOSES.fetch_add(1, Relaxed);
                                return RxRecord::Fatal { alert: None };
                            }
                            let owe = plain[4] == 1;
                            let Some(Ok((new_seq, new_sec))) = self.kernel.as_mut().map(|k| k.update_rx_secret()) else {
                                return RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) };
                            };
                            let Ok((new_key, new_iv, _, _)) = make_key_iv(self.rx.key.backend(), TLS_1_3, &new_sec) else {
                                return RxRecord::Fatal { alert: None };
                            };
                            self.rx.key = new_key;
                            self.rx.iv = new_iv;
                            self.rx.seq = new_seq;
                            let _ = ku_admit(&mut self.ku_burst);
                            RxRecord::KeyUpdate { owe }
                        } else {
                            // Reject client-sent NewSessionTicket, fragmented KeyUpdate, post-HS auth.
                            RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) }
                        }
                    }
                    REC_ALERT => decode_alert(&plain[..content_len]),
                    _ => RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) },
                }
            }
            TlsProto::Tls12Gcm | TlsProto::Tls12ChaCha => {
                let gcm = self.rx.proto == TlsProto::Tls12Gcm;
                let (off, overhead) = if gcm { (13usize, 24usize) } else { (5, 16) };
                let nonce_b = if gcm {
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(&self.rx.iv[..4]);
                    n[4..12].copy_from_slice(&rec[5..13]);
                    n
                } else {
                    xor_nonce(self.rx.iv, self.rx.seq)
                };
                let aad = tls12_aad(self.rx.seq, [hdr[0], hdr[1], hdr[2]], wire_len - overhead);
                let Some(plain) = self.rx.key.open(nonce_b, &aad, &mut rec[off..]) else {
                    return RxRecord::Fatal { alert: Some(ALERT_BAD_RECORD_MAC) };
                };
                self.rx.seq = next_seq;
                let len = plain.len();
                match hdr[0] {
                    REC_APPDATA => RxRecord::AppData { off, end: off + len },
                    REC_ALERT => decode_alert(&rec[off..off + len]),
                    _ => RxRecord::Fatal { alert: None }, // TLS 1.2 renegotiation unsupported
                }
            }
        }
    }

    /// Encrypt `KeyUpdate(0)` under the old TX key into `out`, then rotate the TX key.
    pub fn seal_and_rotate_tx_key_update(&mut self, out: &mut [u8; 64]) -> io::Result<usize> {
        let hdr = self.tx.proto.tx_hdr_len();
        out[hdr..hdr + 5].copy_from_slice(&[24, 0, 0, 1, 0]);
        let wire = self.tx.seal_slot(REC_HANDSHAKE, out, 5).ok_or_else(|| io::Error::other("TX key limit"))?;
        let (new_seq, new_sec) = self.kernel.as_mut()
            .ok_or_else(|| io::Error::other("no TLS 1.3 key schedule"))?
            .update_tx_secret().map_err(io::Error::other)?;
        let (new_key, new_iv, _, _) = make_key_iv(self.tx.key.backend(), TLS_1_3, &new_sec)?;
        self.tx.key = new_key;
        self.tx.iv = new_iv;
        self.tx.seq = new_seq;
        if self.tx.aes_gcm {
            self.tx.tx_left = AES_GCM_TX_LIMIT;
        }
        Ok(wire)
    }

    /// Encrypt a 2-byte TLS alert `[level, code]` into `out`.
    pub fn seal_alert(&mut self, level: u8, code: u8, out: &mut [u8; 64]) -> Option<usize> {
        let hdr = self.tx.proto.tx_hdr_len();
        out[hdr] = level;
        out[hdr + 1] = code;
        self.tx.seal_slot(REC_ALERT, out, 2)
    }

    #[cfg(test)]
    pub fn new_test_tls13(key: &[u8; 16], iv: [u8; 12]) -> (Self, UserTx) {
        let be = resolve_aead_backend(TlsCrypto::Auto);
        let rx_k = make_aead_key(be, 0, key).unwrap();
        let tx_k = make_aead_key(be, 0, key).unwrap();
        let cli_tx_k = make_aead_key(be, 0, key).unwrap();
        let sess = Self {
            kernel: None,
            rx: UserRx::new(rx_k, iv, 0, TlsProto::Tls13),
            tx: UserTx::new(tx_k, iv, 0, TlsProto::Tls13, true),
            ku_burst: 0,
            rx_since_ku: 0,
        };
        let cli_tx = UserTx::new(cli_tx_k, iv, 0, TlsProto::Tls13, true);
        (sess, cli_tx)
    }
}

/// A client's TLS state in the worker slab: in-progress handshake or active userspace TLS session.
pub enum Session {
    Hs(Box<Handshake>),
    User(Box<UserSession>),
}

impl Session {
    /// Replenish KeyUpdate burst allowance after receiving application data (1 slot per `KEYUPDATE_MIN_DATA`).
    #[inline]
    pub fn rx_account(&mut self, n: usize) {
        if let Self::User(u) = self {
            ku_replenish(&mut u.ku_burst, &mut u.rx_since_ku, n);
        }
    }
}

#[inline]
fn ku_admit(ku_burst: &mut u8) -> bool {
    if *ku_burst >= KEYUPDATE_BURST_CAP {
        return false;
    }
    *ku_burst += 1;
    true
}

#[inline]
fn ku_replenish(ku_burst: &mut u8, rx_since_ku: &mut u64, n: usize) {
    if *ku_burst > 0 {
        let tot = rx_since_ku.saturating_add(n as u64);
        let drop = (tot / KEYUPDATE_MIN_DATA).min(*ku_burst as u64) as u8;
        *ku_burst -= drop;
        *rx_since_ku = if *ku_burst == 0 { 0 } else { tot % KEYUPDATE_MIN_DATA };
    }
}

pub struct Handshake {
    conn: UnbufferedServerConnection,
    aead: AeadBackend,
    rbuf: Vec<u8>,
    rlen: usize,
    kept: usize,
    out: Vec<u8>,
    sent: usize,
    done: bool,
    failed: bool,
}

/// Outcome of one handshake step.
#[derive(Debug, PartialEq, Eq)]
pub enum Drive { Wait, WaitOut, Yield, Done, Close, Fail }

enum Step { More, Done, Close, Fail }

/// Result of a completed handshake: active `Session`, any post-Finished ciphertext read ahead, and flags.
pub struct Done {
    pub session: Session,
    pub leftover: Vec<u8>,
    pub tls13: bool,
    pub resumed: bool,
}

fn encode(e: &mut EncodeTlsData<'_, ServerConnectionData>, out: &mut Vec<u8>) -> bool {
    let (start, mut room) = (out.len(), 4096);
    loop {
        out.resize(start + room, 0);
        match e.encode(&mut out[start..]) {
            Ok(n) => { out.truncate(start + n); return true; }
            Err(EncodeError::InsufficientSize(s)) if s.required_size > room => room = s.required_size,
            Err(_) => { out.truncate(start); return false; }
        }
    }
}

impl Handshake {
    pub fn new(config: &Arc<ServerConfig>, aead: AeadBackend) -> Option<Box<Self>> {
        Self::with_prefix(config, aead, &[])
    }

    /// Start a handshake with bytes already consumed from the socket (e.g., split ClientHello after SNI peek).
    pub fn with_prefix(config: &Arc<ServerConfig>, aead: AeadBackend, prefix: &[u8]) -> Option<Box<Self>> {
        let conn = UnbufferedServerConnection::new(Arc::clone(config)).ok()?;
        let mut rbuf = vec![0; prefix.len().max(2048)];
        rbuf[..prefix.len()].copy_from_slice(prefix);
        Some(Box::new(Self { conn, aead, rbuf, rlen: prefix.len(), kept: 0, out: Vec::new(), sent: 0, done: false, failed: false }))
    }

    #[inline]
    pub fn wants_write(&self) -> bool { self.sent < self.out.len() }

    /// Feed one whole record to rustls and queue its output.
    fn step(&mut self, need: usize) -> Step {
        let mut off = 0;
        let res = loop {
            let st = self.conn.process_tls_records(&mut self.rbuf[off..need]);
            off += st.discard;
            let next = match st.state {
                Ok(ConnectionState::EncodeTlsData(mut e)) => encode(&mut e, &mut self.out).then_some(Step::More),
                Ok(ConnectionState::TransmitTlsData(t)) => {
                    t.done();
                    Some(Step::More)
                }
                Ok(ConnectionState::BlockedHandshake) => break Step::More,
                Ok(ConnectionState::WriteTraffic(_)) => Some(Step::Done),
                Ok(ConnectionState::PeerClosed | ConnectionState::Closed) => break Step::Close,
                _ => None,
            };
            match next {
                Some(Step::More) => {}
                Some(_) if self.conn.is_handshaking() => break Step::More,
                Some(_) => break Step::Done,
                None => {
                    while let Ok(ConnectionState::EncodeTlsData(mut e)) =
                        self.conn.process_tls_records(&mut self.rbuf[off..need]).state
                    {
                        if !encode(&mut e, &mut self.out) {
                            break;
                        }
                    }
                    break Step::Fail;
                }
            }
        };
        let rem = self.rlen - off;
        self.rbuf.copy_within(off..self.rlen, 0);
        self.rlen = rem;
        self.kept = need - off;
        res
    }

    /// Send handshake output, then bulk-read (>= 4 KiB) TLS records into `rbuf` and feed them to rustls.
    /// Any post-Finished application ciphertext already read stays in `rbuf[..rlen]` for `finish()`.
    pub fn drive(&mut self, fd: RawFd) -> Drive {
        for _ in 0..READS_PER_STEP {
            // TLS 1.3 after the client's Finished: only session tickets are left, and no client waits for them.
            // They leave with the `101` (or on the kernel's own timer after about 200 ms).
            let tickets = self.done && self.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3);
            while self.sent < self.out.len() {
                match sock::send_flags(fd, &self.out[self.sent..], if tickets { sock::MSG_MORE } else { 0 }) {
                    Ok(Some(n)) if n > 0 => self.sent += n,
                    _ if self.failed => return Drive::Fail,
                    Ok(None) => return Drive::WaitOut,
                    _ => return Drive::Close,
                }
            }
            self.out.clear();
            self.sent = 0;
            if self.failed {
                return Drive::Fail;
            }
            if self.done {
                return Drive::Done;
            }
            let k = self.kept;
            let need = match self.rbuf.get(k..k + HEADER).filter(|_| self.rlen >= k + HEADER) {
                None => k + HEADER,
                Some(h) => match record_len(h) {
                    Some(len) => k + HEADER + len,
                    None => return Drive::Close, // not TLS (plain HTTP, garbage)
                },
            };
            if self.rlen < need {
                let target = need.max(4096);
                if self.rbuf.len() < target {
                    self.rbuf.resize(target, 0);
                }
                match sock::read_into(fd, &mut self.rbuf[self.rlen..target]) {
                    ReadOutcome::Bytes(n) => self.rlen += n,
                    ReadOutcome::WouldBlock => return Drive::Wait,
                    _ => return Drive::Close,
                }
                continue;
            }
            match self.step(need) {
                Step::More => {}
                Step::Done => self.done = true,
                Step::Fail => self.failed = true,
                Step::Close => return Drive::Close,
            }
        }
        Drive::Yield
    }

    /// Handshake done and flushed: extract pure-userspace RX + TX keys (zero syscalls).
    pub fn finish(self: Box<Self>) -> io::Result<Done> {
        let mut hs = *self;
        let resumed = hs.conn.handshake_kind() == Some(HandshakeKind::Resumed);
        let v = hs.conn.protocol_version().and_then(proto_version)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "TLS state"))?;
        let (secrets, k) = hs.conn.dangerous_into_kernel_connection().map_err(io::Error::other)?;
        let tls13 = v == TLS_1_3;
        let (rx_key, rx_iv, rx_proto, _) = make_key_iv(hs.aead, v, &secrets.rx.1)?;
        let (tx_key, tx_iv, tx_proto, tx_gcm) = make_key_iv(hs.aead, v, &secrets.tx.1)?;
        if hs.kept != 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "TLS trailing handshake bytes"));
        }
        hs.rbuf.truncate(hs.rlen);
        let u = UserSession {
            kernel: tls13.then(|| Box::new(k)),
            rx: UserRx::new(rx_key, rx_iv, secrets.rx.0, rx_proto),
            tx: UserTx::new(tx_key, tx_iv, secrets.tx.0, tx_proto, tx_gcm),
            ku_burst: 0,
            rx_since_ku: 0,
        };
        Ok(Done { session: Session::User(Box::new(u)), leftover: hs.rbuf, tls13, resumed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    #[test]
    fn tls_cipher_rank_of_every_suite() {
        for s in tls_provider::default_provider().cipher_suites {
            assert!(cipher_rank(&s).is_some() && proto_version(s.version().version).is_some(), "{:?}", s.suite());
        }
        assert_eq!(resolve_aead_backend(TlsCrypto::AwsLc), AeadBackend::AwsLc);
        assert_eq!(resolve_aead_backend(TlsCrypto::Ring), AeadBackend::Ring);
        let _ = resolve_aead_backend(TlsCrypto::Auto);
        assert_eq!(record_len(&[22, 3, 1, 0, 200]), Some(200));
        assert_eq!(record_len(b"GET /"), None);
        assert_eq!(record_len(&[23, 3, 3, 0xff, 0xff]), None, "oversized record");
    }

    #[test]
    fn tls_handshake_garbage_fails_or_closes() {
        let cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(tls_provider::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Certs(RwLock::new(Vec::new())))),
        );
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        let mut hs = Handshake::new(&cfg, AeadBackend::AwsLc).unwrap();
        assert_eq!(hs.drive(a.as_raw_fd()), Drive::Wait);
        use std::io::Write;
        (&b).write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(hs.drive(a.as_raw_fd()), Drive::Close, "plain HTTP is not TLS");
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        let mut hs = Handshake::new(&cfg, AeadBackend::Ring).unwrap();
        let body = [1u8, 0, 0, 4, 3, 3, 0, 0];
        b.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
        (&b).write_all(&[&[22u8, 3, 1, 0, body.len() as u8][..], &body].concat()).unwrap();
        assert_eq!(hs.drive(a.as_raw_fd()), Drive::Fail, "a ClientHello that does not parse gets an alert");
        let mut got = [0u8; 16];
        use std::io::Read;
        assert!((&b).read(&mut got).unwrap() >= 7 && got[0] == REC_ALERT);
    }

    #[test]
    fn tls_nonce_challenge_and_ku_bucket() {
        let secret = [0x42u8; 32];
        assert_ne!(
            crate::proto::wisp::challenge(&secret, 0, 1),
            crate::proto::wisp::challenge(&secret, 0, (1u64 << 32) + 1)
        );
        let (mut burst, mut rx) = (0u8, 0u64);
        for _ in 0..KEYUPDATE_BURST_CAP {
            assert!(ku_admit(&mut burst));
        }
        assert!(!ku_admit(&mut burst), "5th KeyUpdate without 1 MiB data must be rejected");
        ku_replenish(&mut burst, &mut rx, 512 * 1024);
        assert!(!ku_admit(&mut burst));
        ku_replenish(&mut burst, &mut rx, 512 * 1024);
        assert_eq!((burst, rx), (KEYUPDATE_BURST_CAP - 1, 0));
        assert!(ku_admit(&mut burst), "1 MiB intervening app data replenishes 1 KeyUpdate slot");
        assert!(!ku_admit(&mut burst));
        ku_replenish(&mut burst, &mut rx, (KEYUPDATE_MIN_DATA as usize) * 10);
        assert_eq!((burst, rx), (0, 0));
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        if body.len() < 0x80 {
            v.push(body.len() as u8);
        } else if body.len() < 256 {
            v.extend_from_slice(&[0x81, body.len() as u8]);
        } else {
            v.extend_from_slice(&[0x82, (body.len() >> 8) as u8, body.len() as u8]);
        }
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn tls_sni_dns_matches_and_der_extract() {
        assert!(dns_matches("a.test", "A.TEST"));
        assert!(dns_matches("a.test", "a.test."));
        assert!(dns_matches("*.wild.test", "x.wild.test"));
        assert!(dns_matches("*.wild.test", "X.WILD.TEST."));
        assert!(!dns_matches("*.wild.test", "wild.test"));
        assert!(!dns_matches("*.wild.test", ".wild.test"));
        assert!(!dns_matches("*.wild.test", "a.b.wild.test"));
        assert!(!dns_matches("*.wild.test", "x.notwild.test"));
        assert!(!dns_matches("*.com", "a.com"));
        assert!(!dns_matches("*.wild.test", "\u{00e9}.a.wild.test"));

        let cn_ava = tlv(0x30, &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0C, b"CN.Test")].concat());
        let subject = tlv(0x30, &tlv(0x31, &cn_ava));
        let gns = tlv(0x30, &[tlv(0x87, &[127, 0, 0, 1]), tlv(0x82, b"A.Test."), tlv(0x82, b"*.Wild.Test")].concat());
        let san_ext = tlv(0x30, &[tlv(0x06, &[0x55, 0x1D, 0x11]), tlv(0x01, &[0xFF]), tlv(0x04, &gns)].concat());
        let exts = tlv(0xA3, &tlv(0x30, &san_ext));
        let tbs_base = [
            tlv(0xA0, &tlv(0x02, &[2])), tlv(0x02, &[1]), tlv(0x30, &[]),
            tlv(0x30, &[]), tlv(0x30, &[]), subject, tlv(0x30, &[]),
        ].concat();
        let cert_san = tlv(0x30, &tlv(0x30, &[tbs_base.clone(), exts].concat()));
        assert_eq!(extract_cert_names(&cert_san), (vec!["a.test".into(), "*.wild.test".into()], true));

        let cert_cn = tlv(0x30, &tlv(0x30, &tbs_base));
        assert_eq!(extract_cert_names(&cert_cn), (vec!["cn.test".into()], false));
        assert_eq!(extract_cert_names(&[0x30, 0x80]), (Vec::new(), false));
        assert_eq!(extract_cert_names(&[]), (Vec::new(), false));
    }

    #[test]
    fn tls_user_crypto_roundtrip_padding_overflow_and_rekey_threshold() {
        let key16 = [0x11u8; 16];
        let key32 = [0x22u8; 32];
        let iv = [0x33u8; 12];
        let cases: [(u8, &[u8], TlsProto, bool); 6] = [
            (0, &key16, TlsProto::Tls13, true),
            (1, &key32, TlsProto::Tls13, true),
            (2, &key32, TlsProto::Tls13, false),
            (0, &key16, TlsProto::Tls12Gcm, true),
            (1, &key32, TlsProto::Tls12Gcm, true),
            (2, &key32, TlsProto::Tls12ChaCha, false),
        ];
        assert!(make_aead_key(AeadBackend::AwsLc, 99, &key16).is_err());
        assert!(make_aead_key(AeadBackend::Ring, 99, &key16).is_err());
        // Test every suite on both AwsLc and Ring, plus cross-backend seal/open interoperability.
        for (tx_be, rx_be) in [
            (AeadBackend::AwsLc, AeadBackend::AwsLc),
            (AeadBackend::Ring, AeadBackend::Ring),
            (AeadBackend::AwsLc, AeadBackend::Ring),
            (AeadBackend::Ring, AeadBackend::AwsLc),
        ] {
            for (alg_id, kb, proto, is_gcm) in cases {
                let mut tx = UserTx::new(make_aead_key(tx_be, alg_id, kb).unwrap(), iv, 2, proto, is_gcm);
                let mut sess = UserSession {
                    kernel: None,
                    rx: UserRx::new(make_aead_key(rx_be, alg_id, kb).unwrap(), iv, 2, proto),
                    tx: UserTx::new(make_aead_key(rx_be, alg_id, kb).unwrap(), iv, 2, proto, is_gcm),
                    ku_burst: 0,
                    rx_since_ku: 0,
                };
                assert_eq!(sess.rx.key.backend(), rx_be);
                let msg = b"hello finalwisp userspace tls!";
                let mut buf = vec![0u8; proto.tx_slot_stride()];
                let hdr = proto.tx_hdr_len();
                buf[hdr..hdr + msg.len()].copy_from_slice(msg);
                let wire = tx.seal_slot(REC_APPDATA, &mut buf, msg.len()).unwrap();
                let h5: [u8; 5] = buf[..5].try_into().unwrap();
                assert_eq!(validate_rx_hdr(&h5, proto), Ok(wire - 5));
                match sess.decrypt_record(&mut buf[..wire]) {
                    RxRecord::AppData { off, end } => assert_eq!(&buf[off..end], msg),
                    other => panic!("expected AppData for {tx_be:?}->{rx_be:?} {proto:?}, got {other:?}"),
                }
                let mut abuf = [0u8; 64];
                abuf[hdr..hdr + 2].copy_from_slice(&[1, 0]);
                let awire = tx.seal_slot(REC_ALERT, &mut abuf, 2).unwrap();
                assert_eq!(sess.decrypt_record(&mut abuf[..awire]), RxRecord::CloseNotify);
                let mut tbuf = [0u8; 64];
                tbuf[hdr..hdr + 4].copy_from_slice(b"test");
                let twire = tx.seal_slot(REC_APPDATA, &mut tbuf, 4).unwrap();
                tbuf[twire - 1] ^= 0xff;
                assert_eq!(sess.decrypt_record(&mut tbuf[..twire]), RxRecord::Fatal { alert: Some(ALERT_BAD_RECORD_MAC) });
            }
        }

        let mut rx_sess = UserSession {
            kernel: None,
            rx: UserRx::new(make_aead_key(AeadBackend::AwsLc, 0, &key16).unwrap(), iv, 0, TlsProto::Tls13),
            tx: UserTx::new(make_aead_key(AeadBackend::AwsLc, 0, &key16).unwrap(), iv, 0, TlsProto::Tls13, true),
            ku_burst: 0,
            rx_since_ku: 0,
        };
        let seal_raw13 = |seq: u64, inner: &[u8]| -> Vec<u8> {
            let k = make_aead_key(AeadBackend::Ring, 0, &key16).unwrap();
            let wire_len = inner.len() + 16;
            let mut rec = vec![0u8; 5 + wire_len];
            rec[..5].copy_from_slice(&[REC_APPDATA, 3, 3, (wire_len >> 8) as u8, wire_len as u8]);
            rec[5..5 + inner.len()].copy_from_slice(inner);
            let hdr: [u8; 5] = rec[..5].try_into().unwrap();
            let tag = k.seal_separate(xor_nonce(iv, seq), &hdr, &mut rec[5..5 + inner.len()]).unwrap();
            rec[5 + inner.len()..].copy_from_slice(&tag);
            rec
        };
        let mut r0 = seal_raw13(0, b"ok\x17\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(rx_sess.decrypt_record(&mut r0), RxRecord::AppData { off: 5, end: 7 });
        assert_eq!(&r0[5..7], b"ok");
        let mut over = vec![b'A'; 16385];
        over.push(REC_APPDATA);
        let mut r1 = seal_raw13(1, &over);
        assert_eq!(rx_sess.decrypt_record(&mut r1), RxRecord::Fatal { alert: Some(ALERT_RECORD_OVERFLOW) });
        let mut r2 = seal_raw13(2, &[4, 0, 0, 1, 0, REC_HANDSHAKE]);
        assert_eq!(rx_sess.decrypt_record(&mut r2), RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) });
        let mut r3 = seal_raw13(3, &[0, 0, 0, 0]);
        assert_eq!(rx_sess.decrypt_record(&mut r3), RxRecord::Fatal { alert: Some(ALERT_UNEXPECTED_MSG) });
        let mut pad_over = vec![b'B'; 16384];
        pad_over.push(REC_APPDATA);
        pad_over.push(0);
        let mut r4 = seal_raw13(4, &pad_over);
        assert_eq!(rx_sess.decrypt_record(&mut r4), RxRecord::Fatal { alert: Some(ALERT_RECORD_OVERFLOW) });

        // M4: server-initiated TLS 1.3 TX rekey threshold + TLS 1.2 GCM hard limit.
        let mut tx13 = UserTx::new(make_aead_key(AeadBackend::AwsLc, 0, &key16).unwrap(), iv, 0, TlsProto::Tls13, true);
        assert!(!tx13.needs_tx_rekey());
        tx13.tx_left = 1 << 20;
        assert!(tx13.needs_tx_rekey());
        let mut tx12 = UserTx::new(make_aead_key(AeadBackend::Ring, 0, &key16).unwrap(), iv, 0, TlsProto::Tls12Gcm, true);
        tx12.tx_left = 1 << 20;
        assert!(!tx12.needs_tx_rekey());
        tx12.tx_left = 1;
        let mut slot = vec![0u8; TlsProto::Tls12Gcm.tx_slot_stride()];
        assert!(tx12.seal_slot(REC_APPDATA, &mut slot, 4).is_some());
        assert!(tx12.seal_slot(REC_APPDATA, &mut slot, 4).is_none());
    }

    #[test]
    fn s6b_resolve_tls_tx_zc_matrix_and_wraparound() {
        let sb = 266_240usize;
        // Off always disables silently.
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Off, true, true, true, u64::MAX, 1, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        // Non-Epoll engine (PollEngine): auto silent off, on warns & off.
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, false, true, true, u64::MAX, 1, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        let r_poll = resolve_tls_tx_zc(TlsTxZc::On, false, true, true, u64::MAX, 1, 16, sb);
        assert!(!r_poll.enabled && r_poll.warn.is_some());
        // Kernel lacks SO_ZEROCOPY: auto silent off, on warns & off.
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, false, true, u64::MAX, 1, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        assert!(resolve_tls_tx_zc(TlsTxZc::On, true, false, true, u64::MAX, 1, 16, sb).warn.is_some());
        // Zero worker_slots from tight MemoryValve: auto silent off, on warns & off.
        assert!(!resolve_tls_tx_zc(TlsTxZc::Auto, true, true, true, u64::MAX, 8, 0, sb).enabled);
        assert!(resolve_tls_tx_zc(TlsTxZc::On, true, true, true, u64::MAX, 8, 0, sb).warn.is_some());
        // Unpriv default 8 MiB or 64 KiB RLIMIT_MEMLOCK: auto silently OFF!
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 8 << 20, 1, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 64 << 10, 1, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        // Explicit `on` under tight 8 MiB memlock: enables with warning.
        let r_tight = resolve_tls_tx_zc(TlsTxZc::On, true, true, false, 8 << 20, 1, 16, sb);
        assert!(r_tight.enabled && r_tight.worker_slots == 16 && r_tight.warn.is_some());
        // Unlimited memlock or raised 32 MiB (1w) or CAP_IPC_LOCK -> auto resolves ON cleanly!
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, u64::MAX, 4, 16, sb), ZcResolution { enabled: true, worker_slots: 16, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 32 << 20, 1, 16, sb), ZcResolution { enabled: true, worker_slots: 16, warn: None });
        // Scaled finite memlock (>= 16 MiB floor, >= 4 slots/worker, 2x safety margin):
        // 4w @ 32 MiB -> floor(32 MiB / (2 * 4 * 324 KiB)) = 12 slots/worker; 4w @ 16 MiB -> 6 slots/worker.
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 32 << 20, 4, 16, sb), ZcResolution { enabled: true, worker_slots: 12, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 16 << 20, 4, 16, sb), ZcResolution { enabled: true, worker_slots: 6, warn: None });
        // 64w @ 256 MiB -> 6 slots/worker; 64w @ 64 MiB -> 1 < 4 -> stays OFF.
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 256 << 20, 64, 16, sb), ZcResolution { enabled: true, worker_slots: 6, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 64 << 20, 64, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        // 8 MiB memlock stays strictly OFF even when scaling alone would yield >= 4 slots
        // (2w @ 8 MiB -> floor(8 MiB / (2 * 2 * 324 KiB)) = 6 >= 4, blocked by the 16 MiB floor).
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 8 << 20, 2, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, false, 8 << 20, 4, 16, sb), ZcResolution { enabled: false, worker_slots: 0, warn: None });
        assert_eq!(resolve_tls_tx_zc(TlsTxZc::Auto, true, true, true, 8 << 20, 4, 16, sb), ZcResolution { enabled: true, worker_slots: 16, warn: None });

        #[cfg(target_os = "linux")]
        {
            let mut zc = ZcTx::default();
            for (i, id) in [u32::MAX - 1, u32::MAX, 0, 1].into_iter().enumerate() {
                zc.inflight.push(ZcInflight { id, sent_ms: i as u64 * 10, buf: sock::ZcBuf::new().unwrap() });
            }
            let mut got = 0usize;
            // Malformed inverted span (>= 2^31) must reclaim nothing.
            assert_eq!(zc.complete_range(1, u32::MAX, |_| got += 1), 0);
            assert_eq!(zc.inflight.len(), 4);
            // Wraparound range [u32::MAX..=0] removes middle two while preserving FIFO order [u32::MAX-1, 1].
            assert_eq!(zc.complete_range(u32::MAX, 0, |_| got += 1), 2);
            assert_eq!(got, 2);
            assert_eq!(zc.inflight.iter().map(|e| e.id).collect::<Vec<_>>(), vec![u32::MAX - 1, 1]);
            // Duplicate range is a no-op.
            assert_eq!(zc.complete_range(u32::MAX, 0, |_| got += 1), 0);
            // Wraparound across all remaining [u32::MAX-1..=1].
            assert_eq!(zc.complete_range(u32::MAX - 1, 1, |_| got += 1), 2);
            assert!(zc.inflight.is_empty() && got == 4);
        }
    }
}
