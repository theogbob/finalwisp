//! Immutable server configuration, single `OPTS` table, `--public` preset, `--check`/`--show-config`,
//! and flat `key value` `--config` file parser (v2 architecture spec §4, §7 M4).

use std::fs;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::SubjectPublicKeyInfoDer;

use crate::policy::{parse_host_rule, Cidr, PolicyConfig, PortRule};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PORT: u16 = 6001;
const CONFIG_MAX_BYTES: usize = 1024 * 1024;
const CONFIG_MAX_LINE: usize = 16 * 1024;
pub const MAX_TIMEOUT_SECS: u64 = 86_400;
/// DER prefix of an ed25519 SubjectPublicKeyInfo (RFC 8410); the 32-byte key follows.
const ED25519_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// Public-site DoS defaults sized for 50-100+ TB/mo scale (CGNAT / school / FreeWisp.org).
pub const PUBLIC_MAX_CONNS: usize = 100_000;
pub const PUBLIC_MAX_STREAMS_PER_CONN: usize = 1024;
pub const PUBLIC_MAX_CONNS_PER_IP: u32 = 4_096;
pub const PUBLIC_CONN_RATE_PER_IP: (u32, u32) = (2_000, 4_096);
pub const PUBLIC_STREAM_RATE_PER_IP: (u32, u32) = (20_000, 65_536);
pub const REUSEPORT_AUTO_MIN_WORKERS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel { Error, Warn, Info, Debug }

impl LogLevel {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "error" => Some(Self::Error), "warn" => Some(Self::Warn),
            "info" => Some(Self::Info), "debug" => Some(Self::Debug),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Error => "error", Self::Warn => "warn", Self::Info => "info", Self::Debug => "debug" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CipherOrder { Server, Client }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpCc { System, AutoBbr, Bbr }

impl TcpCc {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "system" => Some(Self::System),
            "auto-bbr" => Some(Self::AutoBbr),
            "bbr" => Some(Self::Bbr),
            _ => None,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::System => "system", Self::AutoBbr => "auto-bbr", Self::Bbr => "bbr" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsTxZc { Auto, On, Off }

impl TlsTxZc {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() { "auto" => Some(Self::Auto), "on" => Some(Self::On), "off" => Some(Self::Off), _ => None }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Auto => "auto", Self::On => "on", Self::Off => "off" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TlsCrypto { Auto, AwsLc, Ring }

impl TlsCrypto {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() { "auto" => Some(Self::Auto), "aws-lc" => Some(Self::AwsLc), "ring" => Some(Self::Ring), _ => None }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Auto => "auto", Self::AwsLc => "aws-lc", Self::Ring => "ring" }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SniTarget { Tcp(SocketAddr), Unix(String) }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtoMode { Tcp, Unix, Both }

impl ProxyProtoMode {
    #[inline] pub const fn has_tcp(self) -> bool { matches!(self, Self::Tcp | Self::Both) }
    #[inline] pub const fn has_unix(self) -> bool { matches!(self, Self::Unix | Self::Both) }
    pub const fn merge(a: Option<Self>, b: Self) -> Self {
        match (a, b) {
            (None, x) => x,
            (Some(Self::Tcp), Self::Unix) | (Some(Self::Unix), Self::Tcp) | (Some(Self::Both), _) | (_, Self::Both) => Self::Both,
            (Some(x), _) => x,
        }
    }
    pub const fn as_str(self) -> &'static str {
        match self { Self::Tcp => "tcp", Self::Unix => "unix", Self::Both => "both" }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReusePort { Auto, On, Off }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OptGroup { Core, Tls, Limits, Proxy, Tuning }

const HELP_GROUPS: &[(OptGroup, &str)] = &[
    (OptGroup::Core, "Core"), (OptGroup::Tls, "TLS & Fronting"), (OptGroup::Limits, "Limits & Policy"),
    (OptGroup::Proxy, "Proxy & Upstream"), (OptGroup::Tuning, "Tuning & Overrides"),
];

pub struct OptSpec {
    pub group: OptGroup, pub basic: bool, pub name: &'static str, pub alias: &'static str,
    pub short: &'static str, pub arg: &'static str, pub desc: &'static str,
}

const fn opt(group: OptGroup, basic: bool, name: &'static str, alias: &'static str, short: &'static str, arg: &'static str, desc: &'static str) -> OptSpec {
    OptSpec { group, basic, name, alias, short, arg, desc }
}

/// Single option table driving CLI parsing, `--help`/`--help-all`, `--check`, `--show-config`, and `--config`.
pub const OPTS: &[OptSpec] = &[
    opt(OptGroup::Core, true, "--listen", "", "-l", "ADDR", "listen IP:PORT shorthand"),
    opt(OptGroup::Core, true, "--host", "", "-H", "IP", "listen IP address (default 127.0.0.1)"),
    opt(OptGroup::Core, true, "--port", "", "-p", "PORT", "listen TCP port 1-65535 (default 6001; bare PORT accepted)"),
    opt(OptGroup::Core, true, "--public", "", "", "", "public-site DoS preset (50-100+ TB/mo scale)"),
    opt(OptGroup::Core, false, "--preset", "", "", "NAME", "built-in preset: public or none"),
    opt(OptGroup::Core, true, "--config", "", "", "FILE", "read flat `key value` options from FILE"),
    opt(OptGroup::Core, true, "--workers", "--threads", "-w", "N", "worker threads (default: available CPUs)"),
    opt(OptGroup::Core, false, "--listen-unix", "", "", "PATH", "also listen on Unix domain socket"),
    opt(OptGroup::Core, false, "--unix-mode", "", "", "OCTAL", "permissions of --listen-unix socket (default 660)"),
    opt(OptGroup::Tls, true, "--tls-cert", "", "", "FILE", "TLS certificate chain PEM for wss:// (repeatable, SNI)"),
    opt(OptGroup::Tls, true, "--tls-key", "", "", "FILE", "TLS private key PEM, one per --tls-cert (SIGHUP reloads)"),
    opt(OptGroup::Tls, false, "--tls-cipher-order", "", "", "SIDE", "TLS cipher preference: server (default) or client"),
    opt(OptGroup::Tls, false, "--tls-crypto", "", "", "MODE", "wss:// record AEAD: auto (default), aws-lc, or ring"),
    opt(OptGroup::Tls, false, "--tls-tx-zerocopy", "", "", "MODE", "Linux wss:// TX MSG_ZEROCOPY: auto (default), on, or off"),
    opt(OptGroup::Tls, true, "--sni-passthrough", "", "", "ADDR", "forward non-matching TLS SNI to ADDR (host:port or unix:/path) with PROXY v2"),
    opt(OptGroup::Tls, true, "--sni-alpn-split", "", "", "", "with --sni-passthrough: forward h2/acme-tls/1/other ALPN, terminate http/1.1 locally"),
    opt(OptGroup::Core, true, "--auth-file", "--password", "", "FILE", "Wisp v2 user:password credentials file"),
    opt(OptGroup::Core, false, "--cert-auth-key", "", "", "FILE", "Wisp v2 key auth: allowed ed25519 public key PEM (repeatable)"),
    opt(OptGroup::Core, true, "--motd", "", "", "TEXT", "Wisp v2 message of the day (default finalwisp/<ver>; --no-motd to disable)"),
    opt(OptGroup::Core, false, "--no-server-header", "", "", "", "omit Server: finalwisp/<ver> HTTP header and 200 version banner"),
    opt(OptGroup::Proxy, true, "--trusted-proxy", "--trust-proxy", "", "CIDRS", "trusted reverse-proxy CIDRs for real-IP header"),
    opt(OptGroup::Proxy, false, "--real-ip-header", "", "", "NAME", "header carrying client IP from trusted proxy (default x-forwarded-for)"),
    opt(OptGroup::Proxy, false, "--proxy-protocol", "", "", "MODE", "require PROXY v1/v2 on tcp, unix, or both"),
    opt(OptGroup::Proxy, false, "--proxy-protocol-from", "", "", "CIDRS", "allowed load-balancer CIDRs for --proxy-protocol tcp"),
    opt(OptGroup::Proxy, false, "--upstream", "", "", "URL", "upstream SOCKS5/HTTP proxy URL"),
    opt(OptGroup::Proxy, false, "--upstream-trust-dns", "", "", "", "allow remote DNS resolution with --upstream socks5h://"),
    opt(OptGroup::Proxy, false, "--upstream-pipeline", "", "", "", "pipeline SOCKS5 greeting, auth, and CONNECT in one write"),
    opt(OptGroup::Core, true, "--metrics-listen", "", "", "ADDR", "Prometheus HTTP /metrics listen address (PORT = 127.0.0.1:PORT)"),
    opt(OptGroup::Core, false, "--metrics-interval", "", "", "SECS", "write an ev=metrics line to stderr every SECS (0 = off)"),
    opt(OptGroup::Core, true, "--log-level", "", "", "LEVEL", "stderr log level: error, warn, info, debug (default info)"),
    opt(OptGroup::Core, true, "--check", "", "", "", "validate config and exit 0 (exit 2 on error)"),
    opt(OptGroup::Core, true, "--show-config", "", "", "", "validate config, print effective settings, and exit 0"),
    opt(OptGroup::Core, false, "--help", "", "-h", "", "print everyday help and exit"),
    opt(OptGroup::Core, true, "--help-all", "", "", "", "print all options and tuning overrides and exit"),
    opt(OptGroup::Core, false, "--version", "", "-V", "", "print version and exit"),
    opt(OptGroup::Limits, false, "--max-conns", "", "", "N", "global concurrent connection cap (default 100000, 0 = off)"),
    opt(OptGroup::Limits, false, "--max-streams-per-conn", "", "", "N", "max concurrent streams per connection (default 1024, 0 = off)"),
    opt(OptGroup::Limits, false, "--max-conns-per-ip", "", "", "N", "max concurrent connections per IPv4 or IPv6 /64 (0 = off)"),
    opt(OptGroup::Limits, false, "--conn-rate-per-ip", "", "", "R[/B]", "new connections/s [and burst] per IPv4 or IPv6 /64"),
    opt(OptGroup::Limits, false, "--stream-rate-per-ip", "", "", "R[/B]", "new streams/s [and burst] per IPv4 or IPv6 /64"),
    opt(OptGroup::Limits, false, "--mem-budget", "", "", "SIZE", "memory budget (K/M/G, 0 = off, default: auto cgroup/host)"),
    opt(OptGroup::Limits, false, "--fd-admission", "", "", "", "refuse new conns above 7/8 usable fds (--no-fd-admission to unset)"),
    opt(OptGroup::Limits, false, "--no-nofile-raise", "", "", "", "keep startup soft RLIMIT_NOFILE instead of raising"),
    opt(OptGroup::Limits, false, "--allow-loopback", "", "", "", "allow loopback and unspecified destinations"),
    opt(OptGroup::Limits, false, "--allow-private", "", "", "", "allow private, link-local, CGNAT, and reserved destinations"),
    opt(OptGroup::Limits, false, "--allow-self", "", "", "", "allow connecting to the server's own interface addresses"),
    opt(OptGroup::Limits, false, "--allow-dest", "", "", "CIDRS", "allow destination CIDRs (beats class blocks; repeatable)"),
    opt(OptGroup::Limits, false, "--block-dest", "", "", "CIDRS", "block destination CIDRs (checked first; repeatable)"),
    opt(OptGroup::Limits, false, "--allow-host", "", "", "NAMES", "allow destination domains (exact/subdomain or *.wild)"),
    opt(OptGroup::Limits, false, "--block-host", "", "", "NAMES", "block destination domains (wins over allow)"),
    opt(OptGroup::Limits, false, "--allow-ports", "", "", "PORTS", "allow port ranges [tcp:|udp:]N[-M]"),
    opt(OptGroup::Limits, false, "--block-ports", "", "", "PORTS", "block port ranges [tcp:|udp:]N[-M] (wins over allow)"),
    opt(OptGroup::Limits, false, "--block-smtp", "", "", "", "block TCP mail ports 25, 465, 587 (--no-block-smtp to unset)"),
    opt(OptGroup::Limits, false, "--no-direct-ip", "", "", "", "refuse direct IP literals (including inet_aton forms)"),
    opt(OptGroup::Limits, false, "--no-ipv6-targets", "", "", "", "refuse IPv6 target addresses (IPv4-mapped counts as IPv4)"),
    opt(OptGroup::Limits, false, "--no-udp", "--disable-udp", "", "", "refuse Wisp UDP streams (CLOSE 0x48)"),
    opt(OptGroup::Tuning, false, "--connect-timeout", "", "", "SECS", "target TCP connect timeout in seconds (default 10)"),
    opt(OptGroup::Tuning, false, "--drain-secs", "--drain-timeout", "", "SECS", "graceful shutdown drain timeout (default 30)"),
    opt(OptGroup::Tuning, false, "--dns-server", "--dns", "", "IP[:PORT]", "DNS upstream server (repeatable up to 3)"),
    opt(OptGroup::Tuning, false, "--dns-pool", "", "", "", "enable pooled UDP DNS sockets"),
    opt(OptGroup::Tuning, false, "--udp-gso", "", "", "", "enable Linux UDP_SEGMENT TX GSO (default on Linux; --no-udp-gso to disable)"),
    opt(OptGroup::Tuning, false, "--reuseport", "", "", "", "Linux SO_REUSEPORT per worker (default auto: on >=16 workers; --no-reuseport to disable)"),
    opt(OptGroup::Tuning, false, "--tcp-cc", "", "", "MODE", "client TCP CC: auto-bbr (default, >=5ms non-proxy), system, or bbr (force all TCP)"),
    opt(OptGroup::Tuning, false, "--graceful-close", "", "", "", "close finished target sockets with FIN instead of RST"),
];

pub enum CliAction {
    Run(Box<Config>),
    PrintAndExit(String),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub workers: usize,
    pub reuseport: ReusePort,
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub graceful_close: bool,
    pub splice: bool,
    pub initial_credit: u32,
    pub max_conns: usize,
    pub max_streams_per_conn: usize,
    pub block_pool_cap_blocks: usize,
    pub notsent_lowat_plain: u32,
    pub out_copy_cap: usize,
    pub out_ctrl_cap: usize,
    pub pend_stream_cap: usize,
    pub pend_conn_cap: usize,
    pub pend_worker_cap: usize,
    pub pend_stall_ms: u32,
    pub accept_watchdog_ms: u64,
    pub recycle_idle_ms: u64,
    pub turn_read_bytes: usize,
    pub duplex_read_bytes: usize,
    // M4 fields
    pub config_path: Option<String>,
    pub public_preset: bool,
    pub connect_timeout_ms: u64,
    pub drain_timeout_ms: u64,
    pub max_conns_per_ip: u32,
    pub conn_rate_per_ip: Option<(u32, u32)>,
    pub stream_rate_per_ip: Option<(u32, u32)>,
    pub mem_budget: Option<u64>,
    pub fd_admission: bool,
    pub no_nofile_raise: bool,
    pub policy: PolicyConfig,
    pub trusted_proxies: Vec<Cidr>,
    pub real_ip_header: String,
    pub log_level: LogLevel,
    // M3 fields
    pub udp_gso: bool,
    pub dns_pool: bool,
    pub dns_servers: Vec<SocketAddr>,
    pub auth: Vec<[u8; 20]>,
    /// `--cert-auth-key`: `(sha256(public key), ed25519 public key)`.
    pub cert_auth_keys: Vec<([u8; 32], [u8; 32])>,
    pub motd: Option<String>,
    pub server_header: bool,
    pub disable_udp: bool,
    // M5 fields
    pub tls_cert: Vec<String>,
    pub tls_key: Vec<String>,
    pub tls_cipher_order: CipherOrder,
    pub tls_crypto: TlsCrypto,
    pub tls_tx_zerocopy: TlsTxZc,
    pub sni_passthrough: Option<SniTarget>,
    pub sni_alpn_split: bool,
    pub upstream: Option<String>,
    pub upstream_trust_dns: bool,
    pub upstream_pipeline: bool,
    pub upstream_from_cli: bool,
    pub config_secret_warn: Option<String>,
    pub proxy_protocol: Option<ProxyProtoMode>,
    pub proxy_protocol_from: Vec<Cidr>,
    pub listen_unix: Option<String>,
    pub unix_mode: Option<u32>,
    pub metrics_listen: Option<SocketAddr>,
    pub metrics_interval_s: u64,
    pub tcp_cc: TcpCc,
}

impl Default for Config {
    fn default() -> Self {
        let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
        Self {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT),
            workers, reuseport: ReusePort::Auto, allow_loopback: false, allow_private: false, graceful_close: false,
            splice: true, initial_credit: 128, max_conns: 100_000, max_streams_per_conn: 1024,
            block_pool_cap_blocks: 4096, notsent_lowat_plain: 64 * 1024,
            out_copy_cap: 128 * 1024, out_ctrl_cap: 1024 * 1024,
            pend_stream_cap: 32 * 1024 * 1024, pend_conn_cap: 48 * 1024 * 1024,
            pend_worker_cap: 62 * 1024 * 1024, pend_stall_ms: 5_000,
            accept_watchdog_ms: 10, recycle_idle_ms: 30_000,
            turn_read_bytes: 1536 * 1024, duplex_read_bytes: 256 * 1024,
            config_path: None, public_preset: false, connect_timeout_ms: 10_000,
            drain_timeout_ms: 30_000, max_conns_per_ip: 0, conn_rate_per_ip: None,
            stream_rate_per_ip: None, mem_budget: None, fd_admission: false,
            no_nofile_raise: false, policy: PolicyConfig::default(),
            trusted_proxies: Vec::new(), real_ip_header: "x-forwarded-for".into(),
            log_level: LogLevel::Info, udp_gso: crate::io::sock::UDP_GSO_SUPPORTED, dns_pool: false,
            dns_servers: Vec::new(), auth: Vec::new(), cert_auth_keys: Vec::new(), motd: Some(format!("finalwisp/{VERSION}")), server_header: true, disable_udp: false,
            tls_cert: Vec::new(), tls_key: Vec::new(), tls_cipher_order: CipherOrder::Server, tls_crypto: TlsCrypto::Auto, tls_tx_zerocopy: TlsTxZc::Auto,
            sni_passthrough: None, sni_alpn_split: false, upstream: None, upstream_trust_dns: false,
            upstream_pipeline: false, upstream_from_cli: false, config_secret_warn: None, proxy_protocol: None,
            proxy_protocol_from: Vec::new(), listen_unix: None, unix_mode: None,
            metrics_listen: None, metrics_interval_s: 0, tcp_cc: TcpCc::AutoBbr,
        }
    }
}

impl Config {
    pub fn effective_policy(&self) -> PolicyConfig {
        let mut p = self.policy.clone();
        p.allow_loopback |= self.allow_loopback;
        p.allow_private |= self.allow_private;
        p.disable_udp |= self.disable_udp;
        p
    }

    pub fn has_per_ip_limits(&self) -> bool {
        self.max_conns_per_ip > 0 || self.conn_rate_per_ip.is_some() || self.stream_rate_per_ip.is_some()
    }

    pub fn apply_public_preset(&mut self) {
        self.public_preset = true;
        self.policy.block_smtp = true;
        self.max_conns = PUBLIC_MAX_CONNS;
        self.max_streams_per_conn = PUBLIC_MAX_STREAMS_PER_CONN;
        self.max_conns_per_ip = PUBLIC_MAX_CONNS_PER_IP;
        self.conn_rate_per_ip = Some(PUBLIC_CONN_RATE_PER_IP);
        self.stream_rate_per_ip = Some(PUBLIC_STREAM_RATE_PER_IP);
        self.fd_admission = true;
        self.mem_budget = None;
    }

    #[inline]
    pub fn use_reuseport(&self) -> bool {
        match self.reuseport { ReusePort::Auto => crate::io::sock::REUSEPORT_SUPPORTED && self.workers >= REUSEPORT_AUTO_MIN_WORKERS, ReusePort::On => true, ReusePort::Off => false }
    }

    #[inline]
    pub fn use_udp_gso(&self) -> bool { self.udp_gso && crate::io::sock::UDP_GSO_SUPPORTED }

    fn push_opt(out: &mut String, o: &OptSpec) {
        let mut lhs = String::from("  ");
        if !o.short.is_empty() { lhs.push_str(o.short); lhs.push_str(", "); }
        lhs.push_str(o.name);
        if !o.alias.is_empty() { lhs.push('/'); lhs.push_str(o.alias); }
        if !o.arg.is_empty() { lhs.push(' '); lhs.push_str(o.arg); }
        if lhs.len() < 34 { out.push_str(&format!("{lhs:<34}{}\n", o.desc)); }
        else { out.push_str(&format!("{lhs}\n{:<34}{}\n", "", o.desc)); }
    }

    pub fn render_help() -> String {
        let mut out = format!("finalwisp {VERSION}\nUsage: finalwisp [PORT] [OPTIONS]\n\nQuickstart:\n  finalwisp --public --listen 0.0.0.0:443 --tls-cert cert.pem --tls-key key.pem\n\nEveryday:\n");
        for o in OPTS.iter().filter(|o| o.basic) { Self::push_opt(&mut out, o); }
        out.push_str("\nAuto-tuned by default: Linux UDP GRO/GSO, WAN BBR (if tcp_bbr is loaded), CPU-matched TLS AEAD, TLS TX zero-copy (when memlock allows), >=16-worker SO_REUSEPORT, auto memory budget.\nRun --help-all to see all options and tuning overrides.\n");
        out
    }

    pub fn render_help_all() -> String {
        let mut out = format!("finalwisp {VERSION}\nUsage: finalwisp [PORT] [OPTIONS]\n");
        for &(grp, title) in HELP_GROUPS {
            out.push_str(&format!("\n{title}:\n"));
            for o in OPTS.iter().filter(|o| o.group == grp) { Self::push_opt(&mut out, o); }
        }
        out
    }

    pub fn render_show_config(&self) -> String {
        let pol = self.effective_policy();
        let mem = match self.mem_budget { None => "auto".into(), Some(0) => "off".into(), Some(b) => format!("{b} B") };
        let fr = |r: Option<(u32, u32)>| r.map_or_else(|| "off".into(), |(a, b)| format!("{a}/s burst {b}"));
        let up_shown = match &self.upstream {
            Some(u) => crate::upstream::parse_url(u).map(|x| x.shown).unwrap_or_else(|_| "invalid".into()),
            None => "none".into(),
        };
        let pp_shown = self.proxy_protocol.map_or("off", ProxyProtoMode::as_str);
        let udp_on = !pol.disable_udp && self.upstream.is_none();
        let rp_shown = match self.reuseport { ReusePort::Auto => if self.use_reuseport() { "auto(on)" } else { "auto(off)" }, ReusePort::On => "on", ReusePort::Off => "off" };
        let gso_shown = if udp_on && self.use_udp_gso() { "on" } else { "off" };
        format!(
            "finalwisp {VERSION} config: listen={} workers={} reuseport={} preset={} config={} \
             max-conns={} max-streams-per-conn={} max-conns-per-ip={} conn-rate={} stream-rate={} \
             mem-budget={} fd-admission={} nofile-raise={} connect-timeout={}s drain-secs={}s \
             loopback={} private={} self={} block-smtp={} direct-ip={} ipv6={} udp={} udp-gso={} \
             trusted-proxies={} header={} proxy-protocol={} listen-unix={} sni-alpn-split={} upstream={} tcp-cc={} tls-crypto={} tls-tx-zerocopy={} motd={} server-header={} log-level={}\n",
            self.listen, self.workers, rp_shown, if self.public_preset { "public" } else { "none" },
            self.config_path.as_deref().unwrap_or("none"), self.max_conns, self.max_streams_per_conn,
            self.max_conns_per_ip, fr(self.conn_rate_per_ip), fr(self.stream_rate_per_ip), mem,
            self.fd_admission, !self.no_nofile_raise, self.connect_timeout_ms / 1000, self.drain_timeout_ms / 1000,
            pol.allow_loopback, pol.allow_private, pol.allow_self, pol.block_smtp, pol.direct_ip,
            pol.ipv6_targets, udp_on, gso_shown, self.trusted_proxies.len(),
            self.real_ip_header, pp_shown, self.listen_unix.as_deref().unwrap_or("off"), self.sni_alpn_split, up_shown,
            self.tcp_cc.as_str(), self.tls_crypto.as_str(), self.tls_tx_zerocopy.as_str(),
            if self.motd.is_some() { "on" } else { "off" }, if self.server_header { "on" } else { "off" },
            self.log_level.as_str(),
        )
    }

    pub fn check_sni_passthrough_own(&self, own: &[IpAddr]) -> Result<(), String> {
        let Some(SniTarget::Tcp(sa)) = self.sni_passthrough else { return Ok(()); };
        let (ip, lip) = (sa.ip().to_canonical(), self.listen.ip().to_canonical());
        if sa.port() == self.listen.port() && (ip == lip || (lip.is_unspecified() && (self.listen.is_ipv6() || ip.is_ipv4()) && (ip.is_loopback() || own.iter().any(|o| o.to_canonical() == ip)))) {
            return Err("--sni-passthrough cannot point to finalwisp's own listen address".into());
        }
        Ok(())
    }

    pub fn validate_runtime(&self) -> Result<(), String> {
        if self.reuseport == ReusePort::On && !crate::io::sock::REUSEPORT_SUPPORTED {
            return Err("--reuseport is only supported on Linux".into());
        }
        if self.tls_cert.len() != self.tls_key.len() {
            return Err(format!("{} --tls-cert and {} --tls-key: give one --tls-key per --tls-cert", self.tls_cert.len(), self.tls_key.len()));
        }
        if self.sni_alpn_split && self.sni_passthrough.is_none() {
            return Err("--sni-alpn-split requires --sni-passthrough".into());
        }
        if let Some(ref target) = self.sni_passthrough {
            if self.tls_cert.is_empty() { return Err("--sni-passthrough requires --tls-cert".into()); }
            if let SniTarget::Tcp(sa) = target {
                if sa.ip().is_unspecified() { return Err("--sni-passthrough cannot use an unspecified address (0.0.0.0 or ::)".into()); }
                let own = if self.listen.ip().is_unspecified() && sa.port() == self.listen.port() { crate::io::sock::own_interface_addrs().unwrap_or_default() } else { Vec::new() };
                self.check_sni_passthrough_own(&own)?;
            }
        }
        if let Some(m) = self.metrics_listen.filter(|m| m.port() == self.listen.port()) {
            return Err(format!("--metrics-listen {m} is the Wisp port"));
        }
        if self.unix_mode.is_some() && self.listen_unix.is_none() {
            return Err("--unix-mode needs --listen-unix".into());
        }
        let up_parsed = self.upstream.as_deref().map(crate::upstream::parse_url).transpose()?;
        crate::upstream::check_trust(up_parsed.as_ref().map(|u| u.remote_dns), self.upstream_trust_dns)?;
        if self.upstream_pipeline && !matches!(up_parsed.as_ref().map(|u| u.kind), Some(crate::upstream::Kind::Socks5)) {
            return Err("--upstream-pipeline: only with --upstream socks5:// or socks5h://".into());
        }
        let pp_tcp = self.proxy_protocol.is_some_and(ProxyProtoMode::has_tcp);
        let pp_unix = self.proxy_protocol.is_some_and(ProxyProtoMode::has_unix);
        if pp_unix && self.listen_unix.is_none() {
            return Err("--proxy-protocol unix needs --listen-unix".into());
        }
        if pp_tcp && self.proxy_protocol_from.is_empty() {
            return Err("--proxy-protocol tcp needs --proxy-protocol-from CIDRS: load balancer addresses".into());
        }
        if !self.proxy_protocol_from.is_empty() && !pp_tcp {
            return Err("--proxy-protocol-from needs --proxy-protocol tcp".into());
        }
        if self.dns_servers.len() > 3 { return Err("--dns-server accepts at most 3 servers".into()); }
        Ok(())
    }

    pub fn parse_cli<I: IntoIterator<Item = String>>(args: I) -> Result<CliAction, String> {
        let raw = split_eq_args(args.into_iter().skip(1).collect())?;
        let mut i = 0;
        while i < raw.len() {
            match raw[i].as_str() {
                "--help" | "-h" => return Ok(CliAction::PrintAndExit(Self::render_help())),
                "--help-all" => return Ok(CliAction::PrintAndExit(Self::render_help_all())),
                "--version" | "-V" => return Ok(CliAction::PrintAndExit(format!("finalwisp {VERSION}\n"))),
                a => i += arg_arity(a),
            }
        }
        let (mut cfg_pos, mut cli_preset, mut check_only, mut show_cfg) = (None, None, false, false);
        let (mut cli_lists, mut keep) = (Vec::new(), vec![true; raw.len()]);
        i = 0;
        while i < raw.len() {
            match raw[i].as_str() {
                "--config" => {
                    if cfg_pos.is_some() { return Err("--config: only one config file is allowed".into()); }
                    if i + 1 >= raw.len() { return Err("missing value for --config".into()); }
                    cfg_pos = Some(i); keep[i] = false; keep[i + 1] = false; i += 2;
                }
                "--public" => { cli_preset = Some(true); keep[i] = false; i += 1; }
                "--preset" => {
                    let v = raw.get(i + 1).ok_or("missing value for --preset")?;
                    cli_preset = Some(match v.as_str() {
                        "public" => true, "none" => false,
                        _ => return Err("--preset: expected `public` or `none`".into()),
                    });
                    keep[i] = false; keep[i + 1] = false; i += 2;
                }
                "--check" => { check_only = true; keep[i] = false; i += 1; }
                "--show-config" => { show_cfg = true; keep[i] = false; i += 1; }
                a => { if let Some(g) = list_flag_name(a) { cli_lists.push(g); } i += arg_arity(a); }
            }
        }
        let (mut file_tokens, mut file_preset, mut config_path, mut file_has_secret) = (Vec::new(), None, None, false);
        let cli_has_upstream = raw.iter().enumerate().any(|(idx, a)| keep[idx] && a == "--upstream");
        if let Some(pos) = cfg_pos {
            let path = raw[pos + 1].clone();
            let mut bytes = Vec::new();
            fs::File::open(&path).and_then(|f| f.take((CONFIG_MAX_BYTES + 1) as u64).read_to_end(&mut bytes))
                .map_err(|e| format!("--config {path}: {e}"))?;
            for (flag, val) in parse_config_bytes(&path, &bytes)? {
                if flag == "--public" { file_preset = Some(true); continue; }
                if flag == "--preset" { file_preset = Some(val.as_deref() == Some("public")); continue; }
                if flag == "--upstream" && val.as_deref().is_some_and(|u| crate::upstream::parse_url(u).is_ok_and(|x| x.has_creds)) {
                    file_has_secret = true;
                }
                if list_flag_name(&flag).is_some_and(|g| cli_lists.contains(&g)) { continue; }
                file_tokens.push((flag, val));
            }
            config_path = Some(path);
        }
        let mut cfg = Self { config_path: config_path.clone(), ..Default::default() };
        if cli_preset.or(file_preset).unwrap_or(false) { cfg.apply_public_preset(); }
        let (mut host, mut port, mut explicit_listen) = (IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT, None);
        let mut final_args = Vec::with_capacity(raw.len() + file_tokens.len() * 2);
        for idx in 0..raw.len() {
            if Some(idx) == cfg_pos {
                for (flag, val) in file_tokens.drain(..) { final_args.push(flag); final_args.extend(val); }
            } else if keep[idx] { final_args.push(raw[idx].clone()); }
        }
        apply_tokens(&mut cfg, &final_args, &mut host, &mut port, &mut explicit_listen, false)?;
        cfg.upstream_from_cli = cli_has_upstream;
        if file_has_secret {
            if let Some(ref path) = config_path {
                use std::os::unix::fs::MetadataExt as _;
                if fs::metadata(path).is_ok_and(|m| (m.mode() & 0o044) != 0) {
                    cfg.config_secret_warn = Some(format!("--config {path} holds a secret and is readable by group/others (chmod 600 it)"));
                }
            }
        }
        cfg.listen = explicit_listen.unwrap_or_else(|| SocketAddr::new(host, port));
        cfg.validate_runtime()?;
        if show_cfg { return Ok(CliAction::PrintAndExit(cfg.render_show_config())); }
        if check_only {
            return Ok(CliAction::PrintAndExit(format!(
                "config ok: listen={} workers={} preset={}\n",
                cfg.listen, cfg.workers, if cfg.public_preset { "public" } else { "none" }
            )));
        }
        Ok(CliAction::Run(Box::new(cfg)))
    }

    pub fn parse_args<I: IntoIterator<Item = String>>(args: I) -> Result<Self, String> {
        match Self::parse_cli(args)? { CliAction::Run(c) => Ok(*c), CliAction::PrintAndExit(m) => Err(m) }
    }
}

fn find_opt(flag: &str) -> Option<&'static OptSpec> {
    OPTS.iter().find(|o| o.name == flag || (!o.alias.is_empty() && o.alias == flag) || (!o.short.is_empty() && o.short == flag))
}
fn is_neg_switch(flag: &str) -> bool {
    matches!(flag, "--no-block-smtp" | "--no-fd-admission" | "--no-udp-gso" | "--no-reuseport" | "--no-motd" | "--no-splice" | "--dns-own" | "--no-prio")
}
fn arg_arity(a: &str) -> usize { if is_neg_switch(a) { 1 } else if find_opt(a).is_some_and(|o| !o.arg.is_empty()) { 2 } else { 1 } }

fn list_flag_name(a: &str) -> Option<&'static str> {
    match a {
        "--allow-dest" => Some("ad"), "--block-dest" => Some("bd"),
        "--allow-host" => Some("ah"), "--block-host" => Some("bh"),
        "--allow-ports" => Some("ap"), "--block-ports" => Some("bp"),
        "--trusted-proxy" | "--trust-proxy" => Some("tp"), "--proxy-protocol-from" => Some("pf"),
        "--dns-server" | "--dns" => Some("ds"),
        "--tls-cert" => Some("tc"), "--tls-key" => Some("tk"), "--cert-auth-key" => Some("ck"),
        "--auth-file" | "--password" => Some("af"),
        _ => None,
    }
}

fn split_eq_args(args: Vec<String>) -> Result<Vec<String>, String> {
    let mut out = Vec::with_capacity(args.len());
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        if let Some((n, v)) = a.split_once('=').filter(|(n, _)| n.starts_with("--")) {
            if let Some(s) = find_opt(n) {
                if s.arg.is_empty() { return Err(format!("{n} takes no value")); }
                out.extend([n.to_string(), v.to_string()]);
                continue;
            }
            if is_neg_switch(n) { return Err(format!("{n} takes no value")); }
        }
        let arity = arg_arity(&a);
        out.push(a);
        if arity == 2 { out.extend(it.next()); }
    }
    Ok(out)
}

/// Parse flat `key [value]` config file bytes; reports `FILE:LINE` and never echoes values.
pub fn parse_config_bytes(path: &str, data: &[u8]) -> Result<Vec<(String, Option<String>)>, String> {
    if data.len() > CONFIG_MAX_BYTES {
        return Err(format!("--config {path}: larger than {} KiB", CONFIG_MAX_BYTES >> 10));
    }
    let data = data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data);
    let mut out = Vec::new();
    for (idx, raw) in data.split(|&b| b == b'\n').enumerate() {
        let at = format!("{path}:{}", idx + 1);
        if raw.len() > CONFIG_MAX_LINE { return Err(format!("{at}: line longer than {} KiB", CONFIG_MAX_LINE >> 10)); }
        let line = std::str::from_utf8(raw).map_err(|_| format!("{at}: not valid UTF-8"))?.strip_suffix('\r').unwrap_or_else(|| std::str::from_utf8(raw).unwrap());
        if line.chars().any(|c| c.is_control() && c != '\t') { return Err(format!("{at}: control character")); }
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') { continue; }
        let (name, val) = match t.split_once([' ', '\t']) { Some((n, v)) => (n, Some(v.trim().to_string())), None => (t, None) };
        if name.starts_with('-') { return Err(format!("{at}: write option names without the leading dashes")); }
        if name == "config" { return Err(format!("{at}: --config inside a config file (no includes)")); }
        let flag = format!("--{name}");
        if name == "preset" {
            if !matches!(val.as_deref(), Some("public" | "none")) { return Err(format!("{at}: --preset needs `public` or `none`")); }
            out.push((flag, val)); continue;
        }
        if matches!(name, "help" | "help-all" | "version" | "check" | "show-config") {
            return Err(format!("{at}: {flag} is only valid on the command line"));
        }
        let takes_val = if is_neg_switch(&flag) { false }
            else if let Some(s) = find_opt(&flag) { !s.arg.is_empty() }
            else { return Err(format!("{at}: unknown option \"{name}\"")); };
        if takes_val && val.as_deref().is_none_or(str::is_empty) { return Err(format!("{at}: missing value for {flag}")); }
        if !takes_val && val.is_some() { return Err(format!("{at}: {flag} takes no value")); }
        if flag != "--public" {
            let (mut c, mut h, mut p, mut l) = (Config::default(), IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT, None);
            let mut one = vec![flag.clone()];
            if let Some(ref v) = val { one.push(v.clone()); }
            apply_tokens(&mut c, &one, &mut h, &mut p, &mut l, true).map_err(|e| format!("{at}: {e}"))?;
        }
        out.push((flag, val));
    }
    Ok(out)
}

fn shown(v: &str, redact: bool) -> String { if redact { "(value not shown)".into() } else { format!("{v:?}") } }

fn parse_uint(flag: &str, v: &str, redact: bool) -> Result<u64, String> {
    v.parse::<u64>().map_err(|_| format!("{flag}: {} is not a whole number", shown(v, redact)))
}

pub fn parse_size(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() { return None; }
    let (num, mult) = match s.as_bytes()[s.len() - 1] {
        b'k' | b'K' => (&s[..s.len() - 1], 1u64 << 10),
        b'm' | b'M' => (&s[..s.len() - 1], 1u64 << 20),
        b'g' | b'G' => (&s[..s.len() - 1], 1u64 << 30),
        _ => (s, 1u64),
    };
    num.parse::<u64>().ok()?.checked_mul(mult)
}

pub fn parse_rate_pair(flag: &str, v: &str, redact: bool) -> Result<Option<(u32, u32)>, String> {
    if v == "0" || v.eq_ignore_ascii_case("off") { return Ok(None); }
    let bad = || format!("{flag}: {} is not R or R/B (1..1000000)", shown(v, redact));
    let (r, b) = match v.split_once('/') {
        Some((r, b)) => (r.parse::<u32>().map_err(|_| bad())?, b.parse::<u32>().map_err(|_| bad())?),
        None => { let r = v.parse::<u32>().map_err(|_| bad())?; (r, r.saturating_mul(2)) }
    };
    if !(1..=1_000_000).contains(&r) || !(1..=2_000_000).contains(&b) { return Err(bad()); }
    Ok(Some((r, b)))
}

fn apply_tokens(
    cfg: &mut Config,
    tokens: &[String],
    host: &mut IpAddr,
    port: &mut u16,
    explicit_listen: &mut Option<SocketAddr>,
    redact: bool,
) -> Result<(), String> {
    let mut i = 0;
    while i < tokens.len() {
        let a = tokens[i].as_str();
        let val = |idx: usize| tokens.get(idx + 1).map(String::as_str).ok_or_else(|| format!("missing value for {a}"));
        match a {
            "--host" | "-H" => { let v = val(i)?; *host = v.parse().map_err(|_| format!("{a}: invalid IP {}", shown(v, redact)))?; *explicit_listen = None; i += 2; }
            "--port" | "-p" => { let v = val(i)?; let n = parse_uint(a, v, redact)?; if !(1..=65535).contains(&n) { return Err(format!("{a}: {} must be 1..65535", shown(v, redact))); } *port = n as u16; if let Some(sa) = explicit_listen.as_mut() { sa.set_port(*port); } i += 2; }
            "--listen" | "-l" => { let v = val(i)?; let sa: SocketAddr = v.parse().map_err(|_| format!("{a}: invalid address {}", shown(v, redact)))?; *host = sa.ip(); *port = sa.port(); *explicit_listen = Some(sa); i += 2; }
            "--workers" | "--threads" | "-w" => { let v = val(i)?; let n = parse_uint(a, v, redact)?; if !(1..=1024).contains(&n) { return Err(format!("{a}: {} must be 1..1024", shown(v, redact))); } cfg.workers = n as usize; i += 2; }
            "--listen-unix" => { let v = val(i)?; if v.is_empty() { return Err(format!("{a}: empty path")); } cfg.listen_unix = Some(v.into()); i += 2; }
            "--unix-mode" => {
                let v = val(i)?;
                let ok = !v.is_empty() && v.bytes().all(|b| (b'0'..=b'7').contains(&b));
                let m = u32::from_str_radix(v, 8).ok().filter(|&m| ok && m <= 0o777);
                cfg.unix_mode = Some(m.ok_or_else(|| format!("{a}: expected octal mode 0-777 (e.g. 660), not {}", shown(v, redact)))?);
                i += 2;
            }
            "--connect-timeout" => { let v = val(i)?; let n = parse_uint(a, v, redact)?; if !(1..=MAX_TIMEOUT_SECS).contains(&n) { return Err(format!("{a}: out of range")); } cfg.connect_timeout_ms = n * 1000; i += 2; }
            "--drain-secs" | "--drain-timeout" => { let v = val(i)?; let n = parse_uint(a, v, redact)?; if n > MAX_TIMEOUT_SECS { return Err(format!("{a}: out of range")); } cfg.drain_timeout_ms = n * 1000; i += 2; }
            "--max-conns" => { cfg.max_conns = parse_uint(a, val(i)?, redact)? as usize; i += 2; }
            "--max-streams-per-conn" => { cfg.max_streams_per_conn = parse_uint(a, val(i)?, redact)? as usize; i += 2; }
            "--max-conns-per-ip" => { cfg.max_conns_per_ip = parse_uint(a, val(i)?, redact)?.min(u32::MAX as u64) as u32; i += 2; }
            "--conn-rate-per-ip" => { cfg.conn_rate_per_ip = parse_rate_pair(a, val(i)?, redact)?; i += 2; }
            "--stream-rate-per-ip" => { cfg.stream_rate_per_ip = parse_rate_pair(a, val(i)?, redact)?; i += 2; }
            "--mem-budget" => {
                let v = val(i)?;
                if v.eq_ignore_ascii_case("auto") { cfg.mem_budget = None; }
                else {
                    let b = parse_size(v).ok_or_else(|| format!("{a}: invalid size {}", shown(v, redact)))?;
                    if b > 0 && b < 16 * 1024 * 1024 { return Err(format!("{a}: must be 0 (off) or >= 16M")); }
                    cfg.mem_budget = Some(b);
                }
                i += 2;
            }
            "--fd-admission" => { cfg.fd_admission = true; i += 1; }
            "--no-fd-admission" => { cfg.fd_admission = false; i += 1; }
            "--no-nofile-raise" => { cfg.no_nofile_raise = true; i += 1; }
            "--allow-loopback" => { cfg.allow_loopback = true; cfg.policy.allow_loopback = true; i += 1; }
            "--allow-private" => { cfg.allow_private = true; cfg.policy.allow_private = true; i += 1; }
            "--allow-self" => { cfg.policy.allow_self = true; i += 1; }
            "--allow-dest" | "--block-dest" | "--trusted-proxy" | "--trust-proxy" | "--proxy-protocol-from" => {
                let v = val(i)?;
                let dst = match a {
                    "--allow-dest" => &mut cfg.policy.allow_dests,
                    "--block-dest" => &mut cfg.policy.block_dests,
                    "--proxy-protocol-from" => &mut cfg.proxy_protocol_from,
                    _ => &mut cfg.trusted_proxies,
                };
                for part in v.split(',') { dst.push(Cidr::parse(part).ok_or_else(|| format!("{a}: invalid CIDR {}", shown(part, redact)))?); }
                i += 2;
            }
            "--allow-host" | "--block-host" => {
                let v = val(i)?;
                let dst = if a == "--allow-host" { &mut cfg.policy.allow_hosts } else { &mut cfg.policy.block_hosts };
                for part in v.split(',') { dst.push(parse_host_rule(part).map_err(|w| format!("{a}: {} ({w})", shown(part, redact)))?); }
                i += 2;
            }
            "--allow-ports" | "--block-ports" => {
                let v = val(i)?;
                let dst = if a == "--allow-ports" { &mut cfg.policy.allow_ports } else { &mut cfg.policy.block_ports };
                for part in v.split(',') { dst.push(PortRule::parse(part).ok_or_else(|| format!("{a}: invalid port rule {}", shown(part, redact)))?); }
                i += 2;
            }
            "--block-smtp" => { cfg.policy.block_smtp = true; i += 1; }
            "--no-block-smtp" => { cfg.policy.block_smtp = false; i += 1; }
            "--no-direct-ip" => { cfg.policy.direct_ip = false; i += 1; }
            "--no-ipv6-targets" => { cfg.policy.ipv6_targets = false; i += 1; }
            "--real-ip-header" => {
                let v = val(i)?;
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return Err(format!("{a}: invalid header name {}", shown(v, redact)));
                }
                cfg.real_ip_header = v.to_ascii_lowercase(); i += 2;
            }
            "--proxy-protocol" => {
                let v = val(i)?;
                for part in v.split(',') {
                    let m = match part.trim().to_ascii_lowercase().as_str() {
                        "tcp" => ProxyProtoMode::Tcp, "unix" => ProxyProtoMode::Unix, "both" => ProxyProtoMode::Both,
                        _ => return Err(format!("{a}: expected tcp or unix (or both), not {}", shown(v, redact))),
                    };
                    cfg.proxy_protocol = Some(ProxyProtoMode::merge(cfg.proxy_protocol, m));
                }
                i += 2;
            }
            "--dns-server" | "--dns" => {
                let v = val(i)?;
                let sa = v.parse::<SocketAddr>().ok().filter(|s| s.port() != 0)
                    .or_else(|| v.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53)))
                    .ok_or_else(|| format!("{a}: invalid IP[:PORT] {}", shown(v, redact)))?;
                cfg.dns_servers.push(sa); i += 2;
            }
            "--dns-pool" => { cfg.dns_pool = true; i += 1; }
            "--dns-own" | "--no-prio" => { i += 1; }
            "--no-udp" | "--disable-udp" => { cfg.disable_udp = true; cfg.policy.disable_udp = true; i += 1; }
            "--udp-gso" => { cfg.udp_gso = true; i += 1; }
            "--no-udp-gso" => { cfg.udp_gso = false; i += 1; }
            "--auth-file" | "--password" => {
                let f = val(i)?;
                let text = fs::read_to_string(f).map_err(|e| format!("{a} {}: {e}", shown(f, true)))?;
                cfg.auth = parse_auth_file(&text)?;
                i += 2;
            }
            "--cert-auth-key" => {
                let f = val(i)?;
                let bad = |e: String| format!("{a} {}: {e}", shown(f, redact));
                let mut found = 0usize;
                for der in SubjectPublicKeyInfoDer::pem_file_iter(f).map_err(|e| bad(e.to_string()))? {
                    let der = der.map_err(|e| bad(e.to_string()))?;
                    let pk: [u8; 32] = der.strip_prefix(&ED25519_SPKI[..]).and_then(|k| k.try_into().ok())
                        .ok_or_else(|| bad("not an ed25519 public key (openssl pkey -pubout)".into()))?;
                    cfg.cert_auth_keys.push((ring::digest::digest(&ring::digest::SHA256, &pk).as_ref().try_into().unwrap(), pk));
                    found += 1;
                }
                if found == 0 { return Err(bad("no PUBLIC KEY block".into())); }
                i += 2;
            }
            "--motd" => { let v = val(i)?; cfg.motd = (!v.is_empty()).then(|| v.into()); i += 2; }
            "--no-motd" => { cfg.motd = None; i += 1; }
            "--no-server-header" => { cfg.server_header = false; i += 1; }
            "--tls-cert" => { cfg.tls_cert.push(val(i)?.into()); i += 2; }
            "--tls-key" => { cfg.tls_key.push(val(i)?.into()); i += 2; }
            "--tls-cipher-order" => {
                cfg.tls_cipher_order = match val(i)?.to_ascii_lowercase().as_str() {
                    "server" => CipherOrder::Server, "client" => CipherOrder::Client,
                    _ => return Err(format!("{a}: expected `server` or `client`")),
                };
                i += 2;
            }
            "--tls-crypto" => {
                cfg.tls_crypto = TlsCrypto::parse(val(i)?).ok_or_else(|| format!("{a}: expected auto, aws-lc, or ring"))?;
                i += 2;
            }
            "--tls-tx-zerocopy" => {
                cfg.tls_tx_zerocopy = TlsTxZc::parse(val(i)?).ok_or_else(|| format!("{a}: expected auto, on, or off"))?;
                i += 2;
            }
            "--sni-passthrough" => {
                let v = val(i)?;
                cfg.sni_passthrough = Some(parse_sni_target(v).map_err(|w| format!("{a}: {} ({w})", shown(v, redact)))?);
                i += 2;
            }
            "--sni-alpn-split" => { cfg.sni_alpn_split = true; i += 1; }
            "--upstream" => {
                let v = val(i)?;
                crate::upstream::parse_url(v)?;
                cfg.upstream = Some(v.into()); i += 2;
            }
            "--upstream-trust-dns" => { cfg.upstream_trust_dns = true; i += 1; }
            "--upstream-pipeline" => { cfg.upstream_pipeline = true; i += 1; }
            "--reuseport" => { cfg.reuseport = ReusePort::On; i += 1; }
            "--no-reuseport" => { cfg.reuseport = ReusePort::Off; i += 1; }
            "--tcp-cc" => {
                cfg.tcp_cc = TcpCc::parse(val(i)?).ok_or_else(|| format!("{a}: expected system, auto-bbr, or bbr"))?;
                i += 2;
            }
            "--metrics-listen" => {
                let v = val(i)?;
                let sa = v.parse::<u16>().ok().filter(|&p| p > 0).map(|p| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p))
                    .or_else(|| v.parse::<SocketAddr>().ok())
                    .ok_or_else(|| format!("{a}: invalid address {}", shown(v, redact)))?;
                cfg.metrics_listen = Some(sa); i += 2;
            }
            "--metrics-interval" => { let v = val(i)?; cfg.metrics_interval_s = parse_uint(a, v, redact)?.min(MAX_TIMEOUT_SECS); i += 2; }
            "--log-level" => { cfg.log_level = LogLevel::parse(val(i)?).ok_or_else(|| format!("{a}: expected error, warn, info, or debug"))?; i += 2; }
            "--graceful-close" => { cfg.graceful_close = true; i += 1; }
            "--no-splice" => { cfg.splice = false; i += 1; }
            other if !other.starts_with('-') => {
                let p: u16 = other.parse().ok().filter(|&n| n > 0).ok_or_else(|| format!("unknown argument: {other}"))?;
                *port = p; *explicit_listen = None; i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(())
}

pub fn parse_sni_target(v: &str) -> Result<SniTarget, &'static str> {
    if let Some(p) = v.strip_prefix("unix:") {
        return (!p.is_empty() && !p.contains('\0') && p.len() < 104).then(|| SniTarget::Unix(p.into())).ok_or("invalid unix socket path");
    }
    if let Ok(sa) = v.parse::<SocketAddr>() {
        return (sa.port() != 0).then_some(SniTarget::Tcp(sa)).ok_or("port must be 1..65535");
    }
    let (h, p) = v.rsplit_once(':').ok_or("expected host:port or unix:/path")?;
    let port: u16 = p.parse().ok().filter(|&n| n != 0).ok_or("bad port")?;
    let h = h.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(h);
    if h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)) { return Err("bad host"); }
    std::net::ToSocketAddrs::to_socket_addrs(&(h, port)).ok().and_then(|mut it| it.next()).map(SniTarget::Tcp).ok_or("cannot resolve host")
}

/// `--auth-file`: one `user:password` per line (split at the first ':'), `#` lines and blank lines skipped.
/// Errors name the line number only, never its text (it may hold a password).
pub fn parse_auth_file(text: &str) -> Result<Vec<[u8; 20]>, String> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((user, pass)) = line.split_once(':').filter(|(u, _)| !u.is_empty() && u.len() <= 255) else {
            return Err(format!("--auth-file line {}: expected user:password (user 1..255 bytes)", n + 1));
        };
        let mut rec = vec![user.len() as u8];
        rec.extend_from_slice(user.as_bytes());
        rec.extend_from_slice(pass.as_bytes());
        out.push(crate::proto::wisp::credential_digest(&rec));
    }
    if out.is_empty() {
        return Err("--auth-file: no user:password line".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(s: &str) -> Vec<String> {
        std::iter::once("finalwisp".into()).chain(s.split_whitespace().map(String::from)).collect()
    }

    #[test]
    fn config_public_preset_and_overrides() {
        let CliAction::Run(cfg) = Config::parse_cli(argv("--public --port 8080 --no-block-smtp")).unwrap() else { panic!() };
        assert!(cfg.public_preset && cfg.listen.port() == 8080 && !cfg.policy.block_smtp && cfg.fd_admission);
        assert_eq!(cfg.max_conns, PUBLIC_MAX_CONNS);
        assert_eq!(cfg.max_conns_per_ip, PUBLIC_MAX_CONNS_PER_IP);
        assert_eq!(cfg.stream_rate_per_ip, Some(PUBLIC_STREAM_RATE_PER_IP));
        assert!(Config::parse_cli(argv("--tls-rx-no-pad")).is_err());
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem")).is_ok(), "files are read at startup, not parse");
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --tls-cert c.pem")).is_err(), "2 certs, 1 key");
        assert!(Config::parse_cli(argv("--port 4100 --metrics-listen 0.0.0.0:4100")).err().unwrap().contains("is the Wisp port"));
        let CliAction::Run(m) = Config::parse_cli(argv("--metrics-listen 4101 --metrics-interval 2")).unwrap() else { panic!() };
        assert_eq!((m.metrics_listen.map(|a| a.to_string()), m.metrics_interval_s), (Some("127.0.0.1:4101".into()), 2));
        let CliAction::Run(up) = Config::parse_cli(argv("--upstream socks5://u:secret@127.0.0.1:1080")).unwrap() else { panic!() };
        assert!(up.upstream_from_cli && !up.render_show_config().contains("secret") && up.render_show_config().contains("***@"));
        assert!(Config::parse_cli(argv("--upstream socks5h://127.0.0.1:1080")).err().unwrap().contains("--upstream-trust-dns"));
        assert!(Config::parse_cli(argv("--upstream-trust-dns")).err().unwrap().contains("only with"));
        assert!(Config::parse_cli(argv("--proxy-protocol tcp")).err().unwrap().contains("needs --proxy-protocol-from"));
        assert!(Config::parse_cli(argv("--proxy-protocol unix")).err().unwrap().contains("needs --listen-unix"));
        assert!(Config::parse_cli(argv("--proxy-protocol-from 127.0.0.1")).err().unwrap().contains("needs --proxy-protocol tcp"));
        assert!(Config::parse_cli(argv("--unix-mode 600")).err().unwrap().contains("--unix-mode needs --listen-unix"));
        assert!(Config::parse_cli(argv("--listen-unix /tmp/x.sock --unix-mode 999")).err().unwrap().contains("octal"));
        let CliAction::Run(pp) = Config::parse_cli(argv("--listen-unix /tmp/x.sock --unix-mode 600 --proxy-protocol tcp,unix --proxy-protocol-from 127.0.0.1/32")).unwrap() else { panic!() };
        assert_eq!((pp.unix_mode, pp.proxy_protocol), (Some(0o600), Some(ProxyProtoMode::Both)));
        let CliAction::Run(pipe) = Config::parse_cli(argv("--upstream socks5://127.0.0.1:1080 --upstream-pipeline")).unwrap() else { panic!() };
        assert!(pipe.upstream_pipeline);
        assert!(Config::parse_cli(argv("--upstream-pipeline")).err().unwrap().contains("only with"));
        assert!(Config::parse_cli(argv("--upstream http://127.0.0.1:3128 --upstream-pipeline")).err().unwrap().contains("only with"));
        assert!(Config::parse_cli(argv("--sni-passthrough 127.0.0.1:8443")).err().unwrap().contains("requires --tls-cert"));
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough bad")).is_err());
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough unix:")).is_err());
        assert!(Config::parse_cli(argv("--listen 127.0.0.1:4443 --tls-cert a.pem --tls-key b.pem --sni-passthrough 127.0.0.1:4443")).err().unwrap().contains("own listen address"));
        let CliAction::Run(rp) = Config::parse_cli(argv("--reuseport")).unwrap() else { panic!() };
        assert_eq!(rp.reuseport, ReusePort::On);
        assert!(rp.use_reuseport());
        assert_eq!(rp.tcp_cc, TcpCc::AutoBbr);
        let CliAction::Run(bbr) = Config::parse_cli(argv("--tcp-cc system")).unwrap() else { panic!() };
        assert_eq!(bbr.tcp_cc, TcpCc::System);
        assert!(bbr.render_show_config().contains("tcp-cc=system"));
        assert!(Config::parse_cli(argv("--tcp-cc bogus")).is_err());
        assert!(Config::parse_cli(argv("--listen 0.0.0.0:4443 --tls-cert a.pem --tls-key b.pem --sni-passthrough 127.0.0.1:4443")).err().unwrap().contains("own listen address"));
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough 0.0.0.0:8443")).err().unwrap().contains("unspecified"));
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough [::]:8443")).err().unwrap().contains("unspecified"));
        let CliAction::Run(sni_tcp) = Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough 127.0.0.1:8443")).unwrap() else { panic!() };
        assert_eq!(sni_tcp.sni_passthrough, Some(SniTarget::Tcp("127.0.0.1:8443".parse().unwrap())));
        assert!(!sni_tcp.sni_alpn_split);
        let CliAction::Run(sni_unix) = Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough unix:/tmp/front.sock")).unwrap() else { panic!() };
        assert_eq!(sni_unix.sni_passthrough, Some(SniTarget::Unix("/tmp/front.sock".into())));
        assert!(Config::parse_cli(argv("--sni-alpn-split")).err().unwrap().contains("requires --sni-passthrough"));
        assert!(Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-alpn-split")).err().unwrap().contains("requires --sni-passthrough"));
        assert!(Config::parse_cli(argv("--sni-passthrough 127.0.0.1:8443 --sni-alpn-split")).err().unwrap().contains("requires --tls-cert"));
        let CliAction::Run(alpn) = Config::parse_cli(argv("--tls-cert a.pem --tls-key b.pem --sni-passthrough 127.0.0.1:8443 --sni-alpn-split")).unwrap() else { panic!() };
        assert!(alpn.sni_alpn_split && alpn.render_show_config().contains("sni-alpn-split=true"));
        assert!(parse_config_bytes("a.conf", b"sni-alpn-split\n").is_ok());
        assert!(parse_config_bytes("a.conf", b"sni-alpn-split yes\n").is_err());
        assert_eq!(rp.tls_crypto, TlsCrypto::Auto);
        assert!(rp.render_show_config().contains("tls-crypto=auto"));
        let CliAction::Run(tc_lc) = Config::parse_cli(argv("--tls-crypto AWS-LC")).unwrap() else { panic!() };
        assert_eq!(tc_lc.tls_crypto, TlsCrypto::AwsLc);
        let CliAction::Run(tc_rg) = Config::parse_cli(argv("--tls-crypto=ring")).unwrap() else { panic!() };
        assert_eq!(tc_rg.tls_crypto, TlsCrypto::Ring);
        assert!(Config::parse_cli(argv("--tls-crypto bogus")).is_err());
        assert!(parse_config_bytes("a.conf", b"tls-crypto ring\n").is_ok());
        assert!(parse_config_bytes("a.conf", b"tls-crypto bad\n").is_err());
        assert_eq!(rp.tls_tx_zerocopy, TlsTxZc::Auto);
        assert!(rp.render_show_config().contains("tls-tx-zerocopy=auto"));
        let CliAction::Run(zc_on) = Config::parse_cli(argv("--tls-tx-zerocopy ON")).unwrap() else { panic!() };
        assert_eq!(zc_on.tls_tx_zerocopy, TlsTxZc::On);
        let CliAction::Run(zc_off) = Config::parse_cli(argv("--tls-tx-zerocopy=off")).unwrap() else { panic!() };
        assert_eq!(zc_off.tls_tx_zerocopy, TlsTxZc::Off);
        assert!(Config::parse_cli(argv("--tls-tx-zerocopy bogus")).is_err());
        assert!(parse_config_bytes("a.conf", b"tls-tx-zerocopy off\n").is_ok());
        assert!(parse_config_bytes("a.conf", b"tls-tx-zerocopy bad\n").is_err());
    }

    #[test]
    fn config_file_parsing_redaction_and_cli_override() {
        let dir = std::env::temp_dir().join(format!("fw_cfg_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let good = dir.join("good.conf");
        fs::write(&good, "# comment\nport 5555\nallow-loopback\nthreads 2\nmotd hello world\nblock-host evil.test\n").unwrap();
        let CliAction::Run(cfg) = Config::parse_cli(argv(&format!("--config {} --port 6666", good.display()))).unwrap() else { panic!() };
        assert_eq!((cfg.listen.port(), cfg.allow_loopback, cfg.workers, cfg.motd.as_deref()), (6666, true, 2, Some("hello world")));
        assert_eq!(cfg.policy.block_hosts, vec!["evil.test"]);

        let secret = "SUPER_SECRET_123";
        let err = parse_config_bytes("bad.conf", format!("port 4000\nthreads {secret}\n").as_bytes()).unwrap_err();
        assert!(err.contains("bad.conf:2: --threads: (value not shown) is not a whole number") && !err.contains(secret), "{err}");
        assert!(parse_config_bytes("u.conf", b"port 4000\n\nbogus-flag 1\n").unwrap_err().contains("u.conf:3: unknown option \"bogus-flag\""));
        assert!(parse_config_bytes("inc.conf", b"config other.conf\n").unwrap_err().contains("inc.conf:1: --config inside a config file (no includes)"));
        assert!(parse_config_bytes("big.conf", &vec![b'#'; CONFIG_MAX_BYTES + 10]).unwrap_err().contains("big.conf: larger than 1024 KiB"));
        assert!(parse_config_bytes("utf8.conf", b"motd \xff\n").unwrap_err().contains("utf8.conf:1: not valid UTF-8"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_check_show_help_and_positional_port() {
        assert!(matches!(Config::parse_cli(argv("--help")), Ok(CliAction::PrintAndExit(s)) if s.contains("--public")));
        assert!(matches!(Config::parse_cli(argv("--version")), Ok(CliAction::PrintAndExit(s)) if s.contains("finalwisp")));
        assert!(matches!(Config::parse_cli(argv("7001 --check")), Ok(CliAction::PrintAndExit(s)) if s.contains("7001")));
        assert!(matches!(Config::parse_cli(argv("7002 --show-config")), Ok(CliAction::PrintAndExit(s)) if s.contains("7002")));
        // Multi-PEM --cert-auth-key bundle loads every ed25519 key and rejects empty files.
        let dir = std::env::temp_dir().join(format!("fw_key_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let k1 = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n";
        let k2 = "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n-----END PUBLIC KEY-----\n";
        let bundle = dir.join("keys.pem");
        let empty = dir.join("empty.pem");
        fs::write(&bundle, format!("{k1}{k2}")).unwrap();
        fs::write(&empty, "# no keys\n").unwrap();
        let CliAction::Run(cfg) = Config::parse_cli(argv(&format!("--cert-auth-key {}", bundle.display()))).unwrap() else { panic!() };
        assert_eq!(cfg.cert_auth_keys.len(), 2);
        assert!(Config::parse_cli(argv(&format!("--cert-auth-key {}", empty.display()))).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tiered_help_and_auto_defaults() {
        let CliAction::PrintAndExit(help) = Config::parse_cli(argv("--help")).unwrap() else { panic!() };
        let CliAction::PrintAndExit(help_short) = Config::parse_cli(argv("-h")).unwrap() else { panic!() };
        let CliAction::PrintAndExit(help_all) = Config::parse_cli(argv("--help-all")).unwrap() else { panic!() };
        assert_eq!(help, help_short);
        assert!(help.contains("Quickstart:") && help.contains("--public") && help.contains("--help-all"));
        assert!(help.contains("--sni-passthrough") && help.contains("--sni-alpn-split") && help.contains("Auto-tuned by default:"));
        for hidden in ["--udp-gso", "--reuseport", "--tcp-cc", "--block-dest", "--graceful-close", "--no-nofile-raise"] {
            assert!(!help.contains(hidden), "--help should hide {hidden}");
        }
        let basic_rows = help.lines().filter(|l| l.starts_with("  -")).count();
        assert!((14..=18).contains(&basic_rows), "expected ~14-18 everyday flags in --help, got {basic_rows}");
        for title in ["Core:", "TLS & Fronting:", "Limits & Policy:", "Proxy & Upstream:", "Tuning & Overrides:"] {
            assert!(help_all.contains(title), "--help-all missing section {title}");
        }
        for o in OPTS {
            assert!(help_all.contains(o.name), "--help-all missing {}", o.name);
        }
        assert!(help_all.contains("--no-udp-gso") && help_all.contains("--no-reuseport"));
        assert!(parse_config_bytes("a.conf", b"help-all\n").unwrap_err().contains("only valid on the command line"));
        for bad in ["--help-all=1", "--no-udp-gso=1", "--no-reuseport=1"] {
            assert!(Config::parse_cli(argv(bad)).err().unwrap().contains("takes no value"), "{bad}");
        }

        // Auto-by-default performance features + overrides via CLI and --config.
        let CliAction::Run(def) = Config::parse_cli(argv("--workers 4")).unwrap() else { panic!() };
        assert_eq!(def.listen.port(), 6001);
        assert_eq!(def.tcp_cc, TcpCc::AutoBbr);
        assert_eq!(def.udp_gso, crate::io::sock::UDP_GSO_SUPPORTED);
        assert_eq!(def.reuseport, ReusePort::Auto);
        assert!(!def.use_reuseport());
        let sc_def = def.render_show_config();
        assert!(sc_def.contains("tcp-cc=auto-bbr") && sc_def.contains("reuseport=auto(off)"), "{sc_def}");
        assert!(sc_def.contains(if crate::io::sock::UDP_GSO_SUPPORTED { "udp-gso=on" } else { "udp-gso=off" }), "{sc_def}");

        let CliAction::Run(w15) = Config::parse_cli(argv("--workers 15")).unwrap() else { panic!() };
        assert!(!w15.use_reuseport() && w15.render_show_config().contains("reuseport=auto(off)"));
        let CliAction::Run(w16) = Config::parse_cli(argv("--workers 16")).unwrap() else { panic!() };
        assert_eq!(w16.use_reuseport(), crate::io::sock::REUSEPORT_SUPPORTED);
        let want_16 = if crate::io::sock::REUSEPORT_SUPPORTED { "reuseport=auto(on)" } else { "reuseport=auto(off)" };
        assert!(w16.render_show_config().contains(want_16), "{}", w16.render_show_config());
        let CliAction::Run(w16_off) = Config::parse_cli(argv("--workers 16 --no-reuseport")).unwrap() else { panic!() };
        assert_eq!(w16_off.reuseport, ReusePort::Off);
        assert!(!w16_off.use_reuseport() && w16_off.render_show_config().contains("reuseport=off"));
        let CliAction::Run(rp_toggle) = Config::parse_cli(argv("--reuseport --no-reuseport")).unwrap() else { panic!() };
        assert_eq!(rp_toggle.reuseport, ReusePort::Off);

        let CliAction::Run(no_gso) = Config::parse_cli(argv("--no-udp-gso --tcp-cc bbr")).unwrap() else { panic!() };
        assert!(!no_gso.udp_gso && !no_gso.use_udp_gso() && no_gso.tcp_cc == TcpCc::Bbr);
        let sc_no = no_gso.render_show_config();
        assert!(sc_no.contains("udp-gso=off") && sc_no.contains("tcp-cc=bbr"), "{sc_no}");
        let CliAction::Run(re_gso) = Config::parse_cli(argv("--no-udp-gso --udp-gso")).unwrap() else { panic!() };
        assert!(re_gso.udp_gso);
        let CliAction::Run(no_udp) = Config::parse_cli(argv("--no-udp")).unwrap() else { panic!() };
        assert!(no_udp.render_show_config().contains("udp=false udp-gso=off"));

        assert!(parse_config_bytes("a.conf", b"no-udp-gso\nno-reuseport\ntcp-cc system\n").is_ok());
        assert!(parse_config_bytes("a.conf", b"no-udp-gso yes\n").is_err());
        assert!(parse_config_bytes("a.conf", b"no-reuseport yes\n").is_err());

        // Default MOTD + Server header identification and disable overrides.
        let want_def = format!("finalwisp/{VERSION}");
        assert_eq!(def.motd.as_deref(), Some(want_def.as_str()));
        assert!(def.server_header && sc_def.contains("motd=on server-header=on"));
        let CliAction::Run(no_id) = Config::parse_cli(argv("--no-motd --no-server-header")).unwrap() else { panic!() };
        assert!(no_id.motd.is_none() && !no_id.server_header);
        assert!(no_id.render_show_config().contains("motd=off server-header=off"));
        let CliAction::Run(re_motd) = Config::parse_cli(argv("--no-motd --motd custom")).unwrap() else { panic!() };
        assert_eq!(re_motd.motd.as_deref(), Some("custom"));
        let CliAction::Run(empty_motd) = Config::parse_cli(vec!["finalwisp".into(), "--motd".into(), String::new()]).unwrap() else { panic!() };
        assert!(empty_motd.motd.is_none());
        assert!(parse_config_bytes("a.conf", b"no-motd\nno-server-header\n").is_ok());
        for bad in ["--no-motd=1", "--no-server-header=1"] {
            assert!(Config::parse_cli(argv(bad)).err().unwrap().contains("takes no value"), "{bad}");
        }
    }

    #[test]
    fn config_auth_file_replaces_overrides_and_redacts() {
        let dir = std::env::temp_dir().join(format!("fw_auth_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let a1 = dir.join("a1.txt");
        let a2 = dir.join("a2.txt");
        let conf = dir.join("srv.conf");
        fs::write(&a1, "old:oldpass\n").unwrap();
        fs::write(&a2, "new:newpass\n").unwrap();
        fs::write(&conf, format!("auth-file {}\n", a1.display())).unwrap();
        let d_new = parse_auth_file("new:newpass\n").unwrap();

        // Repeated CLI --auth-file replaces rather than appends.
        let CliAction::Run(c1) = Config::parse_cli(argv(&format!("--auth-file {} --auth-file {}", a1.display(), a2.display()))).unwrap() else { panic!() };
        assert_eq!(c1.auth, d_new);
        // CLI --password overrides config-file auth-file even when passed before --config.
        let CliAction::Run(c2) = Config::parse_cli(argv(&format!("--password {} --config {}", a2.display(), conf.display()))).unwrap() else { panic!() };
        assert_eq!(c2.auth, d_new);
        // Literal password passed to --password is never echoed on open error.
        let secret = "MY_SUPER_SECRET_PASSWORD_XYZ";
        let err = Config::parse_cli(argv(&format!("--password {secret}"))).err().unwrap();
        assert!(err.contains("(value not shown)") && !err.contains(secret), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_listen_preserves_components_bounded_read_and_sni_own_loop() {
        let CliAction::Run(c1) = Config::parse_cli(argv("--listen 0.0.0.0:4443 --port 5555")).unwrap() else { panic!() };
        assert_eq!(c1.listen, "0.0.0.0:5555".parse().unwrap());
        let CliAction::Run(c2) = Config::parse_cli(argv("--listen 0.0.0.0:4443 --host 127.0.0.2")).unwrap() else { panic!() };
        assert_eq!(c2.listen, "127.0.0.2:4443".parse().unwrap());

        let dir = std::env::temp_dir().join(format!("fw_bigcfg_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let big = dir.join("big.conf");
        fs::write(&big, vec![b'#'; CONFIG_MAX_BYTES + 128]).unwrap();
        let err = Config::parse_cli(argv(&format!("--config {}", big.display()))).err().unwrap();
        assert!(err.contains("larger than 1024 KiB"), "{err}");
        let _ = fs::remove_dir_all(&dir);

        // Self-referential --sni-passthrough to own non-loopback interface on wildcard listener.
        let own = vec!["198.51.100.10".parse().unwrap(), "2001:db8::10".parse().unwrap()];
        let mut cfg = Config {
            listen: "0.0.0.0:4443".parse().unwrap(),
            sni_passthrough: Some(SniTarget::Tcp("198.51.100.10:4443".parse().unwrap())),
            ..Default::default()
        };
        assert!(cfg.check_sni_passthrough_own(&own).unwrap_err().contains("own listen address"));
        cfg.sni_passthrough = Some(SniTarget::Tcp("[::ffff:198.51.100.10]:4443".parse().unwrap()));
        assert!(cfg.check_sni_passthrough_own(&own).is_err());
        cfg.sni_passthrough = Some(SniTarget::Tcp("198.51.100.10:8443".parse().unwrap()));
        assert!(cfg.check_sni_passthrough_own(&own).is_ok());
        cfg.listen = "[::]:4443".parse().unwrap();
        cfg.sni_passthrough = Some(SniTarget::Tcp("[2001:db8::10]:4443".parse().unwrap()));
        assert!(cfg.check_sni_passthrough_own(&own).is_err());
        cfg.sni_passthrough = Some(SniTarget::Tcp("198.51.100.10:4443".parse().unwrap()));
        assert!(cfg.check_sni_passthrough_own(&own).is_err());
        cfg.listen = "127.0.0.1:4443".parse().unwrap();
        assert!(cfg.check_sni_passthrough_own(&own).is_ok());
    }
}
