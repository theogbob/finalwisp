//! Prometheus `/metrics`, `ev=metrics` stderr lines, and the housekeeping thread (v2 architecture spec §4).
//! Workers own one `WorkerStats` each and bump it with a relaxed load + store (single writer: no locked RMW, no
//! lock); the housekeeping thread only reads. Scrapes are served one at a time on that thread, never on a worker.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::config::VERSION;
use crate::io::sock;
use crate::limits::Limits;
use crate::log::{self, Level};

/// `WorkerStats` slots: counters, then gauges the worker publishes in its 50 ms sweep, then CLOSE reasons.
pub mod s {
    pub const ACCEPTED: usize = 0;
    pub const REFUSED_MEM: usize = 1;
    pub const UPGRADES: usize = 2;
    pub const HTTP_ERR: usize = 3;
    pub const WSPROXY: usize = 4;
    pub const HS_TIMEOUT: usize = 5;
    pub const WS_ERR: usize = 6;
    pub const V2: usize = 7;
    pub const REJECTED: usize = 8;
    pub const CONNECTS: usize = 9;
    pub const UDP: usize = 10;
    pub const UP_BYTES: usize = 11;
    pub const DOWN_BYTES: usize = 12;
    pub const SPLICE_BYTES: usize = 13;
    pub const TLS_OK: usize = 14;
    pub const TLS_RESUMED: usize = 15;
    pub const TLS13: usize = 16;
    pub const TLS_FAIL: usize = 17;
    pub const TLS_REC_ERR: usize = 18;
    pub const KU_RX: usize = 19;
    pub const KU_TX: usize = 20;
    pub const NOTIFY_RX: usize = 21;
    pub const DNS_MISS: usize = 22;
    pub const DNS_NEG: usize = 23;
    pub const DNS_FAIL: usize = 24;
    pub const CONNS: usize = 25;
    pub const STREAMS: usize = 26;
    pub const TLS_HS: usize = 27;
    pub const PEND: usize = 28;
    pub const BLOCKS: usize = 29;
    pub const HELD: usize = 30;
    pub const POOLED: usize = 31;
    pub const BBR_SET: usize = 32;
    pub const TINFO_TARGET: usize = 33;
    pub const BEHIND_PROXY: usize = 34;
    pub const ZC_SENDS: usize = 35;
    pub const ZC_COPIED: usize = 36;
    pub const ZC_ENOBUFS: usize = 37;
    pub const ZC_ORPHANS: usize = 38;
    pub const CLOSE0: usize = 39;
}
/// Wisp CLOSE reasons the server sends, one `finalwisp_closes_total{reason}` sample (`close_XX` in logfmt) each.
pub const CLOSE_REASONS: [u8; 13] = [0x01, 0x02, 0x03, 0x04, 0x41, 0x42, 0x43, 0x44, 0x48, 0x49, 0xc0, 0xc1, 0xc2];
const N: usize = s::CLOSE0 + CLOSE_REASONS.len();

/// Completed `/metrics` answers (200 only), counted after the body is written.
pub static SCRAPES: AtomicU64 = AtomicU64::new(0);

pub struct WorkerStats([AtomicU64; N]);

impl Default for WorkerStats {
    fn default() -> Self {
        Self(std::array::from_fn(|_| AtomicU64::new(0)))
    }
}

impl WorkerStats {
    /// Owning worker only (single writer): a plain load + store, so the hot path pays no locked instruction.
    #[inline]
    pub fn add(&self, i: usize, n: u64) {
        let a = &self.0[i];
        a.store(a.load(Relaxed).wrapping_add(n), Relaxed);
    }
    #[inline]
    pub fn set(&self, i: usize, v: u64) {
        self.0[i].store(v, Relaxed);
    }
    #[inline]
    pub fn close(&self, reason: u8) {
        if let Some(k) = CLOSE_REASONS.iter().position(|&r| r == reason) {
            self.add(s::CLOSE0 + k, 1);
        }
    }
    #[cfg(test)]
    pub fn get(&self, i: usize) -> u64 {
        self.0[i].load(Relaxed)
    }
}

enum Src {
    W(usize),
    F(fn(&Hk) -> u64),
}

/// `(name without the finalwisp_ prefix, logfmt key, help, counter?, source)`.
type Fam = (&'static str, &'static str, &'static str, bool, Src);

const FAMS: &[Fam] = &[
    ("accepted_total", "accepted", "TCP connections accepted", true, Src::W(s::ACCEPTED)),
    ("refused_draining_total", "refuse_drain", "connections refused at accept under MEM_HARD or drain", true, Src::W(s::REFUSED_MEM)),
    ("upgrades_total", "upgrades", "WebSocket upgrades (101)", true, Src::W(s::UPGRADES)),
    ("http_refusals_total", "http_err", "HTTP requests answered without an upgrade (200, 400, 403, 429)", true, Src::W(s::HTTP_ERR)),
    ("wsproxy_total", "wsproxy", "legacy wsproxy upgrades", true, Src::W(s::WSPROXY)),
    ("handshake_timeouts_total", "hs_timeout", "connections closed by the HTTP or TLS handshake timeout", true, Src::W(s::HS_TIMEOUT)),
    ("ws_errors_total", "ws_err", "connections closed with a WebSocket error code", true, Src::W(s::WS_ERR)),
    ("wisp_v2_total", "v2", "Wisp v2 handshakes started", true, Src::W(s::V2)),
    ("handshake_rejections_total", "rejected", "Wisp v2 handshakes refused (0xc0, 0xc1, 0xc2)", true, Src::W(s::REJECTED)),
    ("connects_total", "connects", "streams admitted", true, Src::W(s::CONNECTS)),
    ("udp_streams_total", "udp", "UDP streams opened", true, Src::W(s::UDP)),
    ("upload_bytes_total", "up_bytes", "Wisp DATA payload bytes from clients", true, Src::W(s::UP_BYTES)),
    ("download_bytes_total", "down_bytes", "bytes read from targets", true, Src::W(s::DOWN_BYTES)),
    ("splice_bytes_total", "splice_bytes", "target bytes moved by splice", true, Src::W(s::SPLICE_BYTES)),
    ("bbr_enabled_total", "bbr_ok", "client connections switched to BBR", true, Src::W(s::BBR_SET)),
    ("target_tcp_info_total", "tinfo_tgt", "target socket TCP_INFO queries", true, Src::W(s::TINFO_TARGET)),
    ("behind_proxy_total", "behind_proxy", "client connections latched as behind a reverse proxy", true, Src::W(s::BEHIND_PROXY)),
    ("tls_handshakes_total", "tls_ok", "TLS handshakes completed", true, Src::W(s::TLS_OK)),
    ("tls_resumed_total", "tls_resumed", "resumed TLS handshakes", true, Src::W(s::TLS_RESUMED)),
    ("tls13_handshakes_total", "tls13", "TLS 1.3 handshakes", true, Src::W(s::TLS13)),
    ("tls_failures_total", "tls_fail", "TLS handshakes that failed", true, Src::W(s::TLS_FAIL)),
    ("tls_record_errors_total", "tls_rec_err", "TLS connections closed on record or decrypt error", true, Src::W(s::TLS_REC_ERR)),
    ("tls_keyupdates_received_total", "ku_rx", "client TLS 1.3 KeyUpdates applied", true, Src::W(s::KU_RX)),
    ("tls_keyupdates_sent_total", "ku_tx", "server TLS 1.3 KeyUpdates sent", true, Src::W(s::KU_TX)),
    ("tls_close_notify_received_total", "notify_rx", "close_notify alerts received", true, Src::W(s::NOTIFY_RX)),
    ("tls_zc_sends_total", "zc_sends", "TLS TX batches sent via MSG_ZEROCOPY", true, Src::W(s::ZC_SENDS)),
    ("tls_zc_copied_total", "zc_copied", "MSG_ZEROCOPY completions copied by kernel (triggers conn auto-disable)", true, Src::W(s::ZC_COPIED)),
    ("tls_zc_enobufs_total", "zc_enobufs", "MSG_ZEROCOPY ENOBUFS/ENOMEM fallbacks to plain send", true, Src::W(s::ZC_ENOBUFS)),
    ("tls_zc_orphans_total", "zc_orphans", "in-flight MSG_ZEROCOPY buffers unmapped on abrupt close", true, Src::W(s::ZC_ORPHANS)),
    ("keyupdate_closes_total", "keyupdate_closes", "connections closed by TLS 1.3 KeyUpdate burst cap", true, Src::F(|_| crate::tls::KEYUPDATE_CLOSES.load(Relaxed))),
    ("tls_reloads_total", "reloads", "certificate reloads (SIGHUP)", true, Src::F(|_| crate::tls::RELOADS[0].load(Relaxed))),
    ("tls_reload_failures_total", "reload_fail", "certificate reloads that kept the old set", true, Src::F(|_| crate::tls::RELOADS[1].load(Relaxed))),
    ("dns_misses_total", "dns_miss", "DNS lookups sent upstream", true, Src::W(s::DNS_MISS)),
    ("dns_negative_hits_total", "dns_neg_hit", "DNS answers from the negative cache", true, Src::W(s::DNS_NEG)),
    ("dns_failures_total", "dns_fail", "DNS lookups without an address", true, Src::W(s::DNS_FAIL)),
    ("refused_max_conns_total", "refuse_max_conns", "connections refused by --max-conns", true, Src::F(|h| h.limits.cap_refusals().0)),
    ("refused_max_streams_total", "refuse_max_streams", "streams refused by --max-streams-per-conn", true, Src::F(|h| h.limits.cap_refusals().1)),
    ("refused_fd_conns_total", "refuse_fd", "connections refused: no fd left", true, Src::F(|h| h.limits.fd_gate().refusals()[0])),
    ("refused_fd_streams_total", "refuse_fd_streams", "streams refused: no fd left", true, Src::F(|h| h.limits.fd_gate().refusals()[1])),
    ("refused_admission_total", "refuse_admit", "connections refused by --fd-admission", true, Src::F(|h| h.limits.fd_gate().refusals()[2])),
    ("refused_conns_per_ip_total", "refuse_ip_conns", "connections refused by --max-conns-per-ip", true, Src::F(|h| { let r = h.limits.rate_counters(); r.refused_conns_64 + r.refused_conns_48 })),
    ("refused_conn_rate_total", "refuse_ip_connrate", "connections refused by --conn-rate-per-ip", true, Src::F(|h| { let r = h.limits.rate_counters(); r.refused_conn_rate_64 + r.refused_conn_rate_48 })),
    ("refused_stream_rate_total", "refuse_ip_rate", "streams refused by --stream-rate-per-ip", true, Src::F(|h| { let r = h.limits.rate_counters(); r.refused_stream_rate_64 + r.refused_stream_rate_48 })),
    ("refused_rate_table_full_total", "ip_saturated", "refusals: per-IP table full", true, Src::F(|h| { let r = h.limits.rate_counters(); r.refused_saturated_64 + r.refused_saturated_48 })),
    ("refused_policy_total", "policy", "streams refused by destination policy", true, Src::F(|h| h.limits.policy_refusals())),
    ("realip_missing_total", "realip_missing", "trusted-proxy requests without the real-IP header", true, Src::F(|h| h.limits.realip_counts().0)),
    ("realip_invalid_total", "realip_bad", "trusted-proxy requests with an unusable real-IP header", true, Src::F(|h| h.limits.realip_counts().1)),
    ("accepted_unix_total", "accepted_unix", "Unix domain socket connections accepted", true, Src::F(|h| h.limits.unix_counters().0)),
    ("refused_sentinel_total", "refuse_sentinel", "TCP connections refused for using the Unix peer sentinel", true, Src::F(|h| h.limits.unix_counters().1)),
    ("proxyproto_ok_total", "pp_ok", "PROXY protocol headers accepted", true, Src::F(|h| h.limits.pp_counters().0)),
    ("proxyproto_local_total", "pp_local", "PROXY protocol LOCAL headers accepted", true, Src::F(|h| h.limits.pp_counters().1)),
    ("proxyproto_bad_total", "pp_bad", "malformed PROXY protocol headers rejected", true, Src::F(|h| h.limits.pp_counters().2)),
    ("proxyproto_timeout_total", "pp_timeout", "PROXY protocol headers timed out", true, Src::F(|h| h.limits.pp_counters().3)),
    ("proxyproto_refused_total", "pp_refused", "connections refused outside --proxy-protocol-from", true, Src::F(|h| h.limits.pp_counters().4)),
    ("metrics_scrapes_total", "scrapes", "completed /metrics scrapes", true, Src::F(|_| SCRAPES.load(Relaxed))),
    ("log_dropped_total", "log_dropped", "log lines dropped (stderr not keeping up)", true, Src::F(|_| log::DROPPED.load(Relaxed))),
    ("conns", "conns", "open client connections", false, Src::W(s::CONNS)),
    ("streams", "streams", "open streams", false, Src::W(s::STREAMS)),
    ("tls_handshakes_active", "tls_hs", "TLS handshakes in progress", false, Src::W(s::TLS_HS)),
    ("pend_bytes", "pend", "upload bytes waiting for slow targets", false, Src::W(s::PEND)),
    ("pool_blocks", "blocks", "32 KiB buffer blocks in use", false, Src::W(s::BLOCKS)),
    ("held_closes", "held", "CLOSE frames held behind a PING", false, Src::W(s::HELD)),
    ("pooled_target_sockets", "pooled", "idle target sockets kept for reuse", false, Src::W(s::POOLED)),
    ("fds", "fds", "file descriptors counted by the fd gate", false, Src::F(|h| h.limits.live_fds() as u64)),
    ("memory_level", "level", "memory valve: 0 normal, 1 soft, 2 hard", false, Src::F(|h| h.limits.memory_valve().level())),
    ("memory_budget_bytes", "mem_budget", "memory budget (0 = off)", false, Src::F(|h| h.limits.memory_valve().budget_bytes())),
    ("memory_used_bytes", "mem_used", "memory in use at the last valve sample", false, Src::F(|h| h.limits.memory_valve().last_used_bytes())),
    ("workers", "workers", "worker threads", false, Src::F(|h| h.stats.len() as u64)),
    ("start_time_seconds", "start", "process start, seconds since the Unix epoch", false, Src::F(|h| h.start_unix)),
    ("uptime_seconds", "up", "seconds since start", false, Src::F(|h| h.limits.start_instant().elapsed().as_secs())),
];

/// The housekeeping thread's state: what it reports, what it serves, what it reloads.
pub struct Hk {
    pub stats: Vec<Arc<WorkerStats>>,
    pub limits: Arc<Limits>,
    pub tls: Option<Arc<crate::tls::TlsServer>>,
    pub upstream: Option<Arc<crate::upstream::Upstream>>,
    pub listener: Option<TcpListener>,
    pub interval_s: u64,
    start_unix: u64,
}

impl Hk {
    pub fn new(stats: Vec<Arc<WorkerStats>>, limits: Arc<Limits>, tls: Option<Arc<crate::tls::TlsServer>>,
               upstream: Option<Arc<crate::upstream::Upstream>>, listener: Option<TcpListener>, interval_s: u64) -> Self {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let start_unix = now.saturating_sub(limits.start_instant().elapsed()).as_secs();
        Self { stats, limits, tls, upstream, listener, interval_s, start_unix }
    }

    fn value(&self, src: &Src) -> u64 {
        match src {
            Src::W(i) => self.stats.iter().map(|w| w.0[*i].load(Relaxed)).fold(0, u64::wrapping_add),
            Src::F(f) => f(self),
        }
    }

    fn closes(&self) -> impl Iterator<Item = (u8, u64)> + '_ {
        CLOSE_REASONS.iter().enumerate().map(|(k, &r)| (r, self.value(&Src::W(s::CLOSE0 + k))))
    }

    fn upstream_dns_age_s(&self, up: &crate::upstream::Upstream) -> u64 {
        let now_ms = self.limits.start_instant().elapsed().as_millis() as u64;
        now_ms.saturating_sub(up.addrs.ok_at_ms.load(Relaxed)) / 1000
    }

    /// One `finalwisp: ev=NAME up=.. key=value ...` line (logfmt; values only, never configuration).
    pub fn logfmt(&self, ev: &str) -> String {
        let mut o = format!("finalwisp: ev={ev} up={}", self.limits.start_instant().elapsed().as_secs());
        for (_, key, _, _, src) in FAMS.iter().filter(|f| f.1 != "up") {
            let _ = write!(o, " {key}={}", self.value(src));
        }
        for (r, v) in self.closes() {
            let _ = write!(o, " close_{r:02x}={v}");
        }
        if let Some(up) = &self.upstream {
            let _ = write!(o, " upstream_ok={} upstream_fail={}", up.ok_count.load(Relaxed), up.fail_count.load(Relaxed));
            if up.is_named_host() {
                let _ = write!(o, " upstream_dns_fail={} upstream_dns_age_s={}", up.addrs.fails.load(Relaxed), self.upstream_dns_age_s(up));
            }
        }
        o
    }

    /// Prometheus text exposition 0.0.4: HELP and TYPE before each family, counters end in `_total`, base units.
    pub fn prometheus(&self) -> String {
        let mut o = String::with_capacity(8192);
        let head = |o: &mut String, name: &str, help: &str, t: &str| {
            let _ = write!(o, "# HELP finalwisp_{name} {help}\n# TYPE finalwisp_{name} {t}\n");
        };
        let emit = |o: &mut String, name: &str, help: &str, counter: bool, val: u64| {
            head(o, name, help, if counter { "counter" } else { "gauge" });
            let _ = writeln!(o, "finalwisp_{name} {val}");
        };
        head(&mut o, "build_info", "build version (value 1)", "gauge");
        let _ = writeln!(o, "finalwisp_build_info{{version=\"{VERSION}\"}} 1");
        for (name, _, help, counter, src) in FAMS {
            emit(&mut o, name, help, *counter, self.value(src));
        }
        if let Some(up) = &self.upstream {
            emit(&mut o, "upstream_ok_total", "proxied opens that completed the upstream handshake", true, up.ok_count.load(Relaxed));
            emit(&mut o, "upstream_fail_total", "upstream proxy failures", true, up.fail_count.load(Relaxed));
            if up.is_named_host() {
                emit(&mut o, "upstream_dns_fail_total", "upstream proxy DNS refresh failures", true, up.addrs.fails.load(Relaxed));
                emit(&mut o, "upstream_dns_age_seconds", "seconds since last successful upstream proxy DNS refresh", false, self.upstream_dns_age_s(up));
            }
        }
        head(&mut o, "closes_total", "Wisp CLOSE packets sent, by reason", "counter");
        for (r, v) in self.closes() {
            let _ = writeln!(o, "finalwisp_closes_total{{reason=\"0x{r:02x}\"}} {v}");
        }
        o
    }

    /// Answer one scrape client within `SCRAPE_DEADLINE` in total (a client that stalls or drips bytes is cut off).
    fn serve(&self, mut s: TcpStream) {
        let _ = s.set_nonblocking(false); // BSD accept() inherits the listener's flags
        let end = Instant::now() + SCRAPE_DEADLINE;
        let rem = || end.saturating_duration_since(Instant::now());
        let (mut req, mut buf) = (Vec::with_capacity(512), [0u8; 4096]);
        let head_end = loop {
            if let Some(p) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(p);
            }
            if req.len() > REQ_MAX {
                break None; // 400
            }
            if rem().is_zero() || s.set_read_timeout(Some(rem())).is_err() {
                return; // stalled or dripping: cut off without an answer
            }
            match s.read(&mut buf) {
                Ok(n) if n > 0 => req.extend_from_slice(&buf[..n]),
                _ => return,
            }
        };
        let line = head_end.and_then(|p| std::str::from_utf8(&req[..p]).ok()).and_then(|h| h.lines().next());
        let mut parts = line.map(|l| l.split(' ').collect::<Vec<_>>()).unwrap_or_default();
        if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") || req.len() > REQ_MAX {
            parts.clear();
        }
        let path = parts.get(1).map(|p| p.split('?').next().unwrap_or(p));
        let (status, extra, body) = match (parts.first().copied(), path) {
            (None, _) => ("400 Bad Request", "", String::from("bad request\n")),
            (Some("GET"), Some("/metrics")) => ("200 OK", "", self.prometheus()),
            (Some("GET"), _) => ("404 Not Found", "", String::from("not found\n")),
            _ => ("405 Method Not Allowed", "Allow: GET\r\n", String::from("method not allowed\n")),
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = s.set_write_timeout(Some(rem().max(Duration::from_millis(100))));
        if s.write_all(head.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).is_ok() && status.starts_with("200") {
            SCRAPES.fetch_add(1, Relaxed);
        }
        // FIN first, then read what the client still sends until its EOF: unread bytes would turn close into a reset.
        let _ = s.shutdown(Shutdown::Write);
        while !rem().is_zero() && s.set_read_timeout(Some(rem())).is_ok() && matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    }
}

const SCRAPE_DEADLINE: Duration = Duration::from_secs(2);
const REQ_MAX: usize = 8192;
/// Housekeeping tick: SIGHUP reloads land within this, and the stop flag is seen within it.
const TICK_MS: u64 = 100;

/// Housekeeping thread body until `stop`: `/metrics` scrapes (at most 1 active off-thread scrape so a slow
/// client never delays 1 Hz memory checks or 100 ms SIGHUP reload), `ev=metrics` lines, SIGHUP cert reloads,
/// and `valve_tick` once a second. Ends with `ev=metrics_final`.
pub fn run(hk: Hk, stop: &AtomicBool, mut valve_tick: impl FnMut()) {
    let hk = Arc::new(hk);
    let serving = Arc::new(AtomicBool::new(false));
    let start = hk.limits.start_instant();
    let ms = || start.elapsed().as_millis() as u64;
    let (mut next_valve, mut next_line, mut hups) = (ms() + 1000, ms() + hk.interval_s * 1000, 0u32);
    let lfd = hk.listener.as_ref().map_or(-1, |l| l.as_raw_fd());
    while !stop.load(Relaxed) {
        let now = ms();
        if now >= next_valve {
            valve_tick();
            next_valve = now + 1000;
        }
        if hk.interval_s > 0 && now >= next_line {
            log::emit(hk.logfmt("metrics"));
            next_line = now + hk.interval_s * 1000;
        }
        if sock::hup_count() != hups {
            hups = sock::hup_count();
            match hk.tls.as_ref() {
                Some(t) => match t.reload() {
                    Ok(n) => crate::log!(Level::Info, "finalwisp: tls: SIGHUP: reloaded {n} certificate pair(s)"),
                    Err(e) => crate::log!(Level::Error, "finalwisp: tls: SIGHUP: reload failed, keeping the old certificates: {e}"),
                },
                None => crate::log!(Level::Info, "finalwisp: SIGHUP: no TLS configured; nothing to reload"),
            }
        }
        let mut wait = TICK_MS.min(next_valve.saturating_sub(now));
        if hk.interval_s > 0 {
            wait = wait.min(next_line.saturating_sub(now));
        }
        let busy = serving.load(std::sync::atomic::Ordering::Acquire);
        let wait = if busy { wait.min(10) } else { wait };
        let poll_fd = if busy { -1 } else { lfd };
        if sock::poll_in(poll_fd, wait as i32) {
            if let Some(Ok((c, _))) = hk.listener.as_ref().map(TcpListener::accept) {
                serving.store(true, std::sync::atomic::Ordering::Release);
                let (h, s) = (Arc::clone(&hk), Arc::clone(&serving));
                if std::thread::Builder::new().name("fw-scrape".into()).spawn(move || {
                    h.serve(c);
                    s.store(false, std::sync::atomic::Ordering::Release);
                }).is_err() {
                    serving.store(false, std::sync::atomic::Ordering::Release);
                }
            }
        }
    }
    if hk.interval_s > 0 {
        log::emit(hk.logfmt("metrics_final"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_families_render_in_both_formats() {
        let lim = Arc::new(Limits::new(&crate::config::Config::default(), 1024));
        let w = Arc::new(WorkerStats::default());
        w.add(s::ACCEPTED, 3);
        w.close(0x41);
        w.close(0x99); // not a reason the server sends: ignored
        let hk = Hk::new(vec![w.clone(), Arc::new(WorkerStats::default())], lim, None, None, None, 1);
        let p = hk.prometheus();
        let typed = p.lines().filter(|l| l.starts_with("# TYPE ")).count();
        assert!(typed > 50, "{typed} families");
        assert!(p.contains("finalwisp_accepted_total 3\n") && p.contains("finalwisp_closes_total{reason=\"0x41\"} 1\n"));
        assert!(p.lines().filter(|l| l.starts_with("# TYPE ")).all(|l| l.ends_with(" counter") == l.split(' ').nth(2).unwrap().ends_with("_total")));
        let l = hk.logfmt("metrics");
        assert!(l.starts_with("finalwisp: ev=metrics up=") && l.contains(" accepted=3 ") && l.contains(" close_41=1") && l.contains(" workers=2 "));
        for bad in ["pass", "auth", "secret", "token", "cert"] {
            assert!(!l.contains(bad), "{bad} in {l}");
        }
    }
}
