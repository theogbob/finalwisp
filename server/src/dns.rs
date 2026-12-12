//! In-loop nonblocking DNS (v2 architecture spec §2.7): one resolver per worker, driven by the worker's
//! engine (`SlotKind::Dns`) and timer wheel (one removable `DnsFlight` slot per live flight, <= 512 flights).
//!
//! Single-flight per name with bounded waiters; A + AAAA in parallel with CSPRNG IDs over `connect()`ed UDP
//! sockets (the kernel drops replies from other sources); TC -> TCP; FORMERR -> resend without EDNS; CNAME chains;
//! RFC 8305 resolution delay (AAAA delivered at once, A after 50 ms unless AAAA is done); later families reach the
//! waiters as extra addresses (sequential fallback lives in the worker). Positive cache (TTL clamped 1..60 s),
//! negative cache (NXDOMAIN / NODATA, 5 s), SERVFAIL never cached. `/etc/hosts`, `/etc/resolv.conf` servers +
//! `timeout`/`attempts` (`--dns-server` replaces the servers). Names are absolute: no search list, no ndots.
//! Lookup deadline = window x tries, window = clamp(timeout, 1, 2) s, tries = min(servers x attempts, 3).
//!
//! Trust gate: remote servers get a fresh socket per query (`perq`); loopback servers or `--dns-pool` share pooled
//! sockets per server (`pool`), quarantined >= 5 s after a cancelled query and rotated after 4096 queries.
//! Every DNS socket (pooled UDP, per-query UDP, and TCP retry) is charged to `FdGate` on open and released on close.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::Arc;

use crate::core::timers::{TimerEntry, TimerHandle, TimerKind, TimerWheel};
use crate::io::{sock, Dir, Engine, Family, Kind, Slot, SlotKind};
use crate::limits::FdGate;
use crate::proto::wisp::{CLOSE_INVALID, CLOSE_THROTTLED, CLOSE_UNREACH};

const NIL: u32 = u32::MAX;
const MAX_FLIGHTS: usize = 512;
const MAX_WAITERS: usize = 64;
const PER_FAMILY: usize = 4;
const CACHE_MAX: usize = 4096;
const NEG_TTL_MS: u64 = 5_000;
const TTL_MAX_MS: u64 = 60_000;
const SWR_MIN_HITS: u16 = 4;
const RES_DELAY_MS: u64 = 50;
const QUARANTINE_MS: u64 = 5_000;
const POOL_PER_SERVER: usize = 4;
const POOL_WAITS: usize = 32;
const POOL_ROTATE_USES: u32 = 4096;
const MAX_DGRAMS_PER_TURN: usize = 64;
const SOCK_TIMER_BIT: u32 = 1 << 31;
const QTYPE: [u16; 2] = [28, 1]; // family 0 = AAAA (delivered first), family 1 = A

/// Up to 8 addresses (4 per family), interleaved AAAA/A per RFC 8305.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Addrs {
    pub ip: [Option<IpAddr>; 2 * PER_FAMILY],
    pub n: usize,
}

impl Addrs {
    fn push(&mut self, ip: IpAddr) {
        if self.n < self.ip.len() {
            self.ip[self.n] = Some(ip);
            self.n += 1;
        }
    }
    fn interleave(f0: &[Option<IpAddr>], n0: usize, f1: &[Option<IpAddr>], n1: usize) -> Self {
        let mut out = Self::default();
        for i in 0..n0.max(n1) {
            if i < n0 { if let Some(ip) = f0[i] { out.push(ip); } }
            if i < n1 { if let Some(ip) = f1[i] { out.push(ip); } }
        }
        out
    }
    pub fn iter(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.ip[..self.n].iter().flatten().copied()
    }
}

pub enum Lookup {
    Done(Addrs, u64),
    Fail(u8),
    /// Joined flight `(idx, gen)`: addresses arrive as `DnsEvent`s.
    Wait((u32, u32)),
}

/// New addresses for one waiter; `end` = the flight is over (no more will come).
#[derive(Clone, Copy, Debug)]
pub struct DnsEvent {
    pub si: u32,
    pub sg: u32,
    pub flight: (u32, u32),
    pub addrs: Addrs,
    pub exp_ms: u64,
    pub end: bool,
}

#[derive(Clone, Debug)]
pub struct ResolverConf {
    pub servers: Vec<SocketAddr>,
    pub window_ms: u64,
    pub tries: u32,
    pub pooled: bool,
    pub hosts: HashMap<String, Addrs>,
}

impl ResolverConf {
    /// `/etc/resolv.conf` + `/etc/hosts`; `servers` (`--dns-server`) replaces the file's nameservers.
    pub fn load(servers: &[SocketAddr], pool: bool) -> Self {
        let rc = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
        let hosts = std::fs::read_to_string("/etc/hosts").unwrap_or_default();
        Self::parse(&rc, &hosts, servers, pool)
    }

    pub fn parse(resolv: &str, hosts: &str, servers: &[SocketAddr], pool: bool) -> Self {
        let (mut ns, mut timeout, mut attempts) = (Vec::new(), 5u64, 2u32);
        for line in resolv.lines() {
            let mut w = line.split_whitespace();
            match w.next() {
                Some("nameserver") if ns.len() < 3 => {
                    if let Some(ip) = w.next().and_then(|v| v.split('%').next()?.parse::<IpAddr>().ok()) {
                        ns.push(SocketAddr::new(ip, 53));
                    }
                }
                Some("options") => {
                    for o in w {
                        if let Some(v) = o.strip_prefix("timeout:").and_then(|v| v.parse().ok()) {
                            timeout = v;
                        } else if let Some(v) = o.strip_prefix("attempts:").and_then(|v| v.parse().ok()) {
                            attempts = v;
                        }
                    }
                }
                _ => {}
            }
        }
        if !servers.is_empty() {
            ns = servers.to_vec();
        }
        if ns.is_empty() {
            ns.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53));
        }
        let tries = (ns.len() as u32 * attempts.max(1)).clamp(1, 3);
        let pooled = pool || ns.iter().all(|s| s.ip().to_canonical().is_loopback());
        let mut map: HashMap<String, Addrs> = HashMap::new();
        for line in hosts.lines() {
            let mut w = line.split('#').next().unwrap_or("").split_whitespace();
            let Some(ip) = w.next().and_then(|v| v.parse::<IpAddr>().ok()) else { continue };
            for name in w {
                map.entry(name.to_ascii_lowercase()).or_default().push(ip.to_canonical());
            }
        }
        Self { servers: ns, window_ms: timeout.clamp(1, 2) * 1000, tries, pooled, hosts: map }
    }

    /// Startup capability line (`dns_own.py` greps "DNS own resolver").
    pub fn describe(&self) -> String {
        let s: Vec<String> = self.servers.iter().map(|a| a.to_string()).collect();
        format!(
            "DNS own resolver (in-loop): servers {}, window {} s x {} tries, sockets {}",
            s.join(" "),
            self.window_ms / 1000,
            self.tries,
            if self.pooled { "pooled (trusted)" } else { "per query" }
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Res {
    Pending,
    Addrs,
    NoData,
    Nx,
    Fail,
}

#[derive(Clone, Copy)]
struct Fam {
    res: Res,
    ips: [Option<IpAddr>; PER_FAMILY],
    n: usize,
    ttl_ms: u64,
    tries: u32,
    server: usize,
    edns: bool,
    sock: (u32, u32),
    window_end: u64,
    sent: bool,
}

const FAM0: Fam = Fam {
    res: Res::Pending, ips: [None; PER_FAMILY], n: 0, ttl_ms: TTL_MAX_MS, tries: 0,
    server: 0, edns: true, sock: (NIL, 0), window_end: 0, sent: false,
};

struct Flight {
    gen: u32,
    live: bool,
    name: Box<str>,
    qname: Vec<u8>,
    waiters: Vec<(u32, u32)>,
    fam: [Fam; 2],
    delay_end: u64,
    deadline: u64,
    timer: Option<TimerHandle>,
}

struct Tcp {
    out: Vec<u8>,
    inbuf: Vec<u8>,
}

struct DSock {
    fd: RawFd,
    gen: u32,
    server: usize,
    pool: bool,
    retiring: bool,
    uses: u32,
    quarantine_until: u64,
    /// Outstanding queries: (txid, flight idx, flight gen, family).
    waits: Vec<(u16, u32, u32, u8)>,
    tcp: Option<Box<Tcp>>,
    resume_timer: Option<TimerHandle>,
}

pub enum Answer {
    Trunc,
    FormErr,
    Fail,
    Nx,
    /// `n == 0`: NODATA.
    Data([Option<IpAddr>; PER_FAMILY], usize, u64),
}

#[derive(Clone, Copy)]
struct CacheEntry {
    exp: u64,
    swr_at: u64,
    addrs: Option<Addrs>,
    hits: u16,
}

pub struct Resolver {
    conf: ResolverConf,
    fd_gate: Arc<FdGate>,
    cache: HashMap<Box<str>, CacheEntry>,
    flights: Vec<Flight>,
    free_flights: Vec<u32>,
    by_name: HashMap<Box<str>, u32>,
    socks: Vec<DSock>,
    free_socks: Vec<u32>,
    rnd: [u8; 64],
    rnd_off: usize,
    touched: Vec<u32>,
    pub events: Vec<DnsEvent>,
    /// `[lookups sent upstream, negative-cache answers, lookups that ended without an address]` (metrics).
    pub stats: [u64; 3],
}

impl Resolver {
    pub fn new(conf: ResolverConf, fd_gate: Arc<FdGate>) -> Self {
        Self {
            conf, fd_gate, cache: HashMap::new(), flights: Vec::new(), free_flights: Vec::new(),
            by_name: HashMap::new(), socks: Vec::new(), free_socks: Vec::new(),
            rnd: [0; 64], rnd_off: 64, touched: Vec::new(), events: Vec::new(), stats: [0; 3],
        }
    }

    pub fn shutdown<E: Engine>(&mut self, eng: &mut E) {
        for sx in 0..self.socks.len() {
            self.release_sock(sx, eng);
        }
    }

    /// Close only idle pooled DNS sockets (preserving in-flight queries under `MEM_SOFT` / `FD_PRESSURE`).
    pub fn evict_idle<E: Engine>(&mut self, eng: &mut E) {
        for sx in 0..self.socks.len() {
            if self.socks[sx].fd >= 0 && self.socks[sx].waits.is_empty() {
                self.release_sock(sx, eng);
            }
        }
    }

    #[cfg(test)]
    pub fn live_flights(&self) -> usize {
        self.by_name.len()
    }

    /// Resolve `host` for waiter `(si, sg)`: hosts file, cache, an existing flight, or a new one.
    pub fn lookup<E: Engine>(
        &mut self,
        host: &str,
        waiter: (u32, u32),
        now: u64,
        eng: &mut E,
        tw: &mut TimerWheel,
    ) -> Lookup {
        let Some(qname) = encode_name(host) else { return Lookup::Fail(CLOSE_INVALID) };
        let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if let Some(a) = self.conf.hosts.get(&name) {
            return Lookup::Done(*a, now.saturating_add(TTL_MAX_MS));
        }
        if let Some(e) = self.cache.get_mut(name.as_str()) {
            if now < e.exp {
                let (r, exp) = (e.addrs, e.exp);
                if r.is_some() {
                    e.hits = e.hits.saturating_add(1);
                    let want_swr = e.hits >= SWR_MIN_HITS && now >= e.swr_at && self.by_name.len() < MAX_FLIGHTS / 2;
                    if want_swr && self.start_flight(name.as_str(), qname, None, now, eng, tw).is_some() {
                        if let Some(e2) = self.cache.get_mut(name.as_str()) { e2.swr_at = exp; }
                    }
                } else {
                    self.stats[1] += 1;
                }
                return r.map_or(Lookup::Fail(CLOSE_UNREACH), |a| Lookup::Done(a, exp));
            }
        }
        if let Some(&fi) = self.by_name.get(name.as_str()) {
            let f = &mut self.flights[fi as usize];
            if f.waiters.len() >= MAX_WAITERS {
                return Lookup::Fail(CLOSE_THROTTLED);
            }
            f.waiters.push(waiter);
            let n0 = if f.fam[0].sent { f.fam[0].n } else { 0 };
            let n1 = if f.fam[1].sent { f.fam[1].n } else { 0 };
            let a = Addrs::interleave(&f.fam[0].ips, n0, &f.fam[1].ips, n1);
            let id = (fi, f.gen);
            if a.n > 0 {
                let exp_ms = now.saturating_add(f.fam[0].ttl_ms.min(f.fam[1].ttl_ms).max(1000));
                self.events.push(DnsEvent { si: waiter.0, sg: waiter.1, flight: id, addrs: a, exp_ms, end: false });
            }
            return Lookup::Wait(id);
        }
        match self.start_flight(name.as_str(), qname, Some(waiter), now, eng, tw) {
            Some(id) => Lookup::Wait(id),
            None => Lookup::Fail(CLOSE_THROTTLED),
        }
    }

    fn start_flight<E: Engine>(
        &mut self,
        name: &str,
        qname: Vec<u8>,
        waiter: Option<(u32, u32)>,
        now: u64,
        eng: &mut E,
        tw: &mut TimerWheel,
    ) -> Option<(u32, u32)> {
        if self.by_name.contains_key(name) || self.by_name.len() >= MAX_FLIGHTS {
            return None;
        }
        let fi = self.free_flights.pop().unwrap_or_else(|| {
            self.flights.push(Flight {
                gen: 0, live: false, name: "".into(), qname: Vec::new(), waiters: Vec::new(),
                fam: [FAM0; 2], delay_end: 0, deadline: 0, timer: None,
            });
            self.flights.len() as u32 - 1
        });
        self.stats[0] += 1;
        let name: Box<str> = name.into();
        self.by_name.insert(name.clone(), fi);
        let f = &mut self.flights[fi as usize];
        f.gen = f.gen.wrapping_add(1);
        f.live = true;
        f.name = name;
        f.qname = qname;
        f.waiters.clear();
        if let Some(w) = waiter { f.waiters.push(w); }
        f.fam = [FAM0; 2];
        f.delay_end = 0;
        f.deadline = now + self.conf.window_ms * self.conf.tries as u64;
        let id = (fi, f.gen);
        for k in 0..2 { self.query(fi as usize, k, false, now, eng); }
        self.progress(fi as usize, now, eng, tw);
        Some(id)
    }

    /// A waiter left (its stream closed): a flight nobody waits for stops at once (no retries).
    pub fn leave<E: Engine>(&mut self, flight: (u32, u32), waiter: (u32, u32), now: u64, eng: &mut E, tw: &mut TimerWheel) {
        let Some(f) = self.flights.get_mut(flight.0 as usize).filter(|f| f.live && f.gen == flight.1) else { return };
        f.waiters.retain(|&w| w != waiter);
        if f.waiters.is_empty() {
            self.finish(flight.0 as usize, false, now, eng, tw);
        }
    }

    pub fn on_timer<E: Engine>(&mut self, idx: u32, gen: u32, now: u64, eng: &mut E, tw: &mut TimerWheel) {
        if idx & SOCK_TIMER_BIT != 0 {
            let si = (idx & !SOCK_TIMER_BIT) as usize;
            if self.socks.get(si).is_some_and(|s| s.gen == gen && s.fd >= 0) {
                self.socks[si].resume_timer = None;
                self.on_ready(Slot::new(SlotKind::Dns, si as u32, gen), now, eng, tw);
            }
            return;
        }
        let fi = idx as usize;
        let Some(f) = self.flights.get_mut(fi).filter(|f| f.live && f.gen == gen) else { return };
        f.timer = None;
        let past_deadline = now >= f.deadline;
        for k in 0..2 {
            let fam = self.flights[fi].fam[k];
            if fam.res != Res::Pending { continue; }
            if past_deadline {
                self.drop_query(fi, k, true, now, eng);
                self.flights[fi].fam[k].res = Res::Fail;
            } else if now >= fam.window_end {
                self.next_try(fi, k, now, eng);
            }
        }
        self.progress(fi, now, eng, tw);
    }

    /// Readiness on a DNS socket.
    pub fn on_ready<E: Engine>(&mut self, slot: Slot, now: u64, eng: &mut E, tw: &mut TimerWheel) {
        let si = slot.idx() as usize;
        if self.socks.get(si).is_none_or(|s| s.gen != slot.gen() || s.fd < 0) { return; }
        if self.socks[si].tcp.is_some() { return self.tcp_io(si, slot, now, eng, tw); }
        let mut buf = [0u8; 4096];
        let mut touched = std::mem::take(&mut self.touched);
        let (mut dgrams, mut drained) = (0usize, false);
        while dgrams < MAX_DGRAMS_PER_TURN {
            let Some(s) = self.socks.get(si).filter(|s| s.gen == slot.gen() && s.fd >= 0) else { break };
            match sock::recv_dgram(s.fd, &mut buf) {
                Ok(Some(n)) => {
                    dgrams += 1;
                    touched.extend(self.on_reply(si, &buf[..n], now, eng));
                }
                Ok(None) => {
                    drained = true;
                    if let Some(h) = self.socks[si].resume_timer.take() { tw.cancel(h); }
                    eng.rearm(slot, Dir::In);
                    break;
                }
                Err(_) => {
                    // ICMP refused / unreachable from this server: its queries move to the next try at once
                    // (the socket closes first so a retry to the same server gets a fresh one).
                    drained = true;
                    if let Some(h) = self.socks[si].resume_timer.take() { tw.cancel(h); }
                    let waits = std::mem::take(&mut self.socks[si].waits);
                    self.release_sock(si, eng);
                    for &(_, fi, fg, k) in &waits {
                        if self.flights[fi as usize].live && self.flights[fi as usize].gen == fg {
                            self.flights[fi as usize].fam[k as usize].sock = (NIL, 0);
                            self.next_try(fi as usize, k as usize, now, eng);
                            touched.push(fi);
                        }
                    }
                    break;
                }
            }
        }
        touched.sort_unstable();
        touched.dedup();
        for &fi in &touched {
            if self.flights[fi as usize].live { self.progress(fi as usize, now, eng, tw); }
        }
        touched.clear();
        self.touched = touched;
        if !drained && self.socks.get(si).is_some_and(|s| s.gen == slot.gen() && s.fd >= 0) {
            eng.rearm(slot, Dir::In);
            if self.socks[si].resume_timer.is_none() {
                let e = TimerEntry { kind: TimerKind::DnsFlight, idx: (si as u32) | SOCK_TIMER_BIT, gen: slot.gen() };
                self.socks[si].resume_timer = Some(tw.schedule(now, e));
            }
        }
    }

    fn tcp_io<E: Engine>(&mut self, si: usize, slot: Slot, now: u64, eng: &mut E, tw: &mut TimerWheel) {
        let fd = self.socks[si].fd;
        let mut failed = false;
        let mut done: Option<Vec<u8>> = None;
        {
            let t = self.socks[si].tcp.as_mut().unwrap();
            while !failed && !t.out.is_empty() {
                match sock::send_flags(fd, &t.out, 0) {
                    Ok(Some(0)) | Err(_) => failed = true,
                    Ok(Some(n)) => drop(t.out.drain(..n)),
                    Ok(None) => { eng.rearm(slot, Dir::Out); break; }
                }
            }
            let mut buf = [0u8; 4096];
            while !failed && t.out.is_empty() {
                match sock::recv_dgram(fd, &mut buf) {
                    Ok(Some(0)) | Err(_) => failed = true,
                    Ok(Some(n)) => {
                        t.inbuf.extend_from_slice(&buf[..n]);
                        let need = t.inbuf.get(..2).map(|l| 2 + u16::from_be_bytes([l[0], l[1]]) as usize);
                        if need.is_some_and(|need| t.inbuf.len() >= need) {
                            done = Some(t.inbuf[2..need.unwrap()].to_vec());
                            break;
                        }
                    }
                    Ok(None) => break,
                }
            }
        }
        let wait = self.socks[si].waits.first().copied();
        if let Some(msg) = done {
            if let Some(fi) = self.on_reply(si, &msg, now, eng) {
                self.progress(fi as usize, now, eng, tw);
                return;
            }
            failed = true;
        }
        if failed {
            if let Some((_, fi, _, k)) = wait.filter(|w| self.flights[w.1 as usize].live && self.flights[w.1 as usize].gen == w.2) {
                self.drop_query(fi as usize, k as usize, true, now, eng);
                self.next_try(fi as usize, k as usize, now, eng);
                self.progress(fi as usize, now, eng, tw);
            } else {
                self.release_sock(si, eng);
            }
            return;
        }
        eng.rearm(slot, Dir::In);
    }

    /// A reply on socket `si`: unknown ID, wrong question or garbage is ignored (the query keeps waiting).
    fn on_reply<E: Engine>(&mut self, si: usize, msg: &[u8], now: u64, eng: &mut E) -> Option<u32> {
        let txid = u16::from_be_bytes([*msg.first()?, *msg.get(1)?]);
        let pos = self.socks[si].waits.iter().position(|w| w.0 == txid)?;
        let (_, fi, fg, k) = self.socks[si].waits[pos];
        let (fiu, ku) = (fi as usize, k as usize);
        if !self.flights[fiu].live || self.flights[fiu].gen != fg {
            return None;
        }
        let ans = parse_reply(msg, txid, &self.flights[fiu].qname, QTYPE[ku])?;
        let was_tcp = self.socks[si].tcp.is_some();
        self.drop_query(fiu, ku, false, now, eng);
        let edns = self.flights[fiu].fam[ku].edns;
        match ans {
            Answer::Trunc if !was_tcp => self.query(fiu, ku, true, now, eng),
            Answer::Trunc => self.flights[fiu].fam[ku].res = Res::Fail,
            Answer::FormErr if edns => {
                self.flights[fiu].fam[ku].edns = false;
                self.query(fiu, ku, false, now, eng);
            }
            Answer::FormErr => self.flights[fiu].fam[ku].res = Res::Fail,
            Answer::Fail => self.next_try(fiu, ku, now, eng),
            Answer::Nx => self.flights[fiu].fam[ku].res = Res::Nx,
            Answer::Data(ips, n, ttl) => {
                let fam = &mut self.flights[fiu].fam[ku];
                (fam.ips, fam.n, fam.ttl_ms) = (ips, n, ttl);
                fam.res = if n > 0 { Res::Addrs } else { Res::NoData };
            }
        }
        Some(fi)
    }

    /// Window over (or the server refused): the next try asks the next server; out of tries = family failed.
    fn next_try<E: Engine>(&mut self, fi: usize, k: usize, now: u64, eng: &mut E) {
        self.drop_query(fi, k, true, now, eng);
        let fam = &mut self.flights[fi].fam[k];
        fam.tries += 1;
        if fam.tries >= self.conf.tries {
            fam.res = Res::Fail;
        } else {
            fam.server = (fam.server + 1) % self.conf.servers.len();
            self.query(fi, k, false, now, eng);
        }
    }

    /// Send family `k`'s query for its current try (a local send failure counts as a try).
    fn query<E: Engine>(&mut self, fi: usize, k: usize, tcp: bool, now: u64, eng: &mut E) {
        for _ in 0..4 {
            let gen = self.flights[fi].gen;
            if let Some((sx, txid)) = self.transmit(fi, k, tcp, now, eng) {
                self.socks[sx].waits.push((txid, fi as u32, gen, k as u8));
                let fam = &mut self.flights[fi].fam[k];
                fam.sock = (sx as u32, self.socks[sx].gen);
                fam.window_end = now + self.conf.window_ms;
                return;
            }
            let fam = &mut self.flights[fi].fam[k];
            fam.tries += 1;
            if fam.tries >= self.conf.tries { break; }
            fam.server = (fam.server + 1) % self.conf.servers.len();
        }
        self.flights[fi].fam[k].res = Res::Fail;
    }

    fn pick_unique_txid(&mut self, sx: Option<usize>) -> Option<u16> {
        for _ in 0..8 {
            let id = self.rand16()?;
            if sx.is_none_or(|i| !self.socks[i].waits.iter().any(|w| w.0 == id)) {
                return Some(id);
            }
        }
        None
    }

    fn transmit<E: Engine>(&mut self, fi: usize, k: usize, tcp: bool, now: u64, eng: &mut E) -> Option<(usize, u16)> {
        let (server, edns) = (self.flights[fi].fam[k].server, self.flights[fi].fam[k].edns && !tcp);
        let qtype = QTYPE[k];
        let addr = self.conf.servers[server];
        if tcp {
            let txid = self.rand16()?;
            let msg = build_query(txid, &self.flights[fi].qname, qtype, false);
            if !self.fd_gate.acquire(1) { return None; }
            let fam = if addr.is_ipv4() { Family::V4 } else { Family::V6 };
            let Ok(fd) = sock::new_tcp_socket(fam) else { self.fd_gate.release(1); return None; };
            if sock::connect_nonblocking(fd, addr).is_err() {
                sock::close_raw_fd(fd);
                self.fd_gate.release(1);
                return None;
            }
            let mut out = (msg.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&msg);
            let tcp_box = Some(Box::new(Tcp { out, inbuf: Vec::new() }));
            let sx = self.add_sock(fd, server, false, tcp_box, Kind::Stream, eng)?;
            return Some((sx, txid));
        }
        let pooled = self.conf.pooled.then(|| {
            self.socks.iter().position(|s| {
                s.fd >= 0 && s.pool && s.server == server && !s.retiring && now >= s.quarantine_until && s.waits.len() < POOL_WAITS
            })
        });
        let (sx, txid) = match pooled {
            Some(Some(sx)) => (sx, self.pick_unique_txid(Some(sx))?),
            _ => {
                let want_pool = pooled.is_some()
                    && self.socks.iter().filter(|s| s.fd >= 0 && s.pool && !s.retiring && s.server == server).count() < POOL_PER_SERVER;
                let txid = self.rand16()?;
                if !self.fd_gate.acquire(1) { return None; }
                let Ok(fd) = sock::udp_connect(addr) else { self.fd_gate.release(1); return None; };
                let sx = self.add_sock(fd, server, want_pool, None, Kind::Dgram, eng)?;
                (sx, txid)
            }
        };
        let msg = build_query(txid, &self.flights[fi].qname, qtype, edns);
        let s = &mut self.socks[sx];
        s.uses += 1;
        s.retiring |= s.uses >= POOL_ROTATE_USES;
        match sock::send_flags(s.fd, &msg, 0) {
            Ok(Some(n)) if n == msg.len() => Some((sx, txid)),
            _ => {
                if (!self.socks[sx].pool || self.socks[sx].retiring) && self.socks[sx].waits.is_empty() {
                    self.release_sock(sx, eng);
                }
                None
            }
        }
    }

    fn add_sock<E: Engine>(&mut self, fd: RawFd, server: usize, pool: bool, tcp: Option<Box<Tcp>>, kind: Kind, eng: &mut E) -> Option<usize> {
        let sx = self.free_socks.pop().map(|i| i as usize).unwrap_or_else(|| {
            self.socks.push(DSock { fd: -1, gen: 0, server: 0, pool: false, retiring: false, uses: 0, quarantine_until: 0, waits: Vec::new(), tcp: None, resume_timer: None });
            self.socks.len() - 1
        });
        let s = &mut self.socks[sx];
        s.gen = s.gen.wrapping_add(1);
        (s.fd, s.server, s.pool, s.retiring, s.uses, s.quarantine_until, s.tcp, s.resume_timer) = (fd, server, pool, false, 0, 0, tcp, None);
        s.waits.clear();
        let slot = Slot::new(SlotKind::Dns, sx as u32, s.gen);
        if eng.register(fd, slot, kind).is_err() {
            sock::close_raw_fd(fd);
            self.fd_gate.release(1);
            self.socks[sx].fd = -1;
            self.free_socks.push(sx as u32);
            return None;
        }
        Some(sx)
    }

    /// Forget family `k`'s outstanding query: a per-query socket closes, a cancelled pooled one is quarantined
    /// (so a late reply for the cancelled ID cannot meet a new query), and an answered pooled socket stays reusable.
    fn drop_query<E: Engine>(&mut self, fi: usize, k: usize, cancelled: bool, now: u64, eng: &mut E) {
        let (sx, sg) = std::mem::replace(&mut self.flights[fi].fam[k].sock, (NIL, 0));
        let Some(s) = self.socks.get_mut(sx as usize).filter(|s| s.gen == sg && s.fd >= 0) else { return };
        s.waits.retain(|w| !(w.1 == fi as u32 && w.3 == k as u8));
        if s.pool && !s.retiring {
            if cancelled { s.quarantine_until = now + QUARANTINE_MS; }
        } else if s.waits.is_empty() {
            self.release_sock(sx as usize, eng);
        }
    }

    fn release_sock<E: Engine>(&mut self, sx: usize, eng: &mut E) {
        let s = &mut self.socks[sx];
        if s.fd >= 0 {
            eng.close(s.fd, Slot::new(SlotKind::Dns, sx as u32, s.gen));
            self.fd_gate.release(1);
            s.fd = -1;
            s.tcp = None;
            s.resume_timer = None;
            s.waits.clear();
            self.free_socks.push(sx as u32);
        }
    }

    /// Deliver what is ready (AAAA at once, A once AAAA is done or the resolution delay passed); end the flight
    /// when both families are done, else re-arm its single timer slot.
    fn progress<E: Engine>(&mut self, fi: usize, now: u64, eng: &mut E, tw: &mut TimerWheel) {
        let f = &mut self.flights[fi];
        let (aaaa, a) = (f.fam[0].res, f.fam[1].res);
        let send0 = aaaa == Res::Addrs && !f.fam[0].sent;
        let send1 = a == Res::Addrs && !f.fam[1].sent && (aaaa != Res::Pending || (f.delay_end != 0 && now >= f.delay_end));
        if a == Res::Addrs && !f.fam[1].sent && !send1 && f.delay_end == 0 {
            f.delay_end = now + RES_DELAY_MS;
        }
        if send0 { f.fam[0].sent = true; }
        if send1 { f.fam[1].sent = true; }
        let out = Addrs::interleave(
            &f.fam[0].ips, if send0 { f.fam[0].n } else { 0 },
            &f.fam[1].ips, if send1 { f.fam[1].n } else { 0 },
        );
        let end = aaaa != Res::Pending && a != Res::Pending;
        if out.n > 0 || end {
            let id = (fi as u32, f.gen);
            let exp_ms = now.saturating_add(f.fam[0].ttl_ms.min(f.fam[1].ttl_ms).max(1000));
            for &(si, sg) in &f.waiters {
                self.events.push(DnsEvent { si, sg, flight: id, addrs: out, exp_ms, end });
            }
        }
        if end { return self.finish(fi, true, now, eng, tw); }
        let f = &mut self.flights[fi];
        let mut next = f.deadline;
        if f.delay_end != 0 && !f.fam[1].sent { next = next.min(f.delay_end); }
        for fam in f.fam.iter().filter(|x| x.res == Res::Pending && x.sock.0 != NIL && x.window_end != 0) {
            next = next.min(fam.window_end);
        }
        if let Some(h) = f.timer.take() {
            tw.cancel(h);
        }
        f.timer = Some(tw.schedule(next, TimerEntry { kind: TimerKind::DnsFlight, idx: fi as u32, gen: f.gen }));
    }

    /// End a flight (`done` = answered or timed out, cached when definitive; else cancelled).
    fn finish<E: Engine>(&mut self, fi: usize, done: bool, now: u64, eng: &mut E, tw: &mut TimerWheel) {
        for k in 0..2 {
            self.drop_query(fi, k, true, now, eng);
        }
        let f = &mut self.flights[fi];
        if let Some(h) = f.timer.take() {
            tw.cancel(h);
        }
        f.live = false;
        f.waiters.clear();
        let name = std::mem::replace(&mut f.name, "".into());
        self.by_name.remove(&name);
        self.free_flights.push(fi as u32);
        let r = f.fam.map(|x| x.res);
        let entry = if !done || r.contains(&Res::Fail) {
            None
        } else if !r.contains(&Res::Addrs) {
            Some(CacheEntry { exp: now + NEG_TTL_MS, swr_at: 0, addrs: None, hits: 0 })
        } else {
            let a = Addrs::interleave(&f.fam[0].ips, f.fam[0].n, &f.fam[1].ips, f.fam[1].n);
            let ttl = f.fam[0].ttl_ms.min(f.fam[1].ttl_ms).max(1000);
            Some(CacheEntry { exp: now + ttl, swr_at: now + ttl * 4 / 5, addrs: Some(a), hits: 0 })
        };
        self.stats[2] += (done && !r.contains(&Res::Addrs)) as u64;
        if let Some(e) = entry {
            self.cache_put(name, e, now);
        }
    }

    /// Insert or refresh a DNS cache entry without wiping live entries at capacity `CACHE_MAX`.
    fn cache_put(&mut self, name: Box<str>, mut e: CacheEntry, now: u64) {
        if let Some(slot) = self.cache.get_mut(&name) {
            e.hits = slot.hits;
            *slot = e;
            return;
        }
        if self.cache.len() >= CACHE_MAX {
            self.cache.retain(|_, v| v.exp > now);
            if self.cache.len() >= CACHE_MAX {
                let mut keys: Vec<(u16, u64)> = self.cache.values().map(|v| (v.hits, v.exp)).collect();
                let drop_n = (self.cache.len() + 1 - CACHE_MAX).max(64).min(keys.len());
                let (_, &mut cutoff, _) = keys.select_nth_unstable(drop_n - 1);
                let mut rem = drop_n;
                self.cache.retain(|_, v| {
                    if rem > 0 && (v.hits, v.exp) <= cutoff { rem -= 1; false } else { true }
                });
            }
        }
        self.cache.insert(name, e);
    }

    fn rand16(&mut self) -> Option<u16> {
        if self.rnd_off + 2 > self.rnd.len() {
            // Fail closed on CSPRNG error so DNS queries never fall back to predictable TXIDs.
            sock::fill_random(&mut self.rnd).ok()?;
            self.rnd_off = 0;
        }
        self.rnd_off += 2;
        Some(u16::from_ne_bytes([self.rnd[self.rnd_off - 2], self.rnd[self.rnd_off - 1]]))
    }
}

/// Lowercase wire-format name; labels 1..=63 of `[a-z0-9_-]`, <= 255 bytes total.
pub fn encode_name(name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 { return None; }
    let mut out = Vec::with_capacity(name.len() + 2);
    for label in name.split('.') {
        let ok = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
        if label.is_empty() || label.len() > 63 || !label.bytes().all(ok) {
            return None;
        }
        out.push(label.len() as u8);
        out.extend(label.bytes().map(|c| c.to_ascii_lowercase()));
    }
    out.push(0);
    Some(out)
}

pub fn build_query(txid: u16, qname: &[u8], qtype: u16, edns: bool) -> Vec<u8> {
    let mut q = Vec::with_capacity(12 + qname.len() + 15);
    q.extend_from_slice(&txid.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, edns as u8]);
    q.extend_from_slice(qname);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0, 1]);
    if edns {
        // OPT: root owner, type 41, UDP payload 1232, extended rcode/version/flags 0, no options.
        q.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
    }
    q
}

/// Decode a (possibly compressed) name at `off` into lowercase wire form; returns `(len, offset after the name)`.
fn read_name(m: &[u8], mut off: usize, out: &mut [u8; 256]) -> Option<(usize, usize)> {
    let (mut len, mut end, mut jumps) = (0usize, None, 0);
    loop {
        let l = *m.get(off)? as usize;
        if l & 0xc0 == 0xc0 {
            let p = ((l & 0x3f) << 8) | *m.get(off + 1)? as usize;
            end.get_or_insert(off + 2);
            jumps += 1;
            if jumps > 32 {
                return None;
            }
            off = p;
            continue;
        }
        if l & 0xc0 != 0 || len + l + 1 > 255 {
            return None;
        }
        out[len] = l as u8;
        if l == 0 {
            return Some((len + 1, end.unwrap_or(off + 1)));
        }
        let label = m.get(off + 1..off + 1 + l)?;
        for (d, s) in out[len + 1..len + 1 + l].iter_mut().zip(label) {
            *d = s.to_ascii_lowercase();
        }
        len += l + 1;
        off += l + 1;
    }
}

/// Parse a reply to `(txid, qname, qtype)`: `None` = not ours (ID, QR, question) or malformed.
pub fn parse_reply(m: &[u8], txid: u16, qname: &[u8], qtype: u16) -> Option<Answer> {
    let be = |o: usize| -> Option<u16> { Some(u16::from_be_bytes([*m.get(o)?, *m.get(o + 1)?])) };
    if m.len() < 12 || be(0)? != txid || m[2] & 0x80 == 0 || be(4)? != 1 {
        return None;
    }
    let mut name = [0u8; 256];
    let (nl, mut off) = read_name(m, 12, &mut name)?;
    if name[..nl] != *qname || be(off)? != qtype || be(off + 2)? != 1 {
        return None;
    }
    off += 4;
    if m[2] & 0x02 != 0 {
        return Some(Answer::Trunc);
    }
    match m[3] & 0x0f {
        0 => {}
        1 => return Some(Answer::FormErr),
        3 => return Some(Answer::Nx),
        _ => return Some(Answer::Fail),
    }
    let mut recs = [(0usize, 0u16, 0u32, 0usize, 0usize); 32];
    let mut nrec = 0;
    for _ in 0..be(6)? {
        let (_, after) = read_name(m, off, &mut name)?;
        let (ty, ttl, rdlen) = (be(after)?, u32::from_be_bytes(m.get(after + 4..after + 8)?.try_into().ok()?), be(after + 8)? as usize);
        m.get(after + 10..after + 10 + rdlen)?;
        if nrec < recs.len() {
            recs[nrec] = (off, ty, ttl, after + 10, rdlen);
            nrec += 1;
        }
        off = after + 10 + rdlen;
    }
    let (mut cur, mut cl) = ([0u8; 256], nl);
    cur[..nl].copy_from_slice(qname);
    let (mut ips, mut n, mut ttl) = ([None; PER_FAMILY], 0usize, TTL_MAX_MS / 1000);
    for _ in 0..8 {
        let mut next: Option<([u8; 256], usize)> = None;
        for &(o, ty, t, rd, rdlen) in &recs[..nrec] {
            let (ol, _) = read_name(m, o, &mut name)?;
            if name[..ol] != cur[..cl] {
                continue;
            }
            let ip = match (ty, rdlen) {
                (1, 4) if qtype == 1 => Some(IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&m[rd..rd + 4]).ok()?))),
                (28, 16) if qtype == 28 => Some(IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&m[rd..rd + 16]).ok()?))),
                (5, _) => {
                    let mut tgt = [0u8; 256];
                    let (tl, _) = read_name(m, rd, &mut tgt)?;
                    next = Some((tgt, tl));
                    ttl = ttl.min(t as u64);
                    None
                }
                _ => None,
            };
            if let Some(ip) = ip {
                if n < PER_FAMILY {
                    ips[n] = Some(ip.to_canonical());
                    n += 1;
                }
                ttl = ttl.min(t as u64);
            }
        }
        match next {
            Some((tgt, tl)) if n == 0 => (cur, cl) = (tgt, tl),
            _ => break,
        }
    }
    Some(Answer::Data(ips, n, (ttl * 1000).clamp(1000, TTL_MAX_MS)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(q: &[u8], rcode: u8, tc: bool, ans: &[u8], nans: u16) -> Vec<u8> {
        let qend = 12 + q[12..].iter().position(|&b| b == 0).unwrap() + 1 + 4;
        let mut r = q[..2].to_vec();
        r.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1]);
        if tc {
            r[2] |= 0x02;
        }
        r.extend_from_slice(&nans.to_be_bytes());
        r.extend_from_slice(&[0, 0, 0, 0]);
        r.extend_from_slice(&q[12..qend]);
        r.extend_from_slice(ans);
        r
    }

    fn rr(owner: &[u8], ty: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
        let mut v = owner.to_vec();
        v.extend_from_slice(&ty.to_be_bytes());
        v.extend_from_slice(&[0, 1]);
        v.extend_from_slice(&ttl.to_be_bytes());
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    #[test]
    fn m3_dns_codec_cname_chain_ids_and_questions() {
        let qn = encode_name("cname.test").unwrap();
        assert!(encode_name("").is_none() && encode_name("a..b").is_none() && encode_name("bad host").is_none());
        let q = build_query(0x1234, &qn, 1, true);
        assert_eq!(q[11], 1, "EDNS OPT record counted in ARCOUNT");
        let (c1, c2) = (encode_name("c1.test").unwrap(), encode_name("c2.test").unwrap());
        let mut ans = rr(&[0xc0, 0x0c], 5, 60, &c1);
        ans.extend(rr(&c1, 5, 30, &c2));
        ans.extend(rr(&c2, 1, 90, &[127, 0, 0, 1]));
        let r = reply(&q, 0, false, &ans, 3);
        match parse_reply(&r, 0x1234, &qn, 1) {
            Some(Answer::Data(ips, 1, ttl)) => {
                assert_eq!(ips[0], Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                assert_eq!(ttl, 30_000, "TTL = min over the chain");
            }
            _ => panic!("CNAME chain not followed"),
        }
        assert!(parse_reply(&r, 0x4321, &qn, 1).is_none(), "wrong ID ignored");
        assert!(parse_reply(&r, 0x1234, &encode_name("other.test").unwrap(), 1).is_none(), "wrong question ignored");
        assert!(parse_reply(b"\x12\x34garbage", 0x1234, &qn, 1).is_none());
        assert!(matches!(parse_reply(&reply(&q, 3, false, &[], 0), 0x1234, &qn, 1), Some(Answer::Nx)));
        assert!(matches!(parse_reply(&reply(&q, 2, false, &[], 0), 0x1234, &qn, 1), Some(Answer::Fail)));
        assert!(matches!(parse_reply(&reply(&q, 1, false, &[], 0), 0x1234, &qn, 1), Some(Answer::FormErr)));
        assert!(matches!(parse_reply(&reply(&q, 0, true, &[], 0), 0x1234, &qn, 1), Some(Answer::Trunc)));
        assert!(matches!(parse_reply(&reply(&q, 0, false, &[], 0), 0x1234, &qn, 1), Some(Answer::Data(_, 0, _))));
    }

    #[test]
    fn m3_dns_conf_window_tries_trust_gate_hosts() {
        let rc = "search corp\nnameserver 10.0.0.53\nnameserver 10.0.0.54\noptions ndots:5 timeout:9 attempts:4\n";
        let c = ResolverConf::parse(rc, "127.0.0.1 localhost Foo.Local # c\n::1 localhost\n", &[], false);
        assert_eq!((c.window_ms, c.tries, c.pooled), (2000, 3, false), "window clamp 1..2 s, tries <= 3, remote = per query");
        assert_eq!(c.hosts["foo.local"].n, 1);
        assert_eq!(c.hosts["localhost"].n, 2);
        let local: SocketAddr = "127.0.0.53:53".parse().unwrap();
        let c = ResolverConf::parse("options timeout:1\n", "", &[local], false);
        assert_eq!((c.window_ms, c.tries, c.pooled), (1000, 2, true), "loopback resolver = pooled sockets");
        assert!(ResolverConf::parse(rc, "", &[], true).pooled, "--dns-pool trusts a remote server");
        assert!(c.describe().contains("DNS own resolver"));
    }

    #[test]
    fn t0_dns_cache_at_4096_refresh_and_insert_preserve_live_entries() {
        let conf = ResolverConf::parse("", "", &[], false);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(64, false)));
        let make = |octet: u8, exp: u64, hits: u16| -> CacheEntry {
            let mut a = Addrs::default();
            a.push(IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)));
            CacheEntry { exp, swr_at: exp, addrs: Some(a), hits }
        };
        // Fill cache to exact CACHE_MAX (4,096) live entries, with 8 hot entries (hits = 10).
        for i in 0..CACHE_MAX {
            let hits = if i < 8 { 10 } else { 0 };
            res.cache_put(format!("h{i}.test").into_boxed_str(), make((i & 0xff) as u8, 10_000, hits), 1_000);
        }
        assert_eq!(res.cache.len(), CACHE_MAX);

        // 1. Refreshing an existing entry at capacity 4,096 updates in place, preserves hits, and does not wipe.
        res.cache_put("h0.test".into(), make(99, 20_000, 0), 1_000);
        assert_eq!(res.cache.len(), CACHE_MAX, "refresh at capacity must not wipe cache");
        assert_eq!(res.cache["h0.test"].hits, 10, "in-place refresh must preserve hot hit count");
        assert_eq!(res.cache["h0.test"].addrs.unwrap().ip[0], Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99))));
        assert!(res.cache.contains_key("h4095.test"), "other live entries must survive refresh");

        // 2. Inserting a brand-new entry into a full live cache evicts only a bounded cold slice; hot entries survive.
        res.cache_put("new.test".into(), make(77, 20_000, 1), 1_000);
        assert!(res.cache.len() <= CACHE_MAX && res.cache.len() >= CACHE_MAX - 64, "len={}", res.cache.len());
        assert!(res.cache.contains_key("new.test"));
        for i in 0..8 {
            assert!(res.cache.contains_key(format!("h{i}.test").as_str()), "hot entry h{i}.test must survive eviction");
        }

        // 3. Expired entries are reaped before evicting any live entry.
        let mut cur = res.cache.len();
        let mut idx = 0usize;
        while cur < CACHE_MAX {
            let exp = if idx < 5 { 1_500 } else { 20_000 };
            res.cache_put(format!("pad{idx}.test").into_boxed_str(), make(1, exp, 0), 1_000);
            cur = res.cache.len();
            idx += 1;
        }
        assert_eq!(res.cache.len(), CACHE_MAX);
        res.cache_put("after_exp.test".into(), make(88, 25_000, 0), 1_600);
        assert_eq!(res.cache.len(), CACHE_MAX - 5 + 1, "only the 5 expired entries should be reaped");
        assert!(res.cache.contains_key("after_exp.test"));
    }

    #[test]
    fn t0_dns_addrs_interleave_and_pending_tail() {
        use crate::core::stream::PendingConnect;
        let v6s = [
            Some(IpAddr::V6("2001:db8::1".parse().unwrap())),
            Some(IpAddr::V6("2001:db8::2".parse().unwrap())),
            Some(IpAddr::V6("2001:db8::3".parse().unwrap())),
            Some(IpAddr::V6("2001:db8::4".parse().unwrap())),
        ];
        let v4s = [
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            None,
            None,
        ];
        let mixed = Addrs::interleave(&v6s, 4, &v4s, 2);
        let got: Vec<IpAddr> = mixed.iter().collect();
        assert_eq!(got, vec![
            v6s[0].unwrap(), v4s[0].unwrap(), v6s[1].unwrap(), v4s[1].unwrap(), v6s[2].unwrap(), v6s[3].unwrap()
        ]);

        // AAAA arrives first (4 addrs), v6_0 starts dialing, then A arrives (2 addrs) -> v4_0 must be NEXT!
        let mut pc = PendingConnect::resolving(0, 1, 443, (NIL, 0));
        for ip in v6s.iter().flatten() { pc.push(SocketAddr::new(*ip, 443)); }
        assert_eq!(pc.next_addr(), Some(SocketAddr::new(v6s[0].unwrap(), 443)));
        for ip in v4s.iter().flatten() { pc.push(SocketAddr::new(*ip, 443)); }
        pc.interleave_tail();
        let rest: Vec<IpAddr> = std::iter::from_fn(|| pc.next_addr().map(|a| a.ip())).collect();
        assert_eq!(rest, vec![v4s[0].unwrap(), v6s[1].unwrap(), v4s[1].unwrap(), v6s[2].unwrap(), v6s[3].unwrap()]);
    }

    fn recv_query(sock: &std::net::UdpSocket) -> (Vec<u8>, SocketAddr, u16) {
        let mut buf = [0u8; 512];
        let (n, peer) = sock.recv_from(&mut buf).unwrap();
        let qend = 12 + buf[12..n].iter().position(|&b| b == 0).unwrap() + 1 + 4;
        let qtype = u16::from_be_bytes([buf[qend - 4], buf[qend - 3]]);
        (buf[..n].to_vec(), peer, qtype)
    }

    #[test]
    fn t3_dns_encode_name_trailing_dot() {
        assert_eq!(encode_name("example.com."), encode_name("example.com"));
        assert_eq!(encode_name("EXAMPLE.COM."), encode_name("example.com"));
        assert!(encode_name(".").is_none(), "bare root dot must be rejected");
        assert!(encode_name("").is_none());
        assert!(encode_name("..").is_none());
        assert!(encode_name("example.com..").is_none(), "double trailing dot must be rejected");
        assert!(encode_name("a..b").is_none());
        assert!(encode_name(".example.com").is_none());

        // 253-char name + single trailing dot (254 chars) fits wire limit; 254 + '.' exceeds it.
        let max_host = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
        assert_eq!(max_host.len(), 253);
        assert_eq!(encode_name(&format!("{max_host}.")), encode_name(&max_host));
        assert!(encode_name(&format!("{max_host}x.")).is_none());

        // lookup() must not double-strip trailing dots ("example.com.." stays invalid).
        let conf = ResolverConf::parse("", "127.0.0.1 foo.local\n", &[], false);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(16, false)));
        let mut eng = crate::io::test_engine::TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        assert!(matches!(res.lookup("example.com..", (1, 1), 0, &mut eng, &mut tw), Lookup::Fail(CLOSE_INVALID)));
        assert!(matches!(res.lookup("foo.local.", (1, 1), 0, &mut eng, &mut tw), Lookup::Done(..)));
        res.shutdown(&mut eng);
    }

    #[test]
    fn t3_dns_partial_nxdomain_preserves_resolved_family_and_caches_positively() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let ns = UdpSocket::bind("127.0.0.1:0").unwrap();
        ns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let conf = ResolverConf::parse("", "", &[ns.local_addr().unwrap()], true);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(32, false)));
        let mut eng = crate::io::test_engine::TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();

        // 1. A resolves first, then AAAA returns NXDOMAIN: A must be delivered and positively cached.
        assert!(matches!(res.lookup("split-nx.test", (7, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        let (q1, p1, t1) = recv_query(&ns);
        let (q2, p2, t2) = recv_query(&ns);
        let ((qa, pa), (qaaaa, paaaa)) = if t1 == 1 { ((q1, p1), (q2, p2)) } else { ((q2, p2), (q1, p1)) };
        assert_eq!(t1 + t2, 29);

        let a_ans = rr(&[0xc0, 0x0c], 1, 30, &[192, 0, 2, 55]);
        ns.send_to(&reply(&qa, 0, false, &a_ans, 1), pa).unwrap();
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 110, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 1, "flight still awaits AAAA / delay_end");

        ns.send_to(&reply(&qaaaa, 3, false, &[], 0), paaaa).unwrap();
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 120, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        let delivered: Vec<IpAddr> = res.events.drain(..).flat_map(|e| e.addrs.iter().collect::<Vec<_>>()).collect();
        assert_eq!(delivered, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]);
        assert_eq!(res.stats[2], 0, "positive partial-NXDOMAIN must not count as failed lookup");

        match res.lookup("split-nx.test", (8, 1), 200, &mut eng, &mut tw) {
            Lookup::Done(a, _) => assert_eq!(a.iter().collect::<Vec<_>>(), vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 55))]),
            _ => panic!("split-nx.test must be positively cached, not negatively cached"),
        }

        // 2. AAAA returns NXDOMAIN first while A is still Pending: A is NOT cancelled and still resolves positively.
        assert!(matches!(res.lookup("split-nx2.test", (9, 1), 300, &mut eng, &mut tw), Lookup::Wait(_)));
        let (q1, p1, t1) = recv_query(&ns);
        let (q2, p2, _) = recv_query(&ns);
        let ((qa, pa), (qaaaa, paaaa)) = if t1 == 1 { ((q1, p1), (q2, p2)) } else { ((q2, p2), (q1, p1)) };
        ns.send_to(&reply(&qaaaa, 3, false, &[], 0), paaaa).unwrap();
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 310, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 1, "AAAA NXDOMAIN must not cancel pending A query");
        let a_ans2 = rr(&[0xc0, 0x0c], 1, 30, &[192, 0, 2, 56]);
        ns.send_to(&reply(&qa, 0, false, &a_ans2, 1), pa).unwrap();
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 315, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        let delivered2: Vec<IpAddr> = res.events.drain(..).flat_map(|e| e.addrs.iter().collect::<Vec<_>>()).collect();
        assert_eq!(delivered2, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 56))]);

        // 3. True NXDOMAIN (both A and AAAA return NXDOMAIN): writes negative cache.
        assert!(matches!(res.lookup("true-nx.test", (10, 1), 320, &mut eng, &mut tw), Lookup::Wait(_)));
        for _ in 0..2 {
            let (q, p, _) = recv_query(&ns);
            ns.send_to(&reply(&q, 3, false, &[], 0), p).unwrap();
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 330, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        assert!(matches!(res.lookup("true-nx.test", (11, 1), 340, &mut eng, &mut tw), Lookup::Fail(CLOSE_UNREACH)));
        res.shutdown(&mut eng);
    }

    #[test]
    fn t3_dns_fail_rcode_rotates_to_next_nameserver() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let ns1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let ns2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        ns1.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ns2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let conf = ResolverConf::parse("", "", &[ns1.local_addr().unwrap(), ns2.local_addr().unwrap()], false);
        assert_eq!(conf.tries, 3);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(32, false)));
        let mut eng = crate::io::test_engine::TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();

        assert!(matches!(res.lookup("rotate.test", (1, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        // NS #1 replies REFUSED (5) for A and SERVFAIL (2) for AAAA.
        for _ in 0..2 {
            let (q, peer, qt) = recv_query(&ns1);
            let rcode = if qt == 1 { 5 } else { 2 };
            ns1.send_to(&reply(&q, rcode, false, &[], 0), peer).unwrap();
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 110, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 1, "REFUSED/SERVFAIL must advance to NS #2 instead of failing");

        // NS #2 receives both retried queries and answers A = 192.0.2.77, AAAA = NODATA.
        for _ in 0..2 {
            let (q, peer, qt) = recv_query(&ns2);
            if qt == 1 {
                let a_ans = rr(&[0xc0, 0x0c], 1, 30, &[192, 0, 2, 77]);
                ns2.send_to(&reply(&q, 0, false, &a_ans, 1), peer).unwrap();
            } else {
                ns2.send_to(&reply(&q, 0, false, &[], 0), peer).unwrap();
            }
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 120, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        let delivered: Vec<IpAddr> = res.events.drain(..).flat_map(|e| e.addrs.iter().collect::<Vec<_>>()).collect();
        assert_eq!(delivered, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77))]);
        assert!(matches!(res.lookup("rotate.test", (2, 1), 130, &mut eng, &mut tw), Lookup::Done(..)));

        // Exhausting all 3 tries with SERVFAIL fails cleanly without caching.
        assert!(matches!(res.lookup("allfail.test", (3, 1), 200, &mut eng, &mut tw), Lookup::Wait(_)));
        for round in 0..3 {
            let srv = if round % 2 == 0 { &ns1 } else { &ns2 };
            for _ in 0..2 {
                let (q, peer, _) = recv_query(srv);
                srv.send_to(&reply(&q, 2, false, &[], 0), peer).unwrap();
            }
            eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
            for e in evs.drain(..) { res.on_ready(e.slot, 210 + round as u64, &mut eng, &mut tw); }
        }
        assert_eq!(res.live_flights(), 0);
        assert!(res.events.iter().any(|e| e.end && e.addrs.n == 0));
        assert!(matches!(res.lookup("allfail.test", (4, 1), 250, &mut eng, &mut tw), Lookup::Wait(_)));
        res.shutdown(&mut eng);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn t3_dns_retiring_pooled_sock_send_fail_releases_fd_and_pool_slot() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let ns = UdpSocket::bind("127.0.0.1:0").unwrap();
        ns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let gate = Arc::new(FdGate::new(16, false));
        let conf = ResolverConf::parse("", "", &[ns.local_addr().unwrap()], true);
        let mut res = Resolver::new(conf, Arc::clone(&gate));
        let mut eng = crate::io::test_engine::TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();

        // Open and complete 1 flight so 1 idle pooled socket exists.
        assert!(matches!(res.lookup("warm.test", (1, 1), 10, &mut eng, &mut tw), Lookup::Wait(_)));
        for _ in 0..2 {
            let (q, peer, _) = recv_query(&ns);
            ns.send_to(&reply(&q, 0, false, &[], 0), peer).unwrap();
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 20, &mut eng, &mut tw); }
        assert_eq!(gate.live_fds(), 1);
        let sx = res.socks.iter().position(|s| s.fd >= 0 && s.pool).unwrap();
        assert!(res.socks[sx].waits.is_empty());

        // Arm rotation on next use and break writes on this socket so send_flags fails.
        res.socks[sx].uses = POOL_ROTATE_USES - 1;
        let old_gen = res.socks[sx].gen;
        assert_eq!(unsafe { libc::shutdown(res.socks[sx].fd, libc::SHUT_WR) }, 0);

        // Next lookup hits send_flags failure on the retiring socket, must release it (no fd/slot leak),
        // and immediately retry on a fresh pooled socket using the freed slot.
        assert!(matches!(res.lookup("after-retire.test", (2, 1), 30, &mut eng, &mut tw), Lookup::Wait(_)));
        assert_eq!(gate.live_fds(), 1, "retiring socket fd must be released on send_flags error");
        assert!(res.socks[sx].gen != old_gen || res.socks[sx].fd < 0, "broken retiring socket must be released");
        assert_eq!(res.socks.iter().filter(|s| s.fd >= 0 && s.retiring).count(), 0);
        // Drain flight cleanly.
        for _ in 0..2 {
            let (q, peer, _) = recv_query(&ns);
            ns.send_to(&reply(&q, 0, false, &[], 0), peer).unwrap();
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 40, &mut eng, &mut tw); }

        // Part B: retiring sockets must be excluded from POOL_PER_SERVER count.
        // Quarantine existing pooled sockets and force creation up to POOL_PER_SERVER, then mark one retiring.
        for i in 0..POOL_PER_SERVER {
            for s in &mut res.socks {
                if s.fd >= 0 && s.pool { s.quarantine_until = 10_000; }
            }
            let host = format!("fill{i}.test");
            assert!(matches!(res.lookup(&host, (10 + i as u32, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        }
        assert_eq!(res.socks.iter().filter(|s| s.fd >= 0 && s.pool).count(), POOL_PER_SERVER);
        let ret_sx = res.socks.iter().position(|s| s.fd >= 0 && s.pool).unwrap();
        res.socks[ret_sx].retiring = true;
        for s in &mut res.socks {
            if s.fd >= 0 && s.pool { s.quarantine_until = 10_000; }
        }
        assert!(matches!(res.lookup("repl.test", (99, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        let active_pooled = res.socks.iter().filter(|s| s.fd >= 0 && s.pool && !s.retiring).count();
        assert_eq!(active_pooled, POOL_PER_SERVER, "retiring socket must not block opening replacement pooled socket");
        res.shutdown(&mut eng);
        assert_eq!(gate.live_fds(), 0);
    }

    fn run_capped_dgram_drain<E: Engine>(mut eng: E, expect_et_silent: bool) {
        use std::net::UdpSocket;
        use std::time::Duration;

        let ns = UdpSocket::bind("127.0.0.1:0").unwrap();
        ns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let conf = ResolverConf::parse("", "", &[ns.local_addr().unwrap()], true);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(32, false)));
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();

        assert!(matches!(res.lookup("burst.test", (1, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        let (q1, p1, t1) = recv_query(&ns);
        let (q2, p2, t2) = recv_query(&ns);
        assert_eq!(p1, p2, "pooled loopback socket shares one UDP peer");
        let (qa, qaaaa) = if t1 == 1 { (q1, q2) } else { (q2, q1) };
        assert_eq!(t1 + t2, 29);

        // Queue MAX_DGRAMS_PER_TURN + 20 bogus packets BEFORE the real replies.
        let junk = [0xde, 0xad, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0];
        for _ in 0..(MAX_DGRAMS_PER_TURN + 20) {
            ns.send_to(&junk, p1).unwrap();
        }
        let a_ans = rr(&[0xc0, 0x0c], 1, 30, &[192, 0, 2, 88]);
        ns.send_to(&reply(&qaaaa, 0, false, &[], 0), p1).unwrap();
        ns.send_to(&reply(&qa, 0, false, &a_ans, 1), p1).unwrap();

        // First readiness callback must stop at MAX_DGRAMS_PER_TURN (leaving flight live + resume timer armed).
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        assert!(!evs.is_empty());
        for e in evs.drain(..) { res.on_ready(e.slot, 100, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 1, "on_ready must cap datagrams per callback");
        assert_eq!(tw.next_deadline_ms(), Some(100), "resume timer must be armed at now");

        if expect_et_silent {
            // Confirm EPOLLET will NOT re-notify without new traffic; resume timer breaks any ET stall.
            eng.poll(Some(Duration::ZERO), &mut evs).unwrap();
            assert!(evs.is_empty(), "EPOLLET does not re-notify while unread datagrams sit in buffer");
        }

        // Firing the resume timer drains the remaining packets and resolves the host cleanly.
        let mut expired = Vec::new();
        tw.drain_expired(100, &mut expired);
        assert!(!expired.is_empty());
        for te in expired {
            res.on_timer(te.idx, te.gen, 100, &mut eng, &mut tw);
        }
        assert_eq!(res.live_flights(), 0, "resume timer must finish draining remaining datagrams");
        let delivered: Vec<IpAddr> = res.events.drain(..).flat_map(|e| e.addrs.iter().collect::<Vec<_>>()).collect();
        assert_eq!(delivered, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 88))]);
        assert!(tw.is_empty(), "resume timer must be cleared once socket drains to WouldBlock");
        res.shutdown(&mut eng);
    }

    #[test]
    fn t3_dns_on_ready_caps_dgrams_and_resumes_without_et_or_lt_stall() {
        run_capped_dgram_drain(crate::io::test_engine::TestEngine::new().unwrap(), false);
        #[cfg(target_os = "linux")]
        run_capped_dgram_drain(
            crate::io::epoll::EpollEngine::new(sock::PipeBudget::with_max(2)).unwrap(),
            true,
        );
    }

    #[test]
    fn v201_p1e_dns_fail_counts_only_no_usable_addrs() {
        use std::net::UdpSocket;
        use std::time::Duration;

        let ns = UdpSocket::bind("127.0.0.1:0").unwrap();
        ns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let conf = ResolverConf::parse("options attempts:1\n", "", &[ns.local_addr().unwrap()], false);
        assert_eq!(conf.tries, 1);
        let mut res = Resolver::new(conf, Arc::new(FdGate::new(32, false)));
        let mut eng = crate::io::test_engine::TestEngine::new().unwrap();
        let mut tw = TimerWheel::new();
        let mut evs = Vec::new();

        // 1. A succeeds (192.0.2.91), AAAA fails (SERVFAIL): delivers A, uncached, DNS_FAIL stays 0.
        assert!(matches!(res.lookup("partial-fail.test", (1, 1), 100, &mut eng, &mut tw), Lookup::Wait(_)));
        let (q1, p1, t1) = recv_query(&ns);
        let (q2, p2, t2) = recv_query(&ns);
        let ((qa, pa), (qaaaa, paaaa)) = if t1 == 1 { ((q1, p1), (q2, p2)) } else { ((q2, p2), (q1, p1)) };
        assert_eq!(t1 + t2, 29);
        let a_ans = rr(&[0xc0, 0x0c], 1, 30, &[192, 0, 2, 91]);
        ns.send_to(&reply(&qa, 0, false, &a_ans, 1), pa).unwrap();
        ns.send_to(&reply(&qaaaa, 2, false, &[], 0), paaaa).unwrap();
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 110, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        let got: Vec<IpAddr> = res.events.drain(..).flat_map(|e| e.addrs.iter().collect::<Vec<_>>()).collect();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 91))]);
        assert_eq!(res.stats[2], 0, "A success + AAAA SERVFAIL must NOT increment DNS_FAIL");
        assert!(!res.cache.contains_key("partial-fail.test"), "partial failure remains uncached");

        // 2. Both families fail (SERVFAIL): DNS_FAIL increments by 1.
        assert!(matches!(res.lookup("both-fail.test", (2, 1), 200, &mut eng, &mut tw), Lookup::Wait(_)));
        for _ in 0..2 {
            let (q, p, _) = recv_query(&ns);
            ns.send_to(&reply(&q, 2, false, &[], 0), p).unwrap();
        }
        eng.poll(Some(Duration::from_millis(50)), &mut evs).unwrap();
        for e in evs.drain(..) { res.on_ready(e.slot, 210, &mut eng, &mut tw); }
        assert_eq!(res.live_flights(), 0);
        assert_eq!(res.stats[2], 1, "both families failing must increment DNS_FAIL by 1");

        // 3. Cancelled flight before any answer: DNS_FAIL does NOT increment.
        let Lookup::Wait(flight) = res.lookup("cancel.test", (3, 1), 300, &mut eng, &mut tw) else { panic!("expected Wait") };
        res.leave(flight, (3, 1), 305, &mut eng, &mut tw);
        assert_eq!(res.live_flights(), 0);
        assert_eq!(res.stats[2], 1, "cancelled flight must not increment DNS_FAIL");
        res.shutdown(&mut eng);
    }
}
