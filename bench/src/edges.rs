//! 80.04 (pointer 30.01): `wbench run --edges`: counters read at the two edges of the measured window, so
//! that CPU per unit of work and the host state belong to exactly the window that the rates count (a server
//! sampled by the suite before and after the client also counts setup, warm-up and teardown).
//! Server: the cgroup of its transient unit (`--cpu-cgroup DIR`: cpu.stat usage / user / system usec) and/or its
//! processes (`--cpu-pids P,P`: on-CPU ns of every thread from schedstat + utime / stime ticks from stat).
//! Client: this process (getrusage). Host: the cpu line of /proc/stat (ticks), TcpExt TCPMemoryPressures(+Chrono),
//! the TCP memory pages of sockstat.
use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

pub struct Cfg {
    pub cgroup: Option<String>,
    pub pids: Vec<u32>,
    pub target_stats: Option<SocketAddr>,
}

pub fn resolve_target_stats(addr: &str) -> Result<SocketAddr, String> {
    addr.to_socket_addrs()
        .map_err(|e| format!("--target-stats {addr}: {e}"))?
        .next()
        .ok_or_else(|| format!("--target-stats {addr}: no resolved address"))
}

/// Client side of `perf stat/record -D -1 --control fifo:CTL,ACK`.
pub struct PerfCtl {
    ctl: std::fs::File,
    ack_fd: std::os::fd::OwnedFd,
}

impl PerfCtl {
    pub fn open(spec: &str) -> Result<Self, String> {
        use std::os::fd::FromRawFd;
        let (ctl_p, ack_p) = spec.split_once(',').ok_or_else(|| format!("--perf-ctl {spec:?}: expected CTL_FIFO,ACK_FIFO"))?;
        let ctl = std::fs::OpenOptions::new()
            .write(true)
            .open(ctl_p)
            .map_err(|e| format!("--perf-ctl open ctl {ctl_p}: {e}"))?;
        let c_ack = std::ffi::CString::new(ack_p).map_err(|_| "--perf-ctl: NUL byte in ack path".to_string())?;
        let raw = unsafe { libc::open(c_ack.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if raw < 0 {
            return Err(format!("--perf-ctl open ack {ack_p}: {}", std::io::Error::last_os_error()));
        }
        Ok(Self { ctl, ack_fd: unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) } })
    }

    fn cmd(&mut self, word: &[u8]) -> Result<(), String> {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        self.ctl.write_all(word).map_err(|e| format!("--perf-ctl write: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut got = Vec::with_capacity(32);
        let mut buf = [0u8; 64];
        while Instant::now() < deadline {
            let rem_ms = deadline.saturating_duration_since(Instant::now()).as_millis().min(50) as i32;
            let mut pfd = libc::pollfd { fd: self.ack_fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
            let pr = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
            if pr > 0 && (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(self.ack_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    got.extend_from_slice(&buf[..n as usize]);
                    if got.windows(3).any(|w| w == b"ack") {
                        return Ok(());
                    }
                }
            } else if pr > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP)) != 0 {
                return Err("--perf-ctl: ack fifo closed before ack".into());
            }
        }
        Err("--perf-ctl: perf did not ack within 10 s".into())
    }

    pub fn enable(&mut self) -> Result<(), String> {
        self.cmd(b"enable\n")
    }

    pub fn disable(&mut self) -> Result<(), String> {
        self.cmd(b"disable\n")
    }
}

pub struct Edge {
    /// the middle of the reads (they take tens to hundreds of us); `read_us` = how long they took
    pub t: Instant,
    pub read_us: u64,
    pub cg: Option<[u64; 3]>,
    /// on-CPU ns per thread (pid, tid) of the server pids
    pub sched: Option<HashMap<(u32, String), u64>>,
    pub ticks: Option<[u64; 2]>,
    pub cli: [u64; 2],
    pub host: Option<[u64; 8]>,
    pub press: Option<[u64; 2]>,
    pub tcp_mem: Option<u64>,
    /// [cum_in, cum_out] from `wbench target --stats-port`
    pub target_cum: Option<[u64; 2]>,
}

fn read(p: &str) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

fn cgroup(dir: &str) -> Option<[u64; 3]> {
    let s = read(&format!("{}/cpu.stat", dir.trim_end_matches('/')))?;
    let mut v = [None; 3];
    for l in s.lines() {
        let mut it = l.split_whitespace();
        let (Some(k), Some(x)) = (it.next(), it.next()) else { continue };
        let i = match k {
            "usage_usec" => 0,
            "user_usec" => 1,
            "system_usec" => 2,
            _ => continue,
        };
        v[i] = x.parse::<u64>().ok();
    }
    Some([v[0]?, v[1]?, v[2]?])
}

/// on-CPU ns of every thread of every pid (schedstat field 1), and utime + stime ticks of the processes (stat: these
/// include threads that have exited)
type Sched = HashMap<(u32, String), u64>;
fn pids(p: &[u32]) -> (Option<Sched>, Option<[u64; 2]>) {
    let (mut m, mut ut, mut st, mut ok) = (HashMap::new(), 0u64, 0u64, false);
    for pid in p {
        if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/task")) {
            for e in rd.flatten() {
                let tid = e.file_name().to_string_lossy().to_string();
                if let Some(s) = read(&format!("/proc/{pid}/task/{tid}/schedstat")) {
                    if let Some(ns) = s.split_whitespace().next().and_then(|x| x.parse::<u64>().ok()) {
                        m.insert((*pid, tid), ns);
                        ok = true;
                    }
                }
            }
        }
        if let Some(s) = read(&format!("/proc/{pid}/stat")) {
            if let Some(i) = s.rfind(')') {
                let f: Vec<&str> = s[i + 1..].split_whitespace().collect();
                ut += f.get(11).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
                st += f.get(12).and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            }
        }
    }
    if ok { (Some(m), Some([ut, st])) } else { (None, None) }
}

fn rusage_self() -> [u64; 2] {
    let mut r: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut r) };
    let us = |t: libc::timeval| t.tv_sec as u64 * 1_000_000 + t.tv_usec as u64;
    [us(r.ru_utime), us(r.ru_stime)]
}

/// user nice system idle iowait irq softirq steal (ticks)
fn host_cpu() -> Option<[u64; 8]> {
    let s = read("/proc/stat")?;
    let l = s.lines().next()?;
    let v: Vec<u64> = l.split_whitespace().skip(1).take(8).filter_map(|x| x.parse().ok()).collect();
    (v.len() == 8).then(|| [v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]])
}

fn pressure() -> Option<[u64; 2]> {
    let s = read("/proc/net/netstat")?;
    let l: Vec<&str> = s.lines().filter(|l| l.starts_with("TcpExt:")).collect();
    if l.len() < 2 {
        return None;
    }
    let (k, v) = (l[0].split_whitespace(), l[1].split_whitespace());
    let (mut a, mut b) = (None, None);
    for (k, v) in k.zip(v) {
        match k {
            "TCPMemoryPressures" => a = v.parse().ok(),
            "TCPMemoryPressuresChrono" => b = v.parse().ok(),
            _ => {}
        }
    }
    Some([a?, b?])
}

fn tcp_mem() -> Option<u64> {
    let s = read("/proc/net/sockstat")?;
    let l = s.lines().find(|l| l.starts_with("TCP:"))?;
    let x: Vec<&str> = l.split_whitespace().collect();
    x.iter().position(|k| *k == "mem").and_then(|i| x.get(i + 1)).and_then(|v| v.parse().ok())
}

fn parse_u64_field(s: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let rest = &s[s.find(&pat)? + pat.len()..];
    let digits: String = rest.chars().skip_while(|c| c.is_ascii_whitespace()).take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

fn target_stats(sa: SocketAddr) -> Option<[u64; 2]> {
    use std::io::Read;
    use std::net::TcpStream;
    let mut sock = TcpStream::connect_timeout(&sa, Duration::from_millis(500)).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(500)));
    let mut s = String::new();
    let _ = sock.read_to_string(&mut s);
    Some([parse_u64_field(&s, "cum_in")?, parse_u64_field(&s, "cum_out")?])
}

pub fn target_delta(a: &Edge, b: &Edge) -> Option<[u64; 2]> {
    let (x, y) = (a.target_cum?, b.target_cum?);
    (y[0] >= x[0] && y[1] >= x[1]).then_some([y[0] - x[0], y[1] - x[1]])
}

pub fn sample(c: &Cfg) -> Edge {
    let t0 = Instant::now();
    let target_cum = c.target_stats.and_then(target_stats);
    let cg = c.cgroup.as_deref().and_then(cgroup);
    let (sched, ticks) = if c.pids.is_empty() { (None, None) } else { pids(&c.pids) };
    let cli = rusage_self();
    let host = host_cpu();
    let (press, tcp_mem) = (pressure(), tcp_mem());
    let w = t0.elapsed();
    Edge { t: t0 + w / 2, read_us: w.as_micros() as u64, cg, sched, ticks, cli, host, press, tcp_mem, target_cum }
}

/// 80.04: refuse at the start what would leave the server's CPU out silently (a wrong cgroup path, a dead pid)
pub fn check(c: &Cfg) -> Result<(), String> {
    if let Some(d) = &c.cgroup {
        cgroup(d).ok_or_else(|| format!("--cpu-cgroup {d}: no readable cpu.stat with usage_usec, user_usec, system_usec"))?;
    }
    for pid in &c.pids {
        if pids(&[*pid]).0.is_none() {
            return Err(format!("--cpu-pids: pid {pid} has no readable thread schedstat"));
        }
    }
    if let Some(sa) = c.target_stats {
        target_stats(sa).ok_or_else(|| format!("--target-stats {sa}: could not read cum_in/cum_out"))?;
    }
    Ok(())
}

/// JSON object of the window between two edges; `due` = the intended times of the two samples (lateness in us).
pub fn json(a: &Edge, b: &Edge, due: (Instant, Instant)) -> String {
    let dt = b.t.duration_since(a.t).as_secs_f64();
    let late = |e: &Edge, d: Instant| e.t.saturating_duration_since(d).as_micros();
    let mut s = format!(
        "{{\"dt_s\":{dt:.6},\"late0_us\":{},\"late1_us\":{},\"read_us\":{}",
        late(a, due.0),
        late(b, due.1),
        a.read_us.max(b.read_us)
    );
    if let (Some(x), Some(y)) = (a.cg, b.cg) {
        if y[0] >= x[0] {
            s.push_str(&format!(",\"srv_cg_us\":{},\"srv_cg_user_us\":{},\"srv_cg_sys_us\":{}", y[0] - x[0], y[1].saturating_sub(x[1]), y[2].saturating_sub(x[2])));
        } // a counter that went back (the cgroup was made again): no server CPU for this window
    }
    if let (Some(x), Some(y)) = (&a.sched, &b.sched) {
        // per thread: the change of the threads seen at both edges, the whole count of new ones; threads that exited
        // in the window took their time with them: counted in srv_sched_lost_threads (then use the stat ticks)
        let mut per_thread: Vec<u64> = y.iter().map(|(k, v)| v.saturating_sub(x.get(k).copied().unwrap_or(0))).collect();
        per_thread.sort_unstable_by(|u, v| v.cmp(u));
        let sum: u64 = per_thread.iter().sum();
        let lost = x.keys().filter(|k| !y.contains_key(*k)).count();
        let max_ns = per_thread.first().copied().unwrap_or(0);
        // Active threads (>= 1% of busiest thread): prevents idle helper threads (e.g. fw-log/fw-hk)
        // from distorting skew across servers with different helper thread counts.
        let thresh = (max_ns / 100).max(1);
        let active: Vec<u64> = per_thread.iter().copied().filter(|&ns| ns >= thresh).collect();
        let active_sum: u64 = active.iter().sum();
        let skew = if !active.is_empty() && active_sum > 0 {
            let mean = active_sum as f64 / active.len() as f64;
            active[0] as f64 / mean
        } else {
            1.0
        };
        s.push_str(&format!(
            ",\"srv_sched_ns\":{sum},\"srv_sched_lost_threads\":{lost},\"srv_threads\":{},\"srv_active_threads\":{},\"srv_thread_ns\":[",
            per_thread.len(),
            active.len(),
        ));
        for (i, ns) in per_thread.iter().take(64).enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&ns.to_string());
        }
        s.push_str(&format!("],\"srv_thread_skew\":{skew:.3}"));
    }
    if let (Some(x), Some(y)) = (a.ticks, b.ticks) {
        s.push_str(&format!(",\"srv_utime\":{},\"srv_stime\":{}", y[0].saturating_sub(x[0]), y[1].saturating_sub(x[1])));
    }
    s.push_str(&format!(",\"cli_user_us\":{},\"cli_sys_us\":{}", b.cli[0].saturating_sub(a.cli[0]), b.cli[1].saturating_sub(a.cli[1])));
    if let (Some(x), Some(y)) = (a.host, b.host) {
        let n = ["user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"];
        s.push_str(",\"host\":{");
        for i in 0..8 {
            s.push_str(&format!("{}\"{}\":{}", if i > 0 { "," } else { "" }, n[i], y[i].saturating_sub(x[i])));
        }
        s.push('}');
    }
    if let (Some(x), Some(y)) = (a.press, b.press) {
        s.push_str(&format!(",\"tcp_press\":{},\"tcp_press_ms\":{}", y[0].saturating_sub(x[0]), y[1].saturating_sub(x[1])));
    }
    if let (Some(x), Some(y)) = (a.tcp_mem, b.tcp_mem) {
        s.push_str(&format!(",\"tcp_mem\":[{x},{y}]"));
    }
    if let Some([tin, tout]) = target_delta(a, b) {
        s.push_str(&format!(",\"target_bytes_in\":{tin},\"target_bytes_out\":{tout}"));
    }
    s.push('}');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_sample_reads_proc_and_counts_own_cpu() {
        let me = std::process::id();
        let c = Cfg { cgroup: None, pids: vec![me], target_stats: None };
        let a = sample(&c);
        let mut x = 0u64;
        for i in 0..20_000_000u64 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(i);
        }
        std::hint::black_box(x);
        let b = sample(&c);
        let tot = |e: &Edge| e.sched.as_ref().unwrap().values().sum::<u64>();
        assert!(tot(&b) > tot(&a));
        assert!(check(&c).is_ok());
        assert!(check(&Cfg { cgroup: Some("/nonexistent".into()), pids: vec![], target_stats: None }).is_err());
        let j = json(&a, &b, (a.t, b.t)); // lost threads may be > 0: the other tests' threads exit meanwhile
        assert!(
            j.contains("\"srv_sched_ns\":")
                && j.contains("\"srv_sched_lost_threads\":")
                && j.contains("\"srv_active_threads\":")
                && j.contains("\"srv_thread_ns\":[")
                && j.contains("\"srv_thread_skew\":")
                && j.contains("\"cli_user_us\":")
                && j.contains("\"host\":{\"user\":"),
            "{j}"
        );
    }

    #[test]
    fn thread_skew_excludes_idle_helper_threads() {
        let now = Instant::now();
        let make = |vals: &[u64]| Edge {
            t: now,
            read_us: 10,
            cg: None,
            sched: Some(vals.iter().enumerate().map(|(i, &v)| ((1u32, i.to_string()), v)).collect()),
            ticks: None,
            cli: [0, 0],
            host: None,
            press: None,
            tcp_mem: None,
            target_cum: None,
        };
        let a = make(&[0, 0, 0, 0, 0]);
        // 4 balanced workers at 500M ns + 1 idle helper at 100k ns (<1% of max)
        let b = make(&[500_000_000, 500_000_000, 500_000_000, 500_000_000, 100_000]);
        let j = json(&a, &b, (now, now));
        assert!(j.contains("\"srv_threads\":5"), "{j}");
        assert!(j.contains("\"srv_active_threads\":4"), "{j}");
        assert!(j.contains("\"srv_thread_skew\":1.000"), "{j}");
    }
}
