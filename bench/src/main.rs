//! wbench: Wisp v1 benchmark tool (pointer 30.01).
//! `wbench target` = plain TCP echo/sink/source server.
//! `wbench run`    = Wisp v1 load generator over a hand-rolled WebSocket client.

mod edges;
mod errkind;
mod lat;
mod run;
mod target;
mod tls;
mod verify;
mod ws;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "wbench", about = "Wisp server benchmark tool")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub enum TargetMode {
    Echo,
    Sink,
    Source,
    /// 20.16 UDP echo: every datagram is sent back to its sender.
    UdpEcho,
    /// 20.19 request/response: a request starts with [u32 LE response_len][u32 LE request_len];
    /// after request_len bytes the target writes response_len bytes (HTTP-like keep-alive).
    Reply,
}

#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub enum SourceMode {
    /// Userspace buffer write loop (default).
    Copy,
    /// Non-copying Linux sendfile() from a >=256 MiB distinct-page backing file.
    Sendfile,
}

#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub enum SinkMode {
    /// Userspace buffer read loop (default).
    Copy,
    /// Zero-copy Linux recv(MSG_TRUNC | MSG_DONTWAIT) kernel discard.
    Trunc,
}

/// 80.04 --rate arrival gaps
#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub enum Arrival {
    Fixed,
    Poisson,
}

#[derive(Clone, Copy, ValueEnum, Debug, PartialEq, Eq)]
pub enum Test {
    Upload,
    Download,
    Echo,
    Rr,
    Churn,
    /// 20.16 UDP request/response over Wisp UDP streams (CONNECT type 2, no credit); lost datagrams
    /// are re-sent after 200 ms and counted.
    UdpRr,
    /// 20.19 browsing: per connection, "pages" of `streams` short streams (CONNECT, one request,
    /// a response of --resp bytes, --reqs-per-stream times, CLOSE), all opened at once, the next
    /// page --page-gap-ms after the last stream closed; plus --bulk continuous download streams
    /// on the same connection. Needs a `reply` target. Reports request + page latency and bulk MiB/s.
    Browse,
    /// 30.10 a new WebSocket connection per request: connect, upgrade (TLS with wss://), CONNECT one
    /// stream, one --size echo, close; conns x streams such loops. rps = connections/s, latency per
    /// connection from TCP connect to the echo.
    #[value(name = "connchurn")]
    ConnChurn,
}

impl Test {
    pub fn name(self) -> &'static str {
        match self {
            Test::Upload => "upload",
            Test::Download => "download",
            Test::Echo => "echo",
            Test::Rr => "rr",
            Test::Churn => "churn",
            Test::UdpRr => "udp-rr",
            Test::Browse => "browse",
            Test::ConnChurn => "connchurn",
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Plain TCP target server (echo / sink / source), or UDP echo (udp-echo).
    Target {
        #[arg(long)]
        port: u16,
        #[arg(long, value_enum)]
        mode: TargetMode,
        #[arg(long, default_value_t = 65536)]
        chunk: usize,
        #[arg(long, default_value = "127.0.0.1")]
        bind: String,
        /// Print byte counters (rates + cumulative) to stderr every N milliseconds (0 = off).
        #[arg(long, default_value_t = 0)]
        report: u64,
        /// Tokio worker threads (0 = number of CPUs).
        #[arg(long, default_value_t = 0)]
        threads: usize,
        /// 60.15 T06: byte integrity mode for `run --verify` (source/sink only): numbered pattern, END handshake.
        #[arg(long)]
        verify: bool,
        /// Source transfer mode (non-verify source only): copy (default) or sendfile (>=256 MiB distinct pages).
        #[arg(long, value_enum, default_value_t = SourceMode::Copy)]
        source_mode: SourceMode,
        /// Shorthand for --source-mode sendfile.
        #[arg(long)]
        sendfile: bool,
        /// Sink receive mode (non-verify sink only): copy (default) or trunc (Linux recv MSG_TRUNC discard).
        #[arg(long, value_enum, default_value_t = SinkMode::Copy)]
        sink_mode: SinkMode,
        /// Shorthand for --sink-mode trunc.
        #[arg(long)]
        discard_sink: bool,
        /// Optional TCP port serving one-line JSON cumulative counters (cum_in, cum_out, conns) on connect.
        #[arg(long)]
        stats_port: Option<u16>,
    },
    /// Wisp v1 load generator.
    Run(Box<RunArgs>), // boxed: RunArgs is large (clippy::large_enum_variant)
}

#[derive(clap::Args, Clone, Debug)]
pub struct RunArgs {
    /// Wisp server URL, e.g. ws://127.0.0.1:6001/ or wss://host:port/ (with --insecure)
    #[arg(long)]
    pub url: String,
    /// TCP target host:port that every stream CONNECTs to.
    #[arg(long)]
    pub target: String,
    #[arg(long, default_value_t = 1)]
    pub conns: usize,
    #[arg(long, default_value_t = 1)]
    pub streams: usize,
    /// Measured duration in seconds (after warmup).
    #[arg(long, default_value_t = 5.0, value_parser = duration_secs)]
    pub duration: f64,
    #[arg(long, value_enum)]
    pub test: Test,
    /// DATA payload size (default: 16384 for upload/echo, 64 for rr/churn/connchurn).
    #[arg(long)]
    pub size: Option<usize>,
    #[arg(long, default_value_t = 1.0, value_parser = secs)]
    pub warmup: f64,
    /// Print one JSON object line in addition to the human summary.
    #[arg(long)]
    pub json: bool,
    /// Tokio worker threads (0 = number of CPUs).
    #[arg(long, default_value_t = 0)]
    pub threads: usize,
    /// Workaround: send a WS ping after this many ms idle (0 = off). Unsticks
    /// servers that queue CONTINUE without flushing (epoxy-server upload).
    #[arg(long, default_value_t = 0.0)]
    pub stall_ping_ms: f64,
    /// 20.13: allow wss:// URLs; the server certificate is NOT verified (benchmarks only).
    #[arg(long)]
    pub insecure: bool,
    /// 60.67 (acceptance test T2): every connection sends `X-Forwarded-For` with one of N public addresses in rotation
    /// (even: IPv4 11.1.0.1 + k/2, odd: the IPv6 /64 2a10:77:H:L::1), for a server that trusts this client's address as
    /// a proxy. Header text only: nothing is sent to those addresses. 0 = no header (the default).
    #[arg(long, default_value_t = 0)]
    pub xff_keys: u64,
    /// 20.19 browse: response sizes in bytes, cycled per request (comma list).
    #[arg(long, default_value = "2048,8192,32768,131072")]
    pub resp: String,
    /// 20.19 browse: requests per short stream before CLOSE (HTTP keep-alive reuse).
    #[arg(long, default_value_t = 1)]
    pub reqs_per_stream: u32,
    /// 20.19 browse: pause between pages of one connection (ms).
    #[arg(long, default_value_t = 0.0)]
    pub page_gap_ms: f64,
    /// 20.19 browse: continuous download streams per connection (each requests --bulk-size bytes, again and again).
    #[arg(long, default_value_t = 0)]
    pub bulk: usize,
    #[arg(long, default_value_t = 64 * 1024 * 1024)]
    pub bulk_size: usize,
    /// 60.15 T06 (download, upload): every stream carries a numbered pattern that the receiver checks; at the end an
    /// END handshake reconciles both sides' byte counts (drain up to 15 s). Needs `target --verify` (source/sink).
    /// Verify errors are counted apart from `errors`; any of them: exit status 4.
    #[arg(long)]
    pub verify: bool,
    /// 80.04 per-message latency in ns (echo: matched by byte offset per stream; rr / churn: per request); --json gets
    /// "lat" {n, mean, p50, p90, p99, p999, max, sat, b: [[ns, count], ...]} (non-empty HDR buckets: runs merge exactly).
    /// Echo also counts completed messages in "rps".
    #[arg(long)]
    pub lat: bool,
    /// 80.04 open loop (echo, rr): R messages per second in total, spread over the connections (a connection's arrivals
    /// go to its streams in turn), sent whatever is in flight (rr pipelines). Latency from the INTENDED send time (no
    /// coordinated omission). Implies --lat; --json gets "ol" {offered, completed, censored, backlog, svc, lag}.
    #[arg(long)]
    pub rate: Option<f64>,
    /// 80.04 --rate arrival gaps.
    #[arg(long, value_enum, default_value_t = Arrival::Fixed)]
    pub arrival: Arrival,
    /// 80.04 --rate: seconds after the window for the window's messages to complete; one still open then is recorded
    /// at its age and counted as censored (its percentiles are then lower bounds).
    #[arg(long, default_value_t = 1.0, value_parser = secs)]
    pub drain: f64,
    /// 80.04 counters at the two edges of the measured window ("edges" in --json): host CPU ticks, TCP memory
    /// pressure, this client's CPU, and the server's CPU with --cpu-cgroup / --cpu-pids (both imply --edges).
    /// Read by an OS thread at the window's start and end; use a --warmup > 0 so that the load runs at the start.
    #[arg(long)]
    pub edges: bool,
    /// 80.04 the server's cgroup directory (its transient unit), read at the window edges (cpu.stat).
    #[arg(long)]
    pub cpu_cgroup: Option<String>,
    /// 80.04 the server's pids (comma list), read at the window edges (every thread's schedstat, stat ticks).
    #[arg(long, value_delimiter = ',')]
    pub cpu_pids: Vec<u32>,
    /// 80.04 connection i binds local port BASE + i before it connects (the same SO_REUSEPORT hash, so the same
    /// server worker, for every arm of a pair) and is closed with a RST (no TIME_WAIT on the fixed port).
    #[arg(long)]
    pub src_port: Option<u16>,
    /// 80.04 exact counts over the measured window in --json: "counts" {window_s, frames_up, frames_down (wisp DATA
    /// packets), bytes_up, bytes_down (payload), msgs (echo: messages fully back; rr, churn, udp-rr: requests done;
    /// browse: page requests done, bulk excluded; upload, download: null)}. connchurn: per completed loop ("derived":
    /// true, frames_down null).
    #[arg(long)]
    pub counts: bool,
    /// Max concurrent closer tasks per connchurn loop (default 64).
    #[arg(long, default_value_t = 64)]
    pub closers: usize,
    /// Optional host:port of `wbench target --stats-port` to sample target cum_in/cum_out at window edges
    /// and reconcile delivered upload bytes.
    #[arg(long)]
    pub target_stats: Option<String>,
    /// Optional `CTL_FIFO,ACK_FIFO` paths for `perf stat/record -D -1 --control fifo:CTL,ACK`:
    /// wbench sends `enable` at measure_start (after warmup) and `disable` at window end.
    #[arg(long)]
    pub perf_ctl: Option<String>,
}

/// Longest --duration / --warmup: 30 days (soak runs are hours). Larger values would overflow Instant + Duration.
const MAX_SECS: f64 = 30.0 * 86400.0;

/// --duration / --warmup: seconds, finite and within 0..=MAX_SECS, checked at parse time (inf, NaN or a negative value
/// panicked in Duration::from_secs_f64 = an abort under panic = "abort"). --duration > 0 is checked by run().
fn secs(s: &str) -> Result<f64, String> {
    let v: f64 = s.trim().parse().map_err(|_| format!("not a number of seconds: {s:?}"))?;
    if !v.is_finite() || !(0.0..=MAX_SECS).contains(&v) {
        return Err(format!("seconds must be finite and within 0..={MAX_SECS}, not {s:?}"));
    }
    Ok(v)
}

/// --duration: as secs() and at least 1 ms (a tiny positive value became Duration::ZERO, and the rates divided by it
/// printed `inf` into the --json line)
fn duration_secs(s: &str) -> Result<f64, String> {
    let v = secs(s)?;
    if v < 0.001 {
        return Err(format!("--duration must be at least 0.001 seconds, not {s:?}"));
    }
    Ok(v)
}

fn runtime(threads: usize) -> tokio::runtime::Runtime {
    let mut b = tokio::runtime::Builder::new_multi_thread();
    if threads > 0 {
        b.worker_threads(threads);
    }
    b.enable_all().build().expect("tokio runtime")
}

/// Raise RLIMIT_NOFILE soft limit up to hard limit (best effort) and return current soft limit.
pub fn raise_nofile() -> Option<u64> {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return None;
    }
    if rl.rlim_cur < rl.rlim_max {
        let desired = libc::rlimit { rlim_cur: rl.rlim_max, rlim_max: rl.rlim_max };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &desired) } == 0 {
            rl.rlim_cur = rl.rlim_max;
        }
    }
    Some(rl.rlim_cur)
}

fn main() {
    let _ = raise_nofile();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Target { port, mode, chunk, bind, report, threads, verify, source_mode, sendfile, sink_mode, discard_sink, stats_port } => {
            let src_mode = if sendfile { SourceMode::Sendfile } else { source_mode };
            let snk_mode = if discard_sink { SinkMode::Trunc } else { sink_mode };
            let cfg = target::TargetCfg {
                bind,
                port,
                mode,
                chunk: chunk.max(1),
                report,
                verify,
                source_mode: src_mode,
                sink_mode: snk_mode,
                stats_port,
            };
            let rt = runtime(threads);
            if let Err(e) = rt.block_on(target::serve(cfg)) {
                eprintln!("target: {e}");
                std::process::exit(1);
            }
        }
        Cmd::Run(args) => {
            ws::XFF_KEYS.store(args.xff_keys, std::sync::atomic::Ordering::Relaxed);
            if args.rate.is_some() {
                lat::tight_timer_slack(); // 80.04: before the runtime's threads exist (they inherit it)
            }
            let rt = runtime(args.threads);
            match rt.block_on(run::run(*args)) {
                Ok(code) => std::process::exit(code),
                Err(e) => {
                    eprintln!("run: {e}");
                    std::process::exit(2);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secs_refuses_inf_nan_negative_and_huge() {
        assert_eq!(secs("5"), Ok(5.0));
        assert_eq!(secs("0.5"), Ok(0.5));
        assert_eq!(secs("0"), Ok(0.0)); // --warmup 0 is valid; --duration 0 is refused by run()
        assert_eq!(secs(&MAX_SECS.to_string()), Ok(MAX_SECS));
        for bad in ["inf", "-inf", "infinity", "NaN", "-1", "-0.001", "1e300", "2592001", "x", ""] {
            assert!(secs(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn duration_is_at_least_one_ms() {
        assert_eq!(duration_secs("0.001"), Ok(0.001));
        assert_eq!(duration_secs("5"), Ok(5.0));
        for bad in ["0", "-0", "0.0009", "5e-324", "inf", "-1"] {
            assert!(duration_secs(bad).is_err(), "{bad} accepted");
        }
    }

    #[test]
    fn run_args_refuse_bad_seconds_at_parse_time() {
        let parse = |extra: &[&str]| {
            let base = ["wbench", "run", "--url", "ws://127.0.0.1:1/", "--target", "127.0.0.1:2", "--test", "rr"];
            Cli::try_parse_from(base.iter().chain(extra))
        };
        assert!(parse(&[]).is_ok());
        assert!(parse(&["--warmup", "0", "--duration", "1.5"]).is_ok());
        for bad in [["--duration", "inf"], ["--duration", "NaN"], ["--warmup", "-1"], ["--warmup", "inf"], ["--duration", "1e20"]] {
            assert!(parse(&bad).is_err(), "{bad:?} accepted");
        }
        // "--warmup -1" fails as an unknown flag; the = form reaches secs()
        let e = parse(&["--warmup=-1"]).err().expect("--warmup=-1 accepted");
        assert!(e.to_string().contains("seconds must be finite"), "{e}");
    }
}
