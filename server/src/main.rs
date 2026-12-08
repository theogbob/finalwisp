//! finalwisp v2 entry point (static engine dispatch — no `dyn`).

use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use finalwisp::config::{CliAction, Config};
use finalwisp::core::worker::{run_server_ext, ServerExtras};
use finalwisp::io::sock;
use finalwisp::limits::Limits;
use finalwisp::log::{self, Level};

fn main() -> ExitCode {
    let code = run();
    log::flush(Duration::from_millis(500)); // bounded: a stalled stderr reader cannot hold the exit
    code
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static"))]
fn nss_builtin_only() {
    extern "C" {
        fn __nss_configure_lookup(db: *const libc::c_char, service_line: *const libc::c_char) -> libc::c_int;
    }
    // SAFETY: glibc internal symbol on static builds only; called once before any thread spawns with NUL literals.
    unsafe { let _ = __nss_configure_lookup(c"hosts".as_ptr(), c"files dns".as_ptr()); }
}
#[cfg(not(all(target_os = "linux", target_env = "gnu", target_feature = "crt-static")))]
fn nss_builtin_only() {}

fn run() -> ExitCode {
    nss_builtin_only();
    let mut cfg = match Config::parse_cli(std::env::args()) {
        Ok(CliAction::PrintAndExit(text)) => {
            print!("{text}");
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Run(cfg)) => *cfg,
        Err(msg) => {
            log::now(&format!("error: {msg}"));
            return ExitCode::from(2);
        }
    };
    log::set_level(cfg.log_level);

    // Before the Wisp listener: a port in use refuses the start (exit 2) without ever listening.
    let metrics = match cfg.metrics_listen.map(|a| (a, std::net::TcpListener::bind(a).and_then(|l| { l.set_nonblocking(true)?; Ok(l) }))) {
        None => None,
        Some((_, Ok(l))) => Some(l),
        Some((a, Err(e))) => {
            log::now(&format!("error: --metrics-listen {a}: cannot listen ({e})"));
            return ExitCode::from(2);
        }
    };
    let tls = if cfg.tls_cert.is_empty() {
        None
    } else {
        match finalwisp::tls::TlsServer::new(&cfg) {
            Ok(t) => Some(Arc::new(t)),
            Err(e) => {
                log::now(&format!("error: {e}"));
                return ExitCode::from(1);
            }
        }
    };

    sock::install_stop_signals();
    sock::install_hup();
    sock::init_local_port_range();
    let stop = Arc::new(AtomicBool::new(false));

    let prep = match Limits::prepare(&mut cfg) {
        Ok(p) => p,
        Err(e) => {
            log::now(&format!("error: startup init failed: {e}"));
            return ExitCode::from(1);
        }
    };
    let extras = ServerExtras { tls, metrics };

    #[cfg(target_os = "linux")]
    let res = {
        let budget =
            sock::PipeBudget::from_system_with_gate(prep.mem_plan.max_pipes, prep.limits.fd_gate());
        run_server_ext(cfg, prep, stop, move |_| {
            finalwisp::io::epoll::EpollEngine::new(Arc::clone(&budget))
        }, extras)
    };

    #[cfg(not(target_os = "linux"))]
    let res = run_server_ext(cfg, prep, stop, |_| finalwisp::io::poll::PollEngine::new(), extras);

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            finalwisp::log!(Level::Error, "error: {e}");
            ExitCode::from(1)
        }
    }
}
