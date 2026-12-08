//! Leveled stderr logging (v2 architecture spec §4 `log.rs`). Lines go through a bounded queue drained by
//! one `fw-log` writer thread, so a full or closed stderr never blocks or aborts a worker (`eprintln!` panics on
//! `EPIPE`); lines that do not fit are counted in `DROPPED` and reported as one `ev=log_dropped` line. A disabled
//! level costs one relaxed load: the `log!` macro formats nothing below the threshold.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub use crate::config::LogLevel as Level;

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
/// Lines dropped because the queue was full (a stalled stderr reader); exported as `log_dropped_total`.
pub static DROPPED: AtomicU64 = AtomicU64::new(0);
const QUEUE_MAX: usize = 4096;

struct Queue {
    q: Mutex<(VecDeque<String>, bool, bool)>, // (lines, writer holds a popped line, writer spawned)
    ready: Condvar,
    idle: Condvar,
}

static Q: OnceLock<Queue> = OnceLock::new();

pub fn set_level(l: Level) {
    LEVEL.store(l as u8, Ordering::Relaxed);
}

#[inline]
pub fn enabled(l: Level) -> bool {
    l as u8 <= LEVEL.load(Ordering::Relaxed)
}

/// `log!(Level::Warn, "...")`: formats and queues only when the level is enabled.
#[macro_export]
macro_rules! log {
    ($lvl:expr, $($arg:tt)*) => {
        if $crate::log::enabled($lvl) { $crate::log::emit(format!($($arg)*)); }
    };
}

/// `startup_log!(Level::Info, "...")`: writes startup lines nonblockingly without spawning `fw-log`
/// unless stderr would block (preserves `nlwp == 1` on `--threads 1`).
#[macro_export]
macro_rules! startup_log {
    ($lvl:expr, $($arg:tt)*) => {
        if $crate::log::enabled($lvl) { $crate::log::startup($lvl, format!($($arg)*)); }
    };
}

/// Queue one line (without its newline). Never blocks on stderr; handles thread spawn failure cleanly.
pub fn emit(line: String) {
    let q = Q.get_or_init(|| Queue {
        q: Mutex::new((VecDeque::new(), false, false)),
        ready: Condvar::new(),
        idle: Condvar::new(),
    });
    let mut g = q.q.lock().unwrap_or_else(|e| e.into_inner());
    if !g.2 {
        match std::thread::Builder::new().name("fw-log".into()).spawn(writer) {
            Ok(_) => g.2 = true,
            Err(_) => {
                drop(g);
                let mut buf = line;
                buf.push('\n');
                if crate::io::sock::try_write_stderr(buf.as_bytes()) < buf.len() {
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        }
    }
    if g.0.len() >= QUEUE_MAX {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    }
    g.0.push_back(line);
    q.ready.notify_one();
}

/// Write a startup banner line nonblockingly so `--threads 1` keeps `nlwp == 1`; falls back to
/// `fw-log` on `EAGAIN` (full stderr pipe) or if `fw-log` is already running.
pub fn startup(lvl: Level, mut line: String) {
    if !enabled(lvl) {
        return;
    }
    if Q.get().is_some() {
        emit(line);
        return;
    }
    line.push('\n');
    let wrote = crate::io::sock::try_write_stderr(line.as_bytes());
    if wrote < line.len() {
        line.pop();
        let rem = if wrote == 0 {
            line
        } else if line.is_char_boundary(wrote) {
            line[wrote..].to_string()
        } else {
            String::from_utf8_lossy(&line.as_bytes()[wrote..]).into_owned()
        };
        emit(rem);
    }
}

fn writer() {
    crate::io::sock::unshare_close_above_stdio();
    let q = Q.get().expect("Q initialized before spawn");
    let mut reported = 0u64;
    loop {
        let line = {
            let mut g = q.q.lock().unwrap_or_else(|e| e.into_inner());
            g.1 = false;
            q.idle.notify_all();
            while g.0.is_empty() {
                g = q.ready.wait(g).unwrap_or_else(|e| e.into_inner());
            }
            g.1 = true;
            g.0.pop_front().unwrap_or_default()
        };
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(line.as_bytes()).and_then(|_| err.write_all(b"\n"));
        let d = DROPPED.load(Ordering::Relaxed);
        if d > reported {
            let _ = writeln!(err, "finalwisp: ev=log_dropped n={}", d - reported);
            reported = d;
        }
    }
}

/// Wait (bounded) until every queued line is written: before exit, so the last lines are not lost.
pub fn flush(max: Duration) {
    let Some(q) = Q.get() else { return };
    let end = Instant::now() + max;
    let mut g = q.q.lock().unwrap_or_else(|e| e.into_inner());
    while !g.0.is_empty() || g.1 {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        g = q.idle.wait_timeout(g, left).unwrap_or_else(|e| e.into_inner()).0;
    }
}

/// Direct write for startup errors right before exit (no thread yet); never panics on a closed stderr.
pub fn now(line: &str) {
    let mut err = std::io::stderr().lock();
    let _ = err.write_all(line.as_bytes()).and_then(|_| err.write_all(b"\n"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_levels_filter_and_queue_drains() {
        set_level(Level::Warn);
        assert!(enabled(Level::Error) && enabled(Level::Warn) && !enabled(Level::Info) && !enabled(Level::Debug));
        set_level(Level::Debug);
        assert!(enabled(Level::Debug));
        crate::log!(Level::Info, "log test line {}", 1);
        flush(Duration::from_secs(2));
        let q = Q.get().unwrap().q.lock().unwrap();
        assert!(q.0.is_empty());
        set_level(Level::Info);
    }
}
