//! Core protocol-independent worker state machine (v2 architecture spec §§2.2-2.5, 4).
//!
//! Invariant: zero `libc::`, zero `#[cfg]` (other than `cfg(test)`), zero `dyn`.

pub mod blocks;
pub mod conn;
pub mod stream;
pub mod timers;
pub mod worker;
