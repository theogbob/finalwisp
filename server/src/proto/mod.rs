//! Protocol parsers & wire encoders (v2 architecture spec §4 & §5).
//!
//! Invariant: zero `libc::`, zero `#[cfg]` (other than `cfg(test)`), zero `dyn`.

pub mod http;
pub mod proxyproto;
pub mod sni;
pub mod wisp;
pub mod ws;
