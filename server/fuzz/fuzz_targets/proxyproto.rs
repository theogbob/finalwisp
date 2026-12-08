#![no_main]
//! cargo-fuzz entry for the `proxyproto` target; the body lives in `fuzz/targets.rs` (shared with the replay test).
#[path = "../targets.rs"]
#[allow(dead_code)]
mod targets;

libfuzzer_sys::fuzz_target!(|data: &[u8]| targets::fuzz_proxyproto(data));
