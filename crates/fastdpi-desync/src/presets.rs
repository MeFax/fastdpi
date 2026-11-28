//! Curated strategy candidates for the auto-tuner, ordered from the least
//! invasive / most compatible to the most aggressive. Every entry must parse.

use crate::Strategy;

/// TLS (HTTPS over TCP) candidates. Should include, among others, plain
/// splits/disorders at 1, 2, sni+1, midsni; ttl-fooled fakes with fixed TTLs
/// 3..8 and auto; badsum / badseq / md5sig / datanoack fakes; faked splits;
/// and ipfrag variants. 25-40 entries.
pub fn tls_candidates() -> Vec<Strategy> {
    todo!("fastdpi-desync: presets::tls_candidates")
}

/// Plain HTTP candidates (host tampering + splits + fakes).
pub fn http_candidates() -> Vec<Strategy> {
    todo!("fastdpi-desync: presets::http_candidates")
}

/// QUIC candidates (fakes with repeats, ipfrag, drop as last resort).
pub fn quic_candidates() -> Vec<Strategy> {
    todo!("fastdpi-desync: presets::quic_candidates")
}
