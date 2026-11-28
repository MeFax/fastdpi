//! Turning a strategy + captured packet into packets to send.

use crate::strategy::{FakeOpts, Pos, Strategy, TtlSpec};
use fastdpi_packet::Packet;
use fastdpi_proto::L7;

/// Per-packet environment for planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesyncContext {
    /// Estimated hop count to the remote host (from the SYN-ACK TTL), if known.
    pub hops: Option<u8>,
    /// TTL used for `ttl=auto` fakes when `hops` is unknown.
    pub fallback_ttl: u8,
    /// Seed for fake payload randomness (unique per packet).
    pub seed: u64,
}

impl Default for DesyncContext {
    fn default() -> Self {
        Self { hops: None, fallback_ttl: 5, seed: 0 }
    }
}

/// What to do with a captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Re-inject the original packet unchanged.
    Pass,
    /// Drop the original packet.
    Drop,
    /// Drop the original and send these packets, in this order. Every packet
    /// has correct checksums except those deliberately fooled with badsum.
    Replace(Vec<Packet>),
}

/// Plans the packets for `packet` (an outbound packet whose payload was
/// classified as `l7`). Rules:
///
/// * `drop` → `Verdict::Drop`; noop strategy → `Verdict::Pass`.
/// * HTTP transforms run only for `L7::Http`; they never change length.
/// * For TCP, fakes carry the original seq (or seq-10000 with badseq) and are
///   sent before real data. For UDP, fakes are datagrams with the same ports.
/// * Split positions are resolved, deduplicated, sorted and constrained to
///   `1..payload_len`; segmentation of a UDP packet is ignored.
/// * `ipfrag` applies to the first real packet only.
/// * If the plan ends up identical to the original, return `Verdict::Pass`.
pub fn apply(strategy: &Strategy, packet: &Packet, l7: &L7, ctx: &DesyncContext) -> Verdict {
    let _ = (strategy, packet, l7, ctx);
    todo!("fastdpi-desync: apply")
}

/// Resolves a position for a payload of `payload_len` bytes classified as
/// `l7`. Returns None when the marker does not apply or the result falls
/// outside `0..=payload_len`.
pub fn resolve_pos(pos: &Pos, l7: &L7, payload_len: usize) -> Option<usize> {
    let _ = (pos, l7, payload_len);
    todo!("fastdpi-desync: resolve_pos")
}

/// Builds the fake payload for `opts` (see [`crate::FakePayload`]).
pub fn fake_payload(opts: &FakeOpts, l7: &L7, real_payload: &[u8], seed: u64) -> Vec<u8> {
    let _ = (opts, l7, real_payload, seed);
    todo!("fastdpi-desync: fake_payload")
}

/// TTL to put on a fake: `Fixed(n)` → n; `Auto` → `hops + delta` clamped to
/// `min..=max`, or `fallback` when hops are unknown. Never returns 0.
pub fn effective_ttl(spec: TtlSpec, hops: Option<u8>, fallback: u8) -> u8 {
    let _ = (spec, hops, fallback);
    todo!("fastdpi-desync: effective_ttl")
}
