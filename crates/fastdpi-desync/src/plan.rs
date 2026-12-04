//! Turning a strategy + captured packet into packets to send.

use crate::strategy::{Action, FakeOpts, FakePayload, Fooling, Marker, Pos, Strategy, TtlSpec};
use fastdpi_packet::{Packet, SplitMix64, TcpFlags};
use fastdpi_proto::tls::FakeClientHelloOptions;
use fastdpi_proto::{L7, http, quic, tls};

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
        Self {
            hops: None,
            fallback_ttl: 5,
            seed: 0,
        }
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
    if strategy.is_noop() {
        return Verdict::Pass;
    }
    if strategy.is_drop() {
        return Verdict::Drop;
    }
    let info = packet.info();
    if !info.is_tcp() && !info.is_udp() {
        return Verdict::Pass;
    }

    // Length-preserving HTTP tampering works on a private copy.
    let mut work = packet.clone();
    let mut transformed = false;
    if let L7::Http(http_info) = l7 {
        for action in &strategy.actions {
            let payload = work.payload_mut();
            let changed = match action {
                Action::HostCase => http::host_case(payload, http_info),
                Action::HostMixCase => http::host_mix_case(payload, http_info),
                Action::HostRemoveSpace => http::host_remove_space(payload, http_info),
                _ => false,
            };
            transformed |= changed;
        }
        if transformed {
            work.recompute_checksums();
        }
    }

    let payload_len = work.payload().len();
    let mut segmentation: Option<(&[Pos], bool, Option<&FakeOpts>)> = None;
    let mut ipfrag: Option<Pos> = None;
    for action in &strategy.actions {
        match action {
            Action::Split(at) => segmentation = Some((at, false, None)),
            Action::Disorder(at) => segmentation = Some((at, true, None)),
            Action::FakedSplit { at, fake } => segmentation = Some((at, false, Some(fake))),
            Action::FakedDisorder { at, fake } => segmentation = Some((at, true, Some(fake))),
            Action::IpFrag(pos) if ipfrag.is_none() => ipfrag = Some(*pos),
            _ => {}
        }
    }

    let mut out: Vec<Packet> = Vec::new();
    let mut first_real: Option<usize> = None;
    let mut fake_index = 0u64;

    // Plain fakes go first, in strategy order.
    for action in &strategy.actions {
        let Action::Fake(opts) = action else {
            continue;
        };
        for _ in 0..opts.repeat {
            fake_index += 1;
            let seed = seed_for(ctx.seed, fake_index);
            if let Some(fake) = build_fake(&work, l7, &work, opts, ctx, seed) {
                out.push(fake);
            }
        }
    }

    let mut segmented = false;
    if info.is_tcp() {
        if let Some((positions, disorder, fake)) = segmentation {
            let mut cuts: Vec<usize> = positions
                .iter()
                .filter_map(|pos| resolve_pos(pos, l7, payload_len))
                .filter(|&at| at > 0 && at < payload_len)
                .collect();
            cuts.sort_unstable();
            cuts.dedup();
            if !cuts.is_empty() {
                let mut segments = Vec::with_capacity(cuts.len() + 1);
                let mut start = 0;
                for &cut in &cuts {
                    match work.tcp_segment(start, cut) {
                        Ok(seg) => segments.push(seg),
                        Err(_) => break,
                    }
                    start = cut;
                }
                if segments.len() == cuts.len() {
                    if let Ok(last) = work.tcp_segment(start, payload_len) {
                        segments.push(last);
                    }
                }
                if segments.len() == cuts.len() + 1 {
                    segmented = true;
                    if disorder {
                        segments.reverse();
                    }
                    match fake {
                        None => {
                            first_real = Some(out.len());
                            out.extend(segments);
                        }
                        Some(opts) => {
                            for segment in segments {
                                for _ in 0..opts.repeat {
                                    fake_index += 1;
                                    let seed = seed_for(ctx.seed, fake_index);
                                    if let Some(fake) =
                                        build_fake(&work, l7, &segment, opts, ctx, seed)
                                    {
                                        out.push(fake);
                                    }
                                }
                                if first_real.is_none() {
                                    first_real = Some(out.len());
                                }
                                out.push(segment);
                            }
                        }
                    }
                }
            }
        }
    }
    if !segmented {
        first_real = Some(out.len());
        out.push(work);
    }

    // IP fragmentation applies to the first real packet only.
    if let (Some(pos), Some(index)) = (ipfrag, first_real) {
        if let Some(packet_at) = out.get(index) {
            if let Some(at) = resolve_pos(&pos, l7, payload_len) {
                let header = packet_at
                    .info()
                    .payload_offset
                    .saturating_sub(packet_at.info().transport_offset);
                if let Some(offset) = header.checked_add(at) {
                    if let Ok([first, second]) = packet_at.ip_fragment(offset) {
                        out[index] = first;
                        out.insert(index + 1, second);
                    }
                }
            }
        }
    }

    if out.len() == 1 && out[0] == *packet {
        Verdict::Pass
    } else {
        Verdict::Replace(out)
    }
}

fn seed_for(base: u64, index: u64) -> u64 {
    base ^ index.wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// Builds one fooled fake packet from `base`'s headers and `real`'s payload.
fn build_fake(
    base: &Packet,
    l7: &L7,
    real: &Packet,
    opts: &FakeOpts,
    ctx: &DesyncContext,
    seed: u64,
) -> Option<Packet> {
    let len = real.payload().len();
    if len == 0 {
        return None;
    }
    let mut payload = fake_payload(opts, l7, real.payload(), seed);
    payload.resize(len, 0);
    let mut fake = base.with_payload(&payload);

    if let Some(spec) = opts.ttl {
        fake.set_ttl(effective_ttl(spec, ctx.hops, ctx.fallback_ttl));
    }
    let tcp = fake.info().is_tcp();
    for fooling in &opts.fooling {
        match *fooling {
            Fooling::Ttl => {
                if opts.ttl.is_none() {
                    fake.set_ttl(effective_ttl(TtlSpec::AUTO, ctx.hops, ctx.fallback_ttl));
                }
            }
            Fooling::BadSum => {}
            Fooling::BadSeq => {
                if tcp {
                    if let Some(header) = fake.tcp().copied() {
                        fake.set_tcp_seq(header.seq.wrapping_sub(10_000));
                        fake.set_tcp_ack(header.ack.wrapping_sub(66_000));
                    }
                }
            }
            Fooling::Md5Sig => {
                if tcp {
                    // A header already at the 60-byte limit cannot carry the
                    // option; the other fooling methods still apply.
                    let _ = fake.add_tcp_md5_option();
                }
            }
            Fooling::DataNoAck => {
                if tcp {
                    if let Some(header) = fake.tcp().copied() {
                        fake.set_tcp_flags(TcpFlags(header.flags.0 & !TcpFlags::ACK));
                    }
                }
            }
        }
    }
    if opts.fooling.contains(&Fooling::BadSum) {
        // Must be last: every other mutation recomputes the checksum.
        fake.corrupt_transport_checksum();
    }
    Some(fake)
}

/// Resolves a position for a payload of `payload_len` bytes classified as
/// `l7`. Returns None when the marker does not apply or the result falls
/// outside `0..=payload_len`.
pub fn resolve_pos(pos: &Pos, l7: &L7, payload_len: usize) -> Option<usize> {
    let len = i64::try_from(payload_len).ok()?;
    let base = match pos.marker {
        Marker::Abs => {
            let base = if pos.offset < 0 {
                len + i64::from(pos.offset)
            } else {
                i64::from(pos.offset)
            };
            return (0..=len).contains(&base).then_some(base as usize);
        }
        Marker::Method => {
            if !matches!(l7, L7::Http(_)) {
                return None;
            }
            0
        }
        marker => marker_base(marker, l7)?,
    };
    let value = base.checked_add(i64::from(pos.offset))?;
    (0..=len).contains(&value).then_some(value as usize)
}

/// Base offset for the named markers, before the signed offset is applied.
fn marker_base(marker: Marker, l7: &L7) -> Option<i64> {
    match l7 {
        L7::Tls(hello) => {
            let sni = hello.sni.as_ref()?;
            let start = i64::try_from(sni.offset).ok()?;
            let len = i64::try_from(sni.len).ok()?;
            match marker {
                Marker::Sni | Marker::Host => Some(start),
                Marker::MidSni | Marker::MidHost => Some(start + len / 2),
                Marker::EndSni | Marker::EndHost => Some(start + len),
                Marker::SniExt => i64::try_from(sni.ext_offset).ok(),
                _ => None,
            }
        }
        L7::Http(request) => {
            let start = i64::try_from(request.host_value_offset?).ok()?;
            let len = i64::try_from(request.host_value_len).ok()?;
            match marker {
                Marker::Host | Marker::Sni => Some(start),
                Marker::MidHost | Marker::MidSni => Some(start + len / 2),
                Marker::EndHost | Marker::EndSni => Some(start + len),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Builds the fake payload for `opts` (see [`crate::FakePayload`]).
pub fn fake_payload(opts: &FakeOpts, l7: &L7, real_payload: &[u8], seed: u64) -> Vec<u8> {
    let len = real_payload.len();
    match &opts.payload {
        FakePayload::Zero => vec![0; len],
        FakePayload::Random => {
            let mut out = vec![0; len];
            SplitMix64::new(seed).fill(&mut out);
            out
        }
        FakePayload::Hex(bytes) => bytes.clone(),
        FakePayload::Auto | FakePayload::Sni(_) => {
            let host = match &opts.payload {
                FakePayload::Sni(host) => host.as_str(),
                _ => "www.google.com",
            };
            let mut out = match l7 {
                L7::Tls(_) => tls::build_client_hello(&FakeClientHelloOptions {
                    sni: host.to_owned(),
                    seed,
                    // Keep the fake in the same length class as the real hello.
                    pad_to: Some(len.max(320)),
                }),
                L7::Http(_) => http::build_request(host, "/"),
                L7::Quic(_) => quic::build_fake_initial(len, seed),
                _ => vec![0; len],
            };
            out.resize(len, 0);
            out
        }
    }
}

/// TTL to put on a fake: `Fixed(n)` → n; `Auto` → `hops + delta` clamped to
/// `min..=max`, or `fallback` when hops are unknown. Never returns 0.
pub fn effective_ttl(spec: TtlSpec, hops: Option<u8>, fallback: u8) -> u8 {
    let value = match spec {
        TtlSpec::Fixed(n) => i32::from(n),
        TtlSpec::Auto { delta, min, max } => match hops {
            Some(hops) => {
                (i32::from(hops) + i32::from(delta)).clamp(i32::from(min), i32::from(max))
            }
            None => i32::from(fallback),
        },
    };
    value.clamp(1, 255) as u8
}
