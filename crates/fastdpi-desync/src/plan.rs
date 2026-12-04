//! Turning a strategy + captured packet into packets to send.

use crate::strategy::{Action, FakeOpts, FakePayload, Fooling, Marker, Pos, Strategy, TtlSpec};
use fastdpi_packet::{Packet, SplitMix64, TcpFlags};
use fastdpi_proto::tls::FakeClientHelloOptions;
use fastdpi_proto::{L7, http, quic, tls};
use std::borrow::Cow;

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

/// Host used by `payload=auto` fakes.
const DEFAULT_FAKE_HOST: &str = "www.google.com";

/// `badseq` moves fakes this far behind the window (zapret's values, which
/// every major DPI vendor has been tested against).
const BADSEQ_SEQ_DELTA: u32 = 10_000;
const BADSEQ_ACK_DELTA: u32 = 66_000;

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
///
/// Packets without payload, IP fragments and non-TCP/UDP packets always
/// pass. A TCP fake whose fooling could not be applied (e.g. `md5sig` when
/// the header has no room left) is not sent: the server would accept it as
/// stream data.
pub fn apply(strategy: &Strategy, packet: &Packet, l7: &L7, ctx: &DesyncContext) -> Verdict {
    if strategy.is_drop() {
        return Verdict::Drop;
    }
    let info = packet.info();
    let tcp = info.is_tcp();
    if strategy.is_noop() || !(tcp || info.is_udp()) || info.is_fragment || info.payload_len == 0 {
        return Verdict::Pass;
    }

    let (real, l7) = transform_http(strategy, packet, l7);
    let payload = real.payload();
    let mut out = Vec::new();

    for (index, action) in strategy.actions.iter().enumerate() {
        if let Action::Fake(opts) = action {
            let bytes = fake_payload(opts, &l7, payload, action_seed(ctx.seed, index));
            push_fakes(&mut out, real.with_payload(&bytes), opts, ctx);
        }
    }

    // Real data, possibly segmented, with fakes interleaved for `faked*`.
    let segmentation = strategy.segmentation().filter(|_| tcp);
    let cuts = match segmentation {
        Some(Action::Split(at) | Action::Disorder(at))
        | Some(Action::FakedSplit { at, .. } | Action::FakedDisorder { at, .. }) => {
            split_points(at, &l7, payload.len())
        }
        _ => Vec::new(),
    };
    let segments = segment(&real, &cuts);
    let reverse =
        matches!(segmentation, Some(Action::Disorder(_) | Action::FakedDisorder { .. })) && segments.len() > 1;
    let faked = match segmentation {
        Some(Action::FakedSplit { fake, .. } | Action::FakedDisorder { fake, .. }) if segments.len() > 1 => Some(fake),
        _ => None,
    };
    let fake_stream = faked.map(|opts| {
        let index = strategy.actions.iter().position(|a| a.is_segmentation()).unwrap_or(0);
        fake_payload(opts, &l7, payload, action_seed(ctx.seed, index))
    });

    let mut order: Vec<usize> = (0..segments.len()).collect();
    if reverse {
        order.reverse();
    }
    let mut first_real = 0;
    for i in order {
        let (start, end, segment) = &segments[i];
        if let (Some(opts), Some(stream)) = (faked, &fake_stream) {
            push_fakes(&mut out, segment.with_payload(&slice_padded(stream, *start, *end)), opts, ctx);
        }
        if i == 0 {
            first_real = out.len();
        }
        out.push(segment.clone());
    }

    let ipfrag = strategy.actions.iter().find_map(|a| match a {
        Action::IpFrag(pos) => Some(pos),
        _ => None,
    });
    if let Some(pos) = ipfrag
        && let Some(at) = resolve_pos(pos, &l7, payload.len())
    {
        let target = &out[first_real];
        let transport_header = target.info().payload_offset - target.info().transport_offset;
        if let Ok([a, b]) = target.ip_fragment(transport_header + at) {
            out.splice(first_real..=first_real, [a, b]);
        }
    }

    if out.len() == 1 && out[0] == *packet { Verdict::Pass } else { Verdict::Replace(out) }
}

/// Applies `hostcase` / `hostmixcase` / `hostspace` in strategy order to a
/// copy of the HTTP payload. The request is re-parsed after every change
/// because `hostspace` moves the Host value, and later transforms as well
/// as position markers must see the new offsets.
fn transform_http<'a>(strategy: &Strategy, packet: &'a Packet, l7: &'a L7) -> (Cow<'a, Packet>, Cow<'a, L7>) {
    let L7::Http(original) = l7 else { return (Cow::Borrowed(packet), Cow::Borrowed(l7)) };
    let mut payload = packet.payload().to_vec();
    let mut info = Cow::Borrowed(original);
    let mut changed = false;
    for action in &strategy.actions {
        let did = match action {
            Action::HostCase => http::host_case(&mut payload, &info),
            Action::HostMixCase => http::host_mix_case(&mut payload, &info),
            Action::HostRemoveSpace => http::host_remove_space(&mut payload, &info),
            _ => continue,
        };
        if did {
            changed = true;
            match http::parse_request(&payload) {
                Ok(reparsed) => info = Cow::Owned(reparsed),
                // Cannot happen for length-preserving edits of a request
                // that parsed before; stop rather than act on stale offsets.
                Err(_) => break,
            }
        }
    }
    if !changed {
        return (Cow::Borrowed(packet), Cow::Borrowed(l7));
    }
    debug_assert_eq!(payload.len(), packet.payload().len(), "HTTP transforms must keep the length");
    (Cow::Owned(packet.with_payload(&payload)), Cow::Owned(L7::Http(info.into_owned())))
}

/// Resolves, filters and orders split positions.
fn split_points(at: &[Pos], l7: &L7, payload_len: usize) -> Vec<usize> {
    let mut cuts: Vec<usize> =
        at.iter().filter_map(|p| resolve_pos(p, l7, payload_len)).filter(|&c| c > 0 && c < payload_len).collect();
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// TCP segments of `real` between consecutive cuts, as `(start, end, packet)`
/// in stream order. Without cuts, the packet itself.
fn segment(real: &Packet, cuts: &[usize]) -> Vec<(usize, usize, Packet)> {
    let len = real.info().payload_len;
    let mut bounds = Vec::with_capacity(cuts.len() + 2);
    bounds.push(0);
    bounds.extend_from_slice(cuts);
    bounds.push(len);
    let segments: Option<Vec<_>> =
        bounds.windows(2).map(|w| real.tcp_segment(w[0], w[1]).ok().map(|p| (w[0], w[1], p))).collect();
    // `cuts` are strictly inside the payload of an unfragmented TCP packet,
    // so segmentation cannot fail; degrade to no split if it ever does.
    match segments {
        Some(s) if !cuts.is_empty() => s,
        _ => vec![(0, len, real.clone())],
    }
}

/// `stream[start..end]`, zero-padded when the fake is shorter than the real
/// payload so the fake segment has exactly the real segment's size.
fn slice_padded(stream: &[u8], start: usize, end: usize) -> Vec<u8> {
    let mut out = vec![0; end - start];
    if let Some(available) = stream.get(start..end.min(stream.len())) {
        out[..available.len()].copy_from_slice(available);
    }
    out
}

/// Fools `fake` according to `opts` and appends `repeat` copies.
fn push_fakes(out: &mut Vec<Packet>, fake: Packet, opts: &FakeOpts, ctx: &DesyncContext) {
    if let Some(fooled) = fool(fake, opts, ctx) {
        out.extend(std::iter::repeat_n(fooled, usize::from(opts.repeat.max(1))));
    }
}

/// Applies every fooling method that fits the transport. Returns None for a
/// TCP fake that ends up without any working method.
fn fool(mut fake: Packet, opts: &FakeOpts, ctx: &DesyncContext) -> Option<Packet> {
    let mut fooled = false;
    if opts.has(Fooling::Ttl) {
        fake.set_ttl(effective_ttl(opts.ttl.unwrap_or(TtlSpec::AUTO), ctx.hops, ctx.fallback_ttl));
        fooled = true;
    }
    if let Some(&tcp) = fake.tcp() {
        if opts.has(Fooling::BadSeq) {
            fake.set_tcp_seq(tcp.seq.wrapping_sub(BADSEQ_SEQ_DELTA));
            fake.set_tcp_ack(tcp.ack.wrapping_sub(BADSEQ_ACK_DELTA));
            fooled = true;
        }
        if opts.has(Fooling::DataNoAck) {
            // RFC 9293 3.10.7.4: a segment without ACK is dropped by an
            // established connection, but DPI boxes still read its data.
            fake.set_tcp_flags(tcp.flags.with(TcpFlags::ACK, false));
            fooled = true;
        }
        if opts.has(Fooling::Md5Sig) && fake.add_tcp_md5_option().is_ok() {
            fooled = true;
        }
    }
    // Last: every other mutation recomputes the checksum.
    if opts.has(Fooling::BadSum) {
        fake.corrupt_transport_checksum();
        fooled = true;
    }
    (fooled || !fake.info().is_tcp()).then_some(fake)
}

/// Distinct, deterministic seed per action so two fakes in one strategy do
/// not share random bytes.
fn action_seed(seed: u64, index: usize) -> u64 {
    SplitMix64::new(seed ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).next_u64()
}

/// Resolves a position for a payload of `payload_len` bytes classified as
/// `l7`. Returns None when the marker does not apply or the result falls
/// outside `0..=payload_len`.
pub fn resolve_pos(pos: &Pos, l7: &L7, payload_len: usize) -> Option<usize> {
    let base = match pos.marker {
        Marker::Abs if pos.offset < 0 => payload_len,
        Marker::Abs => 0,
        marker => marker_offset(marker, l7)?,
    };
    let resolved = i64::try_from(base).ok()? + i64::from(pos.offset);
    usize::try_from(resolved).ok().filter(|&r| r <= payload_len)
}

/// Payload offset a named marker points at, before its `+N`/`-N`.
fn marker_offset(marker: Marker, l7: &L7) -> Option<usize> {
    // (start, len) of the TLS server name or the HTTP Host value.
    let (start, len, ext) = match l7 {
        L7::Tls(hello) => {
            let sni = hello.sni.as_ref()?;
            (sni.offset, sni.len, Some(sni.ext_offset))
        }
        L7::Http(request) => {
            if marker == Marker::Method {
                return Some(0);
            }
            // The Host line plays the role the server_name extension plays
            // in TLS.
            (request.host_value_offset?, request.host_value_len, request.host_line_offset)
        }
        _ => return None,
    };
    match marker {
        Marker::Sni | Marker::Host => Some(start),
        Marker::MidSni | Marker::MidHost => Some(start + len / 2),
        Marker::EndSni | Marker::EndHost => Some(start + len),
        Marker::SniExt => ext,
        Marker::Method | Marker::Abs => None,
    }
}

/// Builds the fake payload for `opts` (see [`crate::FakePayload`]).
pub fn fake_payload(opts: &FakeOpts, l7: &L7, real_payload: &[u8], seed: u64) -> Vec<u8> {
    let len = real_payload.len();
    let host = match &opts.payload {
        FakePayload::Random => {
            let mut bytes = vec![0; len];
            SplitMix64::new(seed).fill(&mut bytes);
            return bytes;
        }
        FakePayload::Zero => return vec![0; len],
        FakePayload::Hex(bytes) => return bytes.clone(),
        FakePayload::Auto => DEFAULT_FAKE_HOST,
        FakePayload::Sni(host) => host.as_str(),
    };
    match l7 {
        L7::Tls(hello) => {
            // Best fake: the real hello with only the name swapped, so its
            // fingerprint matches what the DPI saw on the real one.
            if hello.complete
                && let Ok(fake) = tls::replace_sni(real_payload, host)
            {
                return fake;
            }
            tls::build_client_hello(&FakeClientHelloOptions { sni: host.to_owned(), seed, pad_to: Some(len) })
        }
        L7::Http(_) => http::build_request(host, "/"),
        L7::Quic(_) => quic::build_fake_initial(len, seed),
        _ => vec![0; len],
    }
}

/// TTL to put on a fake: `Fixed(n)` → n; `Auto` → `hops + delta` clamped to
/// `min..=max`, or `fallback` when hops are unknown. Never returns 0.
pub fn effective_ttl(spec: TtlSpec, hops: Option<u8>, fallback: u8) -> u8 {
    let ttl = match (spec, hops) {
        (TtlSpec::Fixed(n), _) => n,
        // max-then-min instead of clamp: clamp panics when min > max, and a
        // hand-built spec is not guaranteed to be validated.
        (TtlSpec::Auto { delta, min, max }, Some(hops)) => {
            (i16::from(hops) + i16::from(delta)).max(i16::from(min)).min(i16::from(max)).clamp(0, 255) as u8
        }
        (TtlSpec::Auto { .. }, None) => fallback,
    };
    ttl.max(1)
}
