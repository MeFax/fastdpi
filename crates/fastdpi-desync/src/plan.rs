//! Turning a strategy + captured packet into packets to send.

use crate::strategy::{Action, FakeOpts, FakePayload, FlowPosition, Fooling, Marker, Pos, Strategy, TtlSpec};
use crate::tlsfake;
use fastdpi_packet::{Packet, SplitMix64, TcpFlags};
use fastdpi_proto::tls::{FakeClientHelloOptions, SessionId};
use fastdpi_proto::{L7, http, quic, tls};
use std::borrow::Cow;

/// Per-packet environment for planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DesyncContext {
    /// Estimated hop count to the remote host (from the SYN-ACK TTL), if known.
    pub hops: Option<u8>,
    /// While `hops` is unknown: the hop count of a neighbouring address (the
    /// same /24 or /48), if one is known. Automatic TTLs are computed from it
    /// instead of `fallback_ttl`, but stay guesses: TCP fakes still get
    /// `badseq` as a backup. UDP fakes (voice, QUIC), whose servers rarely
    /// answer a TCP connection, gain most from it.
    pub nearby_hops: Option<u8>,
    /// TTL used for `ttl=auto` fakes when `hops` is unknown.
    pub fallback_ttl: u8,
    /// Seed for fake payload randomness (unique per packet).
    pub seed: u64,
    /// Where the packet starts in its TCP connection, for `cutoff` and
    /// `seqovl` (which only a flight at the connection's first byte gets);
    /// None when unknown (UDP), which limits neither.
    pub position: Option<FlowPosition>,
}

impl Default for DesyncContext {
    fn default() -> Self {
        Self { hops: None, nearby_hops: None, fallback_ttl: 5, seed: 0, position: None }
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

/// A [`Verdict`] and what the caller needs to know about its fakes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub verdict: Verdict,
    /// The fake TLS ClientHellos in the verdict, one entry per distinct
    /// session id. Every TLS fake gets a fresh session id (unless
    /// `tlsmod=dupsid` copies the real one), and a TLS 1.3 server echoes
    /// the session id of the hello it answers: a ServerHello echoing one of
    /// these shows that the fake reached the server.
    pub fakes: Vec<FakeHello>,
}

/// One fake TLS ClientHello of a [`Plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FakeHello {
    pub session_id: SessionId,
    /// The TTL the fake was sent with, when a measured hop count says that
    /// TTL expires before the server: the fake is *TTL-limited*, whatever
    /// other fooling (`md5sig`, `badsum`, ...) it carries as well. If the
    /// server answers such a fake, the TTL got further than it should have,
    /// so the hop estimate was too high. None for fakes without a TTL that
    /// is known to stop short (no `ttl` fooling, an unknown hop count, or a
    /// server too close to trust one).
    pub ttl: Option<u8>,
}

/// Host used by `payload=auto` fakes.
const DEFAULT_FAKE_HOST: &str = "www.google.com";

/// `badseq` moves fakes this far behind the window (zapret's values, which
/// every major DPI vendor has been tested against).
const BADSEQ_SEQ_DELTA: u32 = 10_000;
/// `ts` moves the TCP timestamp this far back (zapret's default), far past
/// what PAWS tolerates.
const TS_DELTA: u32 = 600_000;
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
/// * `seqovl` applies only to a flight at the start of its connection
///   (relative sequence number 1, or no position known).
/// * Past the strategy's `cutoff` (see [`DesyncContext::position`]) →
///   `Verdict::Pass`.
/// * If the plan ends up identical to the original, return `Verdict::Pass`.
///
/// Packets without payload, IP fragments and non-TCP/UDP packets always
/// pass. So does a SYN carrying data (TCP Fast Open): every segment of a
/// split would be a SYN of its own, and a fake SYN is a connection attempt
/// rather than stream data. The data goes out with the SYN unchanged; when
/// the server does not take it, the client sends it again after the
/// handshake, as an ordinary segment that is planned like any other. A
/// TCP fake whose fooling could not be applied (e.g. `md5sig` when the
/// header has no room left) is not sent: the server would accept it as
/// stream data.
pub fn apply(strategy: &Strategy, packet: &Packet, l7: &L7, ctx: &DesyncContext) -> Verdict {
    plan_packet(strategy, packet, l7, ctx).verdict
}

/// [`apply`], also reporting the fake TLS hellos it sends (see [`Plan`]).
pub fn plan_packet(strategy: &Strategy, packet: &Packet, l7: &L7, ctx: &DesyncContext) -> Plan {
    let verdict = |verdict| Plan { verdict, fakes: Vec::new() };
    if let (Some(cutoff), Some(position)) = (strategy.cutoff(), ctx.position)
        && !cutoff.allows(position)
    {
        return verdict(Verdict::Pass);
    }
    if strategy.is_drop() {
        return verdict(Verdict::Drop);
    }
    let info = packet.info();
    let tcp = info.is_tcp();
    let syn = info.tcp().is_some_and(|t| t.flags.syn());
    if strategy.is_noop() || !(tcp || info.is_udp()) || info.is_fragment || info.payload_len == 0 || syn {
        return verdict(Verdict::Pass);
    }

    let (real, l7) = transform_http(strategy, packet, l7);
    let payload = real.payload();
    // Where the real data of this packet starts in the stream (UDP: unused).
    let flight = info.tcp().map_or(0, |t| t.seq);
    let mut out = Vec::new();
    let mut fakes = Vec::new();

    for (index, action) in strategy.actions.iter().enumerate() {
        if let Action::Fake(opts) = action {
            let bytes = fake_payload(opts, &l7, payload, action_seed(ctx.seed, index));
            // A fake that cannot be built (it would exceed 64 KiB) is skipped.
            if let Ok(fake) = real.try_with_payload(&bytes)
                && let Some(ttl) = push_fakes(&mut out, fake, opts, ctx, flight)
            {
                note_fake_hello(&mut fakes, &l7, &bytes, ttl);
            }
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
    let mut segments = segment(&real, &cuts);
    // Decoy bytes `seqovl` put in front of the first segment's real data.
    // Only in front of the client's first byte do they lie before the
    // server's receive window. In front of a later flight they would cover
    // bytes the server may not have yet (the ChangeCipherSpec before a
    // second hello): were their segment lost, the server would keep the
    // decoy as stream data. A position not known is taken for the start.
    let mut overlap = 0;
    let seqovl = strategy.actions.iter().find_map(|a| match a {
        Action::SeqOvl(n) => Some(usize::from(*n)),
        _ => None,
    });
    let at_start = ctx.position.is_none_or(|p| p.rel_seq == 1);
    if let Some(n) = seqovl.filter(|_| tcp && at_start)
        && let Some((_, _, first)) = segments.first_mut()
    {
        let decoy = fake_payload(&FakeOpts::default(), &l7, payload, action_seed(ctx.seed, usize::MAX));
        if let Some(overlapped) = seq_overlap(first, n, &decoy) {
            *first = overlapped;
            overlap = n;
        }
    }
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
    // TTL limit of the segment fakes that were sent (all are fooled alike),
    // for the report.
    let mut stream_sent = None;
    // (index in `out`, payload offset) of each real segment, in stream order
    // once sorted.
    let mut real_at: Vec<(usize, usize)> = Vec::with_capacity(segments.len());
    for i in order {
        let (start, end, segment) = &segments[i];
        if let (Some(opts), Some(stream)) = (faked, &fake_stream)
            && let Ok(fake) = segment.try_with_payload(&slice_padded(stream, *start, *end))
            && let Some(ttl) = push_fakes(&mut out, fake, opts, ctx, flight)
        {
            stream_sent = Some(ttl);
        }
        if i == 0 {
            first_real = out.len();
        }
        real_at.push((out.len(), *start));
        out.push(segment.clone());
    }

    let ipfrag = strategy.actions.iter().find_map(|a| match a {
        Action::IpFrag(pos) => Some(pos),
        _ => None,
    });
    if let Some(pos) = ipfrag
        && let Some(at) = resolve_pos(pos, &l7, payload.len())
    {
        // Fragment the real segment that holds the position (the first one
        // when there is no segmentation), measured from that segment's start.
        real_at.sort_by_key(|&(_, start)| start);
        let (index, start) = real_at.iter().copied().rev().find(|&(_, start)| start <= at).unwrap_or((first_real, 0));
        let target = &out[index];
        // The cut counts from the fragmentable part: the headers in front of
        // the payload there are the transport header and, on IPv6, the
        // extension headers that are not repeated in every fragment
        // (Destination Options for the final destination, Authentication).
        let headers = target.fragmentable_offset().and_then(|from| target.info().payload_offset.checked_sub(from));
        // The first segment's payload starts with the `seqovl` decoy: the
        // position counts from its real data, behind the decoy.
        let decoy = if start == 0 { overlap } else { 0 };
        // Fragments split at multiples of 8 bytes; a position close to the
        // segment's start would put the cut inside those headers, so the
        // first fragment always ends after them.
        if let Some(headers) = headers
            && let Ok([a, b]) = target.ip_fragment((headers + decoy + (at - start)).max((headers + 7) & !7))
        {
            out.splice(index..=index, [a, b]);
        }
    }

    if let (Some(ttl), Some(stream)) = (stream_sent, &fake_stream) {
        note_fake_hello(&mut fakes, &l7, stream, ttl);
    }

    if out.len() == 1 && out[0] == *packet {
        verdict(Verdict::Pass)
    } else {
        Plan { verdict: Verdict::Replace(out), fakes }
    }
}

/// Records the session id of a fake TLS hello that was sent. Fakes the
/// server's echo cannot tell from the real hello (no session id, or the
/// real one copied by `tlsmod=dupsid`) are left out.
fn note_fake_hello(fakes: &mut Vec<FakeHello>, l7: &L7, bytes: &[u8], ttl: Option<u8>) {
    let L7::Tls(real) = l7 else { return };
    let Some(session_id) = tls::parse_client_hello(bytes).ok().and_then(|h| h.session_id) else { return };
    if !session_id.is_empty()
        && real.session_id != Some(session_id)
        && !fakes.iter().any(|f| f.session_id == session_id)
    {
        fakes.push(FakeHello { session_id, ttl });
    }
}

/// The real data [`plan_packet`] sends for `packet`: the packet itself, or
/// a copy with the strategy's HTTP transforms (`hostcase`, `hostmixcase`,
/// `hostspace`) applied. Real segments of a plan carry pieces of it, which
/// is how a caller tells them from fakes.
pub fn real_packet<'a>(strategy: &Strategy, packet: &'a Packet, l7: &'a L7) -> Cow<'a, Packet> {
    transform_http(strategy, packet, l7).0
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

/// zapret's split-seqovl: `segment` starts `n` bytes earlier, the extra bytes
/// taken from `decoy`. They lie before the server's receive window, so the
/// server trims them (RFC 9293 3.10.7.4) while a DPI reading the segment
/// sees the decoy first.
fn seq_overlap(segment: &Packet, n: usize, decoy: &[u8]) -> Option<Packet> {
    let tcp = segment.tcp()?;
    let mut payload = vec![0u8; n];
    let available = decoy.len().min(n);
    payload[..available].copy_from_slice(&decoy[..available]);
    payload.extend_from_slice(segment.payload());
    let mut overlapped = segment.try_with_payload(&payload).ok()?;
    overlapped.set_tcp_seq(tcp.seq.wrapping_sub(n as u32));
    Some(overlapped)
}

/// Fools `fake` according to `opts` and appends `repeat` copies. Returns
/// None when the fake is not sent, otherwise its TTL when it is
/// TTL-limited (see [`FakeHello::ttl`]). `flight` is the sequence number
/// of the first real byte of the packet the fake belongs to.
fn push_fakes(
    out: &mut Vec<Packet>,
    fake: Packet,
    opts: &FakeOpts,
    ctx: &DesyncContext,
    flight: u32,
) -> Option<Option<u8>> {
    let (fooled, ttl) = fool(fake, opts, ctx, flight)?;
    out.extend(std::iter::repeat_n(fooled, usize::from(opts.repeat.max(1))));
    Some(ttl)
}

/// Applies every fooling method that fits the transport.
///
/// A TCP fake is sent only when the server is certain to reject it: a TTL
/// proven to expire before the server, or a method the server rejects on
/// any path (badseq, datanoack, md5sig, ts, badsum). A TTL that is only a
/// guess (unknown hop count) or that would reach the server gets badseq as
/// a backup; if nothing works the fake is not sent, because the server
/// would accept it as stream data. md5sig is no backup for such a TTL: a
/// Windows server accepts segments with an MD5 option, and a fake that
/// asked for a TTL limit must not reach it with only that option. An
/// MD5-only fake (no `ttl`) is sent as asked; the policy keeps it away
/// from servers that look like Windows.
///
/// badseq fools a fake only when the whole of it, moved back, ends before
/// `flight` (the first real byte of the packet): a fake for a segment far
/// into a large packet, or a long one, would otherwise lay its tail over
/// real bytes the server has not received yet, and take their place.
///
/// Returns the fooled fake and, when a safe TTL should keep it from the
/// server (with or without other fooling), that TTL.
fn fool(mut fake: Packet, opts: &FakeOpts, ctx: &DesyncContext, flight: u32) -> Option<(Packet, Option<u8>)> {
    let mut ttl_safe = false;
    let mut needs_backup = false;
    if opts.has(Fooling::Ttl) {
        let spec = opts.ttl.unwrap_or(TtlSpec::AUTO);
        let decision = match ctx.hops {
            Some(_) => fake_ttl(spec, ctx.hops, ctx.fallback_ttl),
            None => FakeTtl::Unverified(guessed_ttl(spec, ctx.nearby_hops, ctx.fallback_ttl)),
        };
        match decision {
            FakeTtl::Safe(ttl) => {
                fake.set_ttl(ttl);
                ttl_safe = true;
            }
            FakeTtl::Unverified(ttl) => {
                fake.set_ttl(ttl);
                needs_backup = true;
            }
            FakeTtl::Unsafe => needs_backup = true,
        }
    }
    let Some(tcp) = fake.tcp().copied() else {
        // Datagrams are independent: a fake that reaches the server is
        // discarded there (QUIC decoys even use their own connection ID).
        if opts.has(Fooling::BadSum) {
            fake.corrupt_transport_checksum();
        }
        return Some((fake, None));
    };
    let mut rejected = false;
    if opts.has(Fooling::DataNoAck) {
        // RFC 9293 3.10.7.4: a segment without ACK is dropped by an
        // established connection, but DPI boxes still read its data.
        fake.set_tcp_flags(tcp.flags.with(TcpFlags::ACK, false));
        rejected = true;
    }
    // Dropped by Linux and BSD stacks but taken by Windows: enough on its
    // own only where no TTL had to be trusted.
    let signed = opts.has(Fooling::Md5Sig) && fake.add_tcp_md5_option().is_ok();
    if opts.has(Fooling::Ts)
        && let Some(ts) = fake.tcp_timestamp()
        && fake.set_tcp_timestamp(ts.wrapping_sub(TS_DELTA)).is_ok()
    {
        rejected = true;
    }
    // badseq puts the fake 10000 bytes behind its own position, which is
    // past the flight's start for every segment but the first. The fake
    // must end before the flight starts, or it reaches into the window.
    let behind = i64::from(tcp.seq.wrapping_sub(flight) as i32) - i64::from(BADSEQ_SEQ_DELTA);
    let badseq_fits = behind + fake.payload().len() as i64 <= 0;
    let backup = needs_backup && !rejected && !opts.has(Fooling::BadSum);
    if badseq_fits && (opts.has(Fooling::BadSeq) || backup) {
        fake.set_tcp_seq(tcp.seq.wrapping_sub(BADSEQ_SEQ_DELTA));
        fake.set_tcp_ack(tcp.ack.wrapping_sub(BADSEQ_ACK_DELTA));
        rejected = true;
    }
    // Last: every other mutation recomputes the checksum.
    if opts.has(Fooling::BadSum) {
        fake.corrupt_transport_checksum();
        rejected = true;
    }
    // TTL-limited even with other fooling: a fake that reaches the server
    // anyway shows the TTL was too high, whatever else should have stopped
    // it (a Windows server accepts md5sig segments, for one).
    let ttl = ttl_safe.then(|| fake.info().ttl);
    (rejected || ttl_safe || (signed && !needs_backup)).then_some((fake, ttl))
}

/// Distinct, deterministic seed per action so two fakes in one strategy do
/// not share random bytes.
fn action_seed(seed: u64, index: usize) -> u64 {
    SplitMix64::new(seed ^ (index as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)).next_u64()
}

/// Resolves a position for a payload of `payload_len` bytes classified as
/// `l7`. Returns None when the marker does not apply or the result falls
/// outside `0..=payload_len`.
///
/// The `+N`/`-N` of a named marker counts bytes of the ClientHello: in a
/// hello spread over several TLS records it steps over the record headers
/// in between, so the position never lands inside one.
pub fn resolve_pos(pos: &Pos, l7: &L7, payload_len: usize) -> Option<usize> {
    let base = match pos.marker {
        Marker::Abs if pos.offset < 0 => payload_len,
        Marker::Abs => 0,
        marker => marker_offset(marker, l7)?,
    };
    let headers: &[usize] = match l7 {
        L7::Tls(hello) if pos.marker != Marker::Abs => &hello.record_headers,
        _ => &[],
    };
    let resolved = i64::try_from(hello_offset(headers, base)).ok()? + i64::from(pos.offset);
    let resolved = payload_pos(headers, usize::try_from(resolved).ok()?);
    Some(resolved).filter(|&r| r <= payload_len)
}

/// Length of a TLS record header.
const RECORD_HEADER_LEN: usize = 5;

/// Bytes of the hello in front of payload position `at`: the payload bytes
/// minus those of the record headers in `headers` (ascending payload
/// offsets of the headers after the first record's).
fn hello_offset(headers: &[usize], at: usize) -> usize {
    headers.iter().take_while(|&&h| h < at).fold(at, |n, &h| n - (at - h).min(RECORD_HEADER_LEN))
}

/// The payload position in front of hello byte `n`, the inverse of
/// [`hello_offset`]. A position just past a record's last byte stays in
/// front of the next record's header, as [`tls::ClientHelloInfo::sni_pos`]
/// does.
fn payload_pos(headers: &[usize], n: usize) -> usize {
    let mut at = n;
    for &h in headers {
        if h >= at {
            break;
        }
        at += RECORD_HEADER_LEN;
    }
    at
}

/// Payload offset a named marker points at, before its `+N`/`-N`.
fn marker_offset(marker: Marker, l7: &L7) -> Option<usize> {
    // Length of the TLS server name or the HTTP Host value, where the
    // server_name extension or the Host line starts, and the name itself
    // (lowercased, same bytes otherwise).
    let (len, ext, name) = match l7 {
        L7::Tls(hello) => {
            let sni = hello.sni.as_ref()?;
            (sni.len, Some(sni.ext_offset), Some(sni.host.as_str()))
        }
        L7::Http(request) => {
            if marker == Marker::Method {
                return Some(0);
            }
            // The Host line plays the role the server_name extension plays
            // in TLS. The parsed name is the start of the raw value, which
            // may go on with ":port".
            request.host_value_offset?;
            (request.host_value_len, request.host_line_offset, request.host.as_deref())
        }
        _ => return None,
    };
    // Payload position in front of byte `i` of the name. A ClientHello
    // spread over several TLS records may have a record header inside the
    // name, which the position has to step over.
    let at = |i: usize| match l7 {
        L7::Tls(hello) => hello.sni_pos(i),
        L7::Http(request) => request.host_value_offset.map(|start| start + i),
        _ => None,
    };
    match marker {
        Marker::Sni | Marker::Host => at(0),
        Marker::MidSni | Marker::MidHost => at(len / 2),
        Marker::EndSni | Marker::EndHost => at(len),
        Marker::SniExt => ext,
        Marker::Sld | Marker::MidSld | Marker::EndSld => {
            let sld = crate::strategy::second_level_domain(name?).filter(|sld| sld.end <= len)?;
            at(match marker {
                Marker::Sld => sld.start,
                Marker::MidSld => sld.start + sld.len() / 2,
                _ => sld.end,
            })
        }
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
            let mut fake = match tls::replace_sni(real_payload, host) {
                Ok(fake) if hello.complete => fake,
                _ => tls::build_client_hello(&FakeClientHelloOptions { sni: host.to_owned(), seed, pad_to: Some(len) }),
            };
            // Never the real session id (unless tlsmod=dupsid asks for it):
            // a server that answers the fake then echoes an id the real
            // hello did not have, which shows the fake got through.
            tlsfake::fresh_session_id(&mut fake, seed);
            tlsfake::apply_mods(&mut fake, &opts.tls_mods, real_payload, seed);
            match &opts.tls_record {
                Some(pos) => tlsfake::split_record_at(fake, pos),
                None => fake,
            }
        }
        L7::Http(_) => http::build_request(host, "/"),
        // A decryptable Initial carrying a decoy hello: DPI boxes that
        // decrypt Initials read the decoy name. It has its own connection
        // ID, so a copy that reaches the server starts a separate, ignored
        // handshake instead of disturbing the real one.
        L7::Quic(info) => {
            quic::build_initial(&quic::FakeInitialOptions { sni: host.to_owned(), version: info.version, seed, len })
        }
        _ => vec![0; len],
    }
}

/// How far a TTL-fooled fake would travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FakeTtl {
    /// Expires before the server (`ttl <= hops`).
    Safe(u8),
    /// The hop count is unknown, so this TTL is only a guess.
    Unverified(u8),
    /// The server is so close that any TTL passing the DPI reaches it.
    Unsafe,
}

/// GoodbyeDPI's `--auto-ttl 1-4-10`: the margin is 1 hop close by and
/// grows to 4 with the distance (`a1`, `a2`), the TTL is at most 10.
const AUTO_TTL_NEAR: u8 = 1;
const AUTO_TTL_FAR: u8 = 4;
const AUTO_TTL_MAX: u8 = 10;
/// GoodbyeDPI's `--min-ttl 3`, implied by `--auto-ttl`: closer servers get
/// no TTL-only fakes at all.
const AUTO_TTL_MIN_HOPS: u8 = 3;

/// TTL of a `ttl=auto` fake for a server `hops` routers away, as
/// GoodbyeDPI's `tcp_get_auto_ttl` computes it with its defaults: `hops -
/// 4` from 8 hops on, `hops - 1 - trunc(3 * hops / 10)` below (a margin of
/// 1 at 3 hops, 2 at 4..=6, 3 at 7), capped at 10. None for a server
/// closer than 3 hops, where no TTL is trusted.
///
/// GoodbyeDPI does this in `uint8_t`, so a distance below 4 wraps around
/// and ends up at the cap; here it gets the margin the formula intends.
pub fn auto_ttl(hops: u8) -> Option<u8> {
    if hops <= AUTO_TTL_NEAR || hops < AUTO_TTL_MIN_HOPS {
        return None;
    }
    let ttl = if hops >= 2 * AUTO_TTL_FAR {
        hops - AUTO_TTL_FAR
    } else {
        // Integer division truncates like GoodbyeDPI's trunc().
        let scale = u16::from(AUTO_TTL_FAR - AUTO_TTL_NEAR) * u16::from(hops) / 10;
        hops - AUTO_TTL_NEAR - scale as u8
    };
    Some(ttl.min(AUTO_TTL_MAX))
}

/// TTL decision for a fake. A packet sent with TTL `t` crosses `t - 1`
/// routers and is dropped by the next one, so it reaches a server `hops`
/// routers away exactly when `t > hops`. Like GoodbyeDPI's auto-TTL, no TTL
/// is trusted for a server one hop away or closer, and `auto` trusts none
/// below 3 hops (see [`auto_ttl`]).
pub fn fake_ttl(spec: TtlSpec, hops: Option<u8>, fallback: u8) -> FakeTtl {
    match (spec, hops) {
        (_, None) => FakeTtl::Unverified(effective_ttl(spec, None, fallback)),
        (TtlSpec::Auto, Some(hops)) => auto_ttl(hops).map_or(FakeTtl::Unsafe, FakeTtl::Safe),
        (_, Some(hops)) => {
            let ttl = effective_ttl(spec, Some(hops), fallback);
            if hops <= 1 || ttl > hops { FakeTtl::Unsafe } else { FakeTtl::Safe(ttl) }
        }
    }
}

/// TTL of a fake to a server whose hop count is unknown: computed from
/// `nearby` (the hop count of a neighbouring address) when that gives one,
/// else `fallback` for the automatic forms.
pub fn guessed_ttl(spec: TtlSpec, nearby: Option<u8>, fallback: u8) -> u8 {
    match (spec, nearby) {
        (TtlSpec::Auto, Some(hops)) => auto_ttl(hops).unwrap_or(fallback).max(1),
        (TtlSpec::AutoDelta { .. }, Some(hops)) => effective_ttl(spec, Some(hops), fallback),
        _ => effective_ttl(spec, None, fallback),
    }
}

/// TTL to put on a fake: `Fixed(n)` → n; `Auto` → [`auto_ttl`] (1 for a
/// server too close to trust a TTL); `AutoDelta` → `hops + delta` clamped
/// to `min..=max`; either auto form → `fallback` when hops are unknown.
/// Never returns 0.
pub fn effective_ttl(spec: TtlSpec, hops: Option<u8>, fallback: u8) -> u8 {
    let ttl = match (spec, hops) {
        (TtlSpec::Fixed(n), _) => n,
        (TtlSpec::Auto, Some(hops)) => auto_ttl(hops).unwrap_or(1),
        // max-then-min instead of clamp: clamp panics when min > max, and a
        // hand-built spec is not guaranteed to be validated.
        (TtlSpec::AutoDelta { delta, min, max }, Some(hops)) => {
            (i16::from(hops) + i16::from(delta)).max(i16::from(min)).min(i16::from(max)).clamp(0, 255) as u8
        }
        (TtlSpec::Auto | TtlSpec::AutoDelta { .. }, None) => fallback,
    };
    ttl.max(1)
}
