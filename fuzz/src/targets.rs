//! The bodies of the fuzz targets: one plain function per target, taking the
//! raw input bytes. `fuzz_targets/<name>.rs` hands them libFuzzer's input,
//! and `crates/fastdpi-policy/tests/fuzz_targets.rs` replays them on the
//! stable toolchain over the seed corpus and deterministic mutations of it,
//! so `cargo test` runs them too.
//!
//! Every function must be panic free on any input, with overflow checks on.
//! The asserts are invariants the engine relies on: a failing one is a bug.
//!
//! Structured inputs start with a small header decoded with `arbitrary`.
//! Headers have fixed-size fields only (`bool` is one byte, integers are
//! little endian), so a seed's header is just its fields' bytes
//! ([`Shape::to_bytes`] and friends); the payload is the rest of the input,
//! as is, so seeds are real captures and libFuzzer mutates them directly.

use arbitrary::{Arbitrary, Unstructured};
use fastdpi_desync::{Action, DesyncContext, FlowPosition, Fooling, Strategy, Verdict};
use fastdpi_hostlist::HostList;
use fastdpi_packet::{Packet, TcpFlags, TcpPacketBuilder, UdpPacketBuilder};
use fastdpi_proto::http::HttpRequestInfo;
use fastdpi_proto::{L7, ProtoError, dns, http, quic, tls};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// A target body: any input, no panic.
pub type Target = fn(&[u8]);

/// Every target, by the name of its `fuzz_targets/<name>.rs` file.
pub const ALL: &[(&str, Target)] = &[
    ("packet", packet),
    ("tls_client_hello", tls_client_hello),
    ("tls_server_hello", tls_server_hello),
    ("tls_reassembly", tls_reassembly),
    ("quic_initial", quic_initial),
    ("quic_crypto", quic_crypto),
    ("http", http),
    ("dns", dns),
    ("strategy", strategy),
    ("profile", profile),
    ("hostlist", hostlist),
    ("learned_state", learned_state),
    ("hop_cache", hop_cache),
];

// ---------------------------------------------------------------------------
// fastdpi-packet

/// An IP packet as WinDivert hands it over: parsing, every mutator, and the
/// classification the engine runs on the payload.
pub fn packet(data: &[u8]) {
    let parsed = fastdpi_packet::parse(data);
    let Ok(mut p) = Packet::from_slice(data) else {
        assert!(parsed.is_err(), "Packet::from_slice refused what parse accepted");
        return;
    };
    let info = *p.info();
    assert_eq!(parsed.as_ref(), Ok(&info), "Packet and parse disagree");
    assert!(info.total_len <= data.len() && p.len() <= data.len());
    assert!(info.transport_offset <= info.payload_offset);
    assert!(info.payload_offset + info.payload_len <= p.len(), "payload outside the packet: {info:?}");
    assert_eq!(p.payload().len(), info.payload_len);

    let l7 = fastdpi_proto::inspect(info.protocol, info.dst_port, p.payload());
    let _ = (l7.protocol(), l7.host());
    let _ = (p.verify_checksums(), p.flow(true), p.flow(false), p.tcp_timestamp());

    if let Ok(q) = p.try_with_payload(b"fastdpi") {
        consistent(&q, "try_with_payload");
        assert_eq!(q.payload(), b"fastdpi");
    }
    let len = info.payload_len;
    for (start, end) in [(0, 1), (1, len), (0, len / 2), (len / 2, len), (len, len + 1)] {
        if let Ok(q) = p.tcp_segment(start, end) {
            consistent(&q, "tcp_segment");
            assert_eq!(q.payload(), &p.payload()[start..end], "tcp_segment({start}, {end})");
        }
    }
    for offset in [1, 8, 16, 24, len, len + 8] {
        if let Ok(fragments) = p.ip_fragment(offset) {
            for fragment in &fragments {
                consistent(fragment, "ip_fragment");
                assert!(fragment.info().is_fragment);
            }
        }
    }
    if !info.is_fragment {
        // Fragment offsets count from behind the headers every fragment
        // repeats; whatever lies between there and the payload (the
        // transport header, IPv6 extension headers for the destination)
        // goes whole into a first fragment cut behind it.
        let from = p.fragmentable_offset().expect("the headers of a parsed packet can be walked");
        assert!(from <= info.transport_offset, "fragmentable from {from}: {info:?}");
        let behind = (info.payload_offset - from + 7) & !7;
        if let Ok([first, _]) = p.ip_fragment(behind) {
            let first = first.info();
            assert_eq!((first.is_tcp(), first.is_udp()), (info.is_tcp(), info.is_udp()), "a cut transport header");
            assert_eq!((first.src_port, first.dst_port), (info.src_port, info.dst_port));
        }
    }

    p.set_ttl(1);
    p.set_ip_id(7);
    p.set_tcp_seq(1);
    p.set_tcp_ack(2);
    p.set_tcp_flags(TcpFlags(0xff));
    p.set_tcp_window(3);
    let _ = p.add_tcp_md5_option();
    let _ = p.set_tcp_timestamp(5);
    let _ = p.set_src(SocketAddr::new(info.src, 1));
    let _ = p.set_dst(SocketAddr::new(info.dst, 2));
    // Only behind a parsed transport header: for any other protocol the
    // "payload" starts at the IP payload, and rewriting it can turn a cut
    // TCP header in a first fragment into a whole one. The engine only
    // rewrites TCP payloads.
    if info.is_tcp() || info.is_udp() {
        p.payload_mut().iter_mut().for_each(|b| *b ^= 0x5a);
    }
    p.recompute_checksums();
    consistent(&p, "header setters");
    let whole = !p.info().is_fragment && (p.info().is_tcp() || p.info().is_udp());
    if whole {
        assert!(p.verify_checksums(), "recomputed checksums do not verify");
    }
    p.corrupt_transport_checksum();
    consistent(&p, "corrupt_transport_checksum");
    if whole {
        assert!(!p.verify_checksums(), "a corrupted checksum verifies");
    }
}

/// A packet's info must describe its bytes.
fn consistent(p: &Packet, what: &str) {
    assert_eq!(fastdpi_packet::parse(p.as_bytes()).as_ref(), Ok(p.info()), "{what}: info does not match the bytes");
    assert!(p.len() <= fastdpi_packet::MAX_PACKET_LEN);
}

// ---------------------------------------------------------------------------
// fastdpi-proto: TLS

/// A TCP payload that may hold a ClientHello: parsing, the SNI rewrite and
/// record split used for fakes, and the classifier.
pub fn tls_client_hello(data: &[u8]) {
    let parsed = tls::parse_client_hello(data);
    if let Ok(info) = &parsed {
        assert!(tls::is_client_hello(data));
        check_hello_offsets(data, info);
        if let L7::Tls(seen) = fastdpi_proto::inspect(6, 443, data) {
            assert_eq!(&seen, info, "inspect and parse_client_hello disagree");
        }
        check_replace_sni(data, info);
        check_split_record(data, info);
    }
    if let Some(msg) = data.get(5..) {
        let _ = tls::parse_client_hello_handshake(msg);
    }
    let _ = tls::parse_client_hello_handshake(data);
    // A hello behind ChangeCipherSpec records: only whole records in front.
    if let Some(at) = tls::client_hello_offset(data) {
        assert!(tls::is_client_hello(&data[at..]));
        assert_eq!(at % tls::CHANGE_CIPHER_SPEC_RECORD_LEN, 0);
        let records = &data[..at];
        assert!(records.chunks(tls::CHANGE_CIPHER_SPEC_RECORD_LEN).all(tls::is_change_cipher_spec));
    }
    // Where a hello starts or may start: the same, or the payload ends
    // inside the first 6 bytes of a handshake record, which then parses as
    // a hello cut short.
    match (tls::client_hello_start(data), tls::client_hello_offset(data)) {
        (start, Some(at)) => assert_eq!(start, Some(at), "a whole hello header is a start"),
        (Some(at), None) => {
            let rest = &data[at..];
            assert!(!rest.is_empty() && rest.len() < 6, "{rest:02x?}");
            assert_eq!(tls::parse_client_hello(rest), Err(ProtoError::Truncated), "{rest:02x?}");
            assert!(data[..at].chunks(tls::CHANGE_CIPHER_SPEC_RECORD_LEN).all(tls::is_change_cipher_spec));
        }
        (None, None) => {}
    }
}

fn check_hello_offsets(data: &[u8], info: &tls::ClientHelloInfo) {
    if let Some(sni) = &info.sni {
        assert!(sni.ext_offset < sni.offset, "{sni:?}");
        let end = info.sni_pos(sni.len).expect("the end of the name");
        assert!(end <= data.len(), "{sni:?} past {} bytes", data.len());
        assert!(!sni.host.is_empty() && sni.host.len() == sni.len, "{sni:?}");
        // Read byte by byte, around any record header inside the name.
        let name: Vec<u8> = (0..sni.len).map(|i| data[info.sni_byte(i).expect("a name byte")]).collect();
        assert!(name.eq_ignore_ascii_case(sni.host.as_bytes()), "{sni:?}: the name is not where it says");
    }
    assert!(info.record_headers.windows(2).all(|w| w[0] + 5 <= w[1]), "{:?}", info.record_headers);
    if let Some(id) = &info.session_id {
        assert!(id.len() <= tls::SessionId::MAX_LEN);
    }
}

/// `replace_sni` (fakes that differ from the real hello only in the name)
/// must keep the hello parseable and change nothing else; putting the old
/// name back must give the original bytes.
fn check_replace_sni(data: &[u8], info: &tls::ClientHelloInfo) {
    let Ok(out) = tls::replace_sni(data, "replaced.example") else { return };
    let again = tls::parse_client_hello(&out).expect("replace_sni output parses");
    assert_eq!(again.sni.as_ref().map(|s| s.host.as_str()), Some("replaced.example"));
    assert!(again.complete, "replace_sni output is incomplete");
    assert_eq!((&again.alpn, again.session_id, again.has_ech), (&info.alpn, info.session_id, info.has_ech));
    if let Some(sni) = &info.sni
        && data.get(sni.offset..sni.offset + sni.len) == Some(sni.host.as_bytes())
    {
        let back = tls::replace_sni(&out, &sni.host).expect("the original name fits again");
        assert_eq!(back, data, "replace_sni does not round-trip");
    }
}

/// A complete hello in one record, split into two records (as `tlsrec`
/// fakes are): the record-layer reassembly must find the same hello.
fn check_split_record(data: &[u8], info: &tls::ClientHelloInfo) {
    let in_first_record = info.complete && info.handshake_len + 4 <= info.record_len;
    if !in_first_record || data.len() < 5 + info.record_len {
        return;
    }
    let mut cuts = vec![6, 7, 9, 5 + info.record_len / 2, 4 + info.record_len];
    if let Some(sni) = &info.sni {
        cuts.extend([sni.ext_offset, sni.ext_offset + 3, sni.offset, sni.offset + sni.len / 2, sni.offset + sni.len]);
    }
    for at in cuts {
        let Ok(out) = tls::split_record(data, at) else { continue };
        assert_eq!(out.len(), data.len() + 5);
        check_same_hello(&out, info, at);
    }
}

/// `out` (a split of a payload that parsed as `info`) parses to the same hello.
fn check_same_hello(out: &[u8], info: &tls::ClientHelloInfo, at: usize) {
    let again = tls::parse_client_hello(out).unwrap_or_else(|e| panic!("hello split at {at} does not parse: {e}"));
    assert!(again.complete, "hello split at {at} is incomplete");
    let host = |i: &tls::ClientHelloInfo| i.sni.as_ref().map(|s| s.host.clone());
    assert_eq!(host(&again), host(info), "split at {at}");
    assert_eq!(
        (&again.alpn, again.session_id, again.has_ech, again.handshake_len),
        (&info.alpn, info.session_id, info.has_ech, info.handshake_len),
        "split at {at}"
    );
    // The name is where the offsets say, even when the cut fell inside it.
    check_hello_offsets(out, &again);
}

/// The server's first segment: what the sniffer parses.
pub fn tls_server_hello(data: &[u8]) {
    let parsed = tls::parse_server_hello(data);
    if let Ok(info) = &parsed {
        assert!(tls::is_server_hello(data));
        assert!(info.session_id.len() <= tls::SessionId::MAX_LEN);
        assert_eq!(tls::SessionId::new(info.session_id.as_bytes()), Some(info.session_id));
    }
    // "Not a ServerHello" exactly when the bytes cannot become one.
    let not_matching = matches!(parsed, Err(ProtoError::NotMatching(_)));
    assert_eq!(not_matching, !consistent_prefix(data, tls::is_server_hello), "{parsed:?}");
}

/// Whether `data` is a ServerHello or a short prefix that could become one;
/// `parse_server_hello` must not refuse those as "not matching".
fn consistent_prefix(data: &[u8], test: fn(&[u8]) -> bool) -> bool {
    test(data) || (data.len() < 6 && data.first().is_none_or(|&b| b == 0x16) && data.get(1).is_none_or(|&b| b == 3))
}

/// Header of [`tls_reassembly`]: where the stream is cut into segments, and
/// where its first record is split in two.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Cuts {
    pub cuts: [u16; 3],
    pub split_at: u16,
}

impl Cuts {
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8);
        for cut in self.cuts {
            out.extend_from_slice(&cut.to_le_bytes());
        }
        out.extend_from_slice(&self.split_at.to_le_bytes());
        out
    }
}

/// A first flight arriving in segments, as the engine's reassembly sees it:
/// it parses the stream so far after each segment, holds on `Truncated` or
/// an incomplete hello and gives up on any other error. So a stream that is
/// (or may still become) a valid hello must never be refused at a prefix,
/// and once a prefix is complete, more bytes must not change the result.
pub fn tls_reassembly(data: &[u8]) {
    let (cuts, stream) = split_header::<Cuts>(data);
    let full = tls::parse_client_hello(stream);
    check_prefixes(stream, &full, &cuts.cuts);

    // The same hello with its first record split in two: the record-layer
    // gathering must give the same answer, at every prefix too.
    if let Ok(info) = &full
        && info.complete
        && info.handshake_len + 4 <= info.record_len
        && stream.len() >= 5 + info.record_len
    {
        let at = 6 + usize::from(cuts.split_at) % info.record_len.saturating_sub(1).max(1);
        if let Ok(split) = tls::split_record(stream, at) {
            check_same_hello(&split, info, at);
            let again = tls::parse_client_hello(&split);
            check_prefixes(&split, &again, &cuts.cuts);
        }
    }
}

fn check_prefixes(stream: &[u8], full: &Result<tls::ClientHelloInfo, ProtoError>, cuts: &[u16]) {
    let acceptable = |r: &Result<tls::ClientHelloInfo, ProtoError>| matches!(r, Ok(_) | Err(ProtoError::Truncated));
    if !acceptable(full) {
        return;
    }
    let mut ends: Vec<usize> = cuts.iter().map(|&c| usize::from(c) % (stream.len() + 1)).collect();
    if stream.len() <= 64 {
        ends.extend(0..stream.len());
    } else {
        // Every short prefix (record and handshake headers), then a spread.
        ends.extend(0..12);
        ends.extend((1..16).map(|i| stream.len() * i / 16));
    }
    for end in ends {
        let partial = tls::parse_client_hello(&stream[..end]);
        assert!(acceptable(&partial), "the first {end} bytes of an acceptable hello are refused: {partial:?}");
        if let (Ok(p), Ok(f)) = (&partial, full)
            && p.complete
        {
            assert_eq!(p, f, "a hello complete after {end} bytes changes with more bytes");
        }
    }
}

// ---------------------------------------------------------------------------
// fastdpi-proto: QUIC

/// Raw client Initial datagrams (encrypted, as captured). A leading byte
/// gives the count (low two bits, plus one); every datagram but the last
/// has a little-endian `u16` length before it.
pub fn quic_initial(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let count = usize::from(u8::arbitrary(&mut u).unwrap_or(0) % 4) + 1;
    let datagrams = chunks(&mut u, count);
    for &d in &datagrams {
        let _ = fastdpi_proto::inspect(17, 443, d);
        match quic::parse_initial(d) {
            Ok(info) => {
                assert!(quic::is_initial(d));
                check_initial(&info);
                assert_eq!(
                    quic::parse_initials(&[d]),
                    Ok(info),
                    "one datagram: parse_initials and parse_initial differ"
                );
            }
            Err(_) => assert!(quic::parse_initials(&[d]).is_err()),
        }
        if quic::is_hello_continuation(d) {
            let info = quic::parse_initial(d).expect("a continuation decrypts");
            assert_eq!(info.client_hello, None, "a continuation carries the start of the hello");
        }
    }
    if let Ok(info) = quic::parse_initials(&datagrams) {
        check_initial(&info);
    }
    // Decrypted once, the datagrams read the same.
    let decrypted: Result<Vec<quic::InitialCrypto>, _> =
        datagrams.iter().map(|d| quic::InitialCrypto::decrypt(d)).collect();
    match decrypted {
        Ok(decrypted) => {
            let refs: Vec<&quic::InitialCrypto> = decrypted.iter().collect();
            assert_eq!(quic::parse_crypto(&refs), quic::parse_initials(&datagrams), "decrypted once, read otherwise");
            for (d, c) in datagrams.iter().zip(&decrypted) {
                assert_eq!(c.is_hello_continuation(), quic::is_hello_continuation(d));
            }
        }
        Err(_) => assert!(quic::parse_initials(&datagrams).is_err(), "parse_initials read what does not decrypt"),
    }
    let reversed: Vec<&[u8]> = datagrams.iter().rev().copied().collect();
    if let Ok(info) = quic::parse_initials(&reversed) {
        check_initial(&info);
    }
}

fn check_initial(info: &quic::QuicInitialInfo) {
    assert!(info.dcid.len() <= 20 && info.scid.len() <= 20, "{info:?}");
    let hello_sni = info.client_hello.as_ref().and_then(|h| h.sni.as_ref()).map(|s| s.host.clone());
    assert_eq!(info.sni, hello_sni);
}

/// Header of [`quic_crypto`]: how the Initials around the frames are built.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct QuicLayout {
    pub v2: bool,
    /// Packet number length minus one (low two bits).
    pub pn_len: u8,
    pub pn: u32,
    /// Connection ID and token lengths (modulo 21, 21 and 64); the bytes
    /// follow the header in that order.
    pub dcid_len: u8,
    pub scid_len: u8,
    pub token_len: u8,
    /// Datagrams minus one (low two bits). Every chunk of frames but the
    /// last has a little-endian `u16` length before it.
    pub datagrams: u8,
    /// Each packet's frames are padded with PADDING to this length (modulo 1500).
    pub pad_to: u16,
}

impl QuicLayout {
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![u8::from(self.v2), self.pn_len];
        out.extend_from_slice(&self.pn.to_le_bytes());
        out.extend_from_slice(&[self.dcid_len, self.scid_len, self.token_len, self.datagrams]);
        out.extend_from_slice(&self.pad_to.to_le_bytes());
        out
    }
}

/// Decrypted Initial payloads (frames), protected here with the real
/// Initial keys so that every input reaches the frame parser and the
/// CRYPTO reassembly across datagrams, which raw ciphertext almost never
/// does.
pub fn quic_crypto(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let layout = QuicLayout::arbitrary(&mut u).unwrap_or_default();
    let dcid = take(&mut u, usize::from(layout.dcid_len % 21));
    let scid = take(&mut u, usize::from(layout.scid_len % 21));
    let token = take(&mut u, usize::from(layout.token_len % 64));
    let frames = chunks(&mut u, usize::from(layout.datagrams % 4) + 1);
    let version = if layout.v2 { quic::QUIC_V2 } else { quic::QUIC_V1 };
    let pn_len = usize::from(layout.pn_len % 4) + 1;
    let pad_to = usize::from(layout.pad_to % 1500);
    let datagrams: Vec<Vec<u8>> = frames
        .iter()
        .map(|&frames| {
            let mut frames = frames.to_vec();
            if frames.len() < pad_to {
                frames.resize(pad_to, 0);
            }
            let pn = layout.pn & (u32::MAX >> (8 * (4 - pn_len)));
            quic_seal::seal(&quic_seal::Initial { version, dcid, scid, token, pn, pn_len, frames: &frames })
        })
        .collect();

    let first = quic::parse_initial(&datagrams[0]).expect("an Initial sealed with the client keys decrypts");
    check_initial(&first);
    assert_eq!((first.version, &first.dcid[..], &first.scid[..]), (version, dcid, scid));
    assert!(matches!(fastdpi_proto::inspect(17, 443, &datagrams[0]), L7::Quic(_)), "inspect missed an Initial");

    let all: Vec<&[u8]> = datagrams.iter().map(Vec::as_slice).collect();
    let joined = quic::parse_initials(&all).expect("Initials of one connection decrypt");
    check_initial(&joined);
    assert_eq!((joined.version, &joined.dcid[..], &joined.scid[..]), (version, dcid, scid));
    if all.len() == 1 {
        assert_eq!(joined, first);
    }
    let reversed: Vec<&[u8]> = all.iter().rev().copied().collect();
    let back = quic::parse_initials(&reversed).expect("Initials of one connection decrypt in any order");
    check_initial(&back);
    assert_eq!(back.dcid, joined.dcid);
}

/// QUIC v1/v2 client Initial packet protection (RFC 9001 §5, RFC 9369),
/// written independently of `fastdpi-proto` for [`quic_crypto`] and for
/// making seeds from captures. The replay test checks it against the RFC
/// vectors.
pub mod quic_seal {
    use ring::aead::quic::{AES_128, HeaderProtectionKey};
    use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    use ring::hkdf;

    const SALT_V1: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb,
        0x7f, 0x0a,
    ];
    const SALT_V2: [u8; 20] = [
        0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd,
        0x2e, 0xd9,
    ];
    const V2: u32 = 0x6b33_43cf;

    /// The fields of a client Initial.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Initial<'a> {
        pub version: u32,
        pub dcid: &'a [u8],
        pub scid: &'a [u8],
        pub token: &'a [u8],
        /// Packet number; only its low `pn_len` bytes are sent.
        pub pn: u32,
        /// 1 to 4.
        pub pn_len: usize,
        pub frames: &'a [u8],
    }

    struct Keys {
        aead: LessSafeKey,
        iv: [u8; 12],
        hp: HeaderProtectionKey,
    }

    struct Len(usize);

    impl hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }

    fn expand(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) {
        let full = [b"tls13 ", label].concat();
        let info = [&(out.len() as u16).to_be_bytes()[..], &[full.len() as u8], &full, &[0]].concat();
        prk.expand(&[&info], Len(out.len())).and_then(|okm| okm.fill(out)).expect("HKDF output fits");
    }

    fn keys(version: u32, dcid: &[u8]) -> Keys {
        let (salt, prefix): (&[u8], &[u8]) = if version == V2 { (&SALT_V2, b"quicv2 ") } else { (&SALT_V1, b"quic ") };
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
        let mut secret = [0u8; 32];
        expand(&initial, b"client in", &mut secret);
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
        let (mut key, mut iv, mut hp) = ([0u8; 16], [0u8; 12], [0u8; 16]);
        expand(&client, &[prefix, b"key"].concat(), &mut key);
        expand(&client, &[prefix, b"iv"].concat(), &mut iv);
        expand(&client, &[prefix, b"hp"].concat(), &mut hp);
        Keys {
            aead: LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key).expect("16-byte key")),
            iv,
            hp: HeaderProtectionKey::new(&AES_128, &hp).expect("16-byte key"),
        }
    }

    fn nonce(iv: [u8; 12], pn: u32) -> Nonce {
        let mut nonce = iv;
        for (n, p) in nonce.iter_mut().rev().zip(pn.to_le_bytes()) {
            *n ^= p;
        }
        Nonce::assume_unique_for_key(nonce)
    }

    fn put_varint(out: &mut Vec<u8>, v: usize) {
        match v {
            0..64 => out.push(v as u8),
            64..16384 => out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes()),
            _ => out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes()),
        }
    }

    fn get_varint(data: &[u8], pos: &mut usize) -> Option<usize> {
        let first = *data.get(*pos)?;
        let len = 1 << (first >> 6);
        let bytes = data.get(*pos..*pos + len)?;
        *pos += len;
        let mut v = u64::from(first & 0x3f);
        for &b in &bytes[1..] {
            v = v << 8 | u64::from(b);
        }
        usize::try_from(v).ok()
    }

    /// The protected packet. Frames shorter than the header-protection
    /// sample needs are padded with PADDING.
    pub fn seal(i: &Initial<'_>) -> Vec<u8> {
        assert!((1..=4).contains(&i.pn_len) && i.dcid.len() <= 20 && i.scid.len() <= 20);
        let keys = keys(i.version, i.dcid);
        let mut frames = i.frames.to_vec();
        if frames.len() < 4 - i.pn_len {
            frames.resize(4 - i.pn_len, 0);
        }
        let packet_type = if i.version == V2 { 0x10 } else { 0x00 };
        let mut header = vec![0xC0 | packet_type | (i.pn_len as u8 - 1)];
        header.extend_from_slice(&i.version.to_be_bytes());
        header.push(i.dcid.len() as u8);
        header.extend_from_slice(i.dcid);
        header.push(i.scid.len() as u8);
        header.extend_from_slice(i.scid);
        put_varint(&mut header, i.token.len());
        header.extend_from_slice(i.token);
        put_varint(&mut header, i.pn_len + frames.len() + 16);
        let pn_offset = header.len();
        header.extend_from_slice(&i.pn.to_be_bytes()[4 - i.pn_len..]);

        keys.aead
            .seal_in_place_append_tag(nonce(keys.iv, i.pn), Aad::from(&header), &mut frames)
            .expect("AES-GCM seals");
        let sample_at = 4 - i.pn_len;
        let mask = keys.hp.new_mask(&frames[sample_at..sample_at + 16]).expect("16-byte sample");
        header[0] ^= mask[0] & 0x0f;
        for (b, m) in header[pn_offset..].iter_mut().zip(&mask[1..]) {
            *b ^= m;
        }
        header.extend_from_slice(&frames);
        header
    }

    /// The decrypted fields of a datagram's first packet: the inverse of
    /// [`seal`], for turning captured Initials into seeds.
    pub fn open(datagram: &[u8]) -> Option<(Initial<'_>, Vec<u8>)> {
        /// A connection ID after its length byte at `at`.
        fn cid<'a>(datagram: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
            let len = usize::from(*datagram.get(*at)?);
            let start = *at + 1;
            *at = start + len;
            datagram.get(start..start + len)
        }
        let version = u32::from_be_bytes(datagram.get(1..5)?.try_into().ok()?);
        let mut pos = 5;
        let dcid = cid(datagram, &mut pos)?;
        let scid = cid(datagram, &mut pos)?;
        let token_len = get_varint(datagram, &mut pos)?;
        let token = datagram.get(pos..pos + token_len)?;
        pos += token_len;
        let length = get_varint(datagram, &mut pos)?;
        let pn_offset = pos;
        let mut packet = datagram.get(..pn_offset + length)?.to_vec();

        let keys = keys(version, dcid);
        let mask = keys.hp.new_mask(packet.get(pn_offset + 4..pn_offset + 20)?).ok()?;
        packet[0] ^= mask[0] & 0x0f;
        let pn_len = usize::from(packet[0] & 0x03) + 1;
        let mut pn = 0u32;
        for (b, m) in packet[pn_offset..pn_offset + pn_len].iter_mut().zip(&mask[1..]) {
            *b ^= m;
            pn = pn << 8 | u32::from(*b);
        }
        let (header, body) = packet.split_at_mut(pn_offset + pn_len);
        let plaintext = keys.aead.open_in_place(nonce(keys.iv, pn), Aad::from(&*header), body).ok()?.to_vec();
        Some((Initial { version, dcid, scid, token, pn, pn_len, frames: &[] }, plaintext))
    }
}

// ---------------------------------------------------------------------------
// fastdpi-proto: HTTP and DNS

/// A TCP payload that may be an HTTP request head (or a response).
pub fn http(data: &[u8]) {
    let _ = http::is_http_request(data);
    if let Ok(info) = http::parse_request(data) {
        assert!(info.uri_offset <= data.len());
        if let Some(offset) = info.host_value_offset {
            assert!(offset + info.host_value_len <= data.len(), "{info:?}");
        }
        if let Some(offset) = info.host_line_offset {
            assert!(offset < data.len(), "{info:?}");
        }
        if let Some(target) = &info.target_host {
            assert!(!target.is_empty() && !target.bytes().any(|b| b.is_ascii_uppercase()), "{info:?}");
        }
        assert!(info.headers_end.is_none_or(|end| end <= data.len()));
        if let L7::Http(seen) = fastdpi_proto::inspect(6, 80, data) {
            assert_eq!(seen, info, "inspect and parse_request disagree");
        }
        mutate_http(data, &info);
    }
    // The mutators are only ever given a parser's offsets, but must not
    // trust them: offsets past the end, overlapping or huge.
    let n = data.len();
    let bogus = HttpRequestInfo {
        method: "GET".into(),
        uri_offset: n / 2,
        host: None,
        host_line_offset: Some(n.saturating_sub(3)),
        host_value_offset: Some(n.saturating_sub(1)),
        host_value_len: usize::MAX - 1,
        headers_end: Some(n + 4),
        target_host: None,
    };
    mutate_http(data, &bogus);
    let _ = http::is_http_response(data);
    let _ = http::parse_response(data);
}

/// The Host tampering actions must keep the length (the planner relies on
/// it to keep the TCP stream length).
fn mutate_http(data: &[u8], info: &HttpRequestInfo) {
    let mut buf = data.to_vec();
    http::host_case(&mut buf, info);
    http::host_mix_case(&mut buf, info);
    http::host_remove_space(&mut buf, info);
    assert_eq!(buf.len(), data.len(), "a Host mutator changed the length");
}

/// A UDP payload to port 53: queries (the DNS redirect) and responses.
pub fn dns(data: &[u8]) {
    let header = dns::parse_header(data);
    if let Ok(q) = dns::parse_query(data) {
        assert!(matches!(header, Some((id, false, _)) if id == q.id));
        if let L7::Dns(seen) = fastdpi_proto::inspect(17, 53, data) {
            assert_eq!(seen, q, "inspect and parse_query disagree");
        }
        // A plain name survives build_query (escaped bytes are not
        // unescaped by it, so those are left out).
        if !q.qname.contains('\\') {
            let rebuilt = dns::build_query(q.id, &q.qname, q.qtype);
            let again = dns::parse_query(&rebuilt).expect("build_query output parses");
            assert_eq!((again.id, &again.qname, again.qtype), (q.id, &q.qname, q.qtype), "{q:?}");
        }
    }
    if let Ok(addrs) = dns::parse_response_addrs(data) {
        assert!(matches!(header, Some((_, true, _))));
        // Every address needs at least a name byte and 14 bytes of record.
        assert!(addrs.len() * 15 <= data.len());
    }
    // Every record is walked (the redirect does it twice per query): the
    // clamp agrees with it and changes at most the OPT record's size field.
    let found = dns::extensions(data);
    let mut clamped = data.to_vec();
    let size = dns::clamp_udp_payload_size(&mut clamped, 1232);
    assert_eq!(size.is_ok(), found.is_ok(), "the clamp and extensions disagree");
    match found {
        Ok(found) if !found.signed && found.udp_size.is_some_and(|(size, _)| size > 1232) => {
            let (_, at) = found.udp_size.unwrap();
            assert_eq!(&clamped[at..at + 2], &1232u16.to_be_bytes());
            assert_eq!((&clamped[..at], &clamped[at + 2..]), (&data[..at], &data[at + 2..]));
        }
        _ => assert_eq!(clamped, data, "the clamp changed a message it should leave alone"),
    }
}

// ---------------------------------------------------------------------------
// fastdpi-desync

/// Header of the packet part of a [`strategy`] input.
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Shape {
    pub ipv6: bool,
    pub udp: bool,
    /// 0: 443, 1: 80, 2: 53, else `port`.
    pub port_choice: u8,
    pub port: u16,
    pub seq: u32,
    pub ttl: u8,
    pub flags: u8,
    /// Adds a TCP timestamp option (for `fooling=ts`).
    pub timestamp: bool,
    /// Hop count to the server; 0 when unknown.
    pub hops: u8,
    pub fallback_ttl: u8,
    pub seed: u64,
    /// Position in the connection for `cutoff`; 0 when unknown.
    pub data_packet: u32,
    pub rel_seq: u32,
}

impl Shape {
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![u8::from(self.ipv6), u8::from(self.udp), self.port_choice];
        out.extend_from_slice(&self.port.to_le_bytes());
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&[self.ttl, self.flags, u8::from(self.timestamp), self.hops, self.fallback_ttl]);
        out.extend_from_slice(&self.seed.to_le_bytes());
        out.extend_from_slice(&self.data_packet.to_le_bytes());
        out.extend_from_slice(&self.rel_seq.to_le_bytes());
        out
    }

    /// The outbound packet carrying `payload`, and the planning context.
    pub fn build(&self, payload: &[u8]) -> (Packet, DesyncContext) {
        let (src, dst): (IpAddr, IpAddr) = if self.ipv6 {
            ("2001:db8::2".parse().unwrap(), "2001:db8::9".parse().unwrap())
        } else {
            ("10.0.0.2".parse().unwrap(), "203.0.113.9".parse().unwrap())
        };
        let port = match self.port_choice % 4 {
            0 => 443,
            1 => 80,
            2 => 53,
            _ => self.port,
        };
        // Leave room for the largest headers within the 64 KiB IP limit.
        let payload = &payload[..payload.len().min(60_000)];
        let (src, dst) = (SocketAddr::new(src, 50_000), SocketAddr::new(dst, port));
        let ttl = self.ttl.max(1);
        let packet = if self.udp {
            UdpPacketBuilder::new(src, dst).ttl(ttl).payload(payload).build()
        } else {
            let options = if self.timestamp { vec![1, 1, 8, 10, 0, 0, 0x10, 0, 0, 0, 0, 7] } else { Vec::new() };
            TcpPacketBuilder::new(src, dst)
                .seq(self.seq)
                .ack(self.seq.rotate_left(16))
                .flags(TcpFlags(self.flags))
                .ttl(ttl)
                .options(options)
                .payload(payload)
                .build()
        };
        let ctx = DesyncContext {
            hops: (self.hops != 0).then_some(self.hops),
            fallback_ttl: self.fallback_ttl,
            seed: self.seed,
            position: (self.data_packet != 0)
                .then_some(FlowPosition { data_packet: self.data_packet, rel_seq: self.rel_seq }),
            ..DesyncContext::default()
        };
        (packet, ctx)
    }
}

/// The strategy DSL, then the planner: `<strategy>` alone is planned against
/// a TLS, an HTTP and a QUIC packet; `<strategy> NUL <Shape> <payload>`
/// against the packet the shape describes.
pub fn strategy(data: &[u8]) {
    let (text, rest) = match data.iter().position(|&b| b == 0) {
        Some(nul) => (&data[..nul], Some(&data[nul + 1..])),
        None => (data, None),
    };
    let Ok(text) = std::str::from_utf8(text) else { return };
    let strategy = match text.parse::<Strategy>() {
        Ok(strategy) => strategy,
        Err(e) => {
            assert!(e.column <= text.len(), "error column {} past the text: {text:?}", e.column);
            let _ = e.to_string();
            return;
        }
    };
    let canonical = strategy.to_string();
    let reparsed: Strategy =
        canonical.parse().unwrap_or_else(|e| panic!("canonical form {canonical:?} of {text:?} does not parse: {e}"));
    assert_eq!(reparsed, strategy, "{text:?} prints as {canonical:?}, which means something else");
    assert_eq!(reparsed.to_string(), canonical);
    assert!(strategy.validate().is_ok(), "{text:?} parses but does not validate");
    let _ = (strategy.uses_fakes(), strategy.segmentation(), strategy.cutoff());
    let _: Vec<&str> = strategy.actions.iter().map(Action::name).collect();

    match rest {
        Some(rest) => {
            let (shape, payload) = split_header::<Shape>(rest);
            let (packet, ctx) = shape.build(payload);
            let info = packet.info();
            let l7 = fastdpi_proto::inspect(info.protocol, info.dst_port, packet.payload());
            check_plan(&strategy, &packet, &l7, &ctx);
        }
        None => {
            for (packet, l7, ctx) in standard_packets() {
                check_plan(&strategy, packet, l7, ctx);
            }
        }
    }
}

/// A TLS hello, an HTTP request and a QUIC Initial, as the engine plans them.
fn standard_packets() -> &'static [(Packet, L7, DesyncContext)] {
    static PACKETS: OnceLock<Vec<(Packet, L7, DesyncContext)>> = OnceLock::new();
    PACKETS.get_or_init(|| {
        let shape = |ipv6, udp, port_choice, hops| Shape {
            ipv6,
            udp,
            port_choice,
            seq: 0x1000_0000,
            ttl: 128,
            flags: TcpFlags::ACK | TcpFlags::PSH,
            hops,
            fallback_ttl: 5,
            seed: 7,
            data_packet: 1,
            rel_seq: 1,
            ..Shape::default()
        };
        let hello = tls::build_client_hello(&tls::FakeClientHelloOptions {
            sni: "www.youtube.com".into(),
            seed: 1,
            pad_to: Some(517),
        });
        let request = http::build_request("blocked.example.org", "/");
        let initial = quic::build_initial(&quic::FakeInitialOptions::default());
        [(shape(false, false, 0, 12), hello), (shape(true, false, 1, 0), request), (shape(false, true, 0, 2), initial)]
            .into_iter()
            .map(|(shape, payload)| {
                let (packet, ctx) = shape.build(&payload);
                let l7 = fastdpi_proto::inspect(packet.info().protocol, packet.info().dst_port, &payload);
                (packet, l7, ctx)
            })
            .collect()
    })
}

/// Plans `packet` and checks what the planner promises: every packet is
/// well formed and stays in the flow; checksums are valid unless `badsum`
/// asked otherwise; plain segmentation sends exactly the original stream.
fn check_plan(strategy: &Strategy, packet: &Packet, l7: &L7, ctx: &DesyncContext) {
    let plan = fastdpi_desync::plan_packet(strategy, packet, l7, ctx);
    let Verdict::Replace(out) = &plan.verdict else { return };
    assert!(!out.is_empty(), "{strategy}: an empty replacement drops the packet");
    let original = packet.info();
    let badsum = strategy.actions.iter().any(|a| match a {
        Action::Fake(o) | Action::FakedSplit { fake: o, .. } | Action::FakedDisorder { fake: o, .. } => {
            o.has(Fooling::BadSum)
        }
        _ => false,
    });
    for p in out {
        consistent(p, "planned packet");
        let info = p.info();
        assert_eq!((info.version, info.src, info.dst), (original.version, original.src, original.dst), "{strategy}");
        if !info.is_fragment {
            assert_eq!((info.src_port, info.dst_port), (original.src_port, original.dst_port), "{strategy}");
            assert!(badsum || p.verify_checksums(), "{strategy}: a packet with a broken checksum");
        }
        assert!(info.ttl >= 1, "{strategy}: TTL 0");
    }

    let plain =
        strategy.actions.iter().all(|a| matches!(a, Action::Split(_) | Action::Disorder(_) | Action::Cutoff(_)));
    if plain && let Some(tcp) = original.tcp() {
        let mut parts: Vec<(u32, &[u8])> = out
            .iter()
            .map(|p| {
                assert_eq!(p.info().ttl, original.ttl, "{strategy}: segmentation changed the TTL");
                (p.tcp().expect("segments of a TCP packet are TCP").seq.wrapping_sub(tcp.seq), p.payload())
            })
            .collect();
        parts.sort_unstable();
        let stream: Vec<u8> = parts.iter().flat_map(|(_, bytes)| bytes.iter().copied()).collect();
        assert_eq!(stream, packet.payload(), "{strategy}: the segments do not add up to the payload");
        let mut expected = 0u32;
        for (offset, bytes) in parts {
            assert_eq!(offset, expected, "{strategy}: a gap or an overlap between segments");
            expected = offset + bytes.len() as u32;
        }
    }
    check_server_stream(strategy, packet, out, ctx.hops);
}

/// What a server makes of the plan, the way `fastdpi-desync`'s own tests
/// model it: a packet reaches the server when its TTL exceeds the hop count
/// (with an unknown hop count: when it kept the original TTL), and the
/// server drops it for a bad checksum, a missing ACK, a different header
/// size (MD5 option), an older timestamp (PAWS) or a sequence number before
/// the window. The bytes it accepts must be the original stream, all of it:
/// "a fake is only sent if the server is certain to reject it".
///
/// Fragments and the HTTP Host transforms (which change the real bytes on
/// purpose) are outside the model, as are packets the server would not
/// take anyway (no ACK, SYN or RST set, a TTL that does not reach it).
fn check_server_stream(strategy: &Strategy, packet: &Packet, out: &[Packet], hops: Option<u8>) {
    let original = packet.info();
    let Some(tcp) = original.tcp() else { return };
    let modelled = strategy
        .actions
        .iter()
        .all(|a| !matches!(a, Action::IpFrag(_) | Action::HostCase | Action::HostMixCase | Action::HostRemoveSpace));
    let accepted = tcp.flags.ack() && !tcp.flags.syn() && !tcp.flags.rst() && hops.is_none_or(|h| original.ttl > h);
    if !modelled || !accepted || original.is_fragment {
        return;
    }
    let real = packet.payload();
    let mut covered = vec![false; real.len()];
    for p in out {
        let (Some(t), false) = (p.tcp(), p.info().is_fragment) else { continue };
        let reaches = match hops {
            Some(h) => p.info().ttl > h,
            None => p.info().ttl == original.ttl,
        };
        let stale = matches!((p.tcp_timestamp(), packet.tcp_timestamp()), (Some(a), Some(b)) if a != b);
        if !reaches || stale || !p.verify_checksums() || !t.flags.ack() || t.header_len != tcp.header_len {
            continue;
        }
        let start = i64::from(t.seq.wrapping_sub(tcp.seq) as i32);
        for (i, &byte) in p.payload().iter().enumerate() {
            let Ok(at) = usize::try_from(start + i as i64) else { continue }; // before the window
            assert!(at < real.len(), "{strategy} (hops {hops:?}): the server accepts bytes past the stream");
            assert_eq!(byte, real[at], "{strategy} (hops {hops:?}): the server accepts a fake byte at {at}");
            covered[at] = true;
        }
    }
    let missing = covered.iter().position(|&c| !c);
    assert!(missing.is_none(), "{strategy} (hops {hops:?}): the server never gets byte {missing:?} of the stream");
}

// ---------------------------------------------------------------------------
// fastdpi-config

/// A profile TOML document: parsing, validation, serialization, and loading
/// through a profile store (which resolves `extends` against the built-ins).
pub fn profile(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else { return };
    let Ok(profile) = fastdpi_config::parse_profile(text, "fuzz") else { return };
    let valid = profile.validate();
    let _ = (profile.strategies(), profile.intercepts_quic());

    let toml = profile.to_toml();
    let again = fastdpi_config::parse_profile(&toml, "fuzz round trip")
        .unwrap_or_else(|e| panic!("to_toml output does not parse: {e}\n{toml}"));
    assert_eq!(again.to_toml(), toml, "to_toml is not stable");
    assert_eq!(again.validate().is_ok(), valid.is_ok(), "serialization changed validity");

    if (profile.extends.is_some() || !profile.rules.is_empty()) && through_files(data) {
        let root = scratch_dir("profile");
        let path = root.join("profiles").join("fuzz.toml");
        if std::fs::create_dir_all(root.join("profiles")).is_ok() && std::fs::write(&path, text).is_ok() {
            let store = fastdpi_config::ProfileStore::new(fastdpi_config::Paths::with_root(root));
            if let Ok(loaded) = store.load("fuzz") {
                assert!(loaded.extends.is_none(), "a loaded profile still extends something");
                assert!(loaded.validate().is_ok(), "the store returned an invalid profile");
            }
            let _ = store.load_file(&path);
        }
    }
}

// ---------------------------------------------------------------------------
// fastdpi-hostlist

/// A host list file: loading, canonical patterns, matching and the host
/// normalisation `fastdpi check`/`auto` apply to user input.
pub fn hostlist(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let mut list = HostList::new();
    let stats = list.extend_from_str(&text);
    assert_eq!(list.len(), stats.added);
    let patterns = list.patterns();
    assert_eq!(patterns.len(), list.len());

    let mut again = HostList::new();
    for pattern in &patterns {
        assert!(again.insert(pattern), "canonical pattern {pattern:?} is refused");
    }
    assert_eq!(again.patterns(), patterns, "patterns are not canonical");

    for pattern in &patterns {
        let host = if let Some(domain) = pattern.strip_prefix("*.") {
            if domain.len() > 250 {
                continue;
            }
            format!("a.{domain}")
        } else {
            pattern.strip_prefix('=').unwrap_or(pattern).to_string()
        };
        assert!(list.matches(&host), "{pattern:?} does not match {host:?}");
        assert!(list.matching_rule(&host).is_some());
    }
    for line in text.lines().take(64) {
        assert_eq!(list.matching_rule(line).is_some(), list.matches(line), "{line:?}");
        if let Some(host) = fastdpi_hostlist::normalize_host_input(line) {
            assert_eq!(fastdpi_hostlist::normalize_host_input(&host).as_ref(), Some(&host), "{line:?}");
        }
    }
    for pattern in &patterns {
        assert!(list.remove(pattern), "{pattern:?} cannot be removed");
    }
    assert!(list.is_empty());

    // Files with a byte order mark go through the file decoder (UTF-16 is
    // only reachable that way).
    let bom = [&[0xEF, 0xBB, 0xBF][..], &[0xFF, 0xFE], &[0xFE, 0xFF]].iter().any(|b| data.starts_with(b));
    if bom && through_files(data) {
        let path = scratch_dir("hostlist").join("list.txt");
        if std::fs::write(&path, data).is_ok() {
            let mut from_file = HostList::new();
            let stats = from_file.load_file(&path).expect("a readable list file loads");
            assert_eq!(from_file.len(), stats.added);
            if data.starts_with(&[0xEF, 0xBB, 0xBF]) {
                assert_eq!(from_file.patterns(), patterns, "a UTF-8 file with a BOM loads differently");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// fastdpi-policy

/// A learned-state file (`state\learned.json`), whatever is in it: loading
/// never panics and keeps every cap, in every profile of the file; saving
/// and loading again gives the same state; maintenance and a new entry keep
/// the caps.
pub fn learned_state(data: &[u8]) {
    use fastdpi_policy::{DecayRules, LearnedEntry, LearnedStore};
    let dir = scratch_dir("learned_state").join("state");
    let _ = std::fs::remove_dir_all(&dir);
    let (path, input) = (dir.join("learned.json"), dir.join("input.json"));
    if std::fs::create_dir_all(&dir).is_err() || std::fs::write(&path, data).is_err() {
        return;
    }
    let _ = std::fs::write(&input, data);
    let mut store = LearnedStore::load(&path, "default").expect("a readable state file loads");
    check_learned_caps(&store);
    let loaded = store.detailed();
    store.save().expect("the learned state saves");
    let saved = std::fs::read(&path).expect("the saved state reads");
    assert!(saved.len() <= fastdpi_policy::learned::MAX_FILE_BYTES);
    let aside = std::fs::read_dir(&dir).map(Iterator::count).unwrap_or(0);
    let again = LearnedStore::load(&path, "default").expect("the saved state loads");
    assert_eq!(std::fs::read_dir(&dir).map(Iterator::count).unwrap_or(0), aside, "the saved state was set aside");
    assert_eq!(again.detailed(), loaded, "saving and loading changed the state");

    // Every profile of the file, as saved and as it was.
    let file: serde_json::Value = serde_json::from_slice(&saved).expect("the saved state is JSON");
    let profiles = file.get("profiles").and_then(serde_json::Value::as_object).expect("the saved state has profiles");
    for name in profiles.keys().take(16) {
        let saved = LearnedStore::load(&path, name).expect("the saved state loads");
        check_learned_caps(&saved);
        if std::fs::metadata(&input).is_ok() {
            let original = LearnedStore::load(&input, name).expect("the input loads");
            assert_eq!(saved.detailed(), original.detailed(), "profile {name:?} changed on saving");
        }
    }

    let mut store = again;
    let rules = DecayRules { decay_after: 86_400, decay_successes: 3, hostlist_expire: 30 * 86_400, forget_after: 0 };
    for now in [0, 1_800_000_000, u64::MAX] {
        let _ = store.maintain(now, &rules);
        check_learned_caps(&store);
    }
    let first = store.entries().into_iter().next();
    let host = first.map_or_else(|| "fuzz.example".to_string(), |e| format!("new.{}", e.host));
    store.upsert(LearnedEntry {
        host: host.clone(),
        level: 1,
        auto_listed: true,
        successes: 1,
        failures: 0,
        last_success: Some(u64::MAX),
        last_failure: None,
        updated: u64::MAX,
        strategy: None,
    });
    assert!(store.get(&host).is_some(), "a new entry was dropped");
    check_learned_caps(&store);
}

/// The caps a learned store keeps: entries per profile and per site, decay
/// counters, and every entry under its own key.
fn check_learned_caps(store: &fastdpi_policy::LearnedStore) {
    use fastdpi_policy::learned::{MAX_ENTRIES, MAX_PER_SITE, site_of};
    let entries = store.detailed();
    assert!(entries.len() <= MAX_ENTRIES, "{} entries", entries.len());
    let mut sites: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for (entry, decay) in &entries {
        *sites.entry(site_of(&entry.host)).or_default() += 1;
        assert!(
            decay.backoff <= fastdpi_policy::decay::MAX_BACKOFF && decay.restarts <= fastdpi_policy::decay::MAX_BACKOFF
        );
        assert_eq!(store.get(&entry.host), Some(entry), "an entry is not under its own key");
    }
    if let Some((site, n)) = sites.iter().find(|(_, n)| **n > MAX_PER_SITE) {
        panic!("{n} entries of site {site:?}");
    }
}

/// One operation of [`hop_cache`].
#[derive(Arbitrary, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HopOp {
    /// Low three bits: what to do (see [`hop_cache`]). Bits 3-4: which of
    /// four connections.
    pub kind: u8,
    pub seq: u32,
    pub ack: u32,
    pub ttl: u8,
    pub arg: u16,
}

impl HopOp {
    pub const SYN_ACK: u8 = 0;
    pub const CONFIRM: u8 = 1;
    pub const ANSWER: u8 = 2;
    pub const FLOOD: u8 = 3;
    pub const WAIT: u8 = 4;

    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = vec![self.kind];
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.ack.to_le_bytes());
        out.push(self.ttl);
        out.extend_from_slice(&self.arg.to_le_bytes());
        out
    }
}

/// The hop cache behind `ttl=auto` (`Policy::record_synack`,
/// `Policy::confirm_synack`, `Policy::hops`): SYN-ACKs of four
/// connections, the client's first data segments, floods of forged
/// SYN-ACKs for other connections, time passing. Input: the number of
/// operations (modulo 65), then [`HopOp`]s.
///
/// Operations (low three bits of `kind`): 0 a SYN-ACK of a connection with
/// `seq`, `ack` and `ttl`; 1 the client's first data segment with `seq` and
/// `ack`; 2 the same, answering the connection's SYN-ACK number `arg`
/// (modulo those seen since its last data segment); 3 `arg` (modulo 4096)
/// forged SYN-ACKs, each for a connection of its own, at most
/// [`HOP_FLOOD`] in all; else `4 * arg` ms pass.
///
/// Checked: a data segment confirms only a SYN-ACK it answers (its `seq` is
/// the SYN-ACK's `ack`, its `ack` the SYN-ACK's `seq + 1`) that came at
/// most 10 s before (the last copy of it), and the estimate is then that
/// SYN-ACK's distance; it does confirm one it answers that came first or
/// among the first four with other numbers, in time, unless 3584 SYN-ACKs
/// came since the connection's first (a flood takes the connections that
/// waited longest, an eighth of a full table of 4096 at a time); and an
/// estimate changes only on a confirmation.
pub fn hop_cache(data: &[u8]) {
    use fastdpi_packet::FlowKey;
    use std::time::{Duration, Instant};
    // The cache's own bounds (`hops::PENDING_TTL`, `PER_FLOW`, and what of
    // `PENDING_CAPACITY` a full table keeps).
    const PENDING_TTL: Duration = Duration::from_secs(10);
    const PER_FLOW: usize = 4;
    const KEPT: u64 = 4096 - 4096 / 8;

    /// The SYN-ACKs of a connection since its last data segment, and the
    /// arrival number of the first of them.
    struct Waiting {
        synacks: Vec<(u32, u32, u8, Duration)>,
        first: u64,
    }

    let mut u = Unstructured::new(data);
    let count = usize::from(u8::arbitrary(&mut u).unwrap_or(0)) % 65;
    let ops: Vec<HopOp> = (0..count).map(|_| HopOp::arbitrary(&mut u).unwrap_or_default()).collect();
    let policy = hop_policy();
    let start = Instant::now();
    let mut elapsed = Duration::ZERO;
    let flows: [FlowKey; 4] = std::array::from_fn(|i| FlowKey {
        protocol: 6,
        local: SocketAddr::from(([10, 0, 0, 2], 50_000 + i as u16)),
        remote: SocketAddr::from(([203, 0, 113, 10 + i as u8], 443)),
    });
    let mut waiting: [Option<Waiting>; 4] = Default::default();
    let mut estimates: [Option<u8>; 4] = [None; 4];
    let mut arrivals = 0u64;
    let mut flooded = 0usize;

    for op in &ops {
        let i = usize::from(op.kind >> 3) & 3;
        let flow = flows[i];
        let remote = flow.remote.ip();
        let now = start + elapsed;
        match op.kind & 7 {
            HopOp::SYN_ACK => {
                policy.record_synack(&flow, op.seq, op.ack, op.ttl, now);
                // A SYN-ACK with TTL 0 says nothing and is not taken.
                if op.ttl != 0 {
                    arrivals += 1;
                    let w = waiting[i].get_or_insert_with(|| Waiting { synacks: Vec::new(), first: arrivals });
                    w.synacks.push((op.seq, op.ack, op.ttl, elapsed));
                }
            }
            HopOp::CONFIRM | HopOp::ANSWER => {
                let w = waiting[i].take();
                let synacks = w.as_ref().map_or(&[][..], |w| &w.synacks[..]);
                let (seq, ack) = match synacks.get(usize::from(op.arg) % synacks.len().max(1)) {
                    Some(&(seq, ack, _, _)) if op.kind & 7 == HopOp::ANSWER => (ack, seq.wrapping_add(1)),
                    _ => (op.seq, op.ack),
                };
                let before = policy.hops(remote);
                let confirmed = policy.confirm_synack(&flow, seq, ack, now);
                let answered: Vec<_> = synacks.iter().filter(|s| s.1 == seq && s.0.wrapping_add(1) == ack).collect();
                if confirmed {
                    assert!(
                        answered.iter().any(|s| elapsed - s.3 < PENDING_TTL),
                        "a SYN-ACK confirmed by a segment that answers none in time"
                    );
                    let after = policy.hops(remote);
                    assert!(
                        answered.iter().any(|s| hop_distance(s.2) == after),
                        "the estimate {after:?} is no answered SYN-ACK's"
                    );
                    estimates[i] = after;
                } else {
                    assert_eq!(policy.hops(remote), before, "an estimate changed without a confirmation");
                    let Some(w) = &w else { continue };
                    // The first copy of the SYN-ACK answered, still in time,
                    // among the first ones with other numbers, and its
                    // connection not among the oldest of a full table.
                    let mut pairs: Vec<(u32, u32)> = Vec::new();
                    for s in &w.synacks {
                        if !pairs.contains(&(s.0, s.1)) {
                            pairs.push((s.0, s.1));
                        }
                    }
                    let sure = answered.first().is_some_and(|m| {
                        elapsed - m.3 < PENDING_TTL
                            && pairs.iter().position(|&p| p == (m.0, m.1)).is_some_and(|at| at < PER_FLOW)
                            && arrivals - w.first < KEPT
                    });
                    assert!(!sure, "a genuine SYN-ACK went unconfirmed");
                }
            }
            HopOp::FLOOD => {
                let n = (usize::from(op.arg) % 4096).min(HOP_FLOOD - flooded);
                for j in flooded..flooded + n {
                    let [_, _, a, b] = (j as u32).to_be_bytes();
                    let forged = FlowKey { remote: SocketAddr::from(([198, 18, a, b], 443)), ..flow };
                    policy.record_synack(&forged, j as u32, j as u32, 64, now);
                }
                flooded += n;
                arrivals += n as u64;
            }
            _ => elapsed += Duration::from_millis(4 * u64::from(op.arg)),
        }
        for (flow, estimate) in flows.iter().zip(estimates) {
            assert_eq!(policy.hops(flow.remote.ip()), estimate, "an estimate changed without a confirmation");
        }
    }
}

/// Most forged SYN-ACKs of one [`hop_cache`] input: enough to fill the
/// table of waiting ones (4096) and to push the oldest out.
pub const HOP_FLOOD: usize = 8192;

/// A policy for [`hop_cache`]: the default profile, no lists.
fn hop_policy() -> fastdpi_policy::Policy {
    use fastdpi_policy::{CompiledProfile, LearnedStore, Policy, PolicyOptions};
    let profile = fastdpi_config::Profile::default();
    let paths = fastdpi_config::Paths::with_root(std::env::temp_dir().join("fastdpi-fuzz-unused"));
    let compiled = CompiledProfile::compile(&profile, &paths).expect("the default profile compiles");
    Policy::new(compiled, LearnedStore::in_memory(&profile.name), PolicyOptions::default())
}

/// The distance an observed SYN-ACK TTL gives (`fastdpi_policy` reads it
/// the same way): from 64 or 128, at most 29 hops.
fn hop_distance(ttl: u8) -> Option<u8> {
    let initial = [64u8, 128].into_iter().find(|&i| i >= ttl)?;
    Some(initial - ttl).filter(|&hops| hops <= 29)
}

// ---------------------------------------------------------------------------
// helpers

/// Decodes a header from the start of `data`; the rest is the payload.
/// Missing header bytes read as zeros.
fn split_header<'a, T: Arbitrary<'a> + Default>(data: &'a [u8]) -> (T, &'a [u8]) {
    let mut u = Unstructured::new(data);
    let header = T::arbitrary(&mut u).unwrap_or_default();
    (header, u.take_rest())
}

/// Up to `n` bytes.
fn take<'a>(u: &mut Unstructured<'a>, n: usize) -> &'a [u8] {
    let n = n.min(u.len());
    u.bytes(n).unwrap_or_default()
}

/// `count` chunks: each but the last after a little-endian `u16` length,
/// the last is the rest.
fn chunks<'a>(u: &mut Unstructured<'a>, count: usize) -> Vec<&'a [u8]> {
    let mut out = Vec::with_capacity(count);
    for _ in 1..count {
        let len = u16::arbitrary(u).unwrap_or(0);
        out.push(take(u, usize::from(len)));
    }
    let rest = std::mem::replace(u, Unstructured::new(&[]));
    out.push(rest.take_rest());
    out
}

/// Whether this input also goes through a file. Always under cargo fuzz
/// (`--cfg fuzzing`); on stable for one input in 64 (by content, so the
/// replay stays deterministic), because a file write and read per input is
/// slow on Windows and the in-memory checks already ran.
#[allow(unexpected_cfgs)]
fn through_files(data: &[u8]) -> bool {
    const ONE_IN: u64 = if cfg!(fuzzing) { 1 } else { 64 };
    let hash = data.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    hash % ONE_IN == 0
}

/// A per-process scratch directory for the targets that go through files.
pub fn scratch_dir(target: &str) -> PathBuf {
    static ROOT: OnceLock<PathBuf> = OnceLock::new();
    let root = ROOT.get_or_init(|| std::env::temp_dir().join(format!("fastdpi-fuzz-{}", std::process::id())));
    let dir = root.join(target);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Removes [`scratch_dir`]`(target)`, and the per-process root once empty.
pub fn remove_scratch_dir(target: &str) {
    let dir = scratch_dir(target);
    let _ = std::fs::remove_dir_all(&dir);
    if let Some(root) = dir.parent().map(Path::to_path_buf) {
        let _ = std::fs::remove_dir(root);
    }
}
