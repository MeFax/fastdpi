//! TLS record / ClientHello inspection and synthesis.
//!
//! The parser is written for the hot path of a packet filter: it never
//! panics, never allocates before the payload is known to be a ClientHello,
//! and degrades gracefully on truncation (Chrome's post-quantum hello is
//! ~1.7 KB and routinely spans two TCP segments). Two kinds of length errors
//! are distinguished:
//!
//! * a field that extends past the bytes *captured* is truncation: parsing
//!   stops, what was seen is reported and `complete` is false;
//! * a field that extends past its *declared* container is a protocol
//!   violation and yields [`ProtoError::Malformed`].

use crate::ProtoError;
use crate::rng::SplitMix64;
use crate::wire::{be16, be24, patch_u16, patch_u24, put_u16};

pub const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const RECORD_HEADER_LEN: usize = 5;
const HANDSHAKE_HEADER_LEN: usize = 4;
/// Maximum TLSPlaintext fragment length (RFC 8446 §5.1).
const MAX_RECORD_LEN: usize = 1 << 14;
/// Longest server name [`build_client_hello`] embeds; keeps every synthesized
/// hello inside a single maximum-size record.
const MAX_FAKE_SNI_LEN: usize = 4096;

/// Location of the server_name hostname inside the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniInfo {
    /// Hostname, lowercased, as ASCII (punycode stays punycode).
    pub host: String,
    /// Offset of the first hostname byte in the payload.
    pub offset: usize,
    /// Hostname length in bytes.
    pub len: usize,
    /// Offset of the server_name extension (its 2-byte type field).
    pub ext_offset: usize,
}

/// Parsed view of a ClientHello carried in a TLS record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHelloInfo {
    /// Record layer version (e.g. 0x0301).
    pub record_version: u16,
    /// Length field of the first TLS record.
    pub record_len: usize,
    /// Length field of the ClientHello handshake message.
    pub handshake_len: usize,
    /// True when the entire handshake message is inside this payload.
    pub complete: bool,
    /// None when there is no SNI or it lies beyond the available bytes.
    pub sni: Option<SniInfo>,
    /// ALPN protocol names in order (only those fully available).
    pub alpn: Vec<String>,
    /// encrypted_client_hello (0xfe0d) extension seen.
    pub has_ech: bool,
}

/// Cheap header test: record type 0x16, version major 3, handshake type 1.
/// Requires at least 6 bytes.
pub fn is_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0] == CONTENT_TYPE_HANDSHAKE
        && payload[1] == 3
        && payload[5] == HANDSHAKE_CLIENT_HELLO
}

/// Cheap header test for a ServerHello record (type 0x16, version 3.x, hs 2).
pub fn is_server_hello(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0] == CONTENT_TYPE_HANDSHAKE
        && payload[1] == 3
        && payload[5] == HANDSHAKE_SERVER_HELLO
}

/// Parses a ClientHello that starts at offset 0 of `payload` (TLS record
/// header first). Tolerates truncation after the record header: fields that
/// are not fully available are left empty / `None` and `complete` is false.
///
/// A handshake message fragmented over several TLS records inside the same
/// payload is reassembled transparently; offsets still refer to `payload`
/// (a hostname straddling a record boundary reports the offset of its first
/// byte).
///
/// Errors: [`ProtoError::Truncated`] for fewer than 6 bytes that could still
/// start a ClientHello, [`ProtoError::NotMatching`] for anything else that
/// is not a ClientHello and [`ProtoError::Malformed`] for inconsistent
/// length fields.
pub fn parse_client_hello(payload: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    parse_record(payload).map(|r| r.parsed.info)
}

/// Parses a bare ClientHello handshake message (starting with the 4-byte
/// handshake header, no record layer), e.g. from QUIC CRYPTO frames. Offsets
/// in the result are relative to `msg`.
///
/// `record_version` and `record_len` are 0 in the result (there is no
/// record layer).
pub fn parse_client_hello_handshake(msg: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    parse_handshake(msg).map(|p| p.info)
}

/// Options for [`build_client_hello`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeClientHelloOptions {
    /// server_name to put in the hello.
    pub sni: String,
    /// Seed for random/session-id/key-share bytes.
    pub seed: u64,
    /// Pad (padding extension) so the whole record is at least this long.
    pub pad_to: Option<usize>,
}

impl Default for FakeClientHelloOptions {
    fn default() -> Self {
        Self {
            sni: "www.google.com".into(),
            seed: 0,
            pad_to: Some(517),
        }
    }
}

/// Builds a realistic, syntactically valid TLS 1.3 ClientHello record (like a
/// modern browser: GREASE-free, x25519 key share, ALPN h2/http1.1, SNI).
/// `parse_client_hello` on the output must round-trip the SNI.
///
/// An empty `sni` omits the server_name extension; names longer than 4096
/// bytes are cut. Padding never grows the record beyond the TLS maximum of
/// 16384 payload bytes, so `pad_to` above 16389 is clamped.
pub fn build_client_hello(opts: &FakeClientHelloOptions) -> Vec<u8> {
    let sni = opts.sni.as_bytes();
    let sni = &sni[..sni.len().min(MAX_FAKE_SNI_LEN)];
    let pad_handshake_to = opts
        .pad_to
        .map(|p| p.saturating_sub(RECORD_HEADER_LEN).min(MAX_RECORD_LEN));

    let mut out = Vec::with_capacity(opts.pad_to.unwrap_or(0).clamp(320, 2048));
    out.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x01, 0, 0]);
    write_hello(
        &mut out,
        &HelloTemplate {
            sni,
            seed: opts.seed,
            flavor: Flavor::Tcp,
            pad_handshake_to,
        },
    );
    let record_len = out.len() - RECORD_HEADER_LEN;
    patch_u16(&mut out, 3, record_len);
    out
}

/// Returns a copy of a complete ClientHello record with the SNI hostname
/// replaced by `new_host`; all enclosing length fields are fixed. Used to make
/// fakes that look exactly like the real hello except for the server name.
///
/// Bytes after the first record are copied unchanged. Errors:
/// [`ProtoError::Truncated`] when the hello is incomplete and
/// [`ProtoError::Unsupported`] when it has no server name, is fragmented over
/// several records, `new_host` is empty or a length field would overflow.
pub fn replace_sni(payload: &[u8], new_host: &str) -> Result<Vec<u8>, ProtoError> {
    let rec = parse_record(payload)?;
    if rec.fragmented {
        return Err(ProtoError::Unsupported(
            "ClientHello fragmented over several records",
        ));
    }
    if !rec.parsed.info.complete {
        return Err(ProtoError::Truncated);
    }
    let sni = rec
        .parsed
        .info
        .sni
        .as_ref()
        .ok_or(ProtoError::Unsupported("ClientHello without server_name"))?;
    let ext_list_at = rec
        .parsed
        .ext_list_len_at
        .ok_or(ProtoError::Malformed("TLS extensions"))?;
    let new = new_host.as_bytes();
    if new.is_empty() {
        return Err(ProtoError::Unsupported("empty server name"));
    }
    let name_end = sni.offset + sni.len;
    let (Some(head), Some(tail)) = (payload.get(..sni.offset), payload.get(name_end..)) else {
        return Err(ProtoError::Malformed("TLS server_name"));
    };

    let mut out = Vec::with_capacity(head.len() + new.len() + tail.len());
    out.extend_from_slice(head);
    out.extend_from_slice(new);
    out.extend_from_slice(tail);

    // All patched fields precede the hostname, so their offsets are stable.
    let resize = |old: usize| (old + new.len()).checked_sub(sni.len);
    let overflow = ProtoError::Unsupported("ClientHello length overflow after SNI replacement");
    for at in [3, ext_list_at, sni.ext_offset + 2, sni.ext_offset + 4] {
        let old = out
            .get(at..at + 2)
            .map(be16)
            .ok_or(ProtoError::Malformed("TLS length"))?;
        let value = resize(usize::from(old)).ok_or(ProtoError::Malformed("TLS length"))?;
        if !patch_u16(&mut out, at, value) {
            return Err(overflow);
        }
    }
    let hs_len_at = RECORD_HEADER_LEN + 1;
    let old = out
        .get(hs_len_at..hs_len_at + 3)
        .map(be24)
        .ok_or(ProtoError::Malformed("TLS length"))?;
    let value = resize(old).ok_or(ProtoError::Malformed("TLS length"))?;
    if !patch_u24(&mut out, hs_len_at, value) || !patch_u16(&mut out, sni.offset - 2, new.len()) {
        return Err(overflow);
    }
    Ok(out)
}

/// Splits the first TLS record of a complete ClientHello into two records at
/// payload offset `at` (must satisfy `5 < at < 5 + record_len`). The second
/// record gets its own 5-byte header, so the output is 5 bytes longer. Only
/// meant for *fake* payloads (it changes the TCP stream length).
///
/// Bytes after the first record are copied unchanged.
pub fn split_record(payload: &[u8], at: usize) -> Result<Vec<u8>, ProtoError> {
    if !is_client_hello(payload) {
        return Err(rejection(payload));
    }
    let record_len = usize::from(be16(&payload[3..5]));
    let rec_end = RECORD_HEADER_LEN + record_len;
    let Some(record) = payload.get(..rec_end) else {
        return Err(ProtoError::Truncated);
    };
    if at <= RECORD_HEADER_LEN || at >= rec_end {
        return Err(ProtoError::Unsupported(
            "record split offset outside the record body",
        ));
    }
    let mut out = Vec::with_capacity(payload.len() + RECORD_HEADER_LEN);
    out.extend_from_slice(&record[..3]);
    put_u16(&mut out, at - RECORD_HEADER_LEN);
    out.extend_from_slice(&record[RECORD_HEADER_LEN..at]);
    out.extend_from_slice(&record[..3]);
    put_u16(&mut out, rec_end - at);
    out.extend_from_slice(&record[at..]);
    out.extend_from_slice(&payload[rec_end..]);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Parsing internals
// ---------------------------------------------------------------------------

/// ClientHello parse result plus the extra offsets [`replace_sni`] needs.
#[derive(Debug, Default)]
struct Parsed {
    info: ClientHelloInfo,
    /// Offset of the 2-byte extensions length field.
    ext_list_len_at: Option<usize>,
}

impl Parsed {
    fn remap(&mut self, f: impl Fn(usize) -> usize) {
        if let Some(sni) = self.info.sni.as_mut() {
            sni.offset = f(sni.offset);
            sni.ext_offset = f(sni.ext_offset);
        }
        self.ext_list_len_at = self.ext_list_len_at.map(&f);
    }
}

struct RecordParse {
    /// Offsets relative to the record payload.
    parsed: Parsed,
    /// The handshake message spans more than one record.
    fragmented: bool,
}

/// Error for a payload that fails [`is_client_hello`]: `Truncated` while
/// fewer than 6 bytes could still begin a ClientHello record.
fn rejection(payload: &[u8]) -> ProtoError {
    let could_start = match payload {
        [] => true,
        [t] => *t == CONTENT_TYPE_HANDSHAKE,
        [t, v, ..] => *t == CONTENT_TYPE_HANDSHAKE && *v == 3,
    };
    if payload.len() < 6 && could_start {
        ProtoError::Truncated
    } else {
        ProtoError::NotMatching("TLS ClientHello")
    }
}

fn parse_record(payload: &[u8]) -> Result<RecordParse, ProtoError> {
    if !is_client_hello(payload) {
        return Err(rejection(payload));
    }
    let record_version = be16(&payload[1..3]);
    let record_len = usize::from(be16(&payload[3..5]));
    if record_len == 0 {
        return Err(ProtoError::Malformed("TLS record length"));
    }
    let rec_end = RECORD_HEADER_LEN + record_len;
    let first = &payload[RECORD_HEADER_LEN..payload.len().min(rec_end)];
    let hs_total = first.get(1..4).map(|b| HANDSHAKE_HEADER_LEN + be24(b));
    let spills = hs_total.is_none_or(|t| t > record_len);

    let (mut parsed, fragmented) = if spills && payload.len() > rec_end {
        // The handshake message continues in the following record(s).
        let (buf, segments) = gather_fragments(payload);
        let mut parsed = parse_handshake(&buf)?;
        parsed.remap(|off| map_offset(&segments, off));
        (parsed, true)
    } else {
        let mut parsed = parse_handshake(first)?;
        parsed.remap(|off| off + RECORD_HEADER_LEN);
        (parsed, false)
    };
    parsed.info.record_version = record_version;
    parsed.info.record_len = record_len;
    Ok(RecordParse { parsed, fragmented })
}

/// Concatenates the bodies of consecutive handshake records until the first
/// handshake message is whole (or the payload ends). Returns the reassembled
/// bytes and `(handshake offset, payload offset)` for each fragment.
fn gather_fragments(payload: &[u8]) -> (Vec<u8>, Vec<(usize, usize)>) {
    let mut buf = Vec::with_capacity(payload.len());
    let mut segments = Vec::new();
    let mut want: Option<usize> = None;
    let mut pos = 0;
    while let Some(hdr) = payload.get(pos..pos + RECORD_HEADER_LEN) {
        let len = usize::from(be16(&hdr[3..5]));
        if hdr[0] != CONTENT_TYPE_HANDSHAKE || hdr[1] != 3 || len == 0 {
            break;
        }
        let start = pos + RECORD_HEADER_LEN;
        let end = start + len;
        let body = &payload[start..end.min(payload.len())];
        segments.push((buf.len(), start));
        buf.extend_from_slice(body);
        if want.is_none() {
            want = buf.get(1..4).map(|b| HANDSHAKE_HEADER_LEN + be24(b));
        }
        if want.is_some_and(|w| buf.len() >= w) || end > payload.len() {
            break;
        }
        pos = end;
    }
    (buf, segments)
}

/// Translates an offset in the reassembled handshake into a payload offset.
fn map_offset(segments: &[(usize, usize)], off: usize) -> usize {
    let idx = segments
        .partition_point(|&(h, _)| h <= off)
        .saturating_sub(1);
    segments.get(idx).map_or(off, |&(h, p)| p + (off - h))
}

/// Checks that `n` bytes at `pos` fit inside the declared container ending at
/// `end` (otherwise the message is malformed) and returns their end offset
/// when they were also captured (`avail` = number of available bytes).
#[inline]
fn span(
    pos: usize,
    n: usize,
    end: usize,
    avail: usize,
    what: &'static str,
) -> Result<Option<usize>, ProtoError> {
    match pos.checked_add(n) {
        Some(e) if e <= end => Ok((e <= avail).then_some(e)),
        _ => Err(ProtoError::Malformed(what)),
    }
}

/// Reads a `width`-byte big-endian integer at `pos` (see [`span`]).
#[inline]
fn int_at(
    msg: &[u8],
    pos: usize,
    width: usize,
    end: usize,
    what: &'static str,
) -> Result<Option<(usize, usize)>, ProtoError> {
    let Some(next) = span(pos, width, end, msg.len(), what)? else {
        return Ok(None);
    };
    let value = msg[pos..next]
        .iter()
        .fold(0usize, |acc, &b| (acc << 8) | usize::from(b));
    Ok(Some((value, next)))
}

/// Unwraps a bounds check; stops the current (truncation tolerant) parse
/// step successfully when the bytes are not captured.
macro_rules! avail {
    ($e:expr) => {
        match $e? {
            Some(v) => v,
            None => return Ok(()),
        }
    };
}

fn parse_handshake(msg: &[u8]) -> Result<Parsed, ProtoError> {
    match msg.first() {
        None => return Err(ProtoError::Truncated),
        Some(&HANDSHAKE_CLIENT_HELLO) => {}
        Some(_) => return Err(ProtoError::NotMatching("TLS ClientHello")),
    }
    let mut p = Parsed::default();
    let Some(len_bytes) = msg.get(1..HANDSHAKE_HEADER_LEN) else {
        return Ok(p);
    };
    let hs_len = be24(len_bytes);
    let end = HANDSHAKE_HEADER_LEN + hs_len;
    p.info.handshake_len = hs_len;
    p.info.complete = msg.len() >= end;
    parse_body(&msg[..msg.len().min(end)], end, &mut p)?;
    Ok(p)
}

/// Parses the ClientHello body. `msg` holds the captured bytes of the
/// message (header included), `end` is its declared end.
fn parse_body(msg: &[u8], end: usize, p: &mut Parsed) -> Result<(), ProtoError> {
    let avail = msg.len();
    // legacy_version + random
    let pos = avail!(span(
        HANDSHAKE_HEADER_LEN,
        2 + 32,
        end,
        avail,
        "TLS ClientHello"
    ));
    let (sid_len, next) = avail!(int_at(msg, pos, 1, end, "TLS ClientHello"));
    if sid_len > 32 {
        return Err(ProtoError::Malformed("TLS session id"));
    }
    let pos = avail!(span(next, sid_len, end, avail, "TLS session id"));
    let (cs_len, next) = avail!(int_at(msg, pos, 2, end, "TLS cipher suites"));
    let pos = avail!(span(next, cs_len, end, avail, "TLS cipher suites"));
    let (cm_len, next) = avail!(int_at(msg, pos, 1, end, "TLS compression methods"));
    let pos = avail!(span(next, cm_len, end, avail, "TLS compression methods"));
    if pos == end {
        return Ok(()); // no extensions at all (legal for TLS 1.2 hellos)
    }

    p.ext_list_len_at = Some(pos);
    let (ext_len, mut pos) = avail!(int_at(msg, pos, 2, end, "TLS extensions"));
    let ext_end = pos
        .checked_add(ext_len)
        .filter(|&e| e <= end)
        .ok_or(ProtoError::Malformed("TLS extensions"))?;
    while pos < ext_end {
        let ext_at = pos;
        let (ty, next) = avail!(int_at(msg, pos, 2, ext_end, "TLS extension"));
        if ty == usize::from(EXT_ENCRYPTED_CLIENT_HELLO) {
            p.info.has_ech = true;
        }
        let (len, data) = avail!(int_at(msg, next, 2, ext_end, "TLS extension"));
        let data_end = data
            .checked_add(len)
            .filter(|&e| e <= ext_end)
            .ok_or(ProtoError::Malformed("TLS extension"))?;
        if ty == usize::from(EXT_SERVER_NAME) && p.info.sni.is_none() {
            parse_server_name(msg, data, data_end, ext_at, &mut p.info)?;
        } else if ty == usize::from(EXT_ALPN) && p.info.alpn.is_empty() {
            parse_alpn(msg, data, data_end, &mut p.info)?;
        }
        if data_end > avail {
            return Ok(());
        }
        pos = data_end;
    }
    Ok(())
}

fn parse_server_name(
    msg: &[u8],
    start: usize,
    end: usize,
    ext_at: usize,
    info: &mut ClientHelloInfo,
) -> Result<(), ProtoError> {
    const WHAT: &str = "TLS server_name";
    let (list_len, mut pos) = avail!(int_at(msg, start, 2, end, WHAT));
    let list_end = pos
        .checked_add(list_len)
        .filter(|&e| e <= end)
        .ok_or(ProtoError::Malformed(WHAT))?;
    while pos < list_end {
        let (name_type, next) = avail!(int_at(msg, pos, 1, list_end, WHAT));
        let (name_len, name_at) = avail!(int_at(msg, next, 2, list_end, WHAT));
        let name_end = avail!(span(name_at, name_len, list_end, msg.len(), WHAT));
        if name_type == 0 {
            let name = &msg[name_at..name_end];
            if !name.is_empty() && name.iter().all(u8::is_ascii_graphic) {
                info.sni = Some(SniInfo {
                    host: ascii_lowercase(name),
                    offset: name_at,
                    len: name_len,
                    ext_offset: ext_at,
                });
            }
            return Ok(());
        }
        pos = name_end;
    }
    Ok(())
}

fn parse_alpn(
    msg: &[u8],
    start: usize,
    end: usize,
    info: &mut ClientHelloInfo,
) -> Result<(), ProtoError> {
    const WHAT: &str = "TLS ALPN";
    let (list_len, mut pos) = avail!(int_at(msg, start, 2, end, WHAT));
    let list_end = pos
        .checked_add(list_len)
        .filter(|&e| e <= end)
        .ok_or(ProtoError::Malformed(WHAT))?;
    while pos < list_end {
        let (len, name_at) = avail!(int_at(msg, pos, 1, list_end, WHAT));
        let name_end = avail!(span(name_at, len, list_end, msg.len(), WHAT));
        info.alpn
            .push(String::from_utf8_lossy(&msg[name_at..name_end]).into_owned());
        pos = name_end;
    }
    Ok(())
}

/// Lowercases ASCII bytes into a fresh `String` (callers pass ASCII only).
fn ascii_lowercase(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| char::from(b.to_ascii_lowercase()))
        .collect()
}

// ---------------------------------------------------------------------------
// Synthesis internals (shared with the QUIC fake builder)
// ---------------------------------------------------------------------------

/// Which transport the synthesized hello is meant for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Flavor<'a> {
    /// TLS over TCP: compat-mode session id, TLS 1.2 fallback suites,
    /// ALPN h2 + http/1.1.
    Tcp,
    /// TLS inside QUIC: no session id (RFC 9001 §8.4), TLS 1.3 only,
    /// ALPN h3 and the given encoded transport parameters.
    Quic { transport_params: &'a [u8] },
}

/// Parameters of a synthesized ClientHello handshake message.
#[derive(Debug, Clone)]
pub(crate) struct HelloTemplate<'a> {
    pub(crate) sni: &'a [u8],
    pub(crate) seed: u64,
    pub(crate) flavor: Flavor<'a>,
    /// Pad (padding extension) the handshake message, header included, to at
    /// least this many bytes.
    pub(crate) pad_handshake_to: Option<usize>,
}

const TCP_CIPHER_SUITES: [u16; 15] = [
    0x1301, 0x1302, 0x1303, // TLS 1.3 AEADs
    0xc02b, 0xc02f, 0xc02c, 0xc030, // ECDHE-{ECDSA,RSA} AES-GCM
    0xcca9, 0xcca8, // ECDHE ChaCha20-Poly1305
    0xc013, 0xc014, // ECDHE-RSA AES-CBC
    0x009c, 0x009d, 0x002f, 0x0035, // RSA fallbacks
];
const QUIC_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const SUPPORTED_GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018]; // x25519, P-256, P-384
const SIGNATURE_ALGORITHMS: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

/// Appends one extension; `body` writes its data.
fn put_ext(out: &mut Vec<u8>, ty: u16, body: impl FnOnce(&mut Vec<u8>)) {
    out.extend_from_slice(&ty.to_be_bytes());
    put_len16(out, body);
}

/// Writes a 2-byte length placeholder, runs `body`, then patches the length.
fn put_len16(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    let at = out.len();
    out.extend_from_slice(&[0, 0]);
    body(out);
    let len = out.len() - at - 2;
    patch_u16(out, at, len);
}

fn put_u16_list(out: &mut Vec<u8>, items: &[u16]) {
    put_len16(out, |o| {
        items
            .iter()
            .for_each(|v| o.extend_from_slice(&v.to_be_bytes()))
    });
}

/// Appends a complete ClientHello handshake message (4-byte header first).
pub(crate) fn write_hello(out: &mut Vec<u8>, t: &HelloTemplate<'_>) {
    let mut rng = SplitMix64::new(t.seed);
    let start = out.len();
    out.extend_from_slice(&[HANDSHAKE_CLIENT_HELLO, 0, 0, 0]);
    out.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    out.extend_from_slice(&rng.bytes::<32>());
    match t.flavor {
        Flavor::Tcp => {
            out.push(32);
            out.extend_from_slice(&rng.bytes::<32>());
            put_u16_list(out, &TCP_CIPHER_SUITES);
        }
        Flavor::Quic { .. } => {
            out.push(0);
            put_u16_list(out, &QUIC_CIPHER_SUITES);
        }
    }
    out.extend_from_slice(&[1, 0]); // compression: null only
    let key_share: [u8; 32] = rng.bytes();

    put_len16(out, |o| {
        if !t.sni.is_empty() {
            put_ext(o, EXT_SERVER_NAME, |o| {
                put_len16(o, |o| {
                    o.push(0); // host_name
                    put_u16(o, t.sni.len());
                    o.extend_from_slice(t.sni);
                });
            });
        }
        if matches!(t.flavor, Flavor::Tcp) {
            put_ext(o, EXT_EXTENDED_MASTER_SECRET, |_| {});
            put_ext(o, EXT_RENEGOTIATION_INFO, |o| o.push(0));
        }
        put_ext(o, EXT_SUPPORTED_GROUPS, |o| {
            put_u16_list(o, &SUPPORTED_GROUPS)
        });
        if matches!(t.flavor, Flavor::Tcp) {
            put_ext(o, EXT_EC_POINT_FORMATS, |o| o.extend_from_slice(&[1, 0]));
            put_ext(o, EXT_SESSION_TICKET, |_| {});
        }
        put_ext(o, EXT_ALPN, |o| {
            put_len16(o, |o| {
                let protocols: &[&[u8]] = match t.flavor {
                    Flavor::Tcp => &[b"h2", b"http/1.1"],
                    Flavor::Quic { .. } => &[b"h3"],
                };
                for p in protocols {
                    o.push(p.len() as u8);
                    o.extend_from_slice(p);
                }
            });
        });
        if matches!(t.flavor, Flavor::Tcp) {
            // OCSP status_request with empty responder list and extensions.
            put_ext(o, EXT_STATUS_REQUEST, |o| {
                o.extend_from_slice(&[1, 0, 0, 0, 0])
            });
        }
        put_ext(o, EXT_SIGNATURE_ALGORITHMS, |o| {
            put_u16_list(o, &SIGNATURE_ALGORITHMS)
        });
        if matches!(t.flavor, Flavor::Tcp) {
            put_ext(o, EXT_SCT, |_| {});
        }
        put_ext(o, EXT_KEY_SHARE, |o| {
            put_len16(o, |o| {
                o.extend_from_slice(&0x001d_u16.to_be_bytes());
                put_len16(o, |o| o.extend_from_slice(&key_share));
            });
        });
        put_ext(o, EXT_PSK_KEY_EXCHANGE_MODES, |o| {
            o.extend_from_slice(&[1, 1])
        }); // psk_dhe_ke
        put_ext(o, EXT_SUPPORTED_VERSIONS, |o| match t.flavor {
            Flavor::Tcp => o.extend_from_slice(&[4, 0x03, 0x04, 0x03, 0x03]),
            Flavor::Quic { .. } => o.extend_from_slice(&[2, 0x03, 0x04]),
        });
        if let Flavor::Quic { transport_params } = t.flavor {
            put_ext(o, EXT_QUIC_TRANSPORT_PARAMETERS, |o| {
                o.extend_from_slice(transport_params)
            });
        }
        if let Some(target) = t.pad_handshake_to {
            let written = o.len() - start;
            if written < target {
                let fill = target.saturating_sub(written + 4);
                put_ext(o, EXT_PADDING, |o| o.resize(o.len() + fill, 0));
            }
        }
    });
    let hs_len = out.len() - start - HANDSHAKE_HEADER_LEN;
    patch_u24(out, start + 1, hs_len);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(sni: &str, pad_to: Option<usize>) -> FakeClientHelloOptions {
        FakeClientHelloOptions {
            sni: sni.into(),
            seed: 7,
            pad_to,
        }
    }

    #[test]
    fn build_parses_back() {
        let hello = build_client_hello(&FakeClientHelloOptions::default());
        assert_eq!(hello.len(), 517);
        assert!(is_client_hello(&hello));
        let info = parse_client_hello(&hello).unwrap();
        assert!(info.complete);
        assert_eq!(info.record_version, 0x0301);
        assert_eq!(info.record_len, hello.len() - 5);
        assert_eq!(info.handshake_len, hello.len() - 9);
        assert_eq!(info.alpn, ["h2", "http/1.1"]);
        assert!(!info.has_ech);
        let sni = info.sni.unwrap();
        assert_eq!(sni.host, "www.google.com");
        assert_eq!(&hello[sni.offset..sni.offset + sni.len], b"www.google.com");
        assert_eq!(&hello[sni.ext_offset..sni.ext_offset + 2], &[0, 0]);
    }

    #[test]
    fn build_padding_and_limits() {
        for pad in [0, 1, 100, 300, 517, 518, 519, 520, 521, 1000, 1750] {
            let hello = build_client_hello(&opts("a.example", Some(pad)));
            assert!(hello.len() >= pad, "pad {pad} -> {}", hello.len());
            let info = parse_client_hello(&hello).unwrap();
            assert!(info.complete);
            assert_eq!(info.sni.unwrap().host, "a.example");
        }
        // Exact for reachable targets.
        assert_eq!(build_client_hello(&opts("a.example", Some(600))).len(), 600);
        let unpadded = build_client_hello(&opts("a.example", None));
        assert!(unpadded.len() < 517);
        // Clamped to the maximum TLS record.
        let huge = build_client_hello(&opts("a.example", Some(100_000)));
        assert_eq!(huge.len(), 5 + MAX_RECORD_LEN);
        assert!(parse_client_hello(&huge).unwrap().complete);
        // Long and empty names.
        let long = "x".repeat(10_000);
        let hello = build_client_hello(&opts(&long, Some(517)));
        assert_eq!(
            parse_client_hello(&hello).unwrap().sni.unwrap().len,
            MAX_FAKE_SNI_LEN
        );
        let hello = build_client_hello(&opts("", Some(517)));
        let info = parse_client_hello(&hello).unwrap();
        assert!(info.complete && info.sni.is_none());
    }

    #[test]
    fn seed_changes_random_parts_only() {
        let a = build_client_hello(&FakeClientHelloOptions {
            seed: 1,
            ..Default::default()
        });
        let b = build_client_hello(&FakeClientHelloOptions {
            seed: 2,
            ..Default::default()
        });
        assert_eq!(a.len(), b.len());
        assert_ne!(a, b);
        assert_eq!(a[..11], b[..11]);
        assert_eq!(
            a,
            build_client_hello(&FakeClientHelloOptions {
                seed: 1,
                ..Default::default()
            })
        );
    }

    #[test]
    fn sni_lowercased_and_validated() {
        let hello = build_client_hello(&opts("WWW.Example.COM", None));
        assert_eq!(
            parse_client_hello(&hello).unwrap().sni.unwrap().host,
            "www.example.com"
        );
        let hello = build_client_hello(&opts("bad host", None));
        assert!(parse_client_hello(&hello).unwrap().sni.is_none());
        let hello = build_client_hello(&opts("xn--80ak6aa92e.com", None));
        assert_eq!(
            parse_client_hello(&hello).unwrap().sni.unwrap().host,
            "xn--80ak6aa92e.com"
        );
    }

    #[test]
    fn header_errors() {
        assert_eq!(parse_client_hello(&[]), Err(ProtoError::Truncated));
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0, 10]),
            Err(ProtoError::Truncated)
        );
        assert_eq!(
            parse_client_hello(&[0x17, 3, 1]),
            Err(ProtoError::NotMatching("TLS ClientHello"))
        );
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0, 10, 2]),
            Err(ProtoError::NotMatching("TLS ClientHello"))
        );
        assert_eq!(
            parse_client_hello(b"GET / HTTP/1.1"),
            Err(ProtoError::NotMatching("TLS ClientHello"))
        );
        assert_eq!(
            parse_client_hello(&[0x16, 3, 1, 0, 0, 1]),
            Err(ProtoError::Malformed("TLS record length"))
        );
        // Six bytes are enough to report a (very) partial hello.
        let info = parse_client_hello(&[0x16, 3, 1, 2, 0, 1]).unwrap();
        assert!(!info.complete);
        assert_eq!(info.record_len, 0x200);
        assert_eq!(info.handshake_len, 0);
    }

    #[test]
    fn malformed_lengths() {
        let mut hello = build_client_hello(&opts("example.com", None));
        let ext_at = parse_record(&hello)
            .unwrap()
            .parsed
            .ext_list_len_at
            .unwrap();
        // Extensions length larger than the handshake.
        patch_u16(&mut hello, ext_at, 0xffff);
        assert_eq!(
            parse_client_hello(&hello),
            Err(ProtoError::Malformed("TLS extensions"))
        );
        // Session id longer than 32.
        let mut hello = build_client_hello(&opts("example.com", None));
        hello[5 + 4 + 34] = 33;
        assert_eq!(
            parse_client_hello(&hello),
            Err(ProtoError::Malformed("TLS session id"))
        );
    }

    #[test]
    fn handshake_only() {
        let hello = build_client_hello(&opts("hs.example", None));
        let info = parse_client_hello_handshake(&hello[5..]).unwrap();
        let sni = info.sni.unwrap();
        assert_eq!(sni.host, "hs.example");
        assert_eq!(
            &hello[5 + sni.offset..5 + sni.offset + sni.len],
            b"hs.example"
        );
        assert_eq!(info.record_len, 0);
        assert!(info.complete);
        assert_eq!(
            parse_client_hello_handshake(&[]),
            Err(ProtoError::Truncated)
        );
        assert_eq!(
            parse_client_hello_handshake(&[2, 0, 0, 0]),
            Err(ProtoError::NotMatching("TLS ClientHello"))
        );
        let partial = parse_client_hello_handshake(&[1, 0]).unwrap();
        assert!(!partial.complete && partial.sni.is_none());
    }

    #[test]
    fn quic_flavor() {
        let mut hs = Vec::new();
        write_hello(
            &mut hs,
            &HelloTemplate {
                sni: b"q.example",
                seed: 3,
                flavor: Flavor::Quic {
                    transport_params: &[1, 2, 0x40, 0x10],
                },
                pad_handshake_to: None,
            },
        );
        let info = parse_client_hello_handshake(&hs).unwrap();
        assert!(info.complete);
        assert_eq!(info.alpn, ["h3"]);
        assert_eq!(info.sni.unwrap().host, "q.example");
        assert_eq!(hs[4 + 34], 0, "QUIC hellos carry no legacy session id");
    }

    #[test]
    fn replace_sni_round_trip() {
        let hello = build_client_hello(&opts("short.example", Some(517)));
        for new in [
            "a.b",
            "short.example",
            "a-much-longer-hostname.example.org",
            &"y".repeat(300),
        ] {
            let out = replace_sni(&hello, new).unwrap();
            assert_eq!(out.len(), hello.len() + new.len() - "short.example".len());
            let info = parse_client_hello(&out).unwrap();
            assert!(info.complete);
            assert_eq!(info.record_len, out.len() - 5);
            assert_eq!(info.sni.unwrap().host, new);
            assert_eq!(info.alpn, ["h2", "http/1.1"]);
        }
        assert_eq!(
            replace_sni(&hello[..100], "x.com"),
            Err(ProtoError::Truncated)
        );
        assert!(matches!(
            replace_sni(&hello, ""),
            Err(ProtoError::Unsupported(_))
        ));
        let no_sni = build_client_hello(&opts("", None));
        assert!(matches!(
            replace_sni(&no_sni, "x.com"),
            Err(ProtoError::Unsupported(_))
        ));
        // Trailing bytes after the record survive.
        let mut with_tail = hello.clone();
        with_tail.extend_from_slice(b"tail");
        assert!(replace_sni(&with_tail, "x.com").unwrap().ends_with(b"tail"));
    }

    #[test]
    fn split_record_and_reassembly() {
        let hello = build_client_hello(&opts("split.example", Some(517)));
        let sni_at = parse_client_hello(&hello).unwrap().sni.unwrap().offset;
        for at in [6, 7, 9, 50, sni_at, sni_at + 3, hello.len() - 1] {
            let out = split_record(&hello, at).unwrap();
            assert_eq!(out.len(), hello.len() + 5);
            assert_eq!(usize::from(be16(&out[3..5])), at - 5);
            assert_eq!(&out[at..at + 3], &hello[..3]);
            assert_eq!(usize::from(be16(&out[at + 3..at + 5])), hello.len() - at);
            // The parser reassembles the fragmented hello.
            let info = parse_client_hello(&out).unwrap();
            assert!(info.complete, "split at {at}");
            assert_eq!(info.record_len, at - 5);
            let sni = info.sni.unwrap();
            assert_eq!(sni.host, "split.example");
            if at <= sni_at {
                assert_eq!(&out[sni.offset..sni.offset + sni.len], b"split.example");
            }
            // ... but refuses to rewrite it.
            assert!(matches!(
                replace_sni(&out, "x.com"),
                Err(ProtoError::Unsupported(_))
            ));
            // Truncated fragmented hellos never panic.
            for cut in 0..out.len() {
                let _ = parse_client_hello(&out[..cut]);
            }
        }
        assert!(matches!(
            split_record(&hello, 5),
            Err(ProtoError::Unsupported(_))
        ));
        assert!(matches!(
            split_record(&hello, hello.len()),
            Err(ProtoError::Unsupported(_))
        ));
        assert_eq!(split_record(&hello[..100], 50), Err(ProtoError::Truncated));
        assert_eq!(split_record(&[0x16, 3], 50), Err(ProtoError::Truncated));
        assert!(matches!(
            split_record(b"GET / HTTP/1.1\r\n", 7),
            Err(ProtoError::NotMatching(_))
        ));
    }

    #[test]
    fn map_offset_segments() {
        let segs = [(0, 5), (10, 20), (30, 45)];
        assert_eq!(map_offset(&segs, 0), 5);
        assert_eq!(map_offset(&segs, 9), 14);
        assert_eq!(map_offset(&segs, 10), 20);
        assert_eq!(map_offset(&segs, 31), 46);
    }
}
