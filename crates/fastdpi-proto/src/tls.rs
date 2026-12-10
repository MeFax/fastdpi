//! TLS record / ClientHello inspection and synthesis.
//!
//! Offset semantics: [`SniInfo`] offsets returned by [`parse_client_hello`]
//! are relative to the payload slice that was passed in, including the TLS
//! record header(s). When the ClientHello is spread over several TLS records
//! inside one payload (record-layer splitting), the record headers are
//! skipped transparently and offsets still point into the original payload.
//! A record header can then also sit *inside* a field: `SniInfo::offset`
//! is the first byte of the name, but `offset + len` is not its end. Use
//! [`ClientHelloInfo::sni_pos`] and [`ClientHelloInfo::sni_byte`] for
//! positions inside the name; they step over the headers listed in
//! [`ClientHelloInfo::record_headers`].

use crate::ProtoError;
use crate::rng::SplitMix64;
use crate::wire::{Reader, get_u16, get_u24, put_u16, put_u24, write_varint};

pub const CONTENT_TYPE_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

const RECORD_HEADER_LEN: usize = 5;
const HANDSHAKE_HEADER_LEN: usize = 4;
/// Largest TLSPlaintext fragment (RFC 8446 §5.1); anything longer would be
/// rejected by a real server, so fakes never exceed it.
const MAX_RECORD_LEN: usize = 1 << 14;
/// DNS names cannot be longer, so longer fake SNIs are cut here rather than
/// growing length fields past what a real client would ever send.
const MAX_FAKE_SNI_LEN: usize = 253;

const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

const GROUP_X25519: u16 = 0x001d;

/// Location of the server_name hostname inside the payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SniInfo {
    /// Hostname, lowercased, as ASCII (punycode stays punycode).
    pub host: String,
    /// Offset of the first hostname byte in the payload.
    pub offset: usize,
    /// Hostname length in bytes. With a record boundary inside the name the
    /// payload span is longer (see [`ClientHelloInfo::sni_pos`]).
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
    /// legacy_session_id; None when it lies beyond the available bytes.
    pub session_id: Option<SessionId>,
    /// Payload offsets of the 5-byte headers of the second and later TLS
    /// records that carry the hello (record-layer splitting), in order.
    /// Empty when the hello sits in one record, and for a bare handshake
    /// message. A field such as the server name may straddle one of them:
    /// use [`ClientHelloInfo::sni_pos`] and [`ClientHelloInfo::sni_byte`]
    /// rather than adding to [`SniInfo::offset`].
    pub record_headers: Vec<usize>,
}

impl ClientHelloInfo {
    /// Payload offset of the hello byte `n` bytes after the one at payload
    /// offset `at`, skipping the record headers in between.
    fn advance(&self, at: usize, n: usize) -> usize {
        let (mut pos, mut left) = (at, n);
        for &header in &self.record_headers {
            if header < pos {
                continue;
            }
            if header > pos.saturating_add(left) {
                break;
            }
            left -= header - pos;
            pos = header + RECORD_HEADER_LEN;
        }
        pos.saturating_add(left)
    }

    /// Payload offset of byte `i` of the server name (`i < len`). None
    /// without a server name or past its end.
    pub fn sni_byte(&self, i: usize) -> Option<usize> {
        let sni = self.sni.as_ref().filter(|s| i < s.len)?;
        Some(self.advance(sni.offset, i))
    }

    /// Payload position in front of byte `i` of the server name, as a split
    /// position: `0` is its first byte, `len` just past its last byte. When
    /// a record header falls between bytes `i - 1` and `i`, the position is
    /// in front of the header, so it still cuts the name between those two
    /// bytes. None without a server name or past `len`.
    pub fn sni_pos(&self, i: usize) -> Option<usize> {
        let sni = self.sni.as_ref().filter(|s| i <= s.len)?;
        Some(if i == 0 { sni.offset } else { self.advance(sni.offset, i - 1) + 1 })
    }
}

/// A TLS `legacy_session_id`: 0 to 32 bytes (RFC 8446 §4.1.2), kept inline
/// so it can be copied and compared without allocating.
///
/// A TLS 1.3 server echoes the client's value in its ServerHello, so it
/// tells which of several ClientHellos the server answered.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SessionId {
    len: u8,
    bytes: [u8; SessionId::MAX_LEN],
}

impl SessionId {
    /// Longest session id the protocol allows.
    pub const MAX_LEN: usize = 32;

    /// None when `bytes` is longer than [`SessionId::MAX_LEN`].
    pub fn new(bytes: &[u8]) -> Option<SessionId> {
        let mut id = SessionId { len: u8::try_from(bytes.len()).ok()?, bytes: [0; Self::MAX_LEN] };
        id.bytes.get_mut(..bytes.len())?.copy_from_slice(bytes);
        Some(id)
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or_default()
    }

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl std::fmt::Debug for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionId(")?;
        self.as_bytes().iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        f.write_str(")")
    }
}

/// Parsed view of a ServerHello carried in a TLS record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerHelloInfo {
    /// Record layer version (e.g. 0x0303).
    pub record_version: u16,
    /// `legacy_version` of the message (0x0303 for TLS 1.2 and 1.3).
    pub legacy_version: u16,
    /// `legacy_session_id_echo`. A TLS 1.3 server always echoes the
    /// session id of the ClientHello it answers; a TLS 1.2 server echoes it
    /// only when it resumes that session, and otherwise sends its own (or
    /// none).
    pub session_id: SessionId,
    /// Chosen cipher suite, when captured.
    pub cipher_suite: Option<u16>,
    /// Version picked through supported_versions (0x0304 = TLS 1.3), when
    /// that extension is present and captured.
    pub selected_version: Option<u16>,
    /// The special random of a HelloRetryRequest (RFC 8446 §4.1.3).
    pub hello_retry_request: bool,
}

/// `random` of a HelloRetryRequest: SHA-256 of "HelloRetryRequest".
const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Cheap header test: record type 0x16, version major 3, handshake type 1.
/// Requires at least 6 bytes.
pub fn is_client_hello(payload: &[u8]) -> bool {
    matches!(payload, [CONTENT_TYPE_HANDSHAKE, 3, _, _, _, HANDSHAKE_CLIENT_HELLO, ..])
}

/// Length of a ChangeCipherSpec record: a 5-byte header and the single
/// byte 1 (RFC 8446 §5, RFC 5246 §7.1).
pub const CHANGE_CIPHER_SPEC_RECORD_LEN: usize = 6;
/// Most ChangeCipherSpec records [`client_hello_offset`] looks past.
const MAX_LEADING_RECORDS: usize = 4;

/// Whether `payload` starts with a whole ChangeCipherSpec record.
pub fn is_change_cipher_spec(payload: &[u8]) -> bool {
    matches!(payload, [CONTENT_TYPE_CHANGE_CIPHER_SPEC, 3, _, 0, 1, 1, ..])
}

/// Where a ClientHello record starts in `payload` (cheap header test, as
/// [`is_client_hello`]): 0 when the payload starts with one, or the length
/// of the whole ChangeCipherSpec records in front of it. A TLS 1.3 client in
/// middlebox compatibility mode sends such a record right before its second
/// ClientHello (the answer to a HelloRetryRequest, RFC 8446 §D.4), often in
/// the same segment. At most a few records are looked past; None when no
/// ClientHello follows them.
///
/// Offsets that [`parse_client_hello`] reports for `&payload[offset..]` are
/// relative to that slice, so the hello's own positions count from its
/// first byte, not from the payload's.
pub fn client_hello_offset(payload: &[u8]) -> Option<usize> {
    hello_behind_records(payload, is_client_hello)
}

/// Like [`client_hello_offset`], but also where a ClientHello may start
/// once more bytes arrive: a payload that ends inside the first 6 bytes
/// of a handshake record (type 0x16, then version major 3), possibly
/// behind whole ChangeCipherSpec records. A client can send its hello in
/// tiny segments, so such a first segment may still start a hello; at
/// least one byte of the record must be there.
pub fn client_hello_start(payload: &[u8]) -> Option<usize> {
    hello_behind_records(payload, |rest| {
        is_client_hello(rest)
            || matches!(rest, [CONTENT_TYPE_HANDSHAKE] | [CONTENT_TYPE_HANDSHAKE, 3, ..] if rest.len() < 6)
    })
}

/// Like [`client_hello_offset`], for a hello right after the client's first
/// one: only the second ClientHello of a TLS 1.3 handshake (the answer to a
/// HelloRetryRequest) comes there, and its header is checked as far as the
/// bytes go: its `legacy_version` is 0x0303 (RFC 8446 §4.1.2) and its
/// handshake length below 64 KiB.
///
/// Unlike a first hello ([`client_hello_start`]), the first 6 bytes (the
/// record header and the handshake type) must be there: a client writes
/// its second hello in one piece, and a lone `0x16` after the first hello
/// would otherwise be waited for as a hello.
///
/// A TLS 1.2 client resuming a session sends its ChangeCipherSpec and
/// encrypted Finished at that place instead: a handshake record whose first
/// encrypted byte is 1 about one time in 256 (ChaCha20, CBC). The header
/// test takes such a record for a hello one time in 2^24 of those.
pub fn second_client_hello_start(payload: &[u8]) -> Option<usize> {
    let at = client_hello_offset(payload)?;
    let hello = payload.get(at..)?;
    let expect = |i: usize, value: u8| hello.get(i).is_none_or(|&b| b == value);
    // The handshake length's high byte, then legacy_version.
    (expect(6, 0) && expect(9, 3) && expect(10, 3)).then_some(at)
}

/// Offset of the first record `hello` accepts, behind at most
/// [`MAX_LEADING_RECORDS`] whole ChangeCipherSpec records.
fn hello_behind_records(payload: &[u8], hello: impl Fn(&[u8]) -> bool) -> Option<usize> {
    let mut at = 0;
    for _ in 0..=MAX_LEADING_RECORDS {
        let rest = payload.get(at..)?;
        if hello(rest) {
            return Some(at);
        }
        if !is_change_cipher_spec(rest) {
            return None;
        }
        at += CHANGE_CIPHER_SPEC_RECORD_LEN;
    }
    None
}

/// Cheap header test for a ServerHello record (type 0x16, version 3.x, hs 2).
pub fn is_server_hello(payload: &[u8]) -> bool {
    matches!(payload, [CONTENT_TYPE_HANDSHAKE, 3, _, _, _, HANDSHAKE_SERVER_HELLO, ..])
}

/// Parses a ServerHello that starts at offset 0 of `payload` (TLS record
/// header first), as the server's first segment carries it.
///
/// Only the first record is read: in TLS 1.3 the encrypted rest of the
/// server's flight follows in further records of the same segment. The
/// session id must be captured ([`ProtoError::Truncated`] otherwise); the
/// fields after it are filled in as far as the bytes go.
pub fn parse_server_hello(payload: &[u8]) -> Result<ServerHelloInfo, ProtoError> {
    if !is_server_hello(payload) {
        let consistent =
            payload.first().is_none_or(|&b| b == CONTENT_TYPE_HANDSHAKE) && payload.get(1).is_none_or(|&b| b == 3);
        return Err(if payload.len() < 6 && consistent {
            ProtoError::Truncated
        } else {
            ProtoError::NotMatching("TLS ServerHello")
        });
    }
    let record_version = get_u16(payload, 1).ok_or(ProtoError::Truncated)?;
    let record_len = usize::from(get_u16(payload, 3).ok_or(ProtoError::Truncated)?);
    if record_len == 0 {
        return Err(ProtoError::Malformed("TLS record"));
    }
    let record_end = RECORD_HEADER_LEN.saturating_add(record_len).min(payload.len());
    let msg = payload.get(RECORD_HEADER_LEN..record_end).unwrap_or_default();
    let body_len = get_u24(msg, 1).ok_or(ProtoError::Truncated)?;
    let mut r = Reader::new(msg, HANDSHAKE_HEADER_LEN, HANDSHAKE_HEADER_LEN + body_len);
    let legacy_version = r.u16("ServerHello")?.ok_or(ProtoError::Truncated)?;
    let random = r.array::<32>("ServerHello")?.ok_or(ProtoError::Truncated)?;
    let session_id_len = r.u8("ServerHello session id")?.ok_or(ProtoError::Truncated)?;
    if usize::from(session_id_len) > SessionId::MAX_LEN {
        return Err(ProtoError::Malformed("ServerHello session id"));
    }
    let session_id = r.take(usize::from(session_id_len), "ServerHello session id")?.ok_or(ProtoError::Truncated)?;
    let mut info = ServerHelloInfo {
        record_version,
        legacy_version,
        session_id: SessionId::new(session_id).ok_or(ProtoError::Malformed("ServerHello session id"))?,
        hello_retry_request: random == HELLO_RETRY_REQUEST_RANDOM,
        ..ServerHelloInfo::default()
    };
    info.cipher_suite = r.u16("ServerHello cipher suite")?;
    if info.cipher_suite.is_none() || r.u8("ServerHello compression method")?.is_none() || r.at_limit() {
        return Ok(info);
    }
    let Some(block_len) = r.u16("ServerHello extensions")? else {
        return Ok(info);
    };
    let mut exts = r.sub(usize::from(block_len), "ServerHello extensions")?;
    while !exts.at_limit() {
        let (Some(ext_type), Some(ext_len)) = (exts.u16("TLS extension")?, exts.u16("TLS extension")?) else {
            break;
        };
        let mut data = exts.sub(usize::from(ext_len), "TLS extension")?;
        if ext_type == EXT_SUPPORTED_VERSIONS && ext_len == 2 && info.selected_version.is_none() {
            info.selected_version = data.u16("supported_versions")?;
        }
    }
    Ok(info)
}

/// Parses a ClientHello that starts at offset 0 of `payload` (TLS record
/// header first). Tolerates truncation after the record header: fields that
/// are not fully available are left empty / `None` and `complete` is false.
///
/// A payload shorter than 6 bytes that could still be the start of a
/// ClientHello yields [`ProtoError::Truncated`]. When the handshake message
/// continues in further handshake records of the same payload, they are
/// reassembled; `record_version` and `record_len` describe the first record.
pub fn parse_client_hello(payload: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    let record = RecordHeader::parse(payload)?;
    let handshake = Handshake::gather(payload, record.len)?;
    let parsed = parse_message(handshake.bytes())?;
    let mut info = parsed.info;
    info.record_version = record.version;
    info.record_len = record.len;
    if let Some(sni) = info.sni.as_mut() {
        sni.offset = handshake.payload_offset(sni.offset);
        sni.ext_offset = handshake.payload_offset(sni.ext_offset);
    }
    info.record_headers = handshake.record_headers();
    Ok(info)
}

/// Parses a bare ClientHello handshake message (starting with the 4-byte
/// handshake header, no record layer), e.g. from QUIC CRYPTO frames. Offsets
/// in the result are relative to `msg`.
///
/// `record_version` and `record_len` are 0 since there is no record layer.
pub fn parse_client_hello_handshake(msg: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    match msg.first() {
        None => Err(ProtoError::Truncated),
        Some(&HANDSHAKE_CLIENT_HELLO) => Ok(parse_message(msg)?.info),
        Some(_) => Err(ProtoError::NotMatching("TLS ClientHello")),
    }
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
        Self { sni: "www.google.com".into(), seed: 0, pad_to: Some(517) }
    }
}

/// Builds a realistic, syntactically valid TLS 1.3 ClientHello record (like a
/// modern browser: GREASE-free, x25519 key share, ALPN h2/http1.1, SNI).
/// `parse_client_hello` on the output must round-trip the SNI.
///
/// An empty `sni` omits the server_name extension; a longer one than a DNS
/// name can be (253 bytes) is cut. `pad_to` is capped at the largest legal
/// record (5 + 16384 bytes).
pub fn build_client_hello(opts: &FakeClientHelloOptions) -> Vec<u8> {
    let message = build_hello_message(&opts.sni, opts.seed, HelloFlavor::Tcp { pad_to: opts.pad_to });
    let mut out = Vec::with_capacity(RECORD_HEADER_LEN + message.len());
    out.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, 0x03, 0x01]);
    // The builder keeps the message under MAX_RECORD_LEN, so this fits.
    out.extend_from_slice(&u16::try_from(message.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&message);
    out
}

/// Returns a copy of a complete ClientHello record with the SNI hostname
/// replaced by `new_host`; all enclosing length fields are fixed. Used to make
/// fakes that look exactly like the real hello except for the server name.
///
/// The whole ClientHello must sit in the first record (otherwise
/// [`ProtoError::Unsupported`]); bytes after it are copied unchanged. Fails
/// with `Unsupported` when the hello has no server_name, `new_host` is empty,
/// or the result would exceed the maximum record size.
pub fn replace_sni(payload: &[u8], new_host: &str) -> Result<Vec<u8>, ProtoError> {
    let record = RecordHeader::parse(payload)?;
    let record_end = RECORD_HEADER_LEN + record.len;
    let msg = payload.get(RECORD_HEADER_LEN..record_end).ok_or(ProtoError::Truncated)?;
    let parsed = parse_message(msg)?;
    if !parsed.info.complete {
        return Err(ProtoError::Unsupported("ClientHello spans several TLS records"));
    }
    let sni = parsed.info.sni.ok_or(ProtoError::Unsupported("ClientHello without server_name"))?;
    let ext_block = parsed.ext_block.ok_or(ProtoError::Malformed("ClientHello extensions"))?;
    if new_host.is_empty() {
        return Err(ProtoError::Unsupported("empty server name"));
    }

    let new_len = new_host.len();
    let resize = |old: usize| (old + new_len).checked_sub(sni.len).ok_or(ProtoError::Malformed("ClientHello lengths"));
    let new_record_len = resize(record.len)?;
    if new_record_len > MAX_RECORD_LEN {
        return Err(ProtoError::Unsupported("server name too long for one TLS record"));
    }

    // Every length field that encloses the hostname, as (payload offset,
    // width in bytes, current value). They all precede the hostname, so their
    // offsets are the same in the output.
    let at = |msg_offset: usize| RECORD_HEADER_LEN + msg_offset;
    let ext_offset = at(sni.ext_offset);
    let read16 = |offset: usize| get_u16(payload, offset).map(usize::from).ok_or(ProtoError::Truncated);
    let fields = [
        (3, 2, record.len),
        (at(1), 3, parsed.info.handshake_len),
        (at(ext_block), 2, read16(at(ext_block))?),
        (ext_offset + 2, 2, read16(ext_offset + 2)?),
        (ext_offset + 4, 2, read16(ext_offset + 4)?),
    ];

    let host_start = at(sni.offset);
    let host_end = host_start + sni.len;
    let head = payload.get(..host_start).ok_or(ProtoError::Truncated)?;
    let tail = payload.get(host_end..).ok_or(ProtoError::Truncated)?;
    let mut out = Vec::with_capacity(head.len() + new_len + tail.len());
    out.extend_from_slice(head);
    out.extend_from_slice(new_host.as_bytes());
    out.extend_from_slice(tail);

    let overflow = ProtoError::Unsupported("server name too long");
    for (offset, width, value) in fields {
        let value = resize(value)?;
        let written = if width == 3 { put_u24(&mut out, offset, value) } else { put_u16(&mut out, offset, value) };
        written.ok_or(overflow.clone())?;
    }
    put_u16(&mut out, host_start - 2, new_len).ok_or(overflow)?;
    Ok(out)
}

/// Splits the first TLS record of a complete ClientHello into two records at
/// payload offset `at` (must satisfy `5 < at < 5 + record_len`). The second
/// record gets its own 5-byte header, so the output is 5 bytes longer. Only
/// meant for *fake* payloads (it changes the TCP stream length).
///
/// Only the first record has to be complete; anything after it is copied
/// unchanged. An `at` outside the allowed range is [`ProtoError::Unsupported`].
pub fn split_record(payload: &[u8], at: usize) -> Result<Vec<u8>, ProtoError> {
    let record = RecordHeader::parse(payload)?;
    let record_end = RECORD_HEADER_LEN + record.len;
    if payload.len() < record_end {
        return Err(ProtoError::Truncated);
    }
    if at <= RECORD_HEADER_LEN || at >= record_end {
        return Err(ProtoError::Unsupported("split position outside the first TLS record"));
    }
    let (head, tail) = payload.split_at_checked(at).ok_or(ProtoError::Truncated)?;
    let mut out = Vec::with_capacity(payload.len() + RECORD_HEADER_LEN);
    out.extend_from_slice(head);
    let [hi, lo] = record.version.to_be_bytes();
    out.extend_from_slice(&[CONTENT_TYPE_HANDSHAKE, hi, lo, 0, 0]);
    out.extend_from_slice(tail);
    put_u16(&mut out, 3, at - RECORD_HEADER_LEN).ok_or(ProtoError::Truncated)?;
    put_u16(&mut out, at + 3, record_end - at).ok_or(ProtoError::Truncated)?;
    Ok(out)
}

/// The fixed part of the first TLS record.
#[derive(Debug, Clone, Copy)]
struct RecordHeader {
    version: u16,
    len: usize,
}

impl RecordHeader {
    fn parse(payload: &[u8]) -> Result<Self, ProtoError> {
        if !is_client_hello(payload) {
            // A short prefix that agrees with a ClientHello so far may still
            // become one once more bytes arrive.
            let short = payload.len() < 6;
            let consistent =
                payload.first().is_none_or(|&b| b == CONTENT_TYPE_HANDSHAKE) && payload.get(1).is_none_or(|&b| b == 3);
            return Err(if short && consistent {
                ProtoError::Truncated
            } else {
                ProtoError::NotMatching("TLS ClientHello")
            });
        }
        let version = get_u16(payload, 1).ok_or(ProtoError::Truncated)?;
        let len = usize::from(get_u16(payload, 3).ok_or(ProtoError::Truncated)?);
        if len == 0 {
            return Err(ProtoError::Malformed("TLS record"));
        }
        Ok(Self { version, len })
    }
}

/// Where a run of handshake bytes sits in the payload.
#[derive(Debug, Clone, Copy)]
struct Segment {
    msg_start: usize,
    payload_start: usize,
}

/// The ClientHello handshake bytes available in a payload.
enum Handshake<'a> {
    /// Everything available is in the first record (the common case; no copy).
    Single(&'a [u8]),
    /// The message continues across records and was copied together.
    Gathered { bytes: Vec<u8>, segments: Vec<Segment> },
}

impl<'a> Handshake<'a> {
    fn gather(payload: &'a [u8], first_len: usize) -> Result<Self, ProtoError> {
        let first_end = RECORD_HEADER_LEN + first_len;
        let first = payload.get(RECORD_HEADER_LEN..first_end.min(payload.len())).unwrap_or_default();
        let whole = message_len(first).is_some_and(|n| first.len() >= n);
        if whole || first_end >= payload.len() {
            return Ok(Handshake::Single(first));
        }

        let mut bytes = first.to_vec();
        let mut segments = vec![Segment { msg_start: 0, payload_start: RECORD_HEADER_LEN }];
        let mut pos = first_end;
        while !message_len(&bytes).is_some_and(|n| bytes.len() >= n) {
            // Anything but another handshake record means the hello is cut
            // off here; report what we have.
            let Some([CONTENT_TYPE_HANDSHAKE, 3, _, hi, lo]) =
                payload.get(pos..pos + RECORD_HEADER_LEN).and_then(|h| <[u8; 5]>::try_from(h).ok())
            else {
                break;
            };
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            if len == 0 {
                return Err(ProtoError::Malformed("TLS record"));
            }
            let start = pos + RECORD_HEADER_LEN;
            let end = start + len;
            let fragment = payload.get(start..end.min(payload.len())).unwrap_or_default();
            segments.push(Segment { msg_start: bytes.len(), payload_start: start });
            bytes.extend_from_slice(fragment);
            if end >= payload.len() {
                break;
            }
            pos = end;
        }
        Ok(Handshake::Gathered { bytes, segments })
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Handshake::Single(bytes) => bytes,
            Handshake::Gathered { bytes, .. } => bytes,
        }
    }

    /// Payload offsets of the headers of the records after the first.
    fn record_headers(&self) -> Vec<usize> {
        match self {
            Handshake::Single(_) => Vec::new(),
            Handshake::Gathered { segments, .. } => {
                segments.iter().skip(1).map(|s| s.payload_start - RECORD_HEADER_LEN).collect()
            }
        }
    }

    /// Maps the offset of a byte inside the handshake message to the
    /// payload. Only the byte itself is mapped: a span starting there may
    /// cross into the next record (see [`ClientHelloInfo::record_headers`]).
    fn payload_offset(&self, msg_offset: usize) -> usize {
        match self {
            Handshake::Single(_) => RECORD_HEADER_LEN + msg_offset,
            Handshake::Gathered { segments, .. } => segments
                .iter()
                .rev()
                .find(|s| s.msg_start <= msg_offset)
                .map_or(RECORD_HEADER_LEN + msg_offset, |s| s.payload_start + (msg_offset - s.msg_start)),
        }
    }
}

/// Total length (header included) declared by a handshake message prefix.
fn message_len(msg: &[u8]) -> Option<usize> {
    get_u24(msg, 1).map(|len| HANDSHAKE_HEADER_LEN + len)
}

/// ClientHello fields, with offsets relative to the handshake message.
#[derive(Debug, Default)]
struct Parsed {
    info: ClientHelloInfo,
    /// Offset of the 2-byte length of the extensions block.
    ext_block: Option<usize>,
}

/// Walks a ClientHello handshake message (type byte already checked by the
/// caller). Stops quietly where the captured bytes end; fails only when the
/// message contradicts its own length fields.
fn parse_message(msg: &[u8]) -> Result<Parsed, ProtoError> {
    let mut p = Parsed::default();
    let Some(body_len) = get_u24(msg, 1) else {
        return Ok(p);
    };
    let end = HANDSHAKE_HEADER_LEN + body_len;
    p.info.handshake_len = body_len;
    p.info.complete = msg.len() >= end;

    let mut r = Reader::new(msg, HANDSHAKE_HEADER_LEN, end);
    // legacy_version + random
    if r.take(2 + 32, "ClientHello")?.is_none() {
        return Ok(p);
    }
    let Some(session_id_len) = r.u8("ClientHello")? else {
        return Ok(p);
    };
    if session_id_len > 32 {
        return Err(ProtoError::Malformed("ClientHello session id"));
    }
    let Some(session_id) = r.take(usize::from(session_id_len), "ClientHello session id")? else {
        return Ok(p);
    };
    p.info.session_id = SessionId::new(session_id);
    let Some(suites_len) = r.u16("ClientHello cipher suites")? else {
        return Ok(p);
    };
    if suites_len == 0 || suites_len % 2 != 0 {
        return Err(ProtoError::Malformed("ClientHello cipher suites"));
    }
    if r.take(usize::from(suites_len), "ClientHello cipher suites")?.is_none() {
        return Ok(p);
    }
    let Some(compression_len) = r.u8("ClientHello compression methods")? else {
        return Ok(p);
    };
    if compression_len == 0 {
        return Err(ProtoError::Malformed("ClientHello compression methods"));
    }
    if r.take(usize::from(compression_len), "ClientHello compression methods")?.is_none() {
        return Ok(p);
    }
    if r.at_limit() {
        // A TLS 1.2-style hello without extensions.
        return Ok(p);
    }

    p.ext_block = Some(r.pos());
    let Some(block_len) = r.u16("ClientHello extensions")? else {
        return Ok(p);
    };
    let mut exts = r.sub(usize::from(block_len), "ClientHello extensions")?;
    let (mut seen_sni, mut seen_alpn) = (false, false);
    while !exts.at_limit() {
        let ext_offset = exts.pos();
        let Some(ext_type) = exts.u16("TLS extension")? else {
            return Ok(p);
        };
        if ext_type == EXT_ENCRYPTED_CLIENT_HELLO {
            p.info.has_ech = true;
        }
        let Some(ext_len) = exts.u16("TLS extension")? else {
            return Ok(p);
        };
        let data = exts.sub(usize::from(ext_len), "TLS extension")?;
        // Duplicate extensions are illegal (RFC 8446 §4.2) and servers
        // reject them, so only the first of each kind is read.
        match ext_type {
            EXT_SERVER_NAME if !seen_sni => {
                seen_sni = true;
                p.info.sni = parse_server_name(data, ext_offset)?;
            }
            EXT_ALPN if !seen_alpn => {
                seen_alpn = true;
                p.info.alpn = parse_alpn(data)?;
            }
            _ => {}
        }
    }
    Ok(p)
}

/// First host_name entry of a server_name extension body.
fn parse_server_name(mut data: Reader<'_>, ext_offset: usize) -> Result<Option<SniInfo>, ProtoError> {
    let Some(list_len) = data.u16("server_name")? else {
        return Ok(None);
    };
    let mut list = data.sub(usize::from(list_len), "server_name list")?;
    while !list.at_limit() {
        let Some(name_type) = list.u8("server_name")? else {
            return Ok(None);
        };
        let Some(name_len) = list.u16("server_name")? else {
            return Ok(None);
        };
        let offset = list.pos();
        let Some(name) = list.take(usize::from(name_len), "server_name")? else {
            return Ok(None);
        };
        if name_type == 0 {
            return Ok(ascii_host(name).map(|host| SniInfo { host, offset, len: name.len(), ext_offset }));
        }
    }
    Ok(None)
}

/// Lowercased hostname if `name` is non-empty printable ASCII. Anything else
/// cannot match a hostlist entry and is treated as "no SNI".
fn ascii_host(name: &[u8]) -> Option<String> {
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    Some(name.iter().map(|b| char::from(b.to_ascii_lowercase())).collect())
}

/// Protocol names of an ALPN extension body that are fully captured.
fn parse_alpn(mut data: Reader<'_>) -> Result<Vec<String>, ProtoError> {
    let mut names = Vec::new();
    let Some(list_len) = data.u16("ALPN")? else {
        return Ok(names);
    };
    let mut list = data.sub(usize::from(list_len), "ALPN list")?;
    while !list.at_limit() {
        let Some(len) = list.u8("ALPN")? else {
            break;
        };
        let Some(name) = list.take(usize::from(len), "ALPN")? else {
            break;
        };
        if !name.is_empty() {
            names.push(String::from_utf8_lossy(name).into_owned());
        }
    }
    Ok(names)
}

/// Which client the synthetic hello imitates.
#[derive(Debug, Clone, Copy)]
pub(crate) enum HelloFlavor<'a> {
    /// Browser over TCP: TLS 1.2 fallbacks, middlebox-compat session id,
    /// optional padding extension.
    Tcp { pad_to: Option<usize> },
    /// Browser over QUIC: TLS 1.3 only, empty session id (RFC 9001 §8.4),
    /// h3 and QUIC transport parameters.
    Quic { scid: &'a [u8] },
}

/// Builds a ClientHello handshake message (no record header).
pub(crate) fn build_hello_message(sni: &str, seed: u64, flavor: HelloFlavor<'_>) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    let host = sni.as_bytes().get(..MAX_FAKE_SNI_LEN).unwrap_or(sni.as_bytes());
    let tcp = matches!(flavor, HelloFlavor::Tcp { .. });

    let mut body = Writer::default();
    body.u16(0x0303);
    body.bytes(&rng.array::<32>());
    if tcp {
        body.u8(32);
        body.bytes(&rng.array::<32>());
    } else {
        body.u8(0);
    }
    body.block16(|w| {
        let suites: &[u16] = if tcp {
            &[
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d,
                0x002f, 0x0035,
            ]
        } else {
            &[0x1301, 0x1302, 0x1303]
        };
        suites.iter().for_each(|&s| w.u16(s));
    });
    body.bytes(&[1, 0]); // compression: null only

    let mut exts = Writer::default();
    if !host.is_empty() {
        exts.extension(EXT_SERVER_NAME, |w| {
            w.block16(|w| {
                w.u8(0);
                w.block16(|w| w.bytes(host));
            });
        });
    }
    if tcp {
        exts.extension(EXT_EXTENDED_MASTER_SECRET, |_| {});
        exts.extension(EXT_RENEGOTIATION_INFO, |w| w.u8(0));
    }
    exts.extension(EXT_SUPPORTED_GROUPS, |w| {
        w.block16(|w| [GROUP_X25519, 0x0017, 0x0018].iter().for_each(|&g| w.u16(g)));
    });
    if tcp {
        exts.extension(EXT_EC_POINT_FORMATS, |w| w.bytes(&[1, 0]));
        exts.extension(EXT_SESSION_TICKET, |_| {});
    }
    exts.extension(EXT_ALPN, |w| {
        let protocols: &[&[u8]] = if tcp { &[b"h2", b"http/1.1"] } else { &[b"h3"] };
        w.block16(|w| {
            for proto in protocols {
                w.block8(|w| w.bytes(proto));
            }
        });
    });
    if tcp {
        exts.extension(EXT_STATUS_REQUEST, |w| w.bytes(&[1, 0, 0, 0, 0]));
    }
    exts.extension(EXT_SIGNATURE_ALGORITHMS, |w| {
        w.block16(|w| {
            [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601].iter().for_each(|&s| w.u16(s));
        });
    });
    if tcp {
        exts.extension(EXT_SCT, |_| {});
    }
    let mut key = rng.array::<32>();
    if let Some(last) = key.last_mut() {
        // X25519 public keys are 255-bit; a set top bit would stand out.
        *last &= 0x7F;
    }
    exts.extension(EXT_KEY_SHARE, |w| {
        w.block16(|w| {
            w.u16(GROUP_X25519);
            w.block16(|w| w.bytes(&key));
        });
    });
    exts.extension(EXT_PSK_KEY_EXCHANGE_MODES, |w| w.bytes(&[1, 1]));
    exts.extension(EXT_SUPPORTED_VERSIONS, |w| {
        w.block8(|w| {
            w.u16(0x0304);
            if tcp {
                w.u16(0x0303);
            }
        });
    });
    exts.extension(EXT_COMPRESS_CERTIFICATE, |w| w.bytes(&[2, 0x00, 0x02]));
    if let HelloFlavor::Quic { scid } = flavor {
        exts.extension(EXT_QUIC_TRANSPORT_PARAMETERS, |w| quic_transport_parameters(w, scid));
    }
    if let HelloFlavor::Tcp { pad_to: Some(pad_to) } = flavor {
        let pad_to = pad_to.min(RECORD_HEADER_LEN + MAX_RECORD_LEN);
        // record header + handshake header + body + extensions length field
        let unpadded = RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN + body.0.len() + 2 + exts.0.len();
        if unpadded < pad_to {
            let fill = pad_to.saturating_sub(unpadded + 4);
            exts.extension(EXT_PADDING, |w| w.0.resize(w.0.len() + fill, 0));
        }
    }
    body.block16(|w| w.bytes(&exts.0));

    let mut msg = Vec::with_capacity(HANDSHAKE_HEADER_LEN + body.0.len());
    msg.push(HANDSHAKE_CLIENT_HELLO);
    let [_, a, b, c] = u32::try_from(body.0.len()).unwrap_or(0).to_be_bytes();
    msg.extend_from_slice(&[a, b, c]);
    msg.extend_from_slice(&body.0);
    msg
}

/// Transport parameters roughly as Chrome sends them (RFC 9000 §18.2).
fn quic_transport_parameters(w: &mut Writer, scid: &[u8]) {
    let int_params: [(u64, u64); 8] = [
        (0x01, 30_000),     // max_idle_timeout
        (0x03, 1_472),      // max_udp_payload_size
        (0x04, 15_728_640), // initial_max_data
        (0x05, 6_291_456),  // initial_max_stream_data_bidi_local
        (0x06, 6_291_456),  // initial_max_stream_data_bidi_remote
        (0x07, 6_291_456),  // initial_max_stream_data_uni
        (0x08, 100),        // initial_max_streams_bidi
        (0x09, 103),        // initial_max_streams_uni
    ];
    for (id, value) in int_params {
        let mut encoded = Vec::with_capacity(8);
        write_varint(&mut encoded, value);
        tp(w, id, &encoded);
    }
    tp(w, 0x0f, scid); // initial_source_connection_id
}

fn tp(w: &mut Writer, id: u64, value: &[u8]) {
    write_varint(&mut w.0, id);
    write_varint(&mut w.0, value.len() as u64);
    w.bytes(value);
}

/// Append-only builder with back-patched length prefixes.
#[derive(Debug, Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }

    fn block8(&mut self, f: impl FnOnce(&mut Self)) {
        let at = self.0.len();
        self.0.push(0);
        f(self);
        let len = u8::try_from(self.0.len() - at - 1).unwrap_or(u8::MAX);
        if let Some(slot) = self.0.get_mut(at) {
            *slot = len;
        }
    }

    fn block16(&mut self, f: impl FnOnce(&mut Self)) {
        let at = self.0.len();
        self.0.extend_from_slice(&[0, 0]);
        f(self);
        let len = self.0.len() - at - 2;
        // Builders cap their inputs, so the block always fits in 16 bits.
        let _ = put_u16(&mut self.0, at, len.min(usize::from(u16::MAX)));
    }

    fn extension(&mut self, ext_type: u16, f: impl FnOnce(&mut Self)) {
        self.u16(ext_type);
        self.block16(f);
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// RFC 8448 §3 ClientHello record (simple 1-RTT handshake).
    const RFC8448_HELLO: &str = "16030100c4010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece7000006130113031302010000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b0003020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c00024001";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn rfc8448_hello() {
        let payload = hex(RFC8448_HELLO);
        let info = parse_client_hello(&payload).unwrap();
        assert_eq!(info.record_version, 0x0301);
        assert_eq!(info.record_len, 0xc4);
        assert_eq!(info.handshake_len, 0xc0);
        assert!(info.complete);
        let sni = info.sni.unwrap();
        assert_eq!(sni.host, "server");
        assert_eq!((sni.offset, sni.len, sni.ext_offset), (65, 6, 56));
        assert_eq!(&payload[65..71], b"server");
        assert!(info.alpn.is_empty());
        assert!(!info.has_ech);
    }

    /// RFC 8448 §3 ServerHello record answering [`RFC8448_HELLO`].
    const RFC8448_SERVER_HELLO: &str = "160303005a020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304";

    #[test]
    fn client_hello_session_id() {
        let info = parse_client_hello(&hex(RFC8448_HELLO)).unwrap();
        assert_eq!(info.session_id, Some(SessionId::default()), "RFC 8448's client sends none");
        let hello = build_client_hello(&FakeClientHelloOptions::default());
        let info = parse_client_hello(&hello).unwrap();
        assert_eq!(info.session_id.map(|s| s.as_bytes().to_vec()), Some(hello[44..76].to_vec()));
        // Cut inside the session id: not known yet.
        assert_eq!(parse_client_hello(&hello[..60]).unwrap().session_id, None);
        assert!(parse_client_hello(&hello[..76]).unwrap().session_id.is_some());
    }

    #[test]
    fn session_id_value() {
        assert_eq!(SessionId::new(&[0; 33]), None);
        let id = SessionId::new(&[1, 2, 3]).unwrap();
        assert_eq!((id.as_bytes(), id.len(), id.is_empty()), (&[1u8, 2, 3][..], 3, false));
        assert_ne!(id, SessionId::new(&[1, 2, 3, 0]).unwrap(), "the length counts");
        assert!(SessionId::default().is_empty());
        assert_eq!(format!("{id:?}"), "SessionId(010203)");
    }

    #[test]
    fn rfc8448_server_hello() {
        let payload = hex(RFC8448_SERVER_HELLO);
        let info = parse_server_hello(&payload).unwrap();
        assert_eq!(info.record_version, 0x0303);
        assert_eq!(info.legacy_version, 0x0303);
        assert!(info.session_id.is_empty());
        assert_eq!(info.cipher_suite, Some(0x1301));
        assert_eq!(info.selected_version, Some(0x0304));
        assert!(!info.hello_retry_request);
        // The encrypted rest of the flight follows in the same segment.
        let mut flight = payload.clone();
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01, 0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]);
        assert_eq!(parse_server_hello(&flight).unwrap(), info);
    }

    #[test]
    fn server_hello_truncation_and_errors() {
        // Answer with a 32-byte session id echoed.
        let mut payload = hex(RFC8448_SERVER_HELLO);
        payload.splice(43..44, std::iter::once(32).chain(7..39));
        payload[4] += 32;
        payload[8] += 32;
        let info = parse_server_hello(&payload).unwrap();
        assert_eq!(info.session_id.as_bytes(), (7..39).collect::<Vec<u8>>());
        assert_eq!(info.selected_version, Some(0x0304));
        for cut in 0..payload.len() {
            match parse_server_hello(&payload[..cut]) {
                Ok(partial) => {
                    assert!(cut >= 76, "cut {cut}: session id complete");
                    assert_eq!(partial.session_id, info.session_id);
                }
                Err(e) => assert!(cut < 76 && e == ProtoError::Truncated, "cut {cut}: {e}"),
            }
        }
        let mut hrr = payload.clone();
        hrr[11..43].copy_from_slice(&HELLO_RETRY_REQUEST_RANDOM);
        assert!(parse_server_hello(&hrr).unwrap().hello_retry_request);
        let mut bad = payload.clone();
        bad[43] = 33;
        assert_eq!(parse_server_hello(&bad), Err(ProtoError::Malformed("ServerHello session id")));
        assert_eq!(parse_server_hello(&hex(RFC8448_HELLO)), Err(ProtoError::NotMatching("TLS ServerHello")));
        assert_eq!(parse_server_hello(&[0x16, 3, 3, 0, 0, 2]), Err(ProtoError::Malformed("TLS record")));
        assert_eq!(parse_server_hello(&[0x16, 3]), Err(ProtoError::Truncated));
        // Extensions longer than the message: malformed, not a panic.
        let mut long = hex(RFC8448_SERVER_HELLO);
        long[48] = 0xff;
        assert!(matches!(parse_server_hello(&long), Err(ProtoError::Malformed(_))));
    }

    #[test]
    fn handshake_offsets_are_message_relative() {
        let payload = hex(RFC8448_HELLO);
        let info = parse_client_hello_handshake(&payload[5..]).unwrap();
        assert_eq!(info.record_len, 0);
        assert_eq!(info.sni.unwrap().offset, 60);
    }

    #[test]
    fn every_truncation_is_reported_not_rejected() {
        let payload = hex(RFC8448_HELLO);
        for cut in 0..payload.len() {
            let res = parse_client_hello(&payload[..cut]);
            if cut < 6 {
                assert_eq!(res, Err(ProtoError::Truncated), "cut {cut}");
                continue;
            }
            let info = res.unwrap_or_else(|e| panic!("cut {cut}: {e}"));
            assert!(!info.complete);
            assert_eq!(info.sni.is_some(), cut >= 71, "cut {cut}");
        }
    }

    #[test]
    fn rejects_inconsistent_lengths() {
        let mut payload = hex(RFC8448_HELLO);
        // server_name extension claims more bytes than the extensions block has.
        payload[58] = 0xff;
        assert!(matches!(parse_client_hello(&payload), Err(ProtoError::Malformed(_))));

        let mut payload = hex(RFC8448_HELLO);
        payload[43] = 33; // session id longer than 32
        assert!(matches!(parse_client_hello(&payload), Err(ProtoError::Malformed(_))));
    }

    #[test]
    fn short_prefixes() {
        assert_eq!(parse_client_hello(&[]), Err(ProtoError::Truncated));
        assert_eq!(parse_client_hello(&[0x16, 0x03]), Err(ProtoError::Truncated));
        assert_eq!(parse_client_hello(&[0x17, 0x03]), Err(ProtoError::NotMatching("TLS ClientHello")));
        assert_eq!(parse_client_hello(b"GET / HTTP/1.1"), Err(ProtoError::NotMatching("TLS ClientHello")));
        assert_eq!(parse_client_hello(&[0x16, 3, 1, 0, 0, 1]), Err(ProtoError::Malformed("TLS record")));
        assert_eq!(parse_client_hello_handshake(&[]), Err(ProtoError::Truncated));
        assert_eq!(parse_client_hello_handshake(&[2, 0, 0, 0]), Err(ProtoError::NotMatching("TLS ClientHello")));
    }

    #[test]
    fn quic_flavor_has_no_session_id_and_h3() {
        let msg = build_hello_message("example.org", 1, HelloFlavor::Quic { scid: &[1, 2, 3] });
        let info = parse_client_hello_handshake(&msg).unwrap();
        assert!(info.complete);
        assert_eq!(info.sni.unwrap().host, "example.org");
        assert_eq!(info.alpn, ["h3"]);
        assert_eq!(msg[4 + 2 + 32], 0, "legacy_session_id must be empty in QUIC");
    }
}
