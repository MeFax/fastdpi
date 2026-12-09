//! QUIC Initial packet inspection (RFC 9000/9001 v1 and RFC 9369 v2).
//!
//! Client Initial packets are protected with keys derived from the
//! Destination Connection ID, so anyone (including us) can decrypt them and
//! read the TLS ClientHello carried in CRYPTO frames. `ring` provides HKDF,
//! AES-128-GCM and the AES header-protection mask.
//!
//! A post-quantum ClientHello (X25519MLKEM768, Chrome 124+) is larger than
//! one Initial packet, and Chrome additionally shuffles CRYPTO frames inside
//! each packet. The server_name is then often in the *second* datagram;
//! [`parse_initials`] reassembles the CRYPTO stream across several of them.

mod protection;

use crate::ProtoError;
use crate::rng::SplitMix64;
use crate::tls::{self, ClientHelloInfo, HelloFlavor};
use crate::wire::{get_u32, read_varint, write_varint};
use protection::{Keys, SAMPLE_LEN, TAG_LEN};

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// RFC 9000 §17.2: v1 (and v2) connection IDs are at most 20 bytes.
const MAX_CID_LEN: usize = 20;
/// RFC 9001 §5.4.2: the sample starts as if the packet number were 4 bytes.
const PN_SAMPLE_OFFSET: usize = 4;
/// Largest UDP payload (IPv6 without jumbograms).
const MAX_DATAGRAM_LEN: usize = 65_527;

const FRAME_PADDING: u8 = 0x00;
const FRAME_PING: u8 = 0x01;
const FRAME_ACK: u8 = 0x02;
const FRAME_ACK_ECN: u8 = 0x03;
const FRAME_CRYPTO: u8 = 0x06;
const FRAME_CONNECTION_CLOSE: u8 = 0x1c;

/// Information extracted from a client Initial packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub scid: Vec<u8>,
    /// SNI from the ClientHello, when the CRYPTO data in this packet reached
    /// the server_name extension.
    pub sni: Option<String>,
    /// Parsed ClientHello (offsets relative to the reassembled CRYPTO stream,
    /// not to the UDP payload). None if no CRYPTO data at offset 0.
    pub client_hello: Option<ClientHelloInfo>,
}

/// Cheap header test: long header form, fixed bit, Initial packet type for
/// v1 (type bits 00) or v2 (type bits 01), version 1 or 2, and at least
/// 7 bytes. Does not decrypt.
pub fn is_initial(payload: &[u8]) -> bool {
    let [first, v0, v1, v2, v3, _, _, ..] = *payload else {
        return false;
    };
    if first & 0xC0 != 0xC0 {
        return false;
    }
    let packet_type = (first >> 4) & 0x03;
    matches!((u32::from_be_bytes([v0, v1, v2, v3]), packet_type), (QUIC_V1, 0b00) | (QUIC_V2, 0b01))
}

/// Removes header protection, decrypts the payload, collects CRYPTO frames
/// (handling PADDING/PING/ACK and out-of-order CRYPTO frames inside this one
/// packet) and parses the ClientHello. Only the first QUIC packet in the UDP
/// datagram is processed.
///
/// Frame parsing stops at the first frame type that is not allowed in an
/// Initial packet; CRYPTO data seen up to there is still used. A ClientHello
/// that does not parse leaves `client_hello` and `sni` as `None`.
pub fn parse_initial(payload: &[u8]) -> Result<QuicInitialInfo, ProtoError> {
    let packet = Packet::parse(payload)?;
    let plaintext = packet.decrypt()?;
    let mut fragments = Vec::new();
    crypto_frames(&plaintext, &mut fragments);
    Ok(packet.ids.info(&reassemble(&fragments)))
}

/// Whether the first packet of `payload` is a client Initial that carries
/// CRYPTO data, none of it at stream offset 0: a later piece of a
/// ClientHello spread over several Initials, which can arrive before the
/// piece with the start of the hello ([`parse_initial`] reports no
/// `client_hello` for it). False for an Initial without CRYPTO data (one
/// that only acknowledges) and for one that does not decrypt.
pub fn is_hello_continuation(payload: &[u8]) -> bool {
    let Ok(plaintext) = Packet::parse(payload).and_then(|packet| packet.decrypt()) else { return false };
    let mut fragments = Vec::new();
    crypto_frames(&plaintext, &mut fragments);
    fragments.iter().any(|(_, data)| !data.is_empty())
        && !fragments.iter().any(|&(offset, data)| offset == 0 && !data.is_empty())
}

/// Like [`parse_initial`], but reassembles the CRYPTO stream from the first
/// packet of each datagram, in any order. All of them must be client
/// Initials of one connection (same version and DCID) and must decrypt;
/// `scid` is taken from the first.
///
/// Meant for ClientHellos that do not fit one packet: buffer the Initial
/// datagrams of a flow until `client_hello.complete` (or `sni`) shows up.
pub fn parse_initials(datagrams: &[&[u8]]) -> Result<QuicInitialInfo, ProtoError> {
    let (first, rest) = datagrams.split_first().ok_or(ProtoError::Truncated)?;
    let lead = Packet::parse(first)?;
    let mut plaintexts = vec![lead.decrypt()?];
    for datagram in rest {
        let packet = Packet::parse(datagram)?;
        if packet.ids.version != lead.ids.version || packet.ids.dcid != lead.ids.dcid {
            return Err(ProtoError::Malformed("QUIC Initials of different connections"));
        }
        plaintexts.push(packet.decrypt()?);
    }
    let mut fragments = Vec::new();
    for plaintext in &plaintexts {
        crypto_frames(plaintext, &mut fragments);
    }
    Ok(lead.ids.info(&reassemble(&fragments)))
}

#[cfg(feature = "test-hooks")]
thread_local! {
    static DECRYPTIONS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// How many Initials this thread has tried to decrypt (key derivation,
/// header protection and AEAD each time). Tests only (`test-hooks`).
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub fn decryptions() -> u64 {
    DECRYPTIONS.with(std::cell::Cell::get)
}

/// The CRYPTO frames of one client Initial, decrypted: what
/// [`parse_initials`] reads from each datagram, kept so that a growing
/// group of Initials can be read again without decrypting every datagram
/// anew ([`parse_crypto`]). Holds at most the datagram's size in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitialCrypto {
    version: u32,
    dcid: Vec<u8>,
    scid: Vec<u8>,
    /// The data of the CRYPTO frames, back to back, in packet order.
    data: Vec<u8>,
    /// Stream offset and length of each frame's data in `data`.
    frames: Vec<(u64, usize)>,
}

impl InitialCrypto {
    /// Decrypts the first packet of `payload` (a client Initial, as for
    /// [`parse_initial`]) and keeps its CRYPTO frames.
    pub fn decrypt(payload: &[u8]) -> Result<Self, ProtoError> {
        let packet = Packet::parse(payload)?;
        let plaintext = packet.decrypt()?;
        let mut fragments = Vec::new();
        crypto_frames(&plaintext, &mut fragments);
        let mut data = Vec::with_capacity(fragments.iter().map(|(_, d)| d.len()).sum());
        let frames = fragments
            .iter()
            .map(|&(offset, bytes)| {
                data.extend_from_slice(bytes);
                (offset, bytes.len())
            })
            .collect();
        let ids = &packet.ids;
        Ok(Self { version: ids.version, dcid: ids.dcid.to_vec(), scid: ids.scid.to_vec(), data, frames })
    }

    /// The frames as `(stream offset, data)`.
    fn fragments(&self) -> impl Iterator<Item = (u64, &[u8])> {
        let mut at = 0;
        self.frames.iter().map(move |&(offset, len)| {
            let data = self.data.get(at..at + len).unwrap_or_default();
            at += len;
            (offset, data)
        })
    }

    /// [`is_hello_continuation`] of the datagram this came from: CRYPTO
    /// data, none of it at stream offset 0.
    pub fn is_hello_continuation(&self) -> bool {
        self.fragments().any(|(_, data)| !data.is_empty())
            && !self.fragments().any(|(offset, data)| offset == 0 && !data.is_empty())
    }
}

/// [`parse_initials`] over Initials decrypted already: the same result for
/// the same datagrams, without decrypting any of them again. All must be of
/// one connection (the version and DCID of the first); `scid` is taken from
/// the first.
pub fn parse_crypto(initials: &[&InitialCrypto]) -> Result<QuicInitialInfo, ProtoError> {
    let (lead, rest) = initials.split_first().ok_or(ProtoError::Truncated)?;
    if rest.iter().any(|i| i.version != lead.version || i.dcid != lead.dcid) {
        return Err(ProtoError::Malformed("QUIC Initials of different connections"));
    }
    let fragments: Vec<(u64, &[u8])> = initials.iter().flat_map(|i| i.fragments()).collect();
    Ok(initial_info(lead.version, &lead.dcid, &lead.scid, &reassemble(&fragments)))
}

/// Builds a datagram of exactly `len` bytes (min 1200 is typical) that looks
/// like a QUIC v1 Initial (long header, random DCID/SCID, plausible length
/// field) but carries random, undecryptable payload. Used as a fake.
///
/// The header (8-byte DCID and SCID, no token) takes 26 bytes and header
/// protection needs 20 more, so below 46 bytes the result is just the first
/// `len` bytes of such a packet.
pub fn build_fake_initial(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    // Header protection makes the real reserved and packet-number-length
    // bits look random, so the fake's are random too.
    let first = 0xC0 | (rng.next_u64() as u8 & 0x0F);
    let mut out = Vec::with_capacity(len.max(32));
    out.push(first);
    out.extend_from_slice(&QUIC_V1.to_be_bytes());
    out.push(8);
    out.extend_from_slice(&rng.array::<8>());
    out.push(8);
    out.extend_from_slice(&rng.array::<8>());
    out.push(0); // token length
    let (width, length) = size_body(len, out.len(), 0);
    put_varint_with_width(&mut out, length as u64, width);
    out.extend_from_slice(&rng.vec(length));
    out.truncate(len);
    out
}

/// Options for [`build_initial`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FakeInitialOptions {
    /// server_name of the ClientHello inside.
    pub sni: String,
    /// [`QUIC_V2`] builds a v2 packet; any other value builds v1.
    pub version: u32,
    /// Seed for the DCID and the ClientHello's random bytes.
    pub seed: u64,
    /// Datagram length to pad to with PADDING frames (1200 is what browsers
    /// send). The packet is longer if the ClientHello does not fit; values
    /// above the largest UDP payload (65527) are capped.
    pub len: usize,
}

impl Default for FakeInitialOptions {
    fn default() -> Self {
        Self { sni: "www.google.com".into(), version: QUIC_V1, seed: 0, len: 1200 }
    }
}

/// Builds a genuine, decryptable client Initial carrying a browser-like TLS
/// 1.3 ClientHello for `opts.sni` (ALPN h3, QUIC transport parameters), the
/// way Chrome lays it out: 8-byte DCID, empty SCID, no token, one CRYPTO
/// frame followed by PADDING. [`parse_initial`] round-trips the SNI.
///
/// Unlike [`build_fake_initial`], a DPI box that decrypts Initials sees a
/// real hello for the decoy name.
pub fn build_initial(opts: &FakeInitialOptions) -> Vec<u8> {
    const PN_LEN: usize = 1;
    let len = opts.len.min(MAX_DATAGRAM_LEN);
    let version = if opts.version == QUIC_V2 { QUIC_V2 } else { QUIC_V1 };
    let mut rng = SplitMix64::new(opts.seed);
    let dcid = rng.array::<8>();
    let hello = tls::build_hello_message(&opts.sni, rng.next_u64(), HelloFlavor::Quic { scid: &[] });

    let mut frames = Vec::with_capacity(len.max(hello.len() + 8));
    frames.push(FRAME_CRYPTO);
    write_varint(&mut frames, 0);
    write_varint(&mut frames, hello.len() as u64);
    frames.extend_from_slice(&hello);

    let packet_type = if version == QUIC_V2 { 0x10 } else { 0x00 };
    let mut header = Vec::with_capacity(32);
    header.push(0xC0 | packet_type | (PN_LEN as u8 - 1));
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(&dcid);
    header.push(0); // SCID length
    header.push(0); // token length

    // Everything after the length field: packet number, frames, AEAD tag.
    let min_body = PN_LEN + frames.len() + TAG_LEN;
    let (width, body) = size_body(len, header.len(), min_body);
    frames.resize(frames.len() + (body - min_body), FRAME_PADDING);
    put_varint_with_width(&mut header, body as u64, width);
    let pn_offset = header.len();
    header.push(0); // packet number 0

    Keys::client(version, &dcid)
        .and_then(|keys| protect(&keys, header, pn_offset, 0, frames))
        // Sealing with a freshly derived 16-byte key cannot fail in practice;
        // still hand back something of the requested shape if it ever does.
        .unwrap_or_else(|_| build_fake_initial(len, opts.seed))
}

/// Header fields that identify the connection, parsed before anything that
/// depends on the rest of the packet.
struct Ids<'a> {
    version: u32,
    dcid: &'a [u8],
    scid: &'a [u8],
    /// Offset just past the SCID.
    end: usize,
}

impl<'a> Ids<'a> {
    fn parse(payload: &'a [u8]) -> Result<Self, ProtoError> {
        if !is_initial(payload) {
            return Err(ProtoError::NotMatching("QUIC Initial"));
        }
        let version = get_u32(payload, 1).ok_or(ProtoError::Truncated)?;
        let (dcid, pos) = connection_id(payload, 5)?;
        let (scid, end) = connection_id(payload, pos)?;
        Ok(Self { version, dcid, scid, end })
    }

    fn info(&self, crypto_stream: &[u8]) -> QuicInitialInfo {
        initial_info(self.version, self.dcid, self.scid, crypto_stream)
    }
}

fn initial_info(version: u32, dcid: &[u8], scid: &[u8], crypto_stream: &[u8]) -> QuicInitialInfo {
    let client_hello =
        if crypto_stream.is_empty() { None } else { tls::parse_client_hello_handshake(crypto_stream).ok() };
    QuicInitialInfo {
        version,
        dcid: dcid.to_vec(),
        scid: scid.to_vec(),
        sni: client_hello.as_ref().and_then(|ch| ch.sni.as_ref()).map(|s| s.host.clone()),
        client_hello,
    }
}

/// Length-prefixed connection ID at `at`; returns it and the offset after it.
fn connection_id(payload: &[u8], at: usize) -> Result<(&[u8], usize), ProtoError> {
    let len = usize::from(*payload.get(at).ok_or(ProtoError::Truncated)?);
    if len > MAX_CID_LEN {
        return Err(ProtoError::Malformed("QUIC connection id"));
    }
    let start = at + 1;
    let cid = payload.get(start..start + len).ok_or(ProtoError::Truncated)?;
    Ok((cid, start + len))
}

/// The first (still protected) packet of a datagram.
struct Packet<'a> {
    ids: Ids<'a>,
    /// Offset of the protected packet number.
    pn_offset: usize,
    /// The packet itself, without any coalesced packets after it.
    bytes: &'a [u8],
}

impl<'a> Packet<'a> {
    fn parse(payload: &'a [u8]) -> Result<Self, ProtoError> {
        let ids = Ids::parse(payload)?;
        let mut pos = ids.end;
        let token_len = read_varint(payload, &mut pos).ok_or(ProtoError::Truncated)?;
        pos = usize::try_from(token_len)
            .ok()
            .and_then(|len| pos.checked_add(len))
            .filter(|&end| end <= payload.len())
            .ok_or(ProtoError::Truncated)?;
        let length = read_varint(payload, &mut pos).ok_or(ProtoError::Truncated)?;
        let pn_offset = pos;
        // Room for the header-protection sample is the minimum a protected
        // packet can have.
        if length < (PN_SAMPLE_OFFSET + SAMPLE_LEN) as u64 {
            return Err(ProtoError::Malformed("QUIC Initial length"));
        }
        let end =
            usize::try_from(length).ok().and_then(|len| pn_offset.checked_add(len)).ok_or(ProtoError::Truncated)?;
        let bytes = payload.get(..end).ok_or(ProtoError::Truncated)?;
        Ok(Self { ids, pn_offset, bytes })
    }

    /// Removes header protection and returns the decrypted frames.
    fn decrypt(&self) -> Result<Vec<u8>, ProtoError> {
        #[cfg(feature = "test-hooks")]
        DECRYPTIONS.with(|n| n.set(n.get() + 1));
        let keys = Keys::client(self.ids.version, self.ids.dcid)?;
        let sample_at = self.pn_offset + PN_SAMPLE_OFFSET;
        let sample = self.bytes.get(sample_at..sample_at + SAMPLE_LEN).ok_or(ProtoError::Truncated)?;
        let [m0, pn_mask @ ..] = keys.mask(sample)?;

        let mut buf = self.bytes.to_vec();
        let first = buf.first_mut().ok_or(ProtoError::Truncated)?;
        *first ^= m0 & 0x0F;
        let pn_len = usize::from(*first & 0x03) + 1;
        let pn_end = self.pn_offset + pn_len;
        let pn_bytes = buf.get_mut(self.pn_offset..pn_end).ok_or(ProtoError::Truncated)?;
        let mut pn = 0u64;
        for (b, m) in pn_bytes.iter_mut().zip(pn_mask) {
            *b ^= m;
            pn = pn << 8 | u64::from(*b);
        }
        // The truncated packet number is the full one for a client's first
        // packets, which start at 0 (RFC 9000 §12.3).
        let (header, body) = buf.split_at_mut_checked(pn_end).ok_or(ProtoError::Truncated)?;
        let plaintext_len = keys.open(pn, header, body)?.len();
        buf.truncate(pn_end + plaintext_len);
        buf.drain(..pn_end);
        Ok(buf)
    }
}

/// Encrypts `frames` under `header` (unprotected, ending with the packet
/// number at `pn_offset`) and applies header protection.
fn protect(
    keys: &Keys,
    mut header: Vec<u8>,
    pn_offset: usize,
    pn: u64,
    mut frames: Vec<u8>,
) -> Result<Vec<u8>, ProtoError> {
    keys.seal(pn, &header, &mut frames)?;
    let pn_len = header.len().checked_sub(pn_offset).filter(|n| (1..=4).contains(n));
    let pn_len = pn_len.ok_or(ProtoError::Malformed("QUIC packet number"))?;
    let sample_at = PN_SAMPLE_OFFSET - pn_len;
    let sample = frames.get(sample_at..sample_at + SAMPLE_LEN).ok_or(ProtoError::Malformed("QUIC Initial length"))?;
    let [m0, pn_mask @ ..] = keys.mask(sample)?;
    if let Some(first) = header.first_mut() {
        *first ^= m0 & 0x0F;
    }
    for (b, m) in header.iter_mut().skip(pn_offset).zip(pn_mask) {
        *b ^= m;
    }
    header.extend_from_slice(&frames);
    Ok(header)
}

/// Collects `(stream offset, data)` of every CRYPTO frame in a decrypted
/// Initial payload.
fn crypto_frames<'p>(plaintext: &'p [u8], out: &mut Vec<(u64, &'p [u8])>) {
    let mut pos = 0;
    while let Some(&frame_type) = plaintext.get(pos) {
        pos += 1;
        let parsed = match frame_type {
            FRAME_PADDING | FRAME_PING => Some(()),
            FRAME_ACK | FRAME_ACK_ECN => skip_ack(plaintext, &mut pos, frame_type == FRAME_ACK_ECN),
            FRAME_CRYPTO => read_crypto(plaintext, &mut pos).map(|fragment| out.push(fragment)),
            FRAME_CONNECTION_CLOSE => skip_connection_close(plaintext, &mut pos),
            // Nothing else may appear in an Initial (RFC 9000 §12.4), and
            // without its layout an unknown frame cannot be stepped over.
            _ => None,
        };
        if parsed.is_none() {
            break;
        }
    }
}

fn read_crypto<'p>(plaintext: &'p [u8], pos: &mut usize) -> Option<(u64, &'p [u8])> {
    let offset = read_varint(plaintext, pos)?;
    let len = usize::try_from(read_varint(plaintext, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    let data = plaintext.get(*pos..end)?;
    *pos = end;
    Some((offset, data))
}

fn skip_ack(plaintext: &[u8], pos: &mut usize, ecn: bool) -> Option<()> {
    read_varint(plaintext, pos)?; // largest acknowledged
    read_varint(plaintext, pos)?; // ack delay
    let ranges = read_varint(plaintext, pos)?;
    read_varint(plaintext, pos)?; // first range
    // A bogus count cannot spin: every range consumes at least two bytes.
    for _ in 0..ranges {
        read_varint(plaintext, pos)?; // gap
        read_varint(plaintext, pos)?; // range length
    }
    if ecn {
        for _ in 0..3 {
            read_varint(plaintext, pos)?;
        }
    }
    Some(())
}

fn skip_connection_close(plaintext: &[u8], pos: &mut usize) -> Option<()> {
    read_varint(plaintext, pos)?; // error code
    read_varint(plaintext, pos)?; // frame type
    let reason_len = usize::try_from(read_varint(plaintext, pos)?).ok()?;
    let end = pos.checked_add(reason_len)?;
    plaintext.get(*pos..end)?;
    *pos = end;
    Some(())
}

/// The contiguous CRYPTO stream starting at offset 0, from fragments in the
/// order they were received; data after the first gap is dropped.
///
/// Where fragments overlap with different bytes, the first one received
/// wins, as in a QUIC stack that discards data it already has (RFC 9000
/// §2.2). Reading it any other way would let a crafted Initial show us a
/// different server name than the server sees.
fn reassemble(fragments: &[(u64, &[u8])]) -> Vec<u8> {
    let mut spans: Vec<(u64, u64)> =
        fragments.iter().map(|&(offset, data)| (offset, offset.saturating_add(data.len() as u64))).collect();
    spans.sort_unstable();
    let mut end = 0;
    for (start, stop) in spans {
        if start > end {
            break;
        }
        end = end.max(stop);
    }
    // Bounded by the fragments' total size, since the prefix has no gaps.
    let end = usize::try_from(end).unwrap_or(0);
    let mut stream = vec![0u8; end];
    let mut filled = vec![false; end];
    for &(offset, data) in fragments {
        let Ok(offset) = usize::try_from(offset) else {
            continue;
        };
        let targets = stream.iter_mut().zip(filled.iter_mut()).skip(offset);
        for ((dst, seen), &src) in targets.zip(data) {
            if !*seen {
                *dst = src;
                *seen = true;
            }
        }
    }
    stream
}

/// Sizes the Length field of a long-header packet meant to be `total`
/// bytes long, given the `header_len` bytes before that field and the
/// smallest body (packet number + payload) that has to fit. Returns the
/// field's width and the body length it announces. The width is chosen up
/// front so builders can size padding before encoding anything.
fn size_body(total: usize, header_len: usize, min_body: usize) -> (usize, usize) {
    for (width, max) in [(2, 0x3FFF), (4, 0x3FFF_FFFF)] {
        let body = total.saturating_sub(header_len + width).max(min_body);
        if body <= max {
            return (width, body);
        }
    }
    (8, total.saturating_sub(header_len + 8).max(min_body))
}

/// Appends `value` as a varint of exactly `width` bytes (2, 4 or 8); fixed
/// widths let packet builders size padding before encoding the length.
fn put_varint_with_width(out: &mut Vec<u8>, value: u64, width: usize) {
    let (tag, width) = match width {
        2 => (0x40, 2),
        4 => (0x80, 4),
        _ => (0xC0, 8),
    };
    let start = out.len();
    out.extend(value.to_be_bytes().iter().skip(8 - width));
    if let Some(first) = out.get_mut(start) {
        *first = (*first & 0x3F) | tag;
    }
}

/// Lenient variant for classification: once the connection IDs are
/// readable, any later failure (decryption, truncation) still yields an
/// Initial, just without a ClientHello.
pub(crate) fn inspect_initial(payload: &[u8]) -> Option<QuicInitialInfo> {
    let ids = Ids::parse(payload).ok()?;
    Some(parse_initial(payload).unwrap_or_else(|_| ids.info(&[])))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9001 A.2 / RFC 9369 A.2: CRYPTO frame of the client Initial.
    const A2_CRYPTO: &str = "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
        04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
        616d706c652e636f6dff01000100000a00080006001d00170018001000070005
        04616c706e0005000501000000000033002600 24001d00209370b2c9caa47fba
        baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
        0d0010000e0403050306030203080408050806002d00020101001c0002400100
        3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
        75300901100f088394c8f03e51570806048000ffff";

    fn a2_frames() -> Vec<u8> {
        let mut frames = hex(A2_CRYPTO);
        frames.resize(1162, 0);
        frames
    }

    #[test]
    fn rfc9001_a2_protect_matches_vector() {
        let header = hex("c300000001088394c8f03e5157080000449e00000002");
        let keys = Keys::client(QUIC_V1, &hex("8394c8f03e515708")).unwrap();
        let packet = protect(&keys, header, 18, 2, a2_frames()).unwrap();
        assert_eq!(packet.len(), 1200);
        assert_eq!(&packet[..22], &hex("c000000001088394c8f03e5157080000449e7b9aec34")[..]);
        assert_eq!(&packet[1184..], &hex("e221af44860018ab0856972e194cd934")[..]);
    }

    #[test]
    fn rfc9369_a2_protect_matches_vector() {
        let header = hex("d36b3343cf088394c8f03e5157080000449e00000002");
        let keys = Keys::client(QUIC_V2, &hex("8394c8f03e515708")).unwrap();
        let packet = protect(&keys, header, 18, 2, a2_frames()).unwrap();
        assert_eq!(&packet[..22], &hex("d76b3343cf088394c8f03e5157080000449ea0c95e82")[..]);
        assert_eq!(&packet[1184..], &hex("a18b2faa745b6fe189cf772a9f84cbfc")[..]);
    }

    #[test]
    fn reassembly_handles_order_overlap_and_gaps() {
        // First received wins on conflicting overlap, whatever its offset.
        let frags: [(u64, &[u8]); 4] = [(4, b"efgh"), (0, b"abcd"), (2, b"CDEF"), (10, b"xx")];
        assert_eq!(reassemble(&frags), b"abcdefgh");
        let frags: [(u64, &[u8]); 3] = [(2, b"CDEF"), (4, b"efgh"), (0, b"abcd")];
        assert_eq!(reassemble(&frags), b"abCDEFgh");
        assert!(reassemble(&[(1, &b"a"[..])]).is_empty());
        assert!(reassemble(&[(u64::MAX, &b"a"[..])]).is_empty());
        assert!(reassemble(&[(0, &b""[..])]).is_empty());
    }

    #[test]
    fn frame_walk_skips_ack_and_close() {
        let mut plain = vec![FRAME_PING, FRAME_PADDING];
        plain.extend_from_slice(&[FRAME_ACK_ECN, 5, 0, 1, 0, 1, 1, 0, 0, 0]);
        plain.extend_from_slice(&[FRAME_CRYPTO, 0, 2, b'h', b'i']);
        plain.extend_from_slice(&[FRAME_CONNECTION_CLOSE, 0, 0, 1, b'!']);
        plain.extend_from_slice(&[FRAME_CRYPTO, 2, 1, b'!']);
        plain.extend_from_slice(&[0x08, FRAME_CRYPTO, 3, 1, b'?']); // STREAM: stop
        let mut out = Vec::new();
        crypto_frames(&plain, &mut out);
        assert_eq!(out, vec![(0, &b"hi"[..]), (2, &b"!"[..])]);
    }

    #[test]
    fn fixed_width_varints() {
        let mut out = Vec::new();
        put_varint_with_width(&mut out, 37, 2);
        put_varint_with_width(&mut out, 37, 4);
        assert_eq!(out, [0x40, 0x25, 0x80, 0, 0, 0x25]);
        let mut pos = 0;
        assert_eq!(read_varint(&out, &mut pos), Some(37));
        assert_eq!(read_varint(&out, &mut pos), Some(37));
    }

    /// The hello inside [`build_initial`] is accepted by a real TLS stack
    /// (wrapped in a record, since rustls reads TLS-over-TCP here).
    #[test]
    fn decryptable_fake_carries_a_valid_hello() {
        for version in [QUIC_V1, QUIC_V2] {
            let opts = FakeInitialOptions { sni: "decoy.example".into(), version, ..Default::default() };
            let packet = build_initial(&opts);
            let plaintext = Packet::parse(&packet).unwrap().decrypt().unwrap();
            let mut fragments = Vec::new();
            crypto_frames(&plaintext, &mut fragments);
            assert_eq!(fragments.len(), 1);
            let hello = reassemble(&fragments);

            let mut record = vec![0x16, 0x03, 0x01];
            record.extend_from_slice(&u16::try_from(hello.len()).unwrap().to_be_bytes());
            record.extend_from_slice(&hello);
            let mut acceptor = rustls::server::Acceptor::default();
            acceptor.read_tls(&mut &record[..]).unwrap();
            let accepted = acceptor.accept().map_err(|(e, _)| e).unwrap().unwrap();
            let client_hello = accepted.client_hello();
            assert_eq!(client_hello.server_name(), Some("decoy.example"));
            let alpn: Vec<&[u8]> = client_hello.alpn().unwrap().collect();
            assert_eq!(alpn, [b"h3"]);
        }
    }

    /// Random frame soup through the real encryption path: the frame walker
    /// and reassembly must survive anything a client could encrypt.
    #[test]
    fn fuzz_decrypted_frames() {
        let mut rng = SplitMix64::new(0xF00D);
        let keys = Keys::client(QUIC_V1, &[7; 8]).unwrap();
        for round in 0..300 {
            let len = 20 + (rng.next_u64() % 1200) as usize;
            let mut frames = rng.vec(len);
            // Bias towards valid frame types so parsing gets deep.
            for b in frames.iter_mut().step_by(7) {
                *b = [FRAME_PADDING, FRAME_PING, FRAME_ACK, FRAME_ACK_ECN, FRAME_CRYPTO, FRAME_CONNECTION_CLOSE]
                    [(rng.next_u64() % 6) as usize];
            }
            if round % 3 == 0 {
                frames[..4].copy_from_slice(&[FRAME_CRYPTO, 0, 0x41, 0x00]);
                frames[4] = 1; // ClientHello type, random rest
            }
            let mut header = vec![0xC1, 0, 0, 0, 1, 8, 7, 7, 7, 7, 7, 7, 7, 7, 0, 0];
            put_varint_with_width(&mut header, (2 + frames.len() + TAG_LEN) as u64, 2);
            let pn_offset = header.len();
            header.extend_from_slice(&[0, 0]);
            let packet = protect(&keys, header, pn_offset, 0, frames).unwrap();
            let info = parse_initial(&packet).unwrap();
            assert_eq!(info.dcid, [7; 8]);
        }
    }
}
