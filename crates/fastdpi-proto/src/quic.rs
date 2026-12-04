//! QUIC Initial packet inspection (RFC 9000/9001 v1 and RFC 9369 v2).
//!
//! Client Initial packets are protected with keys derived from the
//! Destination Connection ID, so anyone (including us) can decrypt them and
//! read the TLS ClientHello carried in CRYPTO frames. `ring` provides HKDF,
//! AES-128-GCM and the AES header-protection mask.
//!
//! Besides parsing, this module can *build* Initials: [`build_fake_initial`]
//! makes an undecryptable look-alike, while [`seal_client_initial`] and
//! [`build_decoy_initial`] produce genuinely decryptable packets (e.g. a decoy
//! ClientHello for middleboxes that decrypt Initials themselves).

use std::borrow::Cow;

use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

use crate::ProtoError;
use crate::rng::SplitMix64;
use crate::tls::{self, ClientHelloInfo, Flavor, HelloTemplate};
use crate::wire::{Reader, put_varint, varint_len};

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;

/// Frame type of a CRYPTO frame (RFC 9000 §19.6).
pub const FRAME_CRYPTO: u8 = 0x06;

/// RFC 9001 §5.2.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
/// RFC 9369 §3.3.1.
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const MAX_CID_LEN: usize = 20;
const TAG_LEN: usize = 16;
const SAMPLE_LEN: usize = 16;
/// Header protection always samples as if the packet number were 4 bytes.
const MAX_PN_LEN: usize = 4;
/// Smallest length field that leaves room for the header-protection sample.
const MIN_PROTECTED_LEN: usize = MAX_PN_LEN + SAMPLE_LEN;
/// Packets up to this size are decrypted in a stack buffer (covers every
/// Ethernet-MTU datagram).
const STACK_PACKET_BUF: usize = 2048;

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
    let Some(&[first, v0, v1, v2, v3, _, _]) =
        payload.get(..7).and_then(|h| <&[u8; 7]>::try_from(h).ok())
    else {
        return false;
    };
    if first & 0xc0 != 0xc0 {
        return false;
    }
    version_params(u32::from_be_bytes([v0, v1, v2, v3]))
        .is_some_and(|p| (first >> 4) & 0x03 == p.initial_type)
}

/// Removes header protection, decrypts the payload, collects CRYPTO frames
/// (handling PADDING/PING/ACK and out-of-order CRYPTO frames inside this one
/// packet) and parses the ClientHello. Only the first QUIC packet in the UDP
/// datagram is processed.
///
/// CONNECTION_CLOSE frames are skipped as well; frame parsing stops quietly
/// at the first unknown or malformed frame and whatever CRYPTO data was
/// collected so far is used. When the CRYPTO data at offset 0 is not a
/// ClientHello, `client_hello` is `None`.
///
/// Errors: [`ProtoError::NotMatching`] when [`is_initial`] fails,
/// [`ProtoError::Truncated`] / [`ProtoError::Malformed`] for a broken header
/// and [`ProtoError::Decrypt`] when packet protection cannot be removed
/// (e.g. a server Initial or a corrupted packet).
pub fn parse_initial(payload: &[u8]) -> Result<QuicInitialInfo, ProtoError> {
    let header = parse_header(payload)?;
    // Decrypt in place in a copy of the packet; typical datagrams fit on the
    // stack, so a failed decryption never touches the allocator.
    let mut stack = [0u8; STACK_PACKET_BUF];
    let mut heap = Vec::new();
    let buf = match stack.get_mut(..header.end) {
        Some(b) => b,
        None => {
            heap.resize(header.end, 0);
            heap.as_mut_slice()
        }
    };
    let plain = decrypt(payload, &header, buf)?;
    let crypto = reassemble_crypto(plain);
    let client_hello = if crypto.is_empty() {
        None
    } else {
        tls::parse_client_hello_handshake(&crypto).ok()
    };
    let sni = client_hello
        .as_ref()
        .and_then(|ch| ch.sni.as_ref())
        .map(|s| s.host.clone());
    Ok(QuicInitialInfo {
        version: header.version,
        dcid: header.dcid.to_vec(),
        scid: header.scid.to_vec(),
        sni,
        client_hello,
    })
}

/// Parses only the unprotected part of a client Initial's long header
/// (version and connection IDs) without decrypting anything. `sni` and
/// `client_hello` are always `None`.
pub fn parse_initial_header(payload: &[u8]) -> Result<QuicInitialInfo, ProtoError> {
    let header = parse_header(payload)?;
    Ok(QuicInitialInfo {
        version: header.version,
        dcid: header.dcid.to_vec(),
        scid: header.scid.to_vec(),
        sni: None,
        client_hello: None,
    })
}

/// Builds a datagram of exactly `len` bytes (min 1200 is typical) that looks
/// like a QUIC v1 Initial (long header, random DCID/SCID, plausible length
/// field) but carries random, undecryptable payload. Used as a fake.
///
/// The header needs 25 bytes; shorter `len` values yield a cut-off header.
pub fn build_fake_initial(len: usize, seed: u64) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed);
    let mut out = Vec::with_capacity(len);
    // Long header, fixed bit, type Initial; the low four bits are protected
    // on the wire and therefore look random.
    out.push(0xc0 | (rng.next_u64() as u8 & 0x0f));
    out.extend_from_slice(&QUIC_V1.to_be_bytes());
    out.push(8);
    out.extend_from_slice(&rng.bytes::<8>());
    out.push(8);
    out.extend_from_slice(&rng.bytes::<8>());
    out.push(0); // no token
    let after_fixed = len.saturating_sub(out.len());
    match after_fixed.checked_sub(2) {
        Some(rest) if rest <= 0x3fff => {
            out.extend_from_slice(&(0x4000 | rest as u16).to_be_bytes())
        }
        _ => {
            let rest = after_fixed.saturating_sub(4).min(0x3fff_ffff);
            out.extend_from_slice(&(0x8000_0000 | rest as u32).to_be_bytes());
        }
    }
    let random_from = out.len().min(len);
    out.resize(len, 0);
    if let Some(body) = out.get_mut(random_from..) {
        rng.fill(body);
    }
    out
}

/// Appends a CRYPTO frame (type, offset, length, data) to `out`.
pub fn put_crypto_frame(out: &mut Vec<u8>, offset: u64, data: &[u8]) {
    out.push(FRAME_CRYPTO);
    put_varint(out, offset);
    put_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

/// Builds a protected client Initial packet (RFC 9001 §5) for `version`
/// whose plaintext is `frames` followed by PADDING frames, so that the
/// datagram is at least `min_len` bytes long. Uses an empty token and a
/// 4-byte packet number encoding.
///
/// Errors: [`ProtoError::Unsupported`] for versions other than v1/v2,
/// connection IDs longer than 20 bytes or packets beyond 2^30 bytes.
pub fn seal_client_initial(
    version: u32,
    dcid: &[u8],
    scid: &[u8],
    packet_number: u32,
    frames: &[u8],
    min_len: usize,
) -> Result<Vec<u8>, ProtoError> {
    let params = version_params(version).ok_or(ProtoError::Unsupported("QUIC version"))?;
    if dcid.len() > MAX_CID_LEN || scid.len() > MAX_CID_LEN {
        return Err(ProtoError::Unsupported(
            "QUIC connection id longer than 20 bytes",
        ));
    }
    let keys =
        client_initial_keys(params, dcid).ok_or(ProtoError::Unsupported("QUIC key derivation"))?;

    let fixed = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1;
    let base = MAX_PN_LEN + frames.len() + TAG_LEN;
    let mut length_field_len = 2;
    let mut length = base.max(min_len.saturating_sub(fixed + length_field_len));
    if length > 0x3fff {
        length_field_len = 4;
        length = base.max(min_len.saturating_sub(fixed + length_field_len));
    }
    let Ok(length32) = u32::try_from(length) else {
        return Err(ProtoError::Unsupported("QUIC packet too large"));
    };
    if length32 > 0x3fff_ffff {
        return Err(ProtoError::Unsupported("QUIC packet too large"));
    }

    let mut out = Vec::with_capacity(fixed + length_field_len + length);
    out.push(0xc0 | (params.initial_type << 4) | (MAX_PN_LEN as u8 - 1));
    out.extend_from_slice(&version.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
    out.push(0); // token length
    if length_field_len == 2 {
        out.extend_from_slice(&(0x4000 | length32 as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&(0x8000_0000 | length32).to_be_bytes());
    }
    let pn_offset = out.len();
    out.extend_from_slice(&packet_number.to_be_bytes());
    let header_len = out.len();
    out.extend_from_slice(frames);
    out.resize(header_len + (length - MAX_PN_LEN - TAG_LEN), 0); // PADDING frames

    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &keys.key)
            .map_err(|_| ProtoError::Unsupported("AEAD key"))?,
    );
    let (header, body) = out.split_at_mut(header_len);
    let tag = key
        .seal_in_place_separate_tag(
            nonce(&keys.iv, u64::from(packet_number)),
            Aad::from(&*header),
            body,
        )
        .map_err(|_| ProtoError::Unsupported("AEAD seal"))?;
    out.extend_from_slice(tag.as_ref());

    let hp = HeaderProtectionKey::new(&AES_128, &keys.hp)
        .map_err(|_| ProtoError::Unsupported("header protection key"))?;
    let sample_at = pn_offset + MAX_PN_LEN;
    let sample = out
        .get(sample_at..sample_at + SAMPLE_LEN)
        .ok_or(ProtoError::Truncated)?;
    let mask = hp
        .new_mask(sample)
        .map_err(|_| ProtoError::Unsupported("header protection"))?;
    out[0] ^= mask[0] & 0x0f;
    for (b, m) in out[pn_offset..pn_offset + MAX_PN_LEN]
        .iter_mut()
        .zip(&mask[1..])
    {
        *b ^= m;
    }
    Ok(out)
}

/// Builds a *decryptable* QUIC v1 client Initial whose CRYPTO frame carries
/// a synthetic TLS 1.3 ClientHello for `sni` (ALPN h3, QUIC transport
/// parameters), padded to at least `len` bytes. DCID, SCID and all random
/// hello fields derive from `seed`. Middleboxes that decrypt Initials see
/// `sni`; the real server never receives a matching connection.
pub fn build_decoy_initial(sni: &str, seed: u64, len: usize) -> Vec<u8> {
    let mut rng = SplitMix64::new(seed ^ 0x5155_4943); // "QUIC"
    let dcid: [u8; 8] = rng.bytes();
    let scid: [u8; 8] = rng.bytes();
    let params = transport_params(&scid);
    let sni = sni.as_bytes();
    let mut hello = Vec::with_capacity(512);
    tls::write_hello(
        &mut hello,
        &HelloTemplate {
            sni: &sni[..sni.len().min(1024)],
            seed,
            flavor: Flavor::Quic {
                transport_params: &params,
            },
            pad_handshake_to: None,
        },
    );
    let mut frames = Vec::with_capacity(hello.len() + 8);
    put_crypto_frame(&mut frames, 0, &hello);
    seal_client_initial(QUIC_V1, &dcid, &scid, 0, &frames, len)
        .unwrap_or_else(|_| build_fake_initial(len, seed))
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

/// Version specific constants of the Initial packet protection.
struct VersionParams {
    salt: &'static [u8; 20],
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
    /// Long header packet type bits of Initial packets.
    initial_type: u8,
}

static V1_PARAMS: VersionParams = VersionParams {
    salt: &SALT_V1,
    key_label: b"quic key",
    iv_label: b"quic iv",
    hp_label: b"quic hp",
    initial_type: 0b00,
};
static V2_PARAMS: VersionParams = VersionParams {
    salt: &SALT_V2,
    key_label: b"quicv2 key",
    iv_label: b"quicv2 iv",
    hp_label: b"quicv2 hp",
    initial_type: 0b01,
};

fn version_params(version: u32) -> Option<&'static VersionParams> {
    match version {
        QUIC_V1 => Some(&V1_PARAMS),
        QUIC_V2 => Some(&V2_PARAMS),
        _ => None,
    }
}

/// Client Initial packet protection keys.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

/// Output length for `hkdf::Prk::expand`.
struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// TLS 1.3 HKDF-Expand-Label with an empty context (RFC 8446 §7.1).
fn expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let out_len = u16::try_from(out.len()).ok()?.to_be_bytes();
    let label_len = [u8::try_from(b"tls13 ".len() + label.len()).ok()?];
    let info: [&[u8]; 5] = [&out_len, &label_len, b"tls13 ", label, &[0]];
    prk.expand(&info, OkmLen(out.len())).ok()?.fill(out).ok()
}

fn client_initial_keys(params: &VersionParams, dcid: &[u8]) -> Option<InitialKeys> {
    let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, params.salt).extract(dcid);
    let mut secret = [0u8; 32];
    expand_label(&initial, b"client in", &mut secret)?;
    let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &secret);
    let mut keys = InitialKeys {
        key: [0; 16],
        iv: [0; 12],
        hp: [0; 16],
    };
    expand_label(&client, params.key_label, &mut keys.key)?;
    expand_label(&client, params.iv_label, &mut keys.iv)?;
    expand_label(&client, params.hp_label, &mut keys.hp)?;
    Some(keys)
}

/// AEAD nonce: the IV XORed with the 62-bit packet number (RFC 9001 §5.3).
fn nonce(iv: &[u8; 12], packet_number: u64) -> Nonce {
    let mut n = *iv;
    for (b, p) in n[4..].iter_mut().zip(packet_number.to_be_bytes()) {
        *b ^= p;
    }
    Nonce::assume_unique_for_key(n)
}

/// RFC 9000 §A.3 packet number decoding. `largest` is the largest packet
/// number successfully processed in this space (`None` before the first).
fn decode_packet_number(largest: Option<u64>, truncated: u64, pn_bits: u32) -> u64 {
    const MAX_PN: u64 = (1 << 62) - 1;
    let expected = largest.map_or(0, |l| l.saturating_add(1));
    let win = 1u64 << pn_bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | (truncated & mask);
    let decoded = if candidate.saturating_add(hwin) <= expected && candidate < (1 << 62) - win {
        candidate + win
    } else if candidate > expected.saturating_add(hwin) && candidate >= win {
        candidate - win
    } else {
        candidate
    };
    decoded.min(MAX_PN)
}

/// Unprotected long header fields of the first packet in a datagram.
struct Header<'a> {
    version: u32,
    dcid: &'a [u8],
    scid: &'a [u8],
    /// Offset of the (protected) packet number.
    pn_offset: usize,
    /// End of this packet inside the datagram.
    end: usize,
}

fn parse_header(payload: &[u8]) -> Result<Header<'_>, ProtoError> {
    if !is_initial(payload) {
        return Err(ProtoError::NotMatching("QUIC Initial"));
    }
    let mut r = Reader::at(payload, 1);
    let version = r.u32().ok_or(ProtoError::Truncated)?;
    let dcid = read_cid(&mut r)?;
    let scid = read_cid(&mut r)?;
    let token_len = r.varint().ok_or(ProtoError::Truncated)?;
    let token_len =
        usize::try_from(token_len).map_err(|_| ProtoError::Malformed("QUIC token length"))?;
    r.take(token_len).ok_or(ProtoError::Truncated)?;
    let length = r.varint().ok_or(ProtoError::Truncated)?;
    let length = usize::try_from(length).map_err(|_| ProtoError::Malformed("QUIC length"))?;
    if length < MIN_PROTECTED_LEN {
        return Err(ProtoError::Malformed(
            "QUIC Initial too short for header protection",
        ));
    }
    let pn_offset = r.pos();
    let end = pn_offset
        .checked_add(length)
        .filter(|&e| e <= payload.len())
        .ok_or(ProtoError::Truncated)?;
    Ok(Header {
        version,
        dcid,
        scid,
        pn_offset,
        end,
    })
}

fn read_cid<'a>(r: &mut Reader<'a>) -> Result<&'a [u8], ProtoError> {
    let len = usize::from(r.u8().ok_or(ProtoError::Truncated)?);
    if len > MAX_CID_LEN {
        return Err(ProtoError::Malformed("QUIC connection id length"));
    }
    r.take(len).ok_or(ProtoError::Truncated)
}

/// Removes header protection and opens the AEAD. The packet is copied into
/// `buf`, which must be exactly `h.end` bytes long; the returned plaintext
/// borrows from it.
fn decrypt<'b>(payload: &[u8], h: &Header<'_>, buf: &'b mut [u8]) -> Result<&'b [u8], ProtoError> {
    let params = version_params(h.version).ok_or(ProtoError::Decrypt)?;
    let keys = client_initial_keys(params, h.dcid).ok_or(ProtoError::Decrypt)?;
    let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).map_err(|_| ProtoError::Decrypt)?;
    let sample_at = h.pn_offset + MAX_PN_LEN;
    let sample = payload
        .get(sample_at..sample_at + SAMPLE_LEN)
        .ok_or(ProtoError::Truncated)?;
    let mask = hp.new_mask(sample).map_err(|_| ProtoError::Decrypt)?;
    let packet = payload.get(..h.end).ok_or(ProtoError::Truncated)?;
    if buf.len() != packet.len() {
        return Err(ProtoError::Decrypt);
    }
    buf.copy_from_slice(packet);
    // `end >= pn_offset + 20` (checked in parse_header), so the indices below
    // are in bounds.
    buf[0] ^= mask[0] & 0x0f;
    let pn_len = usize::from(buf[0] & 0x03) + 1;
    let mut truncated_pn = 0u64;
    for (b, m) in buf[h.pn_offset..h.pn_offset + pn_len]
        .iter_mut()
        .zip(&mask[1..])
    {
        *b ^= m;
        truncated_pn = (truncated_pn << 8) | u64::from(*b);
    }
    let pn = decode_packet_number(None, truncated_pn, pn_len as u32 * 8);

    let key = LessSafeKey::new(
        UnboundKey::new(&AES_128_GCM, &keys.key).map_err(|_| ProtoError::Decrypt)?,
    );
    let (header, body) = buf.split_at_mut(h.pn_offset + pn_len);
    let plain = key
        .open_in_place(nonce(&keys.iv, pn), Aad::from(&*header), body)
        .map_err(|_| ProtoError::Decrypt)?;
    Ok(plain)
}

/// Walks the frames of a decrypted Initial and returns the CRYPTO stream
/// bytes that are contiguous from offset 0.
fn reassemble_crypto(plain: &[u8]) -> Cow<'_, [u8]> {
    let mut frames: Vec<(u64, &[u8])> = Vec::new();
    let mut r = Reader::new(plain);
    while r.remaining() > 0 {
        let Some(ty) = r.varint() else { break };
        let ok = match ty {
            0x00 | 0x01 => Some(()), // PADDING, PING
            0x02 | 0x03 => skip_ack(&mut r, ty == 0x03),
            0x06 => read_crypto(&mut r).map(|f| frames.push(f)),
            0x1c => skip_connection_close(&mut r),
            _ => None,
        };
        if ok.is_none() {
            break;
        }
    }

    match frames.as_slice() {
        [] => return Cow::Borrowed(&[]),
        [(0, data)] => return Cow::Borrowed(*data),
        _ => {}
    }
    frames.sort_by_key(|&(off, _)| off);
    let mut out = Vec::new();
    for (off, data) in frames {
        let Ok(off) = usize::try_from(off) else { break };
        if off > out.len() {
            break; // gap: the rest is not contiguous
        }
        if let Some(fresh) = data.get(out.len() - off..) {
            out.extend_from_slice(fresh);
        }
    }
    Cow::Owned(out)
}

fn read_crypto<'a>(r: &mut Reader<'a>) -> Option<(u64, &'a [u8])> {
    let offset = r.varint()?;
    let len = usize::try_from(r.varint()?).ok()?;
    Some((offset, r.take(len)?))
}

fn skip_ack(r: &mut Reader<'_>, ecn: bool) -> Option<()> {
    let _largest = r.varint()?;
    let _delay = r.varint()?;
    let ranges = r.varint()?;
    let _first_range = r.varint()?;
    for _ in 0..ranges {
        // Each iteration consumes at least two bytes, so a bogus count
        // terminates as soon as the packet is exhausted.
        r.varint()?;
        r.varint()?;
    }
    if ecn {
        for _ in 0..3 {
            r.varint()?;
        }
    }
    Some(())
}

fn skip_connection_close(r: &mut Reader<'_>) -> Option<()> {
    let _error = r.varint()?;
    let _frame_type = r.varint()?;
    let reason_len = usize::try_from(r.varint()?).ok()?;
    r.take(reason_len).map(|_| ())
}

/// Chrome-like transport parameters for decoy hellos.
fn transport_params(scid: &[u8]) -> Vec<u8> {
    let mut tp = Vec::with_capacity(64);
    let mut put_int = |id: u64, value: u64| {
        put_varint(&mut tp, id);
        put_varint(&mut tp, varint_len(value) as u64);
        put_varint(&mut tp, value);
    };
    put_int(0x01, 30_000); // max_idle_timeout (ms)
    put_int(0x03, 1_472); // max_udp_payload_size
    put_int(0x04, 15_728_640); // initial_max_data
    put_int(0x05, 6_291_456); // initial_max_stream_data_bidi_local
    put_int(0x06, 6_291_456); // initial_max_stream_data_bidi_remote
    put_int(0x07, 6_291_456); // initial_max_stream_data_uni
    put_int(0x08, 100); // initial_max_streams_bidi
    put_int(0x09, 103); // initial_max_streams_uni
    put_varint(&mut tp, 0x0f); // initial_source_connection_id
    put_varint(&mut tp, scid.len() as u64);
    tp.extend_from_slice(scid);
    tp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    #[test]
    fn rfc9001_a1_client_keys() {
        let keys = client_initial_keys(&V1_PARAMS, &DCID).unwrap();
        assert_eq!(keys.key.to_vec(), unhex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(keys.iv.to_vec(), unhex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(keys.hp.to_vec(), unhex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn rfc9369_a1_client_keys() {
        let keys = client_initial_keys(&V2_PARAMS, &DCID).unwrap();
        assert_eq!(keys.key.to_vec(), unhex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(keys.iv.to_vec(), unhex("91f73e2351d8fa91660e909f"));
        assert_eq!(keys.hp.to_vec(), unhex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn rfc9001_header_protection_mask() {
        let keys = client_initial_keys(&V1_PARAMS, &DCID).unwrap();
        let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).unwrap();
        let mask = hp
            .new_mask(&unhex("d1b1c98dd7689fb8ec11d242b123dc9b"))
            .unwrap();
        assert_eq!(mask.to_vec(), unhex("437b9aec36"));
        let keys = client_initial_keys(&V2_PARAMS, &DCID).unwrap();
        let hp = HeaderProtectionKey::new(&AES_128, &keys.hp).unwrap();
        let mask = hp
            .new_mask(&unhex("ffe67b6abcdb4298b485dd04de806071"))
            .unwrap();
        assert_eq!(mask.to_vec(), unhex("94a0c95e80"));
    }

    #[test]
    fn packet_number_decoding() {
        // RFC 9000 §A.3 example.
        assert_eq!(
            decode_packet_number(Some(0xa82f_30ea), 0x9b32, 16),
            0xa82f_9b32
        );
        assert_eq!(decode_packet_number(None, 2, 32), 2);
        assert_eq!(decode_packet_number(None, 0xff, 8), 0xff);
        assert_eq!(decode_packet_number(Some(0xff), 0x01, 8), 0x101);
        assert_eq!(decode_packet_number(Some(0x100), 0xff, 8), 0xff);
        // Never exceeds the 62-bit packet number space, even for bogus input.
        assert!(decode_packet_number(Some(u64::MAX), 0, 8) < 1 << 62);
    }

    #[test]
    fn reassembly_handles_overlap_gaps_and_order() {
        let mut p = Vec::new();
        put_crypto_frame(&mut p, 4, b"efgh");
        p.extend_from_slice(&[0x01, 0x00, 0x00]);
        put_crypto_frame(&mut p, 0, b"abcdef");
        put_crypto_frame(&mut p, 20, b"zz"); // gap: ignored
        assert_eq!(&*reassemble_crypto(&p), b"abcdefgh");

        // ACK (with ECN) and CONNECTION_CLOSE are skipped.
        let mut p = vec![0x03, 0x05, 0x00, 0x01, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00];
        p.extend_from_slice(&[0x1c, 0x00, 0x00, 0x02, b'h', b'i']);
        put_crypto_frame(&mut p, 0, b"xy");
        assert_eq!(&*reassemble_crypto(&p), b"xy");

        // Unknown frame type stops parsing but keeps earlier data.
        let mut p = Vec::new();
        put_crypto_frame(&mut p, 0, b"ab");
        p.push(0x1e); // HANDSHAKE_DONE is not allowed in Initials
        put_crypto_frame(&mut p, 2, b"cd");
        assert_eq!(&*reassemble_crypto(&p), b"ab");

        // Truncated CRYPTO frame and absurd ACK range counts.
        assert!(reassemble_crypto(&[0x06, 0x00, 0x10, 0x01]).is_empty());
        assert!(reassemble_crypto(&[0x02, 0x00, 0x00, 0xbf, 0xff, 0xff, 0xff, 0x00]).is_empty());
        assert!(
            reassemble_crypto(&[0x06, 0x05, 0x01, 0x61]).is_empty(),
            "no data at offset 0"
        );
    }

    #[test]
    fn fake_initial_shape() {
        for len in [0, 1, 7, 24, 25, 26, 100, 1200, 1252, 16_410, 20_000, 70_000] {
            let pkt = build_fake_initial(len, 42);
            assert_eq!(pkt.len(), len);
            if len >= 7 {
                assert!(is_initial(&pkt));
            }
            if len >= 45 {
                let h = parse_header(&pkt).unwrap();
                assert_eq!(h.end, len, "length field covers the datagram");
                assert_eq!(h.dcid.len(), 8);
                assert_eq!(parse_initial(&pkt), Err(ProtoError::Decrypt));
            }
        }
        assert_ne!(build_fake_initial(1200, 1), build_fake_initial(1200, 2));
        assert_eq!(build_fake_initial(1200, 1), build_fake_initial(1200, 1));
    }

    #[test]
    fn seal_round_trip_both_versions() {
        for version in [QUIC_V1, QUIC_V2] {
            let mut frames = Vec::new();
            let mut hello = Vec::new();
            tls::write_hello(
                &mut hello,
                &HelloTemplate {
                    sni: b"seal.example",
                    seed: 9,
                    flavor: Flavor::Quic {
                        transport_params: &[],
                    },
                    pad_handshake_to: None,
                },
            );
            // Out of order with PING and PADDING in between.
            put_crypto_frame(&mut frames, 100, &hello[100..]);
            frames.extend_from_slice(&[0x01, 0x00, 0x00, 0x01]);
            put_crypto_frame(&mut frames, 0, &hello[..100]);
            let pkt = seal_client_initial(version, &DCID, &[1, 2, 3], 7, &frames, 1200).unwrap();
            assert_eq!(pkt.len(), 1200);
            let info = parse_initial(&pkt).unwrap();
            assert_eq!(info.version, version);
            assert_eq!(info.dcid, DCID);
            assert_eq!(info.scid, [1, 2, 3]);
            assert_eq!(info.sni.as_deref(), Some("seal.example"));
            assert!(info.client_hello.unwrap().complete);
        }
        assert!(matches!(
            seal_client_initial(2, &DCID, &[], 0, &[], 0),
            Err(ProtoError::Unsupported(_))
        ));
        assert!(matches!(
            seal_client_initial(QUIC_V1, &[0; 21], &[], 0, &[], 0),
            Err(ProtoError::Unsupported(_))
        ));
        // Minimal packet: no frames, no padding.
        let pkt = seal_client_initial(QUIC_V1, &DCID, &[], 0, &[], 0).unwrap();
        let info = parse_initial(&pkt).unwrap();
        assert!(info.client_hello.is_none() && info.sni.is_none());
        // Large packets switch to a 4-byte length field.
        let pkt = seal_client_initial(QUIC_V1, &DCID, &[], 0, &[0x01], 20_000).unwrap();
        assert_eq!(pkt.len(), 20_000);
        assert!(parse_initial(&pkt).is_ok());
    }

    #[test]
    fn decoy_initial_decrypts_to_sni() {
        let pkt = build_decoy_initial("www.google.com", 5, 1200);
        assert_eq!(pkt.len(), 1200);
        let info = parse_initial(&pkt).unwrap();
        assert_eq!(info.sni.as_deref(), Some("www.google.com"));
        let ch = info.client_hello.unwrap();
        assert_eq!(ch.alpn, ["h3"]);
        assert!(ch.complete);
        assert_ne!(
            build_decoy_initial("a.com", 1, 1200),
            build_decoy_initial("a.com", 2, 1200)
        );
    }
}
