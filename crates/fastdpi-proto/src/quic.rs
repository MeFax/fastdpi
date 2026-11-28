//! QUIC Initial packet inspection (RFC 9000/9001 v1 and RFC 9369 v2).
//!
//! Client Initial packets are protected with keys derived from the
//! Destination Connection ID, so anyone (including us) can decrypt them and
//! read the TLS ClientHello carried in CRYPTO frames. `ring` provides HKDF,
//! AES-128-GCM and the AES header-protection mask.

use crate::ProtoError;
use crate::tls::ClientHelloInfo;

pub const QUIC_V1: u32 = 0x0000_0001;
pub const QUIC_V2: u32 = 0x6b33_43cf;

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
    let _ = payload;
    todo!("fastdpi-proto: quic::is_initial")
}

/// Removes header protection, decrypts the payload, collects CRYPTO frames
/// (handling PADDING/PING/ACK and out-of-order CRYPTO frames inside this one
/// packet) and parses the ClientHello. Only the first QUIC packet in the UDP
/// datagram is processed.
pub fn parse_initial(payload: &[u8]) -> Result<QuicInitialInfo, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: quic::parse_initial")
}

/// Builds a datagram of exactly `len` bytes (min 1200 is typical) that looks
/// like a QUIC v1 Initial (long header, random DCID/SCID, plausible length
/// field) but carries random, undecryptable payload. Used as a fake.
pub fn build_fake_initial(len: usize, seed: u64) -> Vec<u8> {
    let _ = (len, seed);
    todo!("fastdpi-proto: quic::build_fake_initial")
}
