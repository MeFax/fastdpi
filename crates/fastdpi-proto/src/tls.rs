//! TLS record / ClientHello inspection and synthesis.

use crate::ProtoError;

pub const CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
pub const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
pub const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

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
    payload.len() >= 6 && payload[0] == CONTENT_TYPE_HANDSHAKE && payload[1] == 3 && payload[5] == HANDSHAKE_CLIENT_HELLO
}

/// Cheap header test for a ServerHello record (type 0x16, version 3.x, hs 2).
pub fn is_server_hello(payload: &[u8]) -> bool {
    payload.len() >= 6 && payload[0] == CONTENT_TYPE_HANDSHAKE && payload[1] == 3 && payload[5] == HANDSHAKE_SERVER_HELLO
}

/// Parses a ClientHello that starts at offset 0 of `payload` (TLS record
/// header first). Tolerates truncation after the record header: fields that
/// are not fully available are left empty / `None` and `complete` is false.
pub fn parse_client_hello(payload: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: tls::parse_client_hello")
}

/// Parses a bare ClientHello handshake message (starting with the 4-byte
/// handshake header, no record layer), e.g. from QUIC CRYPTO frames. Offsets
/// in the result are relative to `msg`.
pub fn parse_client_hello_handshake(msg: &[u8]) -> Result<ClientHelloInfo, ProtoError> {
    let _ = msg;
    todo!("fastdpi-proto: tls::parse_client_hello_handshake")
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
pub fn build_client_hello(opts: &FakeClientHelloOptions) -> Vec<u8> {
    let _ = opts;
    todo!("fastdpi-proto: tls::build_client_hello")
}

/// Returns a copy of a complete ClientHello record with the SNI hostname
/// replaced by `new_host`; all enclosing length fields are fixed. Used to make
/// fakes that look exactly like the real hello except for the server name.
pub fn replace_sni(payload: &[u8], new_host: &str) -> Result<Vec<u8>, ProtoError> {
    let _ = (payload, new_host);
    todo!("fastdpi-proto: tls::replace_sni")
}

/// Splits the first TLS record of a complete ClientHello into two records at
/// payload offset `at` (must satisfy `5 < at < 5 + record_len`). The second
/// record gets its own 5-byte header, so the output is 5 bytes longer. Only
/// meant for *fake* payloads (it changes the TCP stream length).
pub fn split_record(payload: &[u8], at: usize) -> Result<Vec<u8>, ProtoError> {
    let _ = (payload, at);
    todo!("fastdpi-proto: tls::split_record")
}
