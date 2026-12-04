//! Helpers shared by the integration tests.
#![allow(dead_code)]

pub mod rfc_vectors;

use std::sync::Arc;

/// Decodes a hex string (whitespace ignored).
pub fn unhex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit");
            let lo = (pair[1] as char).to_digit(16).expect("hex digit");
            (hi * 16 + lo) as u8
        })
        .collect()
}

/// Small deterministic xorshift64* generator for fuzz-style tests.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Uniform-ish value in `0..n` (`n > 0`).
    pub fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }

    /// Applies 1..=4 random mutations: bit flips, byte sets, truncation or
    /// insertion.
    pub fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut v = input.to_vec();
        for _ in 0..=self.below(4) {
            if v.is_empty() {
                v.push(self.next_u64() as u8);
                continue;
            }
            let at = self.below(v.len());
            match self.below(5) {
                0 => v[at] ^= 1 << self.below(8),
                1 => v[at] = self.next_u64() as u8,
                2 => v[at] = [0x00, 0xff, 0x7f, 0x80, 0x40, 0xc0][self.below(6)],
                3 => v.truncate(at),
                _ => v.insert(at, self.next_u64() as u8),
            }
        }
        v
    }
}

/// The exact bytes rustls puts on the wire as its first flight for
/// `server_name` (a ClientHello record).
pub fn rustls_client_hello(server_name: &str, alpn: &[&[u8]]) -> Vec<u8> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let name =
        rustls::pki_types::ServerName::try_from(server_name.to_owned()).expect("server name");
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), name).expect("client connection");
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).expect("write_tls");
    }
    out
}

/// What a real TLS server (rustls `Acceptor`) sees in a ClientHello flight:
/// the server name and the ALPN list.
pub fn rustls_server_view(flight: &[u8]) -> (Option<String>, Vec<Vec<u8>>) {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut rd = flight;
    while !rd.is_empty() {
        acceptor.read_tls(&mut rd).expect("read_tls");
    }
    let accepted = acceptor
        .accept()
        .map_err(|(e, _)| e)
        .expect("rustls accepts the hello")
        .expect("hello is complete");
    let hello = accepted.client_hello();
    let alpn = hello
        .alpn()
        .map(|it| it.map(<[u8]>::to_vec).collect())
        .unwrap_or_default();
    (hello.server_name().map(str::to_owned), alpn)
}

/// Offset of the extensions length field of a single-record ClientHello.
pub fn extensions_len_offset(hello: &[u8]) -> usize {
    let mut pos = 5 + 4 + 2 + 32;
    pos += 1 + hello[pos] as usize; // session id
    pos += 2 + u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize; // cipher suites
    pos += 1 + hello[pos] as usize; // compression methods
    pos
}

/// Appends an extension to a complete single-record ClientHello and fixes
/// every enclosing length field.
pub fn append_extension(hello: &[u8], ty: u16, data: &[u8]) -> Vec<u8> {
    let ext_at = extensions_len_offset(hello);
    let mut out = hello.to_vec();
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    let grow = 4 + data.len();
    let add16 = |buf: &mut Vec<u8>, at: usize| {
        let v = u16::from_be_bytes([buf[at], buf[at + 1]]) as usize + grow;
        buf[at..at + 2].copy_from_slice(&(v as u16).to_be_bytes());
    };
    add16(&mut out, 3);
    add16(&mut out, ext_at);
    let hs = ((out[6] as usize) << 16 | (out[7] as usize) << 8 | out[8] as usize) + grow;
    out[6..9].copy_from_slice(&(hs as u32).to_be_bytes()[1..]);
    out
}
