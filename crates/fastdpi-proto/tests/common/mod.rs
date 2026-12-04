//! Test vectors and helpers shared by the integration tests.
//!
//! `data/rfc/` holds vectors extracted verbatim from the RFC texts.
//! `data/captures/` holds real first-flight payloads captured from browsers
//! and other clients, taken from the `files/fake` directory of the zapret
//! project (github.com/bol-van/zapret). Expected values for them were
//! computed with an independent Python implementation, not with this crate.

#![allow(dead_code)]

pub const RFC8448_CLIENT_HELLO: &[u8] = include_bytes!("../data/rfc/rfc8448_client_hello_record.bin");
pub const RFC9001_INITIAL: &[u8] = include_bytes!("../data/rfc/rfc9001_a2_client_initial_protected.bin");
pub const RFC9001_CRYPTO_FRAME: &[u8] = include_bytes!("../data/rfc/rfc9001_a2_client_initial_crypto_frame.bin");
pub const RFC9369_INITIAL: &[u8] = include_bytes!("../data/rfc/rfc9369_a2_client_initial_protected.bin");
pub const RFC9369_CRYPTO_FRAME: &[u8] = include_bytes!("../data/rfc/rfc9369_a2_client_initial_crypto_frame.bin");

/// Firefox: ECH, delegated_credentials, record_size_limit.
pub const TLS_FIREFOX_GOOGLE: &[u8] = include_bytes!("../data/captures/tls_clienthello_www_google_com.bin");
/// Non-browser client (OpenSSL-style cipher list, NPN, encrypt_then_mac).
pub const TLS_IANA: &[u8] = include_bytes!("../data/captures/tls_clienthello_iana_org.bin");
/// Chrome with X25519Kyber768: GREASE, ALPS, randomized extension order.
pub const TLS_CHROME_KYBER_VK: &[u8] = include_bytes!("../data/captures/tls_clienthello_vk_com_kyber.bin");
pub const TLS_CHROME_KYBER_RUTRACKER: &[u8] =
    include_bytes!("../data/captures/tls_clienthello_rutracker_org_kyber.bin");

/// Chrome, single packet, CRYPTO + PADDING.
pub const QUIC_CHROME_GOOGLE: &[u8] = include_bytes!("../data/captures/quic_initial_www_google_com.bin");
/// quiche: 16-byte DCID, 20-byte SCID, datagram padded past the packet.
pub const QUIC_QUICHE_FACEBOOK: &[u8] = include_bytes!("../data/captures/quic_initial_facebook_com_quiche.bin");
/// 3-byte SCID, further packets coalesced after the Initial.
pub const QUIC_VK: &[u8] = include_bytes!("../data/captures/quic_initial_vk_com.bin");
/// Chrome post-quantum hello over two datagrams, SNI in the second.
pub const QUIC_KYBER_RUTRACKER_1: &[u8] = include_bytes!("../data/captures/quic_initial_rutracker_org_kyber_1.bin");
pub const QUIC_KYBER_RUTRACKER_2: &[u8] = include_bytes!("../data/captures/quic_initial_rutracker_org_kyber_2.bin");
/// Chrome post-quantum hello with chaos protection: shuffled CRYPTO frames,
/// PING and PADDING interleaved, gaps inside each packet.
pub const QUIC_KYBER_GOOGLEVIDEO_1: &[u8] = include_bytes!("../data/captures/quic_initial_googlevideo_com_kyber_1.bin");
pub const QUIC_KYBER_GOOGLEVIDEO_2: &[u8] = include_bytes!("../data/captures/quic_initial_googlevideo_com_kyber_2.bin");
pub const QUIC_SHORT_HEADER: &[u8] = include_bytes!("../data/captures/quic_short_header.bin");

pub const HTTP_IANA: &[u8] = include_bytes!("../data/captures/http_iana_org.bin");
pub const STUN: &[u8] = include_bytes!("../data/captures/stun.bin");
pub const DISCORD_IP_DISCOVERY: &[u8] = include_bytes!("../data/captures/discord-ip-discovery-with-port.bin");

/// Every TLS ClientHello record vector.
pub const TLS_HELLOS: [&[u8]; 5] =
    [RFC8448_CLIENT_HELLO, TLS_FIREFOX_GOOGLE, TLS_IANA, TLS_CHROME_KYBER_VK, TLS_CHROME_KYBER_RUTRACKER];

/// Every QUIC Initial datagram vector.
pub const QUIC_INITIALS: [&[u8]; 9] = [
    RFC9001_INITIAL,
    RFC9369_INITIAL,
    QUIC_CHROME_GOOGLE,
    QUIC_QUICHE_FACEBOOK,
    QUIC_VK,
    QUIC_KYBER_RUTRACKER_1,
    QUIC_KYBER_RUTRACKER_2,
    QUIC_KYBER_GOOGLEVIDEO_1,
    QUIC_KYBER_GOOGLEVIDEO_2,
];

pub fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// SplitMix64, the same tiny PRNG the fake builders use.
pub struct Rng(pub u64);

impl Rng {
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

/// Feeds `wire` (TLS records) to rustls' server-side acceptor and returns
/// the SNI and ALPN it saw, or its error. rustls validates the ClientHello
/// the way a real server does (duplicate extensions, lengths, ...).
pub fn rustls_view(wire: &[u8]) -> Result<(Option<String>, Vec<Vec<u8>>), String> {
    let mut acceptor = rustls::server::Acceptor::default();
    let mut reader = wire;
    while !reader.is_empty() {
        if acceptor.read_tls(&mut reader).map_err(|e| e.to_string())? == 0 {
            break;
        }
    }
    match acceptor.accept() {
        Ok(Some(accepted)) => {
            let hello = accepted.client_hello();
            let alpn = hello.alpn().map(|it| it.map(<[u8]>::to_vec).collect()).unwrap_or_default();
            Ok((hello.server_name().map(str::to_owned), alpn))
        }
        Ok(None) => Err("incomplete ClientHello".into()),
        Err((e, _)) => Err(e.to_string()),
    }
}

/// Wraps a bare handshake message in a single TLS record.
pub fn as_record(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    out.extend_from_slice(msg);
    out
}
