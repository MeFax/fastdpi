//! Test vectors and helpers shared by the integration tests.
//!
//! `data/rfc/` holds vectors extracted verbatim from the RFC texts.
//! `data/captures/` holds first-flight payloads recorded for this project
//! on Windows 11 (December 2026). Each client was pointed at a local
//! listener under the real host name (Chromium `--host-resolver-rules`,
//! curl `--connect-to`, `openssl s_client -servername`), so it sent exactly
//! what it sends to the real site while nothing left the machine. The
//! `quic_synthetic_*`, short-header, STUN and Discord vectors were generated
//! from RFC 9000/9001, RFC 5389 and Discord's documented IP discovery format.
//! Expected values for all of them come from an independent Python decoder,
//! not from this crate.

#![allow(dead_code)]

pub const RFC8448_CLIENT_HELLO: &[u8] = include_bytes!("../data/rfc/rfc8448_client_hello_record.bin");
/// The ServerHello record that answers it (RFC 8448 §3).
pub const RFC8448_SERVER_HELLO: &[u8] = include_bytes!("../data/rfc/rfc8448_server_hello_record.bin");
pub const RFC9001_INITIAL: &[u8] = include_bytes!("../data/rfc/rfc9001_a2_client_initial_protected.bin");
pub const RFC9001_CRYPTO_FRAME: &[u8] = include_bytes!("../data/rfc/rfc9001_a2_client_initial_crypto_frame.bin");
pub const RFC9369_INITIAL: &[u8] = include_bytes!("../data/rfc/rfc9369_a2_client_initial_protected.bin");
pub const RFC9369_CRYPTO_FRAME: &[u8] = include_bytes!("../data/rfc/rfc9369_a2_client_initial_crypto_frame.bin");

/// Chrome: GREASE, ML-KEM key share, ECH GREASE, shuffled extensions. 2015
/// bytes, so it spans two TCP segments, but the SNI comes early (byte 133).
pub const TLS_CHROME_DISCORD: &[u8] = include_bytes!("../data/captures/tls_chrome_discord_com.bin");
/// Edge, same stack: here the shuffle put the SNI at byte 1467, beyond the
/// first 1460-byte segment.
pub const TLS_EDGE_YOUTUBE: &[u8] = include_bytes!("../data/captures/tls_edge_www_youtube_com.bin");
/// Windows Schannel (curl.exe): ALPN http/1.1 only, no ECH.
pub const TLS_SCHANNEL_GOOGLE: &[u8] = include_bytes!("../data/captures/tls_schannel_www_google_com.bin");
/// OpenSSL 3.5 s_client: X25519MLKEM768 key share, no GREASE.
pub const TLS_OPENSSL_IANA: &[u8] = include_bytes!("../data/captures/tls_openssl_iana_org.bin");

/// Synthetic v1 Initial: 16-byte DCID, 20-byte SCID, datagram padded past
/// the packet.
pub const QUIC_SYNTH_LONG_CIDS: &[u8] = include_bytes!("../data/captures/quic_synthetic_long_cids.bin");
/// Synthetic v1 Initial: 3-byte SCID, CRYPTO frames out of order, a second
/// packet coalesced after the Initial.
pub const QUIC_SYNTH_COALESCED: &[u8] = include_bytes!("../data/captures/quic_synthetic_coalesced.bin");
/// Chrome post-quantum hello over two Initials with chaos protection
/// (shuffled CRYPTO frames, PING and PADDING interleaved); SNI in the
/// second half of the stream.
pub const QUIC_CHROME_GOOGLE_1: &[u8] = include_bytes!("../data/captures/quic_chrome_www_google_com_1.bin");
pub const QUIC_CHROME_GOOGLE_2: &[u8] = include_bytes!("../data/captures/quic_chrome_www_google_com_2.bin");
/// Edge, same stack, a differently split stream; SNI near its end.
pub const QUIC_EDGE_DISCORD_1: &[u8] = include_bytes!("../data/captures/quic_edge_discord_com_1.bin");
pub const QUIC_EDGE_DISCORD_2: &[u8] = include_bytes!("../data/captures/quic_edge_discord_com_2.bin");
pub const QUIC_SHORT_HEADER: &[u8] = include_bytes!("../data/captures/quic_short_header.bin");

/// curl.exe: `GET /` with Host, User-Agent and Accept.
pub const HTTP_IANA: &[u8] = include_bytes!("../data/captures/http_curl_www_iana_org.bin");
pub const STUN: &[u8] = include_bytes!("../data/captures/stun_binding_request.bin");
pub const DISCORD_IP_DISCOVERY: &[u8] = include_bytes!("../data/captures/discord_ip_discovery.bin");

/// Every TLS ClientHello record vector.
pub const TLS_HELLOS: [&[u8]; 5] =
    [RFC8448_CLIENT_HELLO, TLS_CHROME_DISCORD, TLS_EDGE_YOUTUBE, TLS_SCHANNEL_GOOGLE, TLS_OPENSSL_IANA];

/// Every QUIC Initial datagram vector.
pub const QUIC_INITIALS: [&[u8]; 8] = [
    RFC9001_INITIAL,
    RFC9369_INITIAL,
    QUIC_SYNTH_LONG_CIDS,
    QUIC_SYNTH_COALESCED,
    QUIC_CHROME_GOOGLE_1,
    QUIC_CHROME_GOOGLE_2,
    QUIC_EDGE_DISCORD_1,
    QUIC_EDGE_DISCORD_2,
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

/// A TLS 1.3 / 1.2 server built on rustls that accepts any server name.
/// Its certificate is a placeholder: only the server's first flight is
/// used, which a client would check the certificate after.
pub fn rustls_server() -> std::sync::Arc<rustls::ServerConfig> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;
    use std::sync::Arc;

    #[derive(Debug)]
    struct AnyName(Arc<CertifiedKey>);
    impl rustls::server::ResolvesServerCert for AnyName {
        fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let rng = ring::rand::SystemRandom::new();
    let pkcs8 =
        ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec()));
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).unwrap();
    let certified = CertifiedKey::new(vec![CertificateDer::from(vec![0x30, 0x00])], signer);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(AnyName(Arc::new(certified))));
    Arc::new(config)
}

/// What a real TLS server (rustls) sends back for the ClientHello records
/// in `wire`: its first flight, ServerHello record first.
pub fn rustls_answer(config: &std::sync::Arc<rustls::ServerConfig>, wire: &[u8]) -> Result<Vec<u8>, String> {
    let mut conn = rustls::ServerConnection::new(config.clone()).map_err(|e| e.to_string())?;
    let mut reader = wire;
    while !reader.is_empty() {
        if conn.read_tls(&mut reader).map_err(|e| e.to_string())? == 0 {
            break;
        }
    }
    conn.process_new_packets().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while conn.wants_write() {
        conn.write_tls(&mut out).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

/// Wraps a bare handshake message in a single TLS record.
pub fn as_record(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![0x16, 0x03, 0x01];
    out.extend_from_slice(&u16::try_from(msg.len()).unwrap().to_be_bytes());
    out.extend_from_slice(msg);
    out
}
