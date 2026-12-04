//! TLS / HTTP reachability probes.

use crate::verdict::block_page_marker;
use crate::{ProbeOutcome, ProbeResult};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// Shared client configuration: building it parses every root certificate.
fn tls_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
            // rustls 0.23.48 deprecates the ring provider (it has no
            // post-quantum key exchange); fastdpi builds rustls with ring
            // only, and the fuzz crate, which locks its own versions, already
            // resolves that release.
            #[allow(deprecated)]
            let mut config =
                rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                    .with_safe_default_protocol_versions()
                    .expect("ring supports the default TLS versions")
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            // Look like a browser: DPI boxes treat ALPN-less hellos differently.
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// TCP connect with the outcome mapping shared by both probes.
fn connect(addr: SocketAddr, timeout: Duration) -> Result<TcpStream, ProbeOutcome> {
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            let _ = stream.set_nodelay(true);
            Ok(stream)
        }
        Err(e) if e.kind() == ErrorKind::ConnectionRefused => Err(ProbeOutcome::Refused),
        // No route at all (typically an IPv6 address on an IPv4-only
        // machine): a property of this host, not a block of the server.
        Err(e) if e.kind() == ErrorKind::NetworkUnreachable => {
            Err(ProbeOutcome::Other(format!("this machine has no route to {}: {e}", addr.ip())))
        }
        Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
            Err(ProbeOutcome::ConnectFailed("connect timed out".into()))
        }
        Err(e) => Err(ProbeOutcome::ConnectFailed(e.to_string())),
    }
}

/// Maps an I/O error that happened after the TCP connection was up.
fn classify_io(e: &std::io::Error) -> ProbeOutcome {
    if let Some(tls) = e.get_ref().and_then(|inner| inner.downcast_ref::<rustls::Error>()) {
        return match tls {
            rustls::Error::InvalidCertificate(cert) => ProbeOutcome::CertError(format!("{cert:?}")),
            rustls::Error::AlertReceived(alert) => ProbeOutcome::Alert(format!("{alert:?}")),
            other => ProbeOutcome::Other(other.to_string()),
        };
    }
    match e.kind() {
        // An injected FIN ends the handshake just as an injected RST does.
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::UnexpectedEof => ProbeOutcome::Reset,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ProbeOutcome::Timeout,
        _ => ProbeOutcome::Other(e.to_string()),
    }
}

/// TCP connect + full rustls handshake with `sni`. Classifies failures:
/// ECONNRESET → Reset, timeouts → Timeout (if TCP connected) or
/// ConnectFailed (if not), certificate errors → CertError, alerts → Alert.
pub fn probe_tls(addr: SocketAddr, sni: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = tls_handshake(addr, sni, timeout, start);
    ProbeResult { addr, outcome, elapsed_ms: ms(start.elapsed()) }
}

fn tls_handshake(addr: SocketAddr, sni: &str, timeout: Duration, start: Instant) -> ProbeOutcome {
    let server_name = match rustls::pki_types::ServerName::try_from(sni.to_string()) {
        Ok(name) => name,
        Err(e) => return ProbeOutcome::Other(format!("invalid server name '{sni}': {e}")),
    };
    let mut stream = match connect(addr, timeout) {
        Ok(stream) => stream,
        Err(outcome) => return outcome,
    };
    let mut conn = match rustls::ClientConnection::new(tls_config(), server_name) {
        Ok(conn) => conn,
        Err(e) => return ProbeOutcome::Other(e.to_string()),
    };
    let handshake_start = Instant::now();
    while conn.is_handshaking() {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return ProbeOutcome::Timeout;
        }
        let _ = stream.set_read_timeout(Some(left));
        let _ = stream.set_write_timeout(Some(left));
        match conn.complete_io(&mut stream) {
            Ok((0, 0)) if conn.is_handshaking() => return ProbeOutcome::Reset,
            Ok(_) => {}
            Err(e) => return classify_io(&e),
        }
    }
    let version = match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        _ => "TLS",
    };
    let alpn = conn.alpn_protocol().map(|p| String::from_utf8_lossy(p).into_owned());
    let detail = match alpn {
        Some(alpn) => format!("{version} {alpn}"),
        None => version.to_string(),
    };
    ProbeOutcome::Ok { latency_ms: ms(handshake_start.elapsed()), detail }
}

/// Size of Chrome's post-quantum ClientHello record, which spans two
/// full-size TCP segments.
pub const BROWSER_HELLO_LEN: usize = 2015;

/// Sends a browser-sized ClientHello for `sni` over plain TCP and waits for
/// the server's first handshake record. Unlike [`probe_tls`] it does not
/// complete a handshake: it measures what a DPI does with the hello a
/// browser would send (large, split across segments), which is what the
/// tuner needs. A ServerHello (or HelloRetryRequest) is success.
pub fn probe_tls_browser(addr: SocketAddr, sni: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = browser_hello(addr, sni, timeout, start);
    ProbeResult { addr, outcome, elapsed_ms: ms(start.elapsed()) }
}

fn browser_hello(addr: SocketAddr, sni: &str, timeout: Duration, start: Instant) -> ProbeOutcome {
    use fastdpi_proto::tls::{FakeClientHelloOptions, build_client_hello};
    let hello = build_client_hello(&FakeClientHelloOptions {
        sni: sni.to_string(),
        seed: start.elapsed().as_nanos() as u64 ^ u64::from(addr.port()),
        pad_to: Some(BROWSER_HELLO_LEN),
    });
    let mut stream = match connect(addr, timeout) {
        Ok(stream) => stream,
        Err(outcome) => return outcome,
    };
    let _ = stream.set_write_timeout(Some(timeout));
    let sent = Instant::now();
    if let Err(e) = stream.write_all(&hello) {
        return classify_io(&e);
    }
    let mut head = [0u8; 6];
    let mut got = 0;
    while got < head.len() {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return ProbeOutcome::Timeout;
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut head[got..]) {
            Ok(0) => return ProbeOutcome::Reset,
            Ok(n) => got += n,
            Err(e) => return classify_io(&e),
        }
    }
    match head {
        // Handshake record carrying ServerHello (type 2), which also covers
        // a HelloRetryRequest.
        [0x16, 0x03, _, _, _, 0x02] => {
            ProbeOutcome::Ok { latency_ms: ms(sent.elapsed()), detail: "ServerHello to a browser-sized hello".into() }
        }
        [0x15, 0x03, _, _, _, level] => ProbeOutcome::Alert(format!("alert level {level}")),
        _ => ProbeOutcome::Other(format!("unexpected answer {head:02x?}")),
    }
}

/// How much of the response is read to look for block-page markers.
const MAX_HTTP_READ: usize = 64 * 1024;

/// `GET / HTTP/1.1` with `Host: host` to `addr` (port 80). HTTP 451, a 3xx
/// whose Location looks like a block page by the rules auto mode uses
/// ([`fastdpi_policy::blockpage`]: an IP literal, a known block-page host,
/// a host or path that names the block; never an ordinary redirect to
/// another site such as `youtube.com` → `youtu.be`), or a body containing
/// known block-page text yields BlockPage.
pub fn probe_http(addr: SocketAddr, host: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = http_request(addr, host, timeout, start);
    ProbeResult { addr, outcome, elapsed_ms: ms(start.elapsed()) }
}

fn http_request(addr: SocketAddr, host: &str, timeout: Duration, start: Instant) -> ProbeOutcome {
    let mut stream = match connect(addr, timeout) {
        Ok(stream) => stream,
        Err(outcome) => return outcome,
    };
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\
         Accept: text/html,*/*\r\nConnection: close\r\n\r\n"
    );
    let request_sent = Instant::now();
    let _ = stream.set_write_timeout(Some(timeout));
    if let Err(e) = stream.write_all(request.as_bytes()) {
        return classify_io(&e);
    }

    let mut response = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut first_byte = None;
    loop {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() || response.len() >= MAX_HTTP_READ {
            break;
        }
        let _ = stream.set_read_timeout(Some(left));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                first_byte.get_or_insert_with(|| request_sent.elapsed());
                response.extend_from_slice(&chunk[..n]);
            }
            // A reset after a complete response is just a rude close.
            Err(e) if response.is_empty() => return classify_io(&e),
            Err(_) => break,
        }
    }
    if response.is_empty() {
        return ProbeOutcome::Timeout;
    }

    let info = match fastdpi_proto::http::parse_response(&response) {
        Ok(info) => info,
        Err(e) => return ProbeOutcome::Other(format!("not an HTTP response: {e}")),
    };
    if info.status == 451 {
        return ProbeOutcome::BlockPage("HTTP 451 Unavailable For Legal Reasons".into());
    }
    if (300..400).contains(&info.status)
        && let Some(location) = &info.location
        && let Some(reason) = fastdpi_policy::blockpage::block_page_redirect(location, Some(host))
    {
        return ProbeOutcome::BlockPage(reason);
    }
    if let Some(marker) = block_page_marker(&String::from_utf8_lossy(&response)) {
        return ProbeOutcome::BlockPage(format!("block page text \"{marker}\""));
    }
    let latency_ms = ms(first_byte.unwrap_or_default());
    ProbeOutcome::Ok { latency_ms, detail: format!("HTTP {}", info.status) }
}
