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
            // Look like a browser: DPI boxes treat ALPN-less hellos differently.
            let mut config = client_config(webpki_roots());
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

/// The configuration of the tuner's full exchange: HTTP/1.1 only, so that
/// a plain `GET` can follow the handshake.
fn http1_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let mut config = client_config(webpki_roots());
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

fn webpki_roots() -> rustls::RootCertStore {
    rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

fn client_config(roots: rustls::RootCertStore) -> rustls::ClientConfig {
    // rustls 0.23.48 deprecates the ring provider (it has no post-quantum
    // key exchange); fastdpi builds rustls with ring only, and the fuzz
    // crate, which locks its own versions, already resolves that release.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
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
        return classify_tls(tls);
    }
    match e.kind() {
        // An injected FIN ends the handshake just as an injected RST does.
        ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::UnexpectedEof => ProbeOutcome::Reset,
        ErrorKind::TimedOut | ErrorKind::WouldBlock => ProbeOutcome::Timeout,
        _ => ProbeOutcome::Other(e.to_string()),
    }
}

fn classify_tls(e: &rustls::Error) -> ProbeOutcome {
    match e {
        rustls::Error::InvalidCertificate(cert) => ProbeOutcome::CertError(format!("{cert:?}")),
        rustls::Error::AlertReceived(alert) => ProbeOutcome::Alert(format!("{alert:?}")),
        other => ProbeOutcome::Other(other.to_string()),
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
/// browser would send (large, split across segments).
///
/// The hello carries a fresh random 32-byte session id. A ServerHello (or
/// HelloRetryRequest) is success unless it is a TLS 1.3 one that echoes
/// another session id: a TLS 1.3 server echoes the id of the hello it
/// answers, so that one answered a fake hello that reached the server, and
/// the real connection would fail. A TLS 1.2 server answers with an id of
/// its own, so this probe cannot tell; [`probe_tls_tuning`] goes on with
/// a full exchange then.
pub fn probe_tls_browser(addr: SocketAddr, sni: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = match browser_hello(addr, sni, timeout, start) {
        Ok(answer) => answer.outcome(),
        Err(outcome) => outcome,
    };
    ProbeResult { addr, outcome, elapsed_ms: ms(start.elapsed()) }
}

/// How a server answered the browser-sized hello.
struct HelloAnswer {
    latency_ms: u64,
    /// The ServerHello echoes the hello's session id (TLS 1.3): it answers
    /// that hello and no other.
    echoed: bool,
}

impl HelloAnswer {
    fn outcome(&self) -> ProbeOutcome {
        let detail = if self.echoed { "TLS 1.3 ServerHello" } else { "ServerHello" };
        ProbeOutcome::Ok { latency_ms: self.latency_ms, detail: format!("{detail} to a browser-sized hello") }
    }
}

/// A seed no two probes share: the session id of the probe's hello comes
/// from it, and must not be guessable from an earlier one.
fn fresh_seed(addr: SocketAddr) -> u64 {
    use std::hash::{BuildHasher, Hash, Hasher};
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed).hash(&mut h);
    std::time::SystemTime::now().hash(&mut h);
    std::thread::current().id().hash(&mut h);
    addr.hash(&mut h);
    h.finish()
}

/// Largest TLS record a server may send (RFC 8446 §5.2).
const MAX_RECORD: usize = (1 << 14) + 256;

fn browser_hello(addr: SocketAddr, sni: &str, timeout: Duration, start: Instant) -> Result<HelloAnswer, ProbeOutcome> {
    use fastdpi_proto::tls::{FakeClientHelloOptions, build_client_hello, parse_client_hello, parse_server_hello};
    let hello = build_client_hello(&FakeClientHelloOptions {
        sni: sni.to_string(),
        seed: fresh_seed(addr),
        pad_to: Some(BROWSER_HELLO_LEN),
    });
    let ours = parse_client_hello(&hello).ok().and_then(|info| info.session_id).filter(|id| !id.is_empty());
    let mut stream = connect(addr, timeout)?;
    let _ = stream.set_write_timeout(Some(timeout));
    let sent = Instant::now();
    stream.write_all(&hello).map_err(|e| classify_io(&e))?;
    let read_exact = |stream: &mut TcpStream, buf: &mut [u8]| -> Result<(), ProbeOutcome> {
        let mut got = 0;
        while got < buf.len() {
            let left = timeout.saturating_sub(start.elapsed());
            if left.is_zero() {
                return Err(ProbeOutcome::Timeout);
            }
            let _ = stream.set_read_timeout(Some(left));
            match stream.read(&mut buf[got..]) {
                Ok(0) => return Err(ProbeOutcome::Reset),
                Ok(n) => got += n,
                Err(e) => return Err(classify_io(&e)),
            }
        }
        Ok(())
    };
    let mut header = [0u8; 5];
    read_exact(&mut stream, &mut header)?;
    let latency_ms = ms(sent.elapsed());
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    match header {
        [0x16, 0x03, ..] if (1..=MAX_RECORD).contains(&len) => {}
        [0x15, 0x03, ..] if len >= 2 => {
            let mut alert = [0u8; 2];
            read_exact(&mut stream, &mut alert)?;
            return Err(ProbeOutcome::Alert(format!("alert level {} description {}", alert[0], alert[1])));
        }
        _ => return Err(ProbeOutcome::Other(format!("unexpected answer {header:02x?}"))),
    }
    let mut record = vec![0u8; 5 + len];
    record[..5].copy_from_slice(&header);
    read_exact(&mut stream, &mut record[5..])?;
    // Handshake record carrying ServerHello (type 2), which also covers a
    // HelloRetryRequest.
    let server_hello =
        parse_server_hello(&record).map_err(|e| ProbeOutcome::Other(format!("not a ServerHello: {e}")))?;
    let echoed = ours.is_some_and(|id| server_hello.session_id == id);
    let tls13 = server_hello.selected_version == Some(0x0304) || server_hello.hello_retry_request;
    if tls13 && ours.is_some() && !echoed {
        return Err(ProbeOutcome::Other(
            "the TLS 1.3 server answered a hello with another session id: a fake hello reached the server".into(),
        ));
    }
    Ok(HelloAnswer { latency_ms, echoed })
}

/// The TLS probe of the tuner: what auto mode counts as a working
/// connection (see `[auto] success-bytes` in docs/profiles.md).
///
/// 1. The browser-sized hello of [`probe_tls_browser`], whose ServerHello
///    must answer it and no fake.
/// 2. Unless that ServerHello proved it (TLS 1.3, its session id echoed)
///    and `success_bytes` is 0: a full handshake on a second connection,
///    which fails when the server answered a fake (TLS 1.2 servers do not
///    echo the session id), then `GET /`. With `success_bytes` the server
///    must send that many bytes, counted from its ServerHello as the engine
///    counts them, or a complete response, or close the connection; a
///    connection that goes quiet below it (DPI boxes that let the handshake
///    through and freeze the connection after about 16 KB) or is reset
///    fails.
///
/// The latency is that of the ServerHello to the browser-sized hello.
pub fn probe_tls_tuning(addr: SocketAddr, sni: &str, timeout: Duration, success_bytes: u32) -> ProbeResult {
    tls_tuning(addr, sni, timeout, success_bytes, &http1_config())
}

fn tls_tuning(
    addr: SocketAddr,
    sni: &str,
    timeout: Duration,
    success_bytes: u32,
    config: &Arc<rustls::ClientConfig>,
) -> ProbeResult {
    let start = Instant::now();
    let outcome = match browser_hello(addr, sni, timeout, start) {
        Ok(answer) if answer.echoed && success_bytes == 0 => answer.outcome(),
        Ok(answer) => match full_exchange(addr, sni, timeout, success_bytes, config) {
            Ok(detail) => ProbeOutcome::Ok {
                latency_ms: answer.latency_ms,
                detail: format!("ServerHello to a browser-sized hello, {detail}"),
            },
            Err(outcome) => outcome,
        },
        Err(outcome) => outcome,
    };
    ProbeResult { addr, outcome, elapsed_ms: ms(start.elapsed()) }
}

/// A [`TcpStream`] that counts the bytes it receives.
struct Counted {
    stream: TcpStream,
    received: u64,
}

impl Read for Counted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.stream.read(buf)?;
        self.received += n as u64;
        Ok(n)
    }
}

impl Write for Counted {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A full handshake and `GET /`, read until the connection has proved to
/// work (see [`probe_tls_tuning`]). Returns what proved it.
fn full_exchange(
    addr: SocketAddr,
    sni: &str,
    timeout: Duration,
    success_bytes: u32,
    config: &Arc<rustls::ClientConfig>,
) -> Result<String, ProbeOutcome> {
    let server_name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|e| ProbeOutcome::Other(format!("invalid server name '{sni}': {e}")))?;
    let stream = connect(addr, timeout)?;
    let mut conn =
        rustls::ClientConnection::new(config.clone(), server_name).map_err(|e| ProbeOutcome::Other(e.to_string()))?;
    let mut io = Counted { stream, received: 0 };
    let start = Instant::now();
    while conn.is_handshaking() {
        let left = timeout.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(ProbeOutcome::Timeout);
        }
        let _ = io.stream.set_read_timeout(Some(left));
        let _ = io.stream.set_write_timeout(Some(left));
        match conn.complete_io(&mut io) {
            Ok((0, 0)) if conn.is_handshaking() => return Err(ProbeOutcome::Reset),
            Ok(_) => {}
            Err(e) => return Err(classify_io(&e)),
        }
    }
    if success_bytes == 0 {
        return Ok("handshake complete".into());
    }
    let target = u64::from(success_bytes);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\
         Accept: text/html,*/*\r\nConnection: close\r\n\r\n"
    );
    conn.writer().write_all(request.as_bytes()).map_err(|e| classify_io(&e))?;
    let mut response = Response::default();
    // Quiet for `timeout` below the target is a stall; a connection still
    // receiving after four times that is slow, not frozen.
    let deadline = Instant::now() + timeout * 4;
    let mut plain = [0u8; 16 * 1024];
    loop {
        while conn.wants_write() {
            let _ = io.stream.set_write_timeout(Some(timeout));
            conn.write_tls(&mut io).map_err(|e| classify_io(&e))?;
        }
        let mut closed = false;
        loop {
            match conn.reader().read(&mut plain) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => response.add(&plain[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(e) => return Err(classify_io(&e)),
            }
        }
        let received = io.received;
        if received >= target {
            return Ok(format!("{received} bytes received"));
        }
        if response.complete() {
            return Ok(format!("complete response of {received} bytes"));
        }
        if closed {
            return closed_by_server(&response, received);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(format!("still receiving after {received} bytes"));
        }
        let _ = io.stream.set_read_timeout(Some(left.min(timeout)));
        match conn.read_tls(&mut io) {
            Ok(0) => return closed_by_server(&response, received),
            Ok(_) => {
                conn.process_new_packets().map_err(|e| classify_tls(&e))?;
            }
            Err(e) if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(ProbeOutcome::Other(format!("stalled after {received} bytes")));
            }
            Err(e) => {
                return Err(match classify_io(&e) {
                    ProbeOutcome::Reset => ProbeOutcome::Other(format!("connection reset after {received} bytes")),
                    other => other,
                });
            }
        }
    }
}

/// The server closed the connection below the target: the end of a
/// response that had no length, or a response cut off (as a fake that
/// reached the server or a DPI makes it), which is no success.
fn closed_by_server(response: &Response, received: u64) -> Result<String, ProbeOutcome> {
    if response.cut_short() {
        Err(ProbeOutcome::Other(format!("closed by the server after {received} bytes, the response cut short")))
    } else {
        Ok(format!("closed by the server after {received} bytes"))
    }
}

/// Enough of an HTTP/1.1 response to tell when it is complete.
#[derive(Default)]
struct Response {
    /// The start of the response, until the end of its head.
    head: Vec<u8>,
    /// Length of the head, once it is in.
    head_len: Option<usize>,
    /// Bytes after the head.
    body: u64,
    /// The last bytes of the body (the end of a chunked body).
    tail: Vec<u8>,
}

/// Longest response head looked at.
const MAX_HEAD: usize = 16 * 1024;

impl Response {
    fn add(&mut self, mut bytes: &[u8]) {
        if self.head_len.is_none() {
            let take = bytes.len().min(MAX_HEAD.saturating_sub(self.head.len()));
            let from = self.head.len().saturating_sub(3);
            self.head.extend_from_slice(&bytes[..take]);
            match self.head[from..].windows(4).position(|w| w == b"\r\n\r\n") {
                Some(at) => {
                    let end = from + at + 4;
                    // Bytes of this call past the head belong to the body.
                    let past = self.head.len() - end;
                    self.head.truncate(end);
                    self.head_len = Some(end);
                    bytes = &bytes[take - past..];
                }
                None => return,
            }
        }
        self.body += bytes.len() as u64;
        self.tail.extend_from_slice(bytes);
        let excess = self.tail.len().saturating_sub(5);
        self.tail.drain(..excess);
    }

    /// The whole response is in: by its Content-Length, the end of a
    /// chunked body, or a status without a body.
    /// The response announced how long it is (`Content-Length` or a
    /// chunked body), or its head never ended, and it stopped short of
    /// that: a server close here cut the response off. A response without
    /// a length ends with the connection (HTTP/1.0 style), so a close there
    /// is its end.
    fn cut_short(&self) -> bool {
        if self.head_len.is_none() {
            return true;
        }
        let head = String::from_utf8_lossy(&self.head);
        let framed = head.split("\r\n").skip(1).any(|line| {
            line.split_once(':').is_some_and(|(name, value)| {
                name.eq_ignore_ascii_case("content-length")
                    || (name.eq_ignore_ascii_case("transfer-encoding")
                        && value.trim().to_ascii_lowercase().ends_with("chunked"))
            })
        });
        framed && !self.complete()
    }

    fn complete(&self) -> bool {
        if self.head_len.is_none() {
            return false;
        }
        let head = String::from_utf8_lossy(&self.head);
        let mut lines = head.split("\r\n");
        let status = lines.next().and_then(|line| line.split(' ').nth(1)).and_then(|s| s.parse::<u16>().ok());
        if matches!(status, Some(204 | 304)) {
            return true;
        }
        for line in lines {
            let Some((name, value)) = line.split_once(':') else { continue };
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") && value.to_ascii_lowercase().ends_with("chunked") {
                return self.tail.ends_with(b"0\r\n\r\n");
            }
            if name.eq_ignore_ascii_case("content-length")
                && let Ok(len) = value.parse::<u64>()
            {
                return self.body >= len;
            }
        }
        false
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const CERT: &[u8] = include_bytes!("../tests/data/selfsigned.crt.der");
    const KEY: &[u8] = include_bytes!("../tests/data/selfsigned.key.der");

    /// A client that trusts the test certificate (for `localhost`).
    fn trusting() -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(rustls::pki_types::CertificateDer::from(CERT.to_vec())).unwrap();
        let mut config = client_config(roots);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(config)
    }

    fn server_config() -> Arc<rustls::ServerConfig> {
        let cert = rustls::pki_types::CertificateDer::from(CERT.to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(KEY.to_vec()).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        Arc::new(config)
    }

    /// Closes `stream` with a reset, as a DPI injects one: SO_LINGER 0.
    /// Unread data alone is not enough: Windows closes gracefully anyway,
    /// and the request may already sit in rustls' buffer.
    fn reset(stream: std::net::TcpStream) {
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{LINGER, SO_LINGER, SOL_SOCKET, setsockopt};
            let linger = LINGER { l_onoff: 1, l_linger: 0 };
            // SAFETY: a valid socket handle and a LINGER of the right size.
            unsafe {
                setsockopt(
                    stream.as_raw_socket() as usize,
                    SOL_SOCKET,
                    SO_LINGER,
                    (&raw const linger).cast(),
                    size_of::<LINGER>() as i32,
                );
            }
        }
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let linger = libc::linger { l_onoff: 1, l_linger: 0 };
            // SAFETY: a valid descriptor and a linger of the right size.
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&raw const linger).cast(),
                    size_of::<libc::linger>() as libc::socklen_t,
                );
            }
        }
        drop(stream);
    }

    /// What the test server does after the handshake and the request.
    #[derive(Clone, Copy)]
    enum Then {
        /// Sends `n` bytes of a response that promises more, and goes quiet.
        Freeze(usize),
        /// Sends `n` bytes of a response that promises more, then resets.
        Reset(usize),
        /// Sends a complete response with a body of `n` bytes and stays open.
        Complete(usize),
        /// Sends a chunked response with a body of `n` bytes and stays open.
        Chunked(usize),
        /// Sends `n` bytes of a longer response and stays open.
        Stream(usize),
        /// Sends `n` bytes of a response that promises more, then closes.
        Close(usize),
        /// Sends a response without a length (`n` body bytes), then closes.
        CloseDelimited(usize),
    }

    /// A TLS server on loopback that serves one connection.
    fn serve(then: Then) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let config = server_config();
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut conn = rustls::ServerConnection::new(config).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    return;
                }
            }
            if let Then::Reset(n) = then {
                // Part of a long response, then a reset, as a DPI injects
                // one.
                let mut out = b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n".to_vec();
                out.extend(vec![b'x'; n]);
                let _ = conn.writer().write_all(&out);
                while conn.wants_write() {
                    let _ = conn.write_tls(&mut stream);
                }
                // Let the response reach the client before the reset.
                thread::sleep(Duration::from_millis(100));
                reset(stream);
                return;
            }
            let mut tls = rustls::Stream::new(&mut conn, &mut stream);
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match tls.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            assert!(request.starts_with(b"GET / HTTP/1.1\r\nHost: localhost\r\n"));
            let body = |n: usize| vec![b'x'; n];
            match then {
                Then::Freeze(n) | Then::Reset(n) | Then::Stream(n) => {
                    let mut out = b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n".to_vec();
                    out.extend(body(n));
                    let _ = tls.write_all(&out);
                }
                Then::Complete(n) => {
                    let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
                    out.extend(body(n));
                    let _ = tls.write_all(&out);
                }
                Then::Chunked(n) => {
                    let mut out =
                        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{n:x}\r\n").into_bytes();
                    out.extend(body(n));
                    out.extend_from_slice(b"\r\n0\r\n\r\n");
                    let _ = tls.write_all(&out);
                }
                Then::Close(n) | Then::CloseDelimited(n) => {
                    let head: &[u8] = match then {
                        Then::Close(_) => b"HTTP/1.1 200 OK\r\nContent-Length: 10000000\r\n\r\n",
                        _ => b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
                    };
                    let mut out = head.to_vec();
                    out.extend(body(n));
                    let _ = tls.write_all(&out);
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                    let _ = tls.sock.shutdown(std::net::Shutdown::Write);
                    return;
                }
            }
            thread::sleep(Duration::from_secs(3));
        });
        addr
    }

    fn exchange(then: Then, success_bytes: u32) -> Result<String, ProbeOutcome> {
        full_exchange(serve(then), "localhost", Duration::from_millis(800), success_bytes, &trusting())
    }

    #[test]
    fn success_bytes_from_the_server_make_a_success() {
        let detail = exchange(Then::Stream(40_000), 32_768).unwrap();
        assert!(detail.contains("bytes received"), "{detail}");
    }

    /// A DPI that lets the handshake through and freezes the connection
    /// after some kilobytes: the probe fails, as auto mode would.
    #[test]
    fn a_frozen_connection_fails() {
        match exchange(Then::Freeze(8_000), 32_768) {
            Err(ProbeOutcome::Other(why)) => assert!(why.starts_with("stalled after"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_reset_after_the_answer_fails() {
        match exchange(Then::Reset(8_000), 32_768) {
            Err(ProbeOutcome::Other(why)) => assert!(why.starts_with("connection reset after"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// A server close below the target cuts a response that announced its
    /// length short: no success. Without a length the close ends it.
    #[test]
    fn a_close_that_cuts_the_response_short_fails() {
        match exchange(Then::Close(8_000), 32_768) {
            Err(ProbeOutcome::Other(why)) => assert!(why.ends_with("the response cut short"), "{why}"),
            other => panic!("{other:?}"),
        }
        let detail = exchange(Then::CloseDelimited(100), 32_768).unwrap();
        assert!(detail.starts_with("closed by the server"), "{detail}");
    }

    /// A small page that is complete is a success, though the server keeps
    /// the connection open.
    #[test]
    fn complete_responses_are_a_success() {
        let detail = exchange(Then::Complete(100), 32_768).unwrap();
        assert!(detail.contains("complete response"), "{detail}");
        let detail = exchange(Then::Chunked(100), 32_768).unwrap();
        assert!(detail.contains("complete response"), "{detail}");
    }

    #[test]
    fn without_success_bytes_the_handshake_is_enough() {
        assert_eq!(exchange(Then::Freeze(0), 0).unwrap(), "handshake complete");
    }

    #[test]
    fn response_tracking() {
        let mut r = Response::default();
        // The head arrives in pieces, the end marker split across them.
        for piece in [&b"HTTP/1.1 200 OK\r\nContent-Length: 4\r"[..], b"\n\r", b"\nab", b"cd"] {
            assert!(!r.complete());
            r.add(piece);
        }
        assert!(r.complete());
        assert_eq!(r.body, 4);
        let mut r = Response::default();
        r.add(b"HTTP/1.1 304 Not Modified\r\n\r\n");
        assert!(r.complete());
        let mut r = Response::default();
        r.add(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc");
        assert!(!r.complete(), "no length: only the close ends it");
    }
}
