//! TLS / HTTP reachability probes.
//!
//! Both probes use plain blocking sockets with an overall deadline, so a
//! probe never takes (much) longer than its timeout, and both classify the
//! failure mode the way DPI boxes typically misbehave: injected RST, silent
//! drop, forged certificate / alert, or an HTTP block page.

use crate::util::{clamp_timeout, deadline_after, ms, remaining};
use crate::{ProbeOutcome, ProbeResult};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ProtocolVersion, RootCertStore};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// ALPN offered by the TLS probe, like a browser.
const ALPN: [&[u8]; 2] = [b"h2", b"http/1.1"];

/// Maximum number of response bytes the HTTP probe reads.
const HTTP_MAX_RESPONSE: usize = 32 * 1024;

/// After the response head has arrived, how long the HTTP probe keeps
/// reading the body (block-page markers usually sit in the first KB).
const HTTP_BODY_GRACE: Duration = Duration::from_millis(1500);

/// Browser-like UA: some DPI boxes only inject block pages for browsers.
const HTTP_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Shared rustls client configuration: ring provider, webpki roots, safe
/// default protocol versions, ALPN h2 + http/1.1, no session resumption (each
/// probe must be a full handshake carrying the real SNI).
fn tls_config() -> Result<Arc<ClientConfig>, String> {
    static CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| format!("TLS configuration error: {e}"))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            config.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
            config.resumption = rustls::client::Resumption::disabled();
            Ok(Arc::new(config))
        })
        .clone()
}

/// Classifies an I/O error of a probe. `connected` tells whether the TCP
/// connection had been established when the error occurred.
pub(crate) fn classify_io_error(err: &io::Error, connected: bool) -> ProbeOutcome {
    if let Some(tls) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return classify_tls_error(tls);
    }
    use io::ErrorKind as K;
    let kind = err.kind();
    if !connected {
        return match kind {
            K::ConnectionRefused | K::ConnectionReset => ProbeOutcome::Refused,
            K::TimedOut | K::WouldBlock => ProbeOutcome::ConnectFailed("connect timed out".into()),
            _ => ProbeOutcome::ConnectFailed(err.to_string()),
        };
    }
    match kind {
        K::ConnectionReset
        | K::ConnectionAborted
        | K::BrokenPipe
        | K::UnexpectedEof
        | K::NotConnected => ProbeOutcome::Reset,
        K::TimedOut | K::WouldBlock => ProbeOutcome::Timeout,
        K::ConnectionRefused => ProbeOutcome::Refused,
        _ => ProbeOutcome::Other(err.to_string()),
    }
}

/// Classifies a rustls protocol error.
pub(crate) fn classify_tls_error(err: &rustls::Error) -> ProbeOutcome {
    match err {
        rustls::Error::InvalidCertificate(cert) => ProbeOutcome::CertError(cert.to_string()),
        rustls::Error::AlertReceived(alert) => ProbeOutcome::Alert(format!("{alert:?}")),
        other => ProbeOutcome::Other(format!("TLS error: {other}")),
    }
}

fn version_label(version: Option<ProtocolVersion>) -> String {
    match version {
        Some(ProtocolVersion::TLSv1_3) => "TLSv1.3".into(),
        Some(ProtocolVersion::TLSv1_2) => "TLSv1.2".into(),
        Some(other) => format!("{other:?}"),
        None => "TLS".into(),
    }
}

/// "TLSv1.3 h2" style summary of a finished handshake.
fn handshake_detail(conn: &ClientConnection) -> String {
    let version = version_label(conn.protocol_version());
    match conn.alpn_protocol() {
        Some(alpn) => format!("{version} {}", String::from_utf8_lossy(alpn)),
        None => version,
    }
}

/// Applies the remaining time as both socket timeouts. `false` when the
/// deadline has passed.
fn arm_timeouts(sock: &TcpStream, deadline: Instant) -> bool {
    match remaining(deadline) {
        Some(left) => {
            sock.set_read_timeout(Some(left)).is_ok() && sock.set_write_timeout(Some(left)).is_ok()
        }
        None => false,
    }
}

/// TCP connect + full rustls handshake with `sni`. Classifies failures:
/// ECONNRESET → Reset, timeouts → Timeout (if TCP connected) or
/// ConnectFailed (if not), certificate errors → CertError, alerts → Alert.
pub fn probe_tls(addr: SocketAddr, sni: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = tls_handshake(addr, sni, clamp_timeout(timeout), start);
    ProbeResult {
        addr,
        outcome,
        elapsed_ms: ms(start.elapsed()),
    }
}

fn tls_handshake(addr: SocketAddr, sni: &str, timeout: Duration, start: Instant) -> ProbeOutcome {
    let config = match tls_config() {
        Ok(config) => config,
        Err(e) => return ProbeOutcome::Other(e),
    };
    let name = sni.trim().trim_end_matches('.');
    let server_name = match ServerName::try_from(name.to_owned()) {
        Ok(n) => n,
        Err(e) => return ProbeOutcome::Other(format!("invalid server name {name:?}: {e}")),
    };
    let mut conn = match ClientConnection::new(config, server_name) {
        Ok(c) => c,
        Err(e) => return ProbeOutcome::Other(format!("TLS setup failed: {e}")),
    };

    let deadline = deadline_after(start, timeout);
    let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return classify_io_error(&e, false),
    };
    let _ = sock.set_nodelay(true);

    while conn.is_handshaking() {
        if !arm_timeouts(&sock, deadline) {
            return ProbeOutcome::Timeout;
        }
        if let Err(e) = conn.complete_io(&mut sock) {
            return classify_io_error(&e, true);
        }
    }
    let latency_ms = ms(start.elapsed());
    let detail = handshake_detail(&conn);

    // Be polite: close the session. Failures here are irrelevant.
    conn.send_close_notify();
    if arm_timeouts(
        &sock,
        deadline_after(Instant::now(), Duration::from_millis(200)),
    ) {
        let _ = conn.write_tls(&mut sock);
    }
    ProbeOutcome::Ok { latency_ms, detail }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/// Phrases that identify censorship block pages (matched case-insensitively
/// on the lowercased response). Kept specific to avoid false positives on
/// ordinary pages.
const BLOCK_MARKERS: &[&str] = &[
    // Turkey: BTK / law 5651 notices.
    "erisime engellenmistir",
    "erişime engellenmiştir",
    "erisim engellenmistir",
    "erişim engellenmiştir",
    "5651 sayili",
    "5651 sayılı",
    "btk.gov.tr",
    "ihbarweb.org.tr",
    "guvenlinet.org.tr",
    // Russia: Roskomnadzor registry pages and ISP stubs.
    "rkn.gov.ru",
    "zapret-info.gov.ru",
    "warning.rt.ru",
    "доступ к запрашиваемому ресурсу ограничен",
    "доступ к ресурсу ограничен",
    "доступ ограничен",
    "ресурс заблокирован",
    "единый реестр",
    // Iran.
    "peyvandha.ir",
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    // Indonesia.
    "internetpositif",
    "internet positif",
    "trustpositif",
    // India and generic English wording.
    "has been blocked as per",
    "blocked as per the instructions",
    "access to this site has been blocked",
    "access to this website has been blocked",
    "access to this resource has been blocked",
    "this site has been blocked",
    "this website has been blocked",
    "this website is blocked",
    "this page has been blocked",
    "the site you are trying to access has been blocked",
    "blocked by court order",
    "blocked by order of",
    "blocked by the order of",
    "unavailable for legal reasons",
];

/// Returns the first block-page marker found in `data`, if any.
pub(crate) fn find_block_marker(data: &[u8]) -> Option<&'static str> {
    if data.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(data).to_lowercase();
    BLOCK_MARKERS
        .iter()
        .copied()
        .find(|marker| text.contains(marker))
}

/// Status line + headers of interest of an HTTP/1.x response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResponseHead {
    pub status: u16,
    pub location: Option<String>,
    pub content_length: Option<usize>,
}

/// Offset just past the blank line ending the head (`\r\n\r\n`, or a bare
/// `\n\n` from sloppy injectors).
pub(crate) fn find_head_end(buf: &[u8]) -> Option<usize> {
    let crlf = buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4);
    let lf = buf.windows(2).position(|w| w == b"\n\n").map(|p| p + 2);
    match (crlf, lf) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Parses a (possibly incomplete) response head. Returns `None` if it does
/// not start with a valid `HTTP/1.x NNN` status line.
pub(crate) fn parse_response_head(head: &[u8]) -> Option<ResponseHead> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let status_line = lines.next()?;
    let rest = status_line.strip_prefix("HTTP/1.")?;
    let mut parts = rest.split_ascii_whitespace();
    let _minor = parts.next()?;
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code.parse().ok()?;

    let mut head = ResponseHead {
        status,
        location: None,
        content_length: None,
    };
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("location") && head.location.is_none() {
            head.location = Some(value.to_owned());
        } else if name.trim().eq_ignore_ascii_case("content-length")
            && head.content_length.is_none()
        {
            head.content_length = value.parse().ok();
        }
    }
    Some(head)
}

/// Common second-level labels under two-letter ccTLDs that act as public
/// suffixes (`co.uk`, `com.tr`, `gov.ru`...). A heuristic stand-in for the
/// public suffix list.
const MULTI_LABEL_SLDS: &[&str] = &[
    "ac", "biz", "co", "com", "edu", "gen", "go", "gob", "gov", "info", "k12", "ltd", "me", "mil",
    "ne", "net", "nom", "or", "org", "plc", "sch", "tv", "web", "bel", "pol", "av", "dr", "tel",
    "msk", "spb",
];

/// Approximate registrable domain ("eTLD+1") of a host name: the last two
/// labels, or three under well-known `xx.cc` public suffixes. IP literals
/// are returned unchanged.
pub(crate) fn registrable_domain(host: &str) -> &str {
    let host = host.trim_end_matches('.');
    if host.parse::<IpAddr>().is_ok() {
        return host;
    }
    let mut dots = host.rmatch_indices('.').map(|(i, _)| i);
    let (Some(last), Some(second)) = (dots.next(), dots.next()) else {
        return host;
    };
    let tld = host.get(last + 1..).unwrap_or("");
    let sld = host.get(second + 1..last).unwrap_or("");
    let multi = tld.len() == 2 && MULTI_LABEL_SLDS.iter().any(|s| s.eq_ignore_ascii_case(sld));
    if !multi {
        return host.get(second + 1..).unwrap_or(host);
    }
    match dots.next() {
        Some(third) => host.get(third + 1..).unwrap_or(host),
        None => host,
    }
}

/// Host part of an absolute (`scheme://host...`) or scheme-relative
/// (`//host...`) URL. `None` for relative references.
pub(crate) fn location_host(location: &str) -> Option<&str> {
    let location = location.trim();
    let rest = if let Some(rest) = location.strip_prefix("//") {
        rest
    } else {
        let (scheme, rest) = location.split_once("://")?;
        let valid_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if !valid_scheme {
            return None;
        }
        rest
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    Some(host)
}

/// True when a redirect `location` leaves the registrable domain of `host`.
pub(crate) fn redirects_off_site(location: &str, host: &str) -> bool {
    match location_host(location) {
        Some(target) if !target.is_empty() => {
            !registrable_domain(target).eq_ignore_ascii_case(registrable_domain(host.trim()))
        }
        _ => false,
    }
}

/// Decides the outcome of an HTTP probe from the received bytes.
pub(crate) fn evaluate_http_response(
    buf: &[u8],
    head_end: Option<usize>,
    host: &str,
    latency_ms: u64,
) -> ProbeOutcome {
    let head_bytes = buf.get(..head_end.unwrap_or(buf.len())).unwrap_or(buf);
    let Some(head) = parse_response_head(head_bytes) else {
        return match find_block_marker(buf) {
            Some(marker) => ProbeOutcome::BlockPage(format!(
                "block-page marker \"{marker}\" in non-HTTP response"
            )),
            None => ProbeOutcome::Other("non-HTTP response".into()),
        };
    };
    let status = head.status;
    if let Some(marker) = find_block_marker(buf) {
        return ProbeOutcome::BlockPage(format!(
            "HTTP {status} with block-page marker \"{marker}\""
        ));
    }
    if status == 451 {
        return ProbeOutcome::BlockPage("HTTP 451 Unavailable For Legal Reasons".into());
    }
    let redirect = (300..400)
        .contains(&status)
        .then_some(head.location.as_deref())
        .flatten();
    match redirect {
        Some(location) if redirects_off_site(location, host) => {
            ProbeOutcome::BlockPage(format!("HTTP {status} redirect to {location}"))
        }
        Some(location) => ProbeOutcome::Ok {
            latency_ms,
            detail: format!("HTTP {status} -> {location}"),
        },
        None => ProbeOutcome::Ok {
            latency_ms,
            detail: format!("HTTP {status}"),
        },
    }
}

/// True once enough of the response has been read to judge it.
fn response_complete(buf: &[u8], head_end: usize) -> bool {
    let Some(head) = buf.get(..head_end).and_then(parse_response_head) else {
        return true;
    };
    if matches!(head.status, 100..=199 | 204 | 304 | 300..=399) {
        return true;
    }
    match head.content_length {
        Some(len) => buf.len().saturating_sub(head_end) >= len,
        None => false,
    }
}

/// Host header value: rejects anything that could break the request line
/// and brackets IPv6 literals.
fn host_header(host: &str) -> Result<String, String> {
    let host = host.trim().trim_end_matches('.');
    if host.is_empty() || host.bytes().any(|b| !b.is_ascii_graphic()) {
        return Err(format!("invalid host {host:?}"));
    }
    Ok(match host.parse::<std::net::Ipv6Addr>() {
        Ok(v6) => format!("[{v6}]"),
        Err(_) => host.to_owned(),
    })
}

fn build_http_request(host: &str) -> Vec<u8> {
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {HTTP_USER_AGENT}\r\n\
         Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Encoding: identity\r\n\
         Connection: close\r\n\r\n"
    )
    .into_bytes()
}

/// `GET / HTTP/1.1` with `Host: host` to `addr` (port 80). A 3xx whose
/// Location points to another registrable domain, or a body containing
/// known block-page markers, yields BlockPage.
pub fn probe_http(addr: SocketAddr, host: &str, timeout: Duration) -> ProbeResult {
    let start = Instant::now();
    let outcome = http_get(addr, host, clamp_timeout(timeout), start);
    ProbeResult {
        addr,
        outcome,
        elapsed_ms: ms(start.elapsed()),
    }
}

fn http_get(addr: SocketAddr, host: &str, timeout: Duration, start: Instant) -> ProbeOutcome {
    let host_value = match host_header(host) {
        Ok(h) => h,
        Err(e) => return ProbeOutcome::Other(e),
    };
    let request = build_http_request(&host_value);
    let deadline = deadline_after(start, timeout);

    let mut sock = match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => s,
        Err(e) => return classify_io_error(&e, false),
    };
    let _ = sock.set_nodelay(true);
    if !arm_timeouts(&sock, deadline) {
        return ProbeOutcome::Timeout;
    }
    if let Err(e) = sock.write_all(&request) {
        return classify_io_error(&e, true);
    }

    let mut buf: Vec<u8> = Vec::with_capacity(8 * 1024);
    let mut chunk = [0u8; 4096];
    let mut head_end: Option<usize> = None;
    let mut latency_ms = 0u64;
    let mut body_deadline = deadline;

    loop {
        if buf.len() >= HTTP_MAX_RESPONSE {
            break;
        }
        if !arm_timeouts(&sock, body_deadline) {
            if head_end.is_some() {
                break;
            }
            return incomplete(&buf, ProbeOutcome::Timeout);
        }
        let room = HTTP_MAX_RESPONSE.saturating_sub(buf.len()).min(chunk.len());
        let Some(window) = chunk.get_mut(..room) else {
            break;
        };
        match sock.read(window) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(window.get(..n).unwrap_or_default());
                if head_end.is_none()
                    && let Some(end) = find_head_end(&buf)
                {
                    head_end = Some(end);
                    latency_ms = ms(start.elapsed());
                    body_deadline = deadline.min(deadline_after(Instant::now(), HTTP_BODY_GRACE));
                }
                if let Some(end) = head_end
                    && response_complete(&buf, end)
                {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                if head_end.is_some() {
                    // Judge what we have (injectors often send a page then RST).
                    break;
                }
                return incomplete(&buf, classify_io_error(&e, true));
            }
        }
    }

    if buf.is_empty() {
        // Closed without a single byte: typical FIN/RST injection.
        return ProbeOutcome::Reset;
    }
    if head_end.is_none() {
        latency_ms = ms(start.elapsed());
    }
    evaluate_http_response(&buf, head_end, host, latency_ms)
}

/// Outcome when the response head never completed: a partial block page is
/// still recognised, otherwise the transport failure stands.
fn incomplete(buf: &[u8], failure: ProbeOutcome) -> ProbeOutcome {
    match find_block_marker(buf) {
        Some(marker) => ProbeOutcome::BlockPage(format!(
            "partial response with block-page marker \"{marker}\""
        )),
        None => failure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_classification_before_connect() {
        use io::ErrorKind as K;
        assert_eq!(
            classify_io_error(&K::ConnectionRefused.into(), false),
            ProbeOutcome::Refused
        );
        assert_eq!(
            classify_io_error(&K::TimedOut.into(), false),
            ProbeOutcome::ConnectFailed("connect timed out".into())
        );
        assert!(matches!(
            classify_io_error(&K::AddrNotAvailable.into(), false),
            ProbeOutcome::ConnectFailed(_)
        ));
    }

    #[test]
    fn io_error_classification_after_connect() {
        use io::ErrorKind as K;
        for kind in [
            K::ConnectionReset,
            K::ConnectionAborted,
            K::UnexpectedEof,
            K::BrokenPipe,
        ] {
            assert_eq!(
                classify_io_error(&kind.into(), true),
                ProbeOutcome::Reset,
                "{kind:?}"
            );
        }
        for kind in [K::TimedOut, K::WouldBlock] {
            assert_eq!(
                classify_io_error(&kind.into(), true),
                ProbeOutcome::Timeout,
                "{kind:?}"
            );
        }
        assert_eq!(
            classify_io_error(&K::ConnectionRefused.into(), true),
            ProbeOutcome::Refused
        );
        assert!(matches!(
            classify_io_error(&K::InvalidInput.into(), true),
            ProbeOutcome::Other(_)
        ));
    }

    #[test]
    fn tls_errors_inside_io_errors() {
        let cert = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, cert);
        assert!(matches!(
            classify_io_error(&wrapped, true),
            ProbeOutcome::CertError(_)
        ));

        let alert = rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure);
        let wrapped = io::Error::new(io::ErrorKind::InvalidData, alert);
        assert_eq!(
            classify_io_error(&wrapped, true),
            ProbeOutcome::Alert("HandshakeFailure".into())
        );

        let other = rustls::Error::General("boom".into());
        assert!(matches!(classify_tls_error(&other), ProbeOutcome::Other(_)));
    }

    #[test]
    fn version_labels() {
        assert_eq!(version_label(Some(ProtocolVersion::TLSv1_3)), "TLSv1.3");
        assert_eq!(version_label(Some(ProtocolVersion::TLSv1_2)), "TLSv1.2");
        assert_eq!(version_label(None), "TLS");
    }

    #[test]
    fn tls_config_builds() {
        let config = tls_config().expect("config");
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn response_head_parsing() {
        let head = b"HTTP/1.1 302 Found\r\nServer: x\r\nlocation:  http://195.175.254.2/  \r\nContent-Length: 0\r\n\r\n";
        let parsed = parse_response_head(head).unwrap();
        assert_eq!(parsed.status, 302);
        assert_eq!(parsed.location.as_deref(), Some("http://195.175.254.2/"));
        assert_eq!(parsed.content_length, Some(0));

        let lf_only = b"HTTP/1.0 200 OK\nContent-Length: 12\n\n";
        assert_eq!(parse_response_head(lf_only).unwrap().status, 200);
        assert_eq!(parse_response_head(b"HTTP/1.1 200").unwrap().status, 200);

        for bad in [
            &b""[..],
            b"SSH-2.0-OpenSSH",
            b"HTTP/1.1 2000 OK\r\n",
            b"HTTP/1.1 abc\r\n",
            b"HTTP/2 200\r\n",
        ] {
            assert_eq!(parse_response_head(bad), None, "{bad:?}");
        }
        // Non-UTF-8 garbage must not panic.
        assert_eq!(parse_response_head(&[0xff, 0xfe, 0x00, 0x80]), None);
    }

    #[test]
    fn head_end_detection() {
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n\r\nbody"), Some(19));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\n\nbody"), Some(17));
        assert_eq!(find_head_end(b"HTTP/1.1 200 OK\r\n"), None);
        assert_eq!(find_head_end(b""), None);
    }

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("www.example.com"), "example.com");
        assert_eq!(registrable_domain("example.com"), "example.com");
        assert_eq!(registrable_domain("com"), "com");
        assert_eq!(registrable_domain("a.b.c.example.org."), "example.org");
        assert_eq!(registrable_domain("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("bbc.co.uk"), "bbc.co.uk");
        assert_eq!(registrable_domain("co.uk"), "co.uk");
        assert_eq!(registrable_domain("www.turkiye.gov.tr"), "turkiye.gov.tr");
        assert_eq!(registrable_domain("x.y.com.tr"), "y.com.tr");
        // `co` under a gTLD is a normal label.
        assert_eq!(registrable_domain("a.co.com"), "co.com");
        assert_eq!(registrable_domain("195.175.254.2"), "195.175.254.2");
        assert_eq!(registrable_domain("::1"), "::1");
        assert_eq!(registrable_domain(""), "");
    }

    #[test]
    fn location_hosts() {
        assert_eq!(
            location_host("https://www.example.com/path?q"),
            Some("www.example.com")
        );
        assert_eq!(
            location_host("http://user:pw@host.net:8080/x"),
            Some("host.net")
        );
        assert_eq!(
            location_host("//cdn.example.com/a"),
            Some("cdn.example.com")
        );
        assert_eq!(
            location_host("http://[2001:db8::1]:80/"),
            Some("2001:db8::1")
        );
        assert_eq!(location_host("/relative/path"), None);
        assert_eq!(location_host("/login?next=http://evil.com"), None);
        assert_eq!(location_host("page.html"), None);
        assert_eq!(location_host("1http://x"), None);
        assert_eq!(location_host("http://"), Some(""));
    }

    #[test]
    fn off_site_redirects() {
        assert!(!redirects_off_site("https://example.com/", "example.com"));
        assert!(!redirects_off_site(
            "https://www.example.com/",
            "example.com"
        ));
        assert!(!redirects_off_site("/", "example.com"));
        assert!(!redirects_off_site("http://", "example.com"));
        assert!(redirects_off_site("http://195.175.254.2/", "discord.com"));
        assert!(redirects_off_site(
            "http://warning.rt.ru/?id=1",
            "linkedin.com"
        ));
        assert!(!redirects_off_site(
            "https://WWW.Example.COM",
            "example.com"
        ));
    }

    #[test]
    fn block_markers() {
        assert_eq!(
            find_block_marker("<h1>Bu siteye erişim engellenmiştir</h1>".as_bytes()),
            Some("erişim engellenmiştir")
        );
        assert_eq!(
            find_block_marker(b"Erisime engellenmistir"),
            Some("erisime engellenmistir")
        );
        assert!(find_block_marker(b"5651 SAYILI KANUN").is_some());
        assert!(
            find_block_marker(b"<iframe src=\"http://10.10.34.34?type=Invalid\"></iframe>")
                .is_some()
        );
        assert!(
            find_block_marker("Доступ к запрашиваемому ресурсу ограничен".as_bytes()).is_some()
        );
        assert!(find_block_marker(b"see https://eais.RKN.gov.ru/").is_some());
        assert_eq!(
            find_block_marker(b"<html><body>Welcome to example</body></html>"),
            None
        );
        assert_eq!(find_block_marker(b"popup blocked"), None);
        assert_eq!(find_block_marker(b""), None);
        assert_eq!(find_block_marker(&[0xff; 64]), None);
    }

    #[test]
    fn http_evaluation() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert_eq!(
            evaluate_http_response(ok, find_head_end(ok), "example.com", 12),
            ProbeOutcome::Ok {
                latency_ms: 12,
                detail: "HTTP 200".into()
            }
        );

        let same_site = b"HTTP/1.1 301 Moved\r\nLocation: https://www.example.com/\r\n\r\n";
        assert_eq!(
            evaluate_http_response(same_site, find_head_end(same_site), "example.com", 5),
            ProbeOutcome::Ok {
                latency_ms: 5,
                detail: "HTTP 301 -> https://www.example.com/".into()
            }
        );

        let off_site = b"HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/\r\n\r\n";
        assert!(matches!(
            evaluate_http_response(off_site, find_head_end(off_site), "discord.com", 5),
            ProbeOutcome::BlockPage(d) if d.contains("195.175.254.2")
        ));

        let legal = b"HTTP/1.1 451 Unavailable\r\n\r\n";
        assert!(matches!(
            evaluate_http_response(legal, find_head_end(legal), "x.com", 5),
            ProbeOutcome::BlockPage(_)
        ));

        let page = "HTTP/1.1 200 OK\r\n\r\n<p>Bu internet sitesi 5651 sayılı kanun uyarınca</p>";
        assert!(matches!(
            evaluate_http_response(page.as_bytes(), find_head_end(page.as_bytes()), "x.com", 5),
            ProbeOutcome::BlockPage(_)
        ));

        assert_eq!(
            evaluate_http_response(b"\x16\x03\x01garbage", None, "x.com", 5),
            ProbeOutcome::Other("non-HTTP response".into())
        );
        // A 3xx with a relative Location stays on site.
        let rel = b"HTTP/1.1 302 Found\r\nLocation: /home\r\n\r\n";
        assert!(evaluate_http_response(rel, find_head_end(rel), "x.com", 1).is_ok());
    }

    #[test]
    fn completeness() {
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel";
        let end = find_head_end(r).unwrap();
        assert!(!response_complete(r, end));
        let r = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        assert!(response_complete(r, end));
        let r = b"HTTP/1.1 302 Found\r\nLocation: /\r\n\r\n";
        assert!(response_complete(r, find_head_end(r).unwrap()));
        let r = b"HTTP/1.1 200 OK\r\n\r\nstreaming";
        assert!(!response_complete(r, find_head_end(r).unwrap()));
    }

    #[test]
    fn host_header_sanitising() {
        assert_eq!(host_header("Example.com."), Ok("Example.com".into()));
        assert_eq!(host_header("::1"), Ok("[::1]".into()));
        assert!(host_header("a.com\r\nX-Evil: 1").is_err());
        assert!(host_header("").is_err());
        let req = String::from_utf8(build_http_request("example.com")).unwrap();
        assert!(req.starts_with("GET / HTTP/1.1\r\nHost: example.com\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn invalid_sni_is_reported_without_network() {
        let r = probe_tls(
            "127.0.0.1:9".parse().unwrap(),
            "bad name!",
            Duration::from_millis(100),
        );
        assert!(matches!(r.outcome, ProbeOutcome::Other(_)));
    }
}
