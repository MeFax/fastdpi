//! HTTP/1.x request inspection and length-preserving header tampering.
//!
//! Every mutator here MUST preserve the payload length exactly: the engine
//! operates on live TCP streams and cannot change the number of bytes.

use crate::ProtoError;

/// Request methods recognised by [`is_http_request`].
pub const METHODS: &[&str] = &["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE"];

/// Parsed request line + Host header location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestInfo {
    /// Method as written (e.g. "GET").
    pub method: String,
    /// Offset of the request-target (first byte after "METHOD ").
    pub uri_offset: usize,
    /// Host header value, lowercased, without port. None if not found in the
    /// available bytes.
    pub host: Option<String>,
    /// Offset of the 'H' of the "Host:" header name.
    pub host_line_offset: Option<usize>,
    /// Offset and length of the raw Host value (after optional whitespace,
    /// up to but not including CR/LF; includes ":port" if present).
    pub host_value_offset: Option<usize>,
    pub host_value_len: usize,
    /// Offset just past the "\r\n\r\n" that ends the headers, if present.
    pub headers_end: Option<usize>,
    /// Host named by the request-target itself, lowercased, without port:
    /// the authority of an absolute-form target (`GET http://a.example/`,
    /// as sent to proxies) or of a CONNECT request. None for the usual
    /// origin form (`GET /`) and until the request line is terminated.
    ///
    /// A server takes this name over the Host header (RFC 9112 §3.2.2),
    /// while DPI boxes mostly read the Host header: [`crate::L7::host`]
    /// stays the Host header and falls back to this name only without one.
    pub target_host: Option<String>,
}

/// True when the payload starts with a known method followed by a space.
pub fn is_http_request(payload: &[u8]) -> bool {
    request_method(payload).is_some()
}

/// Parses the request line and locates the Host header (case-insensitive).
///
/// Only the first Host header counts, and only once its line is terminated:
/// a value cut off by the end of the segment could be a prefix of the real
/// one. Bare LF line endings are accepted as well as CRLF. For an IPv6
/// literal the brackets are dropped from `host` (`[::1]:80` → `::1`).
pub fn parse_request(payload: &[u8]) -> Result<HttpRequestInfo, ProtoError> {
    let method = request_method(payload).ok_or(ProtoError::NotMatching("HTTP request"))?;
    let uri_offset = method.len() + 1;
    let mut info = HttpRequestInfo {
        method: method.to_owned(),
        uri_offset,
        host: None,
        host_line_offset: None,
        host_value_offset: None,
        host_value_len: 0,
        headers_end: None,
        target_host: None,
    };

    let Some(request_line_end) = find_lf(payload, uri_offset) else {
        return Ok(info);
    };
    let request_line = payload.get(uri_offset..request_line_end).unwrap_or_default();
    let target = request_line.split(|&b| b == b' ').next().unwrap_or_default();
    info.target_host = target_authority(target, method == "CONNECT").and_then(normalize_host);
    let mut line_start = request_line_end + 1;
    while let Some(lf) = find_lf(payload, line_start) {
        let line = payload.get(line_start..lf).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            info.headers_end = Some(lf + 1);
            break;
        }
        if info.host_line_offset.is_none()
            && let Some(rest) = strip_prefix_ignore_case(line, b"host:")
        {
            let leading = rest.iter().take_while(|&&b| is_ows(b)).count();
            let value = rest.get(leading..).unwrap_or_default();
            // The raw value stops at the first CR/LF even if a stray CR sits
            // in the middle of the line.
            let value_len = value.iter().position(|&b| b == b'\r').unwrap_or(value.len());
            let value_offset = line_start + 5 + leading;
            info.host_line_offset = Some(line_start);
            info.host_value_offset = Some(value_offset);
            info.host_value_len = value_len;
            info.host = normalize_host(value.get(..value_len).unwrap_or_default());
        }
        line_start = lf + 1;
    }
    Ok(info)
}

/// Builds a minimal, valid HTTP/1.1 GET request for `host` and `path`.
///
/// Control characters and spaces are dropped from both so a hostile
/// `host`/`path` cannot inject headers; an empty path becomes "/".
pub fn build_request(host: &str, path: &str) -> Vec<u8> {
    let clean = |s: &str| s.chars().filter(|c| !c.is_control() && *c != ' ').collect::<String>();
    let host = clean(host);
    let mut path = clean(path);
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\
         Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
         Connection: keep-alive\r\n\
         \r\n"
    )
    .into_bytes()
}

/// "Host:" -> "host:" (header name case). Returns false if no Host header.
pub fn host_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let Some(name) = info.host_line_offset.and_then(|at| payload.get_mut(at..at.checked_add(4)?)) else {
        return false;
    };
    if !name.eq_ignore_ascii_case(b"host") {
        return false;
    }
    name.copy_from_slice(b"host");
    true
}

/// Alternates the case of the Host *value* ("example.com" -> "eXaMpLe.CoM").
/// Returns false if no Host value.
///
/// Only letters take part in the alternation, so separators and digits do
/// not shift the pattern.
pub fn host_mix_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let Some(value) = host_value_mut(payload, info) else {
        return false;
    };
    let mut upper = false;
    for b in value.iter_mut().filter(|b| b.is_ascii_alphabetic()) {
        *b = if upper { b.to_ascii_uppercase() } else { b.to_ascii_lowercase() };
        upper = !upper;
    }
    true
}

/// Removes the whitespace between "Host:" and its value and re-inserts the
/// same number of spaces at the end of the value ("Host: a.com\r\n" ->
/// "Host:a.com \r\n"), keeping the length identical. Returns false if there
/// was nothing to do.
///
/// `info` describes the payload *before* the call; re-parse afterwards if the
/// offsets are still needed.
pub fn host_remove_space(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let (Some(line), Some(value)) = (info.host_line_offset, info.host_value_offset) else {
        return false;
    };
    // Right after "Host:" is where the value has to end up.
    let Some(value_start) = line.checked_add(5) else {
        return false;
    };
    let Some(gap) = value.checked_sub(value_start).filter(|&gap| gap > 0) else {
        return false;
    };
    let Some(end) = value.checked_add(info.host_value_len) else {
        return false;
    };
    let is_host_header = payload.get(line..value_start).is_some_and(|name| name.eq_ignore_ascii_case(b"host:"));
    let Some(region) = payload.get_mut(value_start..end) else {
        return false;
    };
    if !is_host_header || !region.iter().take(gap).all(|&b| is_ows(b)) {
        return false;
    }
    region.rotate_left(gap);
    let tail = region.len() - gap;
    region.iter_mut().skip(tail).for_each(|b| *b = b' ');
    true
}

/// Parsed status line of an HTTP/1.x response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseInfo {
    pub status: u16,
    /// Location header value if present (for redirect / block-page detection).
    pub location: Option<String>,
}

/// True when the payload starts with "HTTP/1.".
pub fn is_http_response(payload: &[u8]) -> bool {
    payload.starts_with(b"HTTP/1.")
}

/// Parses the status code and Location header of a response head.
///
/// The status line must be complete up to the three status digits
/// ([`ProtoError::Truncated`] otherwise). Location is reported only from a
/// terminated header line, with surrounding whitespace trimmed and its case
/// preserved.
pub fn parse_response(payload: &[u8]) -> Result<HttpResponseInfo, ProtoError> {
    if !is_http_response(payload) {
        return Err(ProtoError::NotMatching("HTTP response"));
    }
    // "HTTP/1.x SP DDD"
    let status_line = payload.get(..12).ok_or(ProtoError::Truncated)?;
    let [_, _, _, _, _, _, _, minor, b' ', d0, d1, d2] = status_line else {
        return Err(ProtoError::Malformed("HTTP status line"));
    };
    if !minor.is_ascii_digit() || ![d0, d1, d2].iter().all(|d| d.is_ascii_digit()) {
        return Err(ProtoError::Malformed("HTTP status line"));
    }
    if payload.get(12).is_some_and(|&b| !matches!(b, b' ' | b'\r' | b'\n')) {
        return Err(ProtoError::Malformed("HTTP status line"));
    }
    let status = [d0, d1, d2].iter().fold(0u16, |acc, &&d| acc * 10 + u16::from(d - b'0'));

    let mut location = None;
    let mut line_start = find_lf(payload, 12).map(|lf| lf + 1);
    while let Some(start) = line_start {
        let Some(lf) = find_lf(payload, start) else {
            break;
        };
        let line = payload.get(start..lf).unwrap_or_default();
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        if let Some(value) = strip_prefix_ignore_case(line, b"location:") {
            let value = value.trim_ascii();
            if !value.is_empty() {
                location = Some(String::from_utf8_lossy(value).into_owned());
            }
            break;
        }
        line_start = Some(lf + 1);
    }
    Ok(HttpResponseInfo { status, location })
}

fn request_method(payload: &[u8]) -> Option<&'static str> {
    METHODS
        .iter()
        .copied()
        .find(|method| payload.strip_prefix(method.as_bytes()).is_some_and(|rest| rest.first() == Some(&b' ')))
}

fn find_lf(payload: &[u8], from: usize) -> Option<usize> {
    let pos = payload.get(from..)?.iter().position(|&b| b == b'\n')?;
    from.checked_add(pos)
}

fn strip_prefix_ignore_case<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let head = line.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| line.get(prefix.len()..)).flatten()
}

/// Optional whitespace (RFC 9110 §5.6.3).
fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn host_value_mut<'a>(payload: &'a mut [u8], info: &HttpRequestInfo) -> Option<&'a mut [u8]> {
    if info.host_value_len == 0 {
        return None;
    }
    let start = info.host_value_offset?;
    payload.get_mut(start..start.checked_add(info.host_value_len)?)
}

/// The authority of an absolute-form request-target (`scheme://authority`
/// followed by a path, query or fragment), or the whole target of a
/// CONNECT (authority form). User info is dropped.
fn target_authority(target: &[u8], connect: bool) -> Option<&[u8]> {
    let authority = if connect {
        target
    } else {
        let colon = target.iter().position(|&b| b == b':')?;
        let (scheme, rest) = target.split_at(colon);
        let valid_scheme = scheme.first().is_some_and(u8::is_ascii_alphabetic)
            && scheme.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        let rest = rest.strip_prefix(b"://").filter(|_| valid_scheme)?;
        let end = rest.iter().position(|&b| matches!(b, b'/' | b'?' | b'#')).unwrap_or(rest.len());
        rest.get(..end)?
    };
    let host = authority.iter().rposition(|&b| b == b'@').map_or(Some(authority), |at| authority.get(at + 1..))?;
    (!host.is_empty() && host.iter().all(u8::is_ascii_graphic)).then_some(host)
}

/// Host value → lowercase hostname without port or trailing whitespace.
fn normalize_host(raw: &[u8]) -> Option<String> {
    let raw = raw.trim_ascii_end();
    let host = if let Some(bracketed) = raw.strip_prefix(b"[") {
        // IPv6 literal: the port, if any, follows the closing bracket.
        let close = bracketed.iter().position(|&b| b == b']')?;
        bracketed.get(..close)?
    } else {
        match raw.iter().rposition(|&b| b == b':') {
            Some(colon) if raw.get(colon + 1..).is_some_and(|port| port.iter().all(u8::is_ascii_digit)) => {
                raw.get(..colon)?
            }
            _ => raw,
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(host).to_ascii_lowercase())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const REQ: &[u8] =
        b"GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\nbody";

    #[test]
    fn parses_request() {
        let info = parse_request(REQ).unwrap();
        assert_eq!(info.method, "GET");
        assert_eq!(info.uri_offset, 4);
        assert_eq!(info.host.as_deref(), Some("example.com"));
        let line = info.host_line_offset.unwrap();
        assert_eq!(&REQ[line..line + 5], b"Host:");
        let value = info.host_value_offset.unwrap();
        assert_eq!(&REQ[value..value + info.host_value_len], b"Example.COM:8080");
        assert_eq!(&REQ[info.headers_end.unwrap()..], b"body");
    }

    #[test]
    fn method_needs_space() {
        assert!(is_http_request(b"GET / HTTP/1.1\r\n"));
        assert!(is_http_request(b"OPTIONS * HTTP/1.1\r\n"));
        assert!(!is_http_request(b"GETX / HTTP/1.1\r\n"));
        assert!(!is_http_request(b"get / HTTP/1.1\r\n"));
        assert!(!is_http_request(b"GET"));
        assert!(!is_http_request(b""));
    }

    #[test]
    fn host_variants() {
        let host = |req: &[u8]| parse_request(req).unwrap().host;
        assert_eq!(host(b"GET / HTTP/1.1\r\nhOsT:\ta.b\t \r\n\r\n").as_deref(), Some("a.b"));
        assert_eq!(host(b"GET / HTTP/1.1\nHost: lf.only\n\n").as_deref(), Some("lf.only"));
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: [2001:DB8::1]:443\r\n\r\n").as_deref(), Some("2001:db8::1"));
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: \r\n\r\n"), None);
        assert_eq!(host(b"GET / HTTP/1.1\r\nX-Host: no\r\n\r\n"), None);
        // An unterminated line may be a prefix of the real value.
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: exam"), None);
        assert_eq!(host(b"GET / HTTP/1.1\r\nHost: first\r\nHost: second\r\n\r\n").as_deref(), Some("first"));
    }

    #[test]
    fn mutators_keep_length() {
        let mut buf = REQ.to_vec();
        let info = parse_request(&buf).unwrap();
        assert!(host_case(&mut buf, &info));
        assert!(host_mix_case(&mut buf, &info));
        assert!(host_remove_space(&mut buf, &info));
        assert_eq!(buf.len(), REQ.len());
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("\r\nhost:eXaMpLe.CoM:8080 \r\n"), "{text}");
    }

    #[test]
    fn mix_case_matches_doc_example() {
        let mut buf = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        let info = parse_request(&buf).unwrap();
        assert!(host_mix_case(&mut buf, &info));
        assert!(buf.windows(11).any(|w| w == b"eXaMpLe.CoM"));
    }

    #[test]
    fn remove_space_moves_all_whitespace() {
        let mut buf = b"GET / HTTP/1.1\r\nHost: \t a.com\r\n\r\n".to_vec();
        let info = parse_request(&buf).unwrap();
        assert!(host_remove_space(&mut buf, &info));
        assert_eq!(&buf[..], b"GET / HTTP/1.1\r\nHost:a.com   \r\n\r\n");
        let again = parse_request(&buf).unwrap();
        assert!(!host_remove_space(&mut buf, &again));
    }

    #[test]
    fn mutators_refuse_missing_host() {
        let mut buf = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n".to_vec();
        let info = parse_request(&buf).unwrap();
        assert!(!host_case(&mut buf, &info));
        assert!(!host_mix_case(&mut buf, &info));
        assert!(!host_remove_space(&mut buf, &info));
    }

    #[test]
    fn responses() {
        let r = parse_response(b"HTTP/1.1 302 Found\r\nlocation:  http://block.example/ \r\n\r\n").unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(r.location.as_deref(), Some("http://block.example/"));
        let r = parse_response(b"HTTP/1.0 200\r\n\r\n").unwrap();
        assert_eq!((r.status, r.location), (200, None));
        assert_eq!(parse_response(b"HTTP/1.1 20"), Err(ProtoError::Truncated));
        assert!(matches!(parse_response(b"HTTP/1.1 2x0 OK\r\n"), Err(ProtoError::Malformed(_))));
        assert!(matches!(parse_response(b"HTTP/1.1 2000 OK\r\n"), Err(ProtoError::Malformed(_))));
        assert_eq!(parse_response(b"SSH-2.0"), Err(ProtoError::NotMatching("HTTP response")));
    }

    #[test]
    fn built_request_parses() {
        let req = build_request("Example.org", "");
        let info = parse_request(&req).unwrap();
        assert_eq!(info.host.as_deref(), Some("example.org"));
        assert!(req.starts_with(b"GET / HTTP/1.1\r\n"));
        assert_eq!(info.headers_end, Some(req.len()));
        let hostile = build_request("a.com\r\nX-Evil: 1", "x y\r\n");
        let info = parse_request(&hostile).unwrap();
        // The would-be header collapses into the value; ":1" reads as a port.
        assert_eq!(info.host.as_deref(), Some("a.comx-evil"));
        assert_eq!(info.headers_end, Some(hostile.len()));
        assert!(hostile.starts_with(b"GET /xy HTTP/1.1\r\n"));
    }
}
