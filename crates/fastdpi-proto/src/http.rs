//! HTTP/1.x request inspection and length-preserving header tampering.
//!
//! Every mutator here MUST preserve the payload length exactly: the engine
//! operates on live TCP streams and cannot change the number of bytes.

use crate::ProtoError;
use crate::wire::find;

/// Request methods recognised by [`is_http_request`].
pub const METHODS: &[&str] = &[
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
];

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
}

/// True when the payload starts with a known method followed by a space.
pub fn is_http_request(payload: &[u8]) -> bool {
    method_index(payload).is_some()
}

/// Parses the request line and locates the Host header (case-insensitive).
///
/// Header lines may end in CRLF or a bare LF. The Host value is only
/// reported when its line terminator is inside the payload (a value cut off
/// by the segment end could be incomplete); `host_line_offset` is reported
/// as soon as the header name is seen. IPv6 literals lose their brackets
/// (`[::1]:80` -> `::1`); a value that is empty or not ASCII yields
/// `host: None` while still reporting its location.
pub fn parse_request(payload: &[u8]) -> Result<HttpRequestInfo, ProtoError> {
    let idx = method_index(payload).ok_or(ProtoError::NotMatching("HTTP request"))?;
    let method = METHODS[idx];
    let headers_end = find(payload, b"\r\n\r\n").map(|p| p + 4);
    let mut info = HttpRequestInfo {
        method: method.to_owned(),
        uri_offset: method.len() + 1,
        host: None,
        host_line_offset: None,
        host_value_offset: None,
        host_value_len: 0,
        headers_end,
    };
    let head = &payload[..headers_end.unwrap_or(payload.len())];
    if let Some(h) = find_header(head, b"host:") {
        info.host_line_offset = Some(h.line);
        if h.terminated {
            let raw = &head[h.value..h.value + h.value_len];
            info.host_value_offset = Some(h.value);
            info.host_value_len = h.value_len;
            info.host = normalize_host(raw);
        }
    }
    Ok(info)
}

/// Builds a minimal, valid HTTP/1.1 GET request for `host` and `path`.
///
/// An empty `path` becomes `/` and a missing leading slash is added. CR, LF
/// and NUL are dropped from both inputs so they cannot inject headers.
pub fn build_request(host: &str, path: &str) -> Vec<u8> {
    let clean = |s: &str| {
        s.bytes()
            .filter(|b| !matches!(b, b'\r' | b'\n' | 0))
            .collect::<Vec<u8>>()
    };
    let host = clean(host);
    let path = clean(path);
    let mut out = Vec::with_capacity(160 + host.len() + path.len());
    out.extend_from_slice(b"GET ");
    if path.first() != Some(&b'/') {
        out.push(b'/');
    }
    out.extend_from_slice(&path);
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(&host);
    out.extend_from_slice(
        b"\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\nAccept: */*\r\nConnection: close\r\n\r\n",
    );
    out
}

/// "Host:" -> "host:" (header name case). Returns false if no Host header.
///
/// `info` must describe `payload` (as returned by [`parse_request`]); stale
/// offsets are detected and rejected instead of corrupting the payload.
pub fn host_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let Some(name) = info
        .host_line_offset
        .and_then(|o| payload.get_mut(o..o.checked_add(5)?))
    else {
        return false;
    };
    if !name.eq_ignore_ascii_case(b"host:") {
        return false;
    }
    name[..4].copy_from_slice(b"host");
    true
}

/// Alternates the case of the Host *value* ("example.com" -> "eXaMpLe.CoM").
/// Returns false if no Host value.
///
/// The alternation counts letters only, so separators and digits do not
/// shift the pattern; the first letter is lowercase.
pub fn host_mix_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let Some(value) = host_value_mut(payload, info) else {
        return false;
    };
    let mut upper = false;
    for b in value.iter_mut().filter(|b| b.is_ascii_alphabetic()) {
        *b = if upper {
            b.to_ascii_uppercase()
        } else {
            b.to_ascii_lowercase()
        };
        upper = !upper;
    }
    true
}

/// Removes the whitespace between "Host:" and its value and re-inserts the
/// same number of spaces at the end of the value ("Host: a.com\r\n" ->
/// "Host:a.com \r\n"), keeping the length identical. Returns false if there
/// was nothing to do.
///
/// After a successful call `info.host_value_offset` is stale; re-parse if
/// the offsets are needed again.
pub fn host_remove_space(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let (Some(line), Some(value)) = (info.host_line_offset, info.host_value_offset) else {
        return false;
    };
    let (Some(colon_end), Some(value_end)) =
        (line.checked_add(5), value.checked_add(info.host_value_len))
    else {
        return false;
    };
    if value <= colon_end || value_end > payload.len() {
        return false;
    }
    let Some(name) = payload.get(line..colon_end) else {
        return false;
    };
    let gap = &payload[colon_end..value];
    if !name.eq_ignore_ascii_case(b"host:") || !gap.iter().all(|&b| b == b' ' || b == b'\t') {
        return false;
    }
    let spaces = value - colon_end;
    payload.copy_within(value..value_end, colon_end);
    payload[value_end - spaces..value_end].fill(b' ');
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
/// The Location value is trimmed and only reported when its line terminator
/// is inside the payload.
pub fn parse_response(payload: &[u8]) -> Result<HttpResponseInfo, ProtoError> {
    if !is_http_response(payload) {
        return Err(ProtoError::NotMatching("HTTP response"));
    }
    // "HTTP/1.x SP DDD" followed by SP, CR, LF or the end of the payload.
    let Some(line) = payload.get(..12) else {
        return Err(ProtoError::Truncated);
    };
    let digits = &line[9..12];
    if !line[7].is_ascii_digit() || line[8] != b' ' || !digits.iter().all(u8::is_ascii_digit) {
        return Err(ProtoError::Malformed("HTTP status line"));
    }
    if payload
        .get(12)
        .is_some_and(|b| !matches!(b, b' ' | b'\r' | b'\n'))
    {
        return Err(ProtoError::Malformed("HTTP status line"));
    }
    let status = digits
        .iter()
        .fold(0u16, |acc, &d| acc * 10 + u16::from(d - b'0'));
    let head = find(payload, b"\r\n\r\n").map_or(payload, |end| &payload[..end + 4]);
    let location = find_header(head, b"location:")
        .filter(|h| h.terminated)
        .map(|h| {
            let value = trim_ows_end(&head[h.value..h.value + h.value_len]);
            String::from_utf8_lossy(value).into_owned()
        });
    Ok(HttpResponseInfo { status, location })
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

fn method_index(payload: &[u8]) -> Option<usize> {
    // Fast reject: every method starts with one of these letters.
    if !matches!(
        payload.first(),
        Some(b'G' | b'P' | b'H' | b'D' | b'O' | b'C' | b'T')
    ) {
        return None;
    }
    METHODS
        .iter()
        .position(|m| payload.starts_with(m.as_bytes()) && payload.get(m.len()) == Some(&b' '))
}

/// Location of a header found by [`find_header`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HeaderHit {
    /// Offset of the first byte of the header name.
    line: usize,
    /// Offset of the value (after optional whitespace).
    value: usize,
    /// Value length up to, not including, CR/LF.
    value_len: usize,
    /// The line terminator is inside the searched bytes.
    terminated: bool,
}

/// Finds the first header whose name (with colon, lowercase) is `name`,
/// case-insensitively, skipping the start line. Stops at the empty line
/// that ends the header block.
fn find_header(head: &[u8], name: &[u8]) -> Option<HeaderHit> {
    let mut line = head.iter().position(|&b| b == b'\n')? + 1;
    while line < head.len() {
        let rest = &head[line..];
        let nl = rest.iter().position(|&b| b == b'\n');
        let raw = nl.map_or(rest, |n| &rest[..n]);
        let content = raw.strip_suffix(b"\r").unwrap_or(raw);
        if content.is_empty() && nl.is_some() {
            return None; // end of headers
        }
        if content.len() >= name.len() && content[..name.len()].eq_ignore_ascii_case(name) {
            let ws = content[name.len()..]
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count();
            let value = name.len() + ws;
            // Without a terminator a trailing CR may belong to a CRLF cut in half.
            let value_len = if nl.is_some() {
                content.len() - value
            } else {
                raw.len() - value
            };
            return Some(HeaderHit {
                line,
                value: line + value,
                value_len,
                terminated: nl.is_some(),
            });
        }
        line += nl? + 1;
    }
    None
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let start = v.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    trim_ows_end(&v[start..])
}

fn trim_ows_end(v: &[u8]) -> &[u8] {
    let end = v.len()
        - v.iter()
            .rev()
            .take_while(|&&b| b == b' ' || b == b'\t')
            .count();
    &v[..end]
}

/// Host value -> lowercase hostname without port (None if empty / not ASCII).
fn normalize_host(raw: &[u8]) -> Option<String> {
    let v = trim_ows(raw);
    let host = if let Some(inner) = v.strip_prefix(b"[") {
        // IPv6 literal: "[addr]" or "[addr]:port".
        let close = inner.iter().position(|&b| b == b']')?;
        &inner[..close]
    } else {
        match v.iter().position(|&b| b == b':') {
            Some(i) if v[i + 1..].iter().all(u8::is_ascii_digit) => &v[..i],
            _ => v,
        }
    };
    if host.is_empty() || !host.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    Some(
        host.iter()
            .map(|&b| char::from(b.to_ascii_lowercase()))
            .collect(),
    )
}

fn host_value_mut<'a>(payload: &'a mut [u8], info: &HttpRequestInfo) -> Option<&'a mut [u8]> {
    let start = info.host_value_offset?;
    if info.host_value_len == 0 {
        return None;
    }
    payload.get_mut(start..start.checked_add(info.host_value_len)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQ: &[u8] = b"GET /index.html HTTP/1.1\r\nUser-Agent: x\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\nbody";

    #[test]
    fn detects_methods() {
        for m in METHODS {
            let req = format!("{m} / HTTP/1.1\r\n\r\n");
            assert!(is_http_request(req.as_bytes()), "{m}");
            assert_eq!(parse_request(req.as_bytes()).unwrap().method, *m);
        }
        assert!(!is_http_request(b"GET"));
        assert!(!is_http_request(b"GET/"));
        assert!(!is_http_request(b"get / HTTP/1.1"));
        assert!(!is_http_request(b"GETX / HTTP/1.1"));
        assert!(!is_http_request(b""));
        assert!(!is_http_request(b"\x16\x03\x01"));
        assert_eq!(
            parse_request(b"FOO / HTTP/1.1"),
            Err(ProtoError::NotMatching("HTTP request"))
        );
    }

    #[test]
    fn parses_host() {
        let info = parse_request(REQ).unwrap();
        assert_eq!(info.method, "GET");
        assert_eq!(info.uri_offset, 4);
        assert_eq!(&REQ[info.uri_offset..info.uri_offset + 11], b"/index.html");
        assert_eq!(info.host.as_deref(), Some("example.com"));
        let line = info.host_line_offset.unwrap();
        assert_eq!(&REQ[line..line + 5], b"Host:");
        let v = info.host_value_offset.unwrap();
        assert_eq!(&REQ[v..v + info.host_value_len], b"Example.COM:8080");
        assert_eq!(info.headers_end, Some(REQ.len() - 4));
    }

    #[test]
    fn host_variants() {
        let cases: &[(&[u8], Option<&str>)] = &[
            (b"GET / HTTP/1.1\r\nhOsT:a.com\r\n\r\n", Some("a.com")),
            (
                b"GET / HTTP/1.1\r\nHost: \t a.com \t\r\n\r\n",
                Some("a.com"),
            ),
            (b"GET / HTTP/1.1\nHost: lf.only\n\n", Some("lf.only")),
            (b"GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n", Some("::1")),
            (
                b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n",
                Some("2001:db8::1"),
            ),
            (b"GET / HTTP/1.1\r\nHost: a.com:\r\n\r\n", Some("a.com")),
            (
                b"GET / HTTP/1.1\r\nHost: 10.0.0.1:80\r\n\r\n",
                Some("10.0.0.1"),
            ),
            (b"GET / HTTP/1.1\r\nHost:\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: \xc3\xa9.com\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\nX-Host: a.com\r\n\r\n", None),
            (b"GET / HTTP/1.1\r\n\r\nHost: body.com\r\n", None),
            (b"GET / HTTP/1.1\r\nHost: cut.co", None),
            (b"GET / HTTP/1.1\r\nHost: cut.com\r", None),
            (b"GET / HTTP/1.1", None),
        ];
        for (req, want) in cases {
            let info = parse_request(req).unwrap();
            assert_eq!(
                info.host.as_deref(),
                *want,
                "{}",
                String::from_utf8_lossy(req)
            );
        }
        // An unterminated Host line is located but carries no value.
        let info = parse_request(b"GET / HTTP/1.1\r\nHost: cut.co").unwrap();
        assert_eq!(info.host_line_offset, Some(16));
        assert_eq!(info.host_value_offset, None);
        // First Host header wins.
        let info =
            parse_request(b"GET / HTTP/1.1\r\nHost: one.com\r\nHost: two.com\r\n\r\n").unwrap();
        assert_eq!(info.host.as_deref(), Some("one.com"));
    }

    #[test]
    fn tamper_host_case() {
        let mut p = REQ.to_vec();
        let info = parse_request(&p).unwrap();
        assert!(host_case(&mut p, &info));
        assert_eq!(p.len(), REQ.len());
        assert!(p.windows(5).any(|w| w == b"host:"));
        assert_eq!(
            parse_request(&p).unwrap().host.as_deref(),
            Some("example.com")
        );
        let mut none = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let info = parse_request(&none).unwrap();
        assert!(!host_case(&mut none, &info));
    }

    #[test]
    fn tamper_mix_case() {
        let mut p = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
        let info = parse_request(&p).unwrap();
        assert!(host_mix_case(&mut p, &info));
        assert_eq!(p.len(), 37);
        assert_eq!(&p[22..33], b"eXaMpLe.CoM");
        assert_eq!(
            parse_request(&p).unwrap().host.as_deref(),
            Some("example.com")
        );
        let mut empty = b"GET / HTTP/1.1\r\nHost:\r\n\r\n".to_vec();
        let info = parse_request(&empty).unwrap();
        assert!(!host_mix_case(&mut empty, &info));
    }

    #[test]
    fn tamper_remove_space() {
        let mut p = b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n".to_vec();
        let len = p.len();
        let info = parse_request(&p).unwrap();
        assert!(host_remove_space(&mut p, &info));
        assert_eq!(p.len(), len);
        assert_eq!(p, b"GET / HTTP/1.1\r\nHost:a.com \r\n\r\n");
        assert_eq!(parse_request(&p).unwrap().host.as_deref(), Some("a.com"));
        // Nothing left to do.
        let info = parse_request(&p).unwrap();
        assert!(!host_remove_space(&mut p, &info));

        let mut p = b"GET / HTTP/1.1\r\nHost: \t  a.com:81\r\nX: y\r\n\r\n".to_vec();
        let info = parse_request(&p).unwrap();
        assert!(host_remove_space(&mut p, &info));
        assert_eq!(p, b"GET / HTTP/1.1\r\nHost:a.com:81    \r\nX: y\r\n\r\n");
    }

    #[test]
    fn tamper_rejects_stale_info() {
        let mut p = REQ.to_vec();
        let mut info = parse_request(&p).unwrap();
        info.host_line_offset = Some(1000);
        info.host_value_offset = Some(1000);
        assert!(!host_case(&mut p, &info));
        assert!(!host_mix_case(&mut p, &info));
        assert!(!host_remove_space(&mut p, &info));
        let mut info = parse_request(&p).unwrap();
        info.host_line_offset = Some(0);
        assert!(!host_case(&mut p, &info));
        assert!(!host_remove_space(&mut p, &info));
        info.host_value_offset = Some(usize::MAX);
        assert!(!host_mix_case(&mut p, &info));
        assert_eq!(p, REQ);
    }

    #[test]
    fn build_request_parses() {
        let req = build_request("example.org", "/a?b=c");
        assert!(req.starts_with(b"GET /a?b=c HTTP/1.1\r\nHost: example.org\r\n"));
        let info = parse_request(&req).unwrap();
        assert_eq!(info.host.as_deref(), Some("example.org"));
        assert_eq!(info.headers_end, Some(req.len()));
        assert!(build_request("x.com", "").starts_with(b"GET / HTTP/1.1"));
        assert!(build_request("x.com", "p").starts_with(b"GET /p HTTP/1.1"));
        let evil = build_request("x.com\r\nX-Evil: 1", "/\r\n");
        assert!(!evil.windows(7).any(|w| w == b"\r\nX-Evi"));
    }

    #[test]
    fn responses() {
        let r = parse_response(b"HTTP/1.1 302 Found\r\nLOCATION:  http://block.example/  \r\n\r\n")
            .unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(r.location.as_deref(), Some("http://block.example/"));
        let r = parse_response(b"HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\nLocation: body\r\n")
            .unwrap();
        assert_eq!((r.status, r.location), (200, None));
        assert_eq!(parse_response(b"HTTP/1.1 204").unwrap().status, 204);
        assert_eq!(parse_response(b"HTTP/1.1 204\r\n").unwrap().status, 204);
        assert_eq!(parse_response(b"HTTP/1.1 20"), Err(ProtoError::Truncated));
        assert_eq!(
            parse_response(b"HTTP/1.1 2x0 OK"),
            Err(ProtoError::Malformed("HTTP status line"))
        );
        assert_eq!(
            parse_response(b"HTTP/1.1 2000 OK"),
            Err(ProtoError::Malformed("HTTP status line"))
        );
        assert_eq!(
            parse_response(b"HTTP/2 200"),
            Err(ProtoError::NotMatching("HTTP response"))
        );
        let r = parse_response(b"HTTP/1.1 301 Moved\r\nLocation: http://cut").unwrap();
        assert_eq!(r.location, None);
    }
}
