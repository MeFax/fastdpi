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
}

/// True when the payload starts with a known method followed by a space.
pub fn is_http_request(payload: &[u8]) -> bool {
    let _ = payload;
    todo!("fastdpi-proto: http::is_http_request")
}

/// Parses the request line and locates the Host header (case-insensitive).
pub fn parse_request(payload: &[u8]) -> Result<HttpRequestInfo, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: http::parse_request")
}

/// Builds a minimal, valid HTTP/1.1 GET request for `host` and `path`.
pub fn build_request(host: &str, path: &str) -> Vec<u8> {
    let _ = (host, path);
    todo!("fastdpi-proto: http::build_request")
}

/// "Host:" -> "host:" (header name case). Returns false if no Host header.
pub fn host_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let _ = (payload, info);
    todo!("fastdpi-proto: http::host_case")
}

/// Alternates the case of the Host *value* ("example.com" -> "eXaMpLe.CoM").
/// Returns false if no Host value.
pub fn host_mix_case(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let _ = (payload, info);
    todo!("fastdpi-proto: http::host_mix_case")
}

/// Removes the whitespace between "Host:" and its value and re-inserts the
/// same number of spaces at the end of the value ("Host: a.com\r\n" ->
/// "Host:a.com \r\n"), keeping the length identical. Returns false if there
/// was nothing to do.
pub fn host_remove_space(payload: &mut [u8], info: &HttpRequestInfo) -> bool {
    let _ = (payload, info);
    todo!("fastdpi-proto: http::host_remove_space")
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
pub fn parse_response(payload: &[u8]) -> Result<HttpResponseInfo, ProtoError> {
    let _ = payload;
    todo!("fastdpi-proto: http::parse_response")
}
