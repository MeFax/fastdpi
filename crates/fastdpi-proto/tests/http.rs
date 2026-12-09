mod common;

use common::*;
use fastdpi_proto::ProtoError;
use fastdpi_proto::http::{
    METHODS, build_request, host_case, host_mix_case, host_remove_space, is_http_request, is_http_response,
    parse_request, parse_response,
};

/// Chrome 84 request for http://www.iana.org/.
#[test]
fn real_request() {
    assert!(is_http_request(HTTP_IANA));
    let info = parse_request(HTTP_IANA).unwrap();
    assert_eq!(info.method, "GET");
    assert_eq!(info.uri_offset, 4);
    assert_eq!(info.host.as_deref(), Some("www.iana.org"));
    assert_eq!(info.host_line_offset, Some(16));
    assert_eq!(info.host_value_offset, Some(22));
    assert_eq!(info.host_value_len, 12);
    assert_eq!(info.headers_end, Some(HTTP_IANA.len()));
}

/// The Host header counts only once its line is complete; earlier fields
/// stay stable as the request grows.
#[test]
fn every_truncation() {
    let full = parse_request(HTTP_IANA).unwrap();
    let host_line_end = 22 + 12 + 2;
    for cut in 0..HTTP_IANA.len() {
        let prefix = &HTTP_IANA[..cut];
        if cut < 4 {
            assert_eq!(parse_request(prefix), Err(ProtoError::NotMatching("HTTP request")));
            continue;
        }
        let info = parse_request(prefix).unwrap();
        assert_eq!(info.uri_offset, 4);
        if cut >= host_line_end {
            assert_eq!(info.host, full.host);
            assert_eq!(info.host_value_offset, full.host_value_offset);
        } else {
            assert_eq!(info.host, None, "cut {cut}");
        }
        assert_eq!(info.headers_end, None);
    }
}

#[test]
fn mutators_on_real_request() {
    let info = parse_request(HTTP_IANA).unwrap();

    let mut buf = HTTP_IANA.to_vec();
    assert!(host_case(&mut buf, &info));
    assert_eq!(&buf[16..21], b"host:");
    assert_eq!(&buf[..16], &HTTP_IANA[..16]);
    assert_eq!(&buf[20..], &HTTP_IANA[20..]);

    let mut buf = HTTP_IANA.to_vec();
    assert!(host_mix_case(&mut buf, &info));
    assert_eq!(&buf[22..34], b"wWw.IaNa.OrG");
    assert_eq!(parse_request(&buf).unwrap().host.as_deref(), Some("www.iana.org"));

    let mut buf = HTTP_IANA.to_vec();
    assert!(host_remove_space(&mut buf, &info));
    assert_eq!(&buf[16..36], b"Host:www.iana.org \r\n");
    let after = parse_request(&buf).unwrap();
    assert_eq!(after.host.as_deref(), Some("www.iana.org"));
    assert_eq!(after.host_value_offset, Some(21));
    assert!(!host_remove_space(&mut buf, &after), "nothing left to move");
    assert_eq!(buf.len(), HTTP_IANA.len());
}

/// Mutators must never panic or change length, even with offsets that do
/// not belong to the payload.
#[test]
fn mutators_with_stale_info() {
    let info = parse_request(HTTP_IANA).unwrap();
    for len in [0, 10, 20, 30, 35, 40] {
        let mut short = HTTP_IANA[..len].to_vec();
        host_case(&mut short, &info);
        host_mix_case(&mut short, &info);
        host_remove_space(&mut short, &info);
        assert_eq!(short.len(), len);
    }
    let mut other = b"POST /x HTTP/1.1\r\nAccept: */*\r\nCookie: a=b; c=d; e=f\r\n\r\n".to_vec();
    let before = other.clone();
    assert!(!host_case(&mut other, &info));
    assert!(!host_remove_space(&mut other, &info));
    assert_eq!(other, before);
}

#[test]
fn every_method_is_recognised() {
    for method in METHODS {
        let req = format!("{method} / HTTP/1.1\r\nHost: m.example\r\n\r\n");
        let info = parse_request(req.as_bytes()).unwrap();
        assert_eq!(info.method, *method);
        assert_eq!(info.uri_offset, method.len() + 1);
        assert_eq!(info.host.as_deref(), Some("m.example"));
    }
    assert!(!is_http_request(b"BREW /pot HTTP/1.1\r\n"));
    assert!(!is_http_request(b"\x16\x03\x01\x02\x00\x01"));
}

#[test]
fn built_request_is_well_formed() {
    let req = build_request("www.google.com", "/search?q=1");
    let text = std::str::from_utf8(&req).unwrap();
    assert!(text.starts_with("GET /search?q=1 HTTP/1.1\r\nHost: www.google.com\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(text.matches("\r\n\r\n").count(), 1);
    assert!(text.split("\r\n").all(|line| !line.contains('\n') && !line.contains('\r')));
    let info = parse_request(&req).unwrap();
    assert_eq!(info.host.as_deref(), Some("www.google.com"));
    assert_eq!(info.headers_end, Some(req.len()));
    assert_eq!(build_request("a.b", "x"), build_request("a.b", "/x"));
}

#[test]
fn responses() {
    assert!(is_http_response(b"HTTP/1.1 200 OK\r\n"));
    assert!(!is_http_response(b"HTTP/2 200\r\n"));
    let block_page = b"HTTP/1.1 307 Temporary Redirect\r\nServer: nginx\r\nContent-Length: 0\r\nLocation: http://warning.rt.ru/?id=17\r\nConnection: close\r\n\r\n";
    let info = parse_response(block_page).unwrap();
    assert_eq!(info.status, 307);
    assert_eq!(info.location.as_deref(), Some("http://warning.rt.ru/?id=17"));
    // Headers after the blank line are body, not headers.
    let info = parse_response(b"HTTP/1.1 200 OK\r\n\r\nLocation: /nope\r\n").unwrap();
    assert_eq!(info.location, None);
    // Unterminated Location line: value may be cut, so it is not reported.
    let info = parse_response(b"HTTP/1.1 302 Found\r\nLocation: http://bl").unwrap();
    assert_eq!((info.status, info.location), (302, None));
}

/// A proxy-style request names its host in the request line too (RFC 9112
/// §3.2.2): `target_host` exposes it next to the Host header.
#[test]
fn absolute_form_targets() {
    let cases: [(&[u8], Option<&str>, Option<&str>); 9] = [
        (b"GET http://A.example/x HTTP/1.1\r\nHost: b.example\r\n\r\n", Some("a.example"), Some("b.example")),
        (b"GET https://user:pw@a.example:8443?q HTTP/1.1\r\nHost: b\r\n\r\n", Some("a.example"), Some("b")),
        (b"GET HTTP://[2001:db8::1]:80/ HTTP/1.1\r\n\r\n", Some("2001:db8::1"), None),
        (b"GET http://a.example#f HTTP/1.1\r\n\r\n", Some("a.example"), None),
        (b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n", Some("a.example"), Some("a.example")),
        // Origin form, asterisk form and junk name no host.
        (b"GET /http://a.example/ HTTP/1.1\r\nHost: b\r\n\r\n", None, Some("b")),
        (b"OPTIONS * HTTP/1.1\r\nHost: b\r\n\r\n", None, Some("b")),
        (b"GET http:///x HTTP/1.1\r\nHost: b\r\n\r\n", None, Some("b")),
        // Only a terminated request line counts.
        (b"GET http://a.example/", None, None),
    ];
    for (request, target, host) in cases {
        let text = String::from_utf8_lossy(request);
        let info = parse_request(request).unwrap();
        assert_eq!(info.target_host.as_deref(), target, "{text}");
        assert_eq!(info.host.as_deref(), host, "{text}");
    }
}
