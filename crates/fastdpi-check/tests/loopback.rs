//! Probe classification against misbehaving servers on 127.0.0.1.
//!
//! Each test starts a tiny one-shot server that imitates a DPI failure mode
//! (RST, blackhole, forged alert, block page...) and checks that the probe
//! classifies it correctly. No internet access is needed.

use fastdpi_check::ProbeOutcome;
use fastdpi_check::probe::{probe_http, probe_tls};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Accepts one connection on an ephemeral loopback port and hands it to
/// `handler` on a background thread.
fn one_shot_server<F>(handler: F) -> SocketAddr
where
    F: FnOnce(TcpStream) + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            handler(stream);
        }
    });
    addr
}

/// Reads one complete TLS record (the ClientHello) from the client.
fn read_tls_record(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if buf.len() >= 5 {
            let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
            if buf.len() >= 5 + len {
                return buf;
            }
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return buf,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

/// Reads an HTTP request head.
fn read_http_request(stream: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

const SNI: &str = "selfsigned.test";

#[test]
fn tls_rst_after_client_hello_is_reset() {
    let addr = one_shot_server(|stream| {
        // Leave the ClientHello unread and close: the kernel answers with RST.
        thread::sleep(Duration::from_millis(300));
        drop(stream);
    });
    let r = probe_tls(addr, SNI, Duration::from_secs(5));
    assert_eq!(r.outcome, ProbeOutcome::Reset, "{r:?}");
    assert_eq!(r.addr, addr);
}

#[test]
fn tls_fin_after_client_hello_is_reset() {
    let addr = one_shot_server(|mut stream| {
        let _ = read_tls_record(&mut stream);
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });
    let r = probe_tls(addr, SNI, Duration::from_secs(5));
    assert_eq!(r.outcome, ProbeOutcome::Reset, "{r:?}");
}

#[test]
fn tls_silence_is_timeout() {
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let addr = one_shot_server(move |stream| {
        // Hold the connection open without answering.
        let _ = done_rx.recv_timeout(Duration::from_secs(10));
        drop(stream);
    });
    let start = Instant::now();
    let r = probe_tls(addr, SNI, Duration::from_millis(400));
    let _ = done_tx.send(());
    assert_eq!(r.outcome, ProbeOutcome::Timeout, "{r:?}");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "deadline respected: {:?}",
        start.elapsed()
    );
}

#[test]
fn tls_forged_alert_is_alert() {
    let addr = one_shot_server(|mut stream| {
        let hello = read_tls_record(&mut stream);
        assert_eq!(hello.first(), Some(&0x16), "client sent a handshake record");
        // Fatal handshake_failure alert, as some DPI boxes inject.
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        thread::sleep(Duration::from_millis(500));
    });
    let r = probe_tls(addr, SNI, Duration::from_secs(5));
    assert_eq!(
        r.outcome,
        ProbeOutcome::Alert("HandshakeFailure".into()),
        "{r:?}"
    );
}

#[test]
fn tls_non_tls_answer_is_other() {
    let addr = one_shot_server(|mut stream| {
        let _ = read_tls_record(&mut stream);
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        thread::sleep(Duration::from_millis(500));
    });
    let r = probe_tls(addr, SNI, Duration::from_secs(5));
    assert!(matches!(r.outcome, ProbeOutcome::Other(_)), "{r:?}");
}

#[test]
fn tls_untrusted_certificate_is_cert_error() {
    let cert =
        rustls::pki_types::CertificateDer::from(include_bytes!("data/selfsigned.crt.der").to_vec());
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        include_bytes!("data/selfsigned.key.der").to_vec().into(),
    );
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("server config");
    let config = Arc::new(config);
    let addr = one_shot_server(move |mut stream| {
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut stream).is_err() {
                break;
            }
        }
    });
    let r = probe_tls(addr, SNI, Duration::from_secs(5));
    match &r.outcome {
        ProbeOutcome::CertError(e) => assert!(e.to_lowercase().contains("issuer"), "{e}"),
        other => panic!("expected CertError, got {other:?}"),
    }
}

#[test]
fn tls_closed_port_is_refused() {
    let addr = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    // Windows retries a refused SYN a few times, hence the generous timeout.
    let r = probe_tls(addr, SNI, Duration::from_secs(8));
    assert_eq!(r.outcome, ProbeOutcome::Refused, "{r:?}");
}

#[test]
#[ignore = "depends on host routing: TEST-NET-1 (192.0.2.0/24) must be unreachable or blackholed"]
fn tls_unroutable_is_connect_failed() {
    let r = probe_tls(
        "192.0.2.1:443".parse().unwrap(),
        "example.com",
        Duration::from_millis(500),
    );
    assert!(matches!(r.outcome, ProbeOutcome::ConnectFailed(_)), "{r:?}");
}

/// Serves one HTTP response and returns the request head it received.
fn http_server(response: &'static [u8]) -> (SocketAddr, mpsc::Receiver<String>) {
    let (tx, rx) = mpsc::channel();
    let addr = one_shot_server(move |mut stream| {
        let request = read_http_request(&mut stream);
        let _ = tx.send(request);
        let _ = stream.write_all(response);
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        thread::sleep(Duration::from_millis(200));
    });
    (addr, rx)
}

#[test]
fn http_ok_and_request_shape() {
    let (addr, rx) = http_server(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world");
    let r = probe_http(addr, "Example.com", Duration::from_secs(5));
    assert!(
        matches!(&r.outcome, ProbeOutcome::Ok { detail, .. } if detail == "HTTP 200"),
        "{r:?}"
    );
    let request = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(request.starts_with("GET / HTTP/1.1\r\n"), "{request}");
    assert!(request.contains("\r\nHost: Example.com\r\n"), "{request}");
    assert!(request.contains("Connection: close"), "{request}");
}

#[test]
fn http_same_site_redirect_is_ok() {
    let (addr, _rx) = http_server(
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://www.example.com/\r\n\r\n",
    );
    let r = probe_http(addr, "example.com", Duration::from_secs(5));
    assert!(r.outcome.is_ok(), "{r:?}");
}

#[test]
fn http_off_site_redirect_is_block_page() {
    let (addr, _rx) = http_server(
        b"HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/\r\nContent-Length: 0\r\n\r\n",
    );
    let r = probe_http(addr, "discord.com", Duration::from_secs(5));
    assert!(
        matches!(&r.outcome, ProbeOutcome::BlockPage(d) if d.contains("195.175.254.2")),
        "{r:?}"
    );
}

#[test]
fn http_block_page_body_is_block_page() {
    let (addr, _rx) = http_server(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n\
         <html><body>Bu internet sitesine 5651 sayılı kanun uyarınca erişim engellenmiştir.</body></html>"
            .as_bytes(),
    );
    let r = probe_http(addr, "example.org", Duration::from_secs(5));
    assert!(matches!(r.outcome, ProbeOutcome::BlockPage(_)), "{r:?}");
}

#[test]
fn http_injected_page_then_rst_is_block_page() {
    let addr = one_shot_server(|mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream
            .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?id=17\r\n\r\n");
        // Abort right away, as injectors do.
        drop(stream);
    });
    let r = probe_http(addr, "linkedin.com", Duration::from_secs(5));
    assert!(matches!(r.outcome, ProbeOutcome::BlockPage(_)), "{r:?}");
}

#[test]
fn http_close_without_answer_is_reset() {
    let addr = one_shot_server(|mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream.shutdown(std::net::Shutdown::Both);
    });
    let r = probe_http(addr, "example.com", Duration::from_secs(5));
    assert_eq!(r.outcome, ProbeOutcome::Reset, "{r:?}");
}

#[test]
fn http_silence_is_timeout() {
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let addr = one_shot_server(move |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = done_rx.recv_timeout(Duration::from_secs(10));
    });
    let r = probe_http(addr, "example.com", Duration::from_millis(400));
    let _ = done_tx.send(());
    assert_eq!(r.outcome, ProbeOutcome::Timeout, "{r:?}");
}

#[test]
fn http_streaming_body_finishes_quickly() {
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let addr = one_shot_server(move |mut stream| {
        let _ = read_http_request(&mut stream);
        // No Content-Length, connection kept open: the probe must not wait
        // for the full timeout once it has the head.
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>");
        let _ = done_rx.recv_timeout(Duration::from_secs(20));
    });
    let start = Instant::now();
    let r = probe_http(addr, "example.com", Duration::from_secs(10));
    let _ = done_tx.send(());
    assert!(r.outcome.is_ok(), "{r:?}");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn http_garbage_is_other() {
    let (addr, _rx) = http_server(b"\x00\x01\x02 definitely not http");
    let r = probe_http(addr, "example.com", Duration::from_secs(5));
    assert!(matches!(r.outcome, ProbeOutcome::Other(_)), "{r:?}");
}
