//! Probes against local servers that imitate what censors do: reset,
//! silence, close, alert, wrong certificate, block pages.

use fastdpi_check::ProbeOutcome;
use fastdpi_check::probe::{probe_http, probe_tls};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);

/// Serves one connection on a fresh loopback port with `handler`.
fn serve(handler: impl FnOnce(TcpStream) + Send + 'static) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            handler(stream);
        }
    });
    addr
}

/// Reads whatever the client sent first (its ClientHello or request).
fn read_some(stream: &mut TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 16 * 1024];
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let n = stream.read(&mut buf).unwrap_or(0);
    buf.truncate(n);
    buf
}

#[test]
fn tls_reset_is_detected() {
    // Closing a socket with unread data makes the OS send RST, exactly like
    // an injected reset.
    let addr = serve(|stream| {
        thread::sleep(Duration::from_millis(200));
        drop(stream);
    });
    assert_eq!(probe_tls(addr, "discord.com", TIMEOUT).outcome, ProbeOutcome::Reset);
}

#[test]
fn tls_close_is_treated_as_reset() {
    let addr = serve(|mut stream| {
        read_some(&mut stream);
        let _ = stream.shutdown(std::net::Shutdown::Write);
        thread::sleep(Duration::from_millis(300));
    });
    assert_eq!(probe_tls(addr, "discord.com", TIMEOUT).outcome, ProbeOutcome::Reset);
}

#[test]
fn tls_silence_is_a_timeout() {
    let addr = serve(|mut stream| {
        read_some(&mut stream);
        thread::sleep(Duration::from_secs(3));
    });
    let result = probe_tls(addr, "discord.com", Duration::from_millis(600));
    assert_eq!(result.outcome, ProbeOutcome::Timeout);
    assert!(result.elapsed_ms >= 500, "{result:?}");
}

#[test]
fn refused_connection() {
    let addr = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    // The listener is dropped: nothing accepts on that port any more.
    let outcome = probe_tls(addr, "discord.com", Duration::from_secs(5)).outcome;
    assert_eq!(outcome, ProbeOutcome::Refused);
}

#[test]
fn tls_alert_is_reported() {
    let addr = serve(|mut stream| {
        read_some(&mut stream);
        // Fatal handshake_failure alert, as some filters inject.
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        thread::sleep(Duration::from_millis(300));
    });
    match probe_tls(addr, "discord.com", TIMEOUT).outcome {
        ProbeOutcome::Alert(alert) => assert!(alert.contains("HandshakeFailure"), "{alert}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn untrusted_certificate_is_a_cert_error() {
    let cert = rustls::pki_types::CertificateDer::from(include_bytes!("data/selfsigned.crt.der").to_vec());
    let key = rustls::pki_types::PrivateKeyDer::try_from(include_bytes!("data/selfsigned.key.der").to_vec()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    let config = Arc::new(config);
    let addr = serve(move |mut stream| {
        let mut conn = rustls::ServerConnection::new(config).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        while conn.is_handshaking() {
            if conn.complete_io(&mut stream).is_err() {
                break;
            }
        }
    });
    match probe_tls(addr, "localhost", TIMEOUT).outcome {
        ProbeOutcome::CertError(e) => assert!(e.contains("UnknownIssuer"), "{e}"),
        other => panic!("{other:?}"),
    }
}

fn http_server(response: &'static str) -> SocketAddr {
    serve(move |mut stream| {
        let request = read_some(&mut stream);
        assert!(request.starts_with(b"GET / HTTP/1.1\r\nHost: "));
        let _ = stream.write_all(response.as_bytes());
    })
}

#[test]
fn http_outcomes() {
    let ok = http_server("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
    match probe_http(ok, "example.com", TIMEOUT).outcome {
        ProbeOutcome::Ok { detail, .. } => assert_eq!(detail, "HTTP 200"),
        other => panic!("{other:?}"),
    }

    let same_site = http_server("HTTP/1.1 301 Moved\r\nLocation: https://www.example.com/\r\n\r\n");
    assert!(probe_http(same_site, "example.com", TIMEOUT).outcome.is_ok());

    let relative = http_server("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n");
    assert!(probe_http(relative, "example.com", TIMEOUT).outcome.is_ok());

    // Ordinary redirects to another site are not block pages.
    for (location, host) in [("https://youtu.be/", "youtube.com"), ("https://www.example.org/", "bit.ly")] {
        let response: &'static str = format!("HTTP/1.1 301 Moved\r\nLocation: {location}\r\n\r\n").leak();
        let outcome = probe_http(http_server(response), host, TIMEOUT).outcome;
        assert!(outcome.is_ok(), "{location}: {outcome:?}");
    }

    for (response, needle) in [
        ("HTTP/1.1 302 Found\r\nLocation: http://195.175.254.2/\r\n\r\n", "195.175.254.2"),
        ("HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?id=17\r\n\r\n", "known block page host"),
        ("HTTP/1.1 451 Unavailable\r\n\r\n", "451"),
        (
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html>Bu internet sitesi hakkında 5651 sayılı Kanun kapsamında</html>",
            "5651",
        ),
    ] {
        let addr = http_server(response);
        match probe_http(addr, "example.com", TIMEOUT).outcome {
            ProbeOutcome::BlockPage(reason) => assert!(reason.contains(needle), "{reason}"),
            other => panic!("{response:?}: {other:?}"),
        }
    }

    let reset = serve(|stream| {
        thread::sleep(Duration::from_millis(200));
        drop(stream);
    });
    assert_eq!(probe_http(reset, "example.com", TIMEOUT).outcome, ProbeOutcome::Reset);

    let silent = serve(|mut stream| {
        read_some(&mut stream);
        thread::sleep(Duration::from_secs(2));
    });
    assert_eq!(probe_http(silent, "example.com", Duration::from_millis(500)).outcome, ProbeOutcome::Timeout);

    let garbage = http_server("SSH-2.0-OpenSSH\r\n");
    assert!(matches!(probe_http(garbage, "example.com", TIMEOUT).outcome, ProbeOutcome::Other(_)));
}

#[test]
fn browser_sized_hello_probe() {
    use fastdpi_check::probe::{BROWSER_HELLO_LEN, probe_tls_browser};
    // Reads the whole hello (it arrives in pieces) and answers with the
    // start of a ServerHello record.
    let addr = serve(|mut stream| {
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut hello = Vec::new();
        let mut buf = [0u8; 4096];
        while hello.len() < BROWSER_HELLO_LEN {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => hello.extend_from_slice(&buf[..n]),
            }
        }
        let info = fastdpi_proto::tls::parse_client_hello(&hello).unwrap();
        assert!(info.complete);
        assert_eq!(info.sni.unwrap().host, "discord.com");
        assert_eq!(hello.len(), BROWSER_HELLO_LEN);
        let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x00, 0x4a, 0x02, 0x00, 0x00, 0x46]);
        thread::sleep(Duration::from_millis(200));
    });
    assert!(probe_tls_browser(addr, "discord.com", TIMEOUT).outcome.is_ok());

    let alert = serve(|mut stream| {
        read_some(&mut stream);
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        thread::sleep(Duration::from_millis(200));
    });
    assert!(matches!(probe_tls_browser(alert, "discord.com", TIMEOUT).outcome, ProbeOutcome::Alert(_)));

    let reset = serve(|stream| {
        thread::sleep(Duration::from_millis(200));
        drop(stream);
    });
    assert_eq!(probe_tls_browser(reset, "discord.com", TIMEOUT).outcome, ProbeOutcome::Reset);

    let silent = serve(|mut stream| {
        read_some(&mut stream);
        thread::sleep(Duration::from_secs(2));
    });
    assert_eq!(probe_tls_browser(silent, "discord.com", Duration::from_millis(500)).outcome, ProbeOutcome::Timeout);
}
