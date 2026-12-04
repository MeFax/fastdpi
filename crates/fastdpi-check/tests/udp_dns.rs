//! `resolve_udp` against a scripted DNS server on 127.0.0.1.

use fastdpi_check::Resolution;
use fastdpi_check::dns::resolve_udp;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

/// How the fake server reacts to one query.
#[derive(Clone, Copy)]
enum Behaviour {
    /// Answer with an address record.
    Answer,
    /// Answer NXDOMAIN.
    NxDomain,
    /// Send a response with a wrong id first, then the real one.
    SpoofThenAnswer,
    /// Answer with a different question (must be ignored).
    WrongQuestion,
    /// Ignore the first transmission of every query (tests the retry).
    DropFirst,
}

fn query_id(q: &[u8]) -> u16 {
    u16::from_be_bytes([q[0], q[1]])
}

/// Offset past the question section of a query and the qtype.
fn question(q: &[u8]) -> (usize, u16) {
    let mut pos = 12;
    while q[pos] != 0 {
        pos += 1 + usize::from(q[pos]);
    }
    pos += 1;
    let qtype = u16::from_be_bytes([q[pos], q[pos + 1]]);
    (pos + 4, qtype)
}

fn response(q: &[u8], rcode: u8, with_answer: bool) -> Vec<u8> {
    let (qend, qtype) = question(q);
    let mut r = Vec::new();
    r.extend_from_slice(&q[0..2]);
    r.extend_from_slice(&[0x81, 0x80 | rcode]);
    r.extend_from_slice(&[0, 1, 0, u8::from(with_answer), 0, 0, 0, 0]);
    r.extend_from_slice(&q[12..qend]);
    if with_answer {
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&qtype.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        if qtype == 1 {
            r.extend_from_slice(&[0, 4, 93, 184, 215, 14]);
        } else {
            r.extend_from_slice(&[0, 16]);
            r.extend_from_slice(
                &"2606:2800:21f:cb07:6820:80da:af6b:8b2c"
                    .parse::<std::net::Ipv6Addr>()
                    .unwrap()
                    .octets(),
            );
        }
    }
    r
}

fn spawn_server(behaviour: Behaviour) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    thread::spawn(move || {
        let mut seen: Vec<u16> = Vec::new();
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let q = &buf[..n];
            let id = query_id(q);
            let first_time = !seen.contains(&id);
            seen.push(id);
            match behaviour {
                Behaviour::Answer => {
                    let _ = socket.send_to(&response(q, 0, true), peer);
                }
                Behaviour::NxDomain => {
                    let _ = socket.send_to(&response(q, 3, false), peer);
                }
                Behaviour::SpoofThenAnswer => {
                    let mut fake = response(q, 0, true);
                    fake[0] ^= 0x55;
                    let _ = socket.send_to(&fake, peer);
                    let _ = socket.send_to(b"\x00garbage", peer);
                    let _ = socket.send_to(&response(q, 0, true), peer);
                }
                Behaviour::WrongQuestion => {
                    let mut wrong = response(q, 0, true);
                    wrong[13] ^= 0x01; // flip a bit in the first label
                    let _ = socket.send_to(&wrong, peer);
                }
                Behaviour::DropFirst => {
                    if !first_time {
                        let _ = socket.send_to(&response(q, 0, true), peer);
                    }
                }
            }
        }
    });
    addr
}

fn expected() -> Vec<IpAddr> {
    vec![
        "93.184.215.14".parse().unwrap(),
        "2606:2800:21f:cb07:6820:80da:af6b:8b2c".parse().unwrap(),
    ]
}

#[test]
fn answers_a_and_aaaa() {
    let server = spawn_server(Behaviour::Answer);
    assert_eq!(
        resolve_udp("Example.com.", server, Duration::from_secs(3)),
        Resolution::Ok(expected())
    );
}

#[test]
fn nxdomain() {
    let server = spawn_server(Behaviour::NxDomain);
    assert_eq!(
        resolve_udp("nope.example", server, Duration::from_secs(3)),
        Resolution::NxDomain
    );
}

#[test]
fn spoofed_and_garbage_datagrams_are_ignored() {
    let server = spawn_server(Behaviour::SpoofThenAnswer);
    assert_eq!(
        resolve_udp("example.com", server, Duration::from_secs(3)),
        Resolution::Ok(expected())
    );
}

#[test]
fn wrong_question_is_ignored() {
    let server = spawn_server(Behaviour::WrongQuestion);
    let r = resolve_udp("example.com", server, Duration::from_millis(600));
    assert!(matches!(r, Resolution::Failed(_)), "{r:?}");
}

#[test]
fn lost_query_is_retried() {
    let server = spawn_server(Behaviour::DropFirst);
    assert_eq!(
        resolve_udp("example.com", server, Duration::from_secs(2)),
        Resolution::Ok(expected())
    );
}

#[test]
fn closed_port_fails_fast_or_times_out() {
    let server = UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let r = resolve_udp("example.com", server, Duration::from_millis(800));
    assert!(matches!(r, Resolution::Failed(_)), "{r:?}");
}
