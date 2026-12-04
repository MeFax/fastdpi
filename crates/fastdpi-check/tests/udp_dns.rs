//! Plain-DNS resolver against a local UDP server.

use fastdpi_check::Resolution;
use fastdpi_check::dns::resolve_udp;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy)]
enum Behaviour {
    /// A → 192.0.2.7, AAAA → no answer.
    Answer,
    /// A stray reply with the wrong id first, then the real one.
    SpoofFirst,
    NxDomain,
    Silent,
}

/// Builds a response to `query`: same id and question, optional A record.
fn response(query: &[u8], rcode: u8, a: Option<Ipv4Addr>) -> Vec<u8> {
    let qtype = u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]]);
    let answer = a.filter(|_| qtype == 1);
    let mut out = query[..2].to_vec();
    out.extend_from_slice(&[0x81, 0x80 | rcode, 0, 1, 0, u8::from(answer.is_some()), 0, 0, 0, 0]);
    out.extend_from_slice(&query[12..]);
    if let Some(ip) = answer {
        out.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        out.extend_from_slice(&ip.octets());
    }
    out
}

fn server(behaviour: Behaviour) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    socket.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let query = &buf[..n];
            let ip = Some(Ipv4Addr::new(192, 0, 2, 7));
            match behaviour {
                Behaviour::Answer => drop(socket.send_to(&response(query, 0, ip), peer)),
                Behaviour::SpoofFirst => {
                    let mut spoofed = response(query, 0, Some(Ipv4Addr::new(10, 6, 6, 6)));
                    spoofed[0] ^= 0xff;
                    let _ = socket.send_to(&spoofed, peer);
                    let _ = socket.send_to(&response(query, 0, ip), peer);
                }
                Behaviour::NxDomain => drop(socket.send_to(&response(query, 3, None), peer)),
                Behaviour::Silent => {}
            }
        }
    });
    addr
}

#[test]
fn answers_are_collected() {
    let r = resolve_udp("discord.com", server(Behaviour::Answer), Duration::from_secs(2));
    assert_eq!(r, Resolution::Ok(vec!["192.0.2.7".parse().unwrap()]));
}

#[test]
fn replies_with_the_wrong_id_are_ignored() {
    let r = resolve_udp("discord.com", server(Behaviour::SpoofFirst), Duration::from_secs(2));
    assert_eq!(r, Resolution::Ok(vec!["192.0.2.7".parse().unwrap()]));
}

#[test]
fn nxdomain() {
    assert_eq!(resolve_udp("nope.invalid", server(Behaviour::NxDomain), Duration::from_secs(2)), Resolution::NxDomain);
}

#[test]
fn silence_times_out() {
    match resolve_udp("discord.com", server(Behaviour::Silent), Duration::from_millis(300)) {
        Resolution::Failed(e) => assert!(e.contains("timeout"), "{e}"),
        other => panic!("{other:?}"),
    }
}
