//! Helpers shared by the integration tests. Everything here is written
//! independently of the crate's own checksum code so tests do not merely
//! agree with themselves.

#![allow(dead_code)]

use fastdpi_packet::{Packet, TcpPacketBuilder, UdpPacketBuilder};
use std::net::SocketAddr;

pub fn v4(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

/// Plain 16-bit ones-complement sum, one word at a time.
pub fn ones_sum(data: &[u8]) -> u32 {
    let mut acc: u32 = 0;
    for pair in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc
}

/// Verifies the IPv4 header checksum and the TCP/UDP checksum of a complete,
/// unfragmented packet without using the crate under test.
pub fn checksums_ok(bytes: &[u8]) -> bool {
    let (header_len, proto, pseudo_addrs) = match bytes[0] >> 4 {
        4 => {
            let ihl = usize::from(bytes[0] & 0x0f) * 4;
            if ones_sum(&bytes[..ihl]) != 0xffff {
                return false;
            }
            (ihl, bytes[9], &bytes[12..20])
        }
        6 => (40, bytes[6], &bytes[8..40]),
        _ => panic!("not IP"),
    };
    let segment = &bytes[header_len..];
    let mut pseudo = pseudo_addrs.to_vec();
    pseudo.extend_from_slice(&(segment.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, proto]);
    let total = ones_sum(&pseudo) + ones_sum(segment);
    let folded = (total & 0xffff) + (total >> 16);
    let folded = (folded & 0xffff) + (folded >> 16);
    folded == 0xffff
}

pub fn tcp4(payload: &[u8]) -> Packet {
    TcpPacketBuilder::new(v4("10.0.0.2:50000"), v4("93.184.216.34:443"))
        .seq(1000)
        .ack(2000)
        .payload(payload.to_vec())
        .build()
}

pub fn tcp6(payload: &[u8]) -> Packet {
    TcpPacketBuilder::new("[2001:db8::2]:50000".parse().unwrap(), "[2001:db8::1]:443".parse().unwrap())
        .seq(1000)
        .ack(2000)
        .payload(payload.to_vec())
        .build()
}

pub fn udp4(payload: &[u8]) -> Packet {
    UdpPacketBuilder::new(v4("10.0.0.2:50000"), v4("1.1.1.1:443")).payload(payload.to_vec()).build()
}

pub fn udp6(payload: &[u8]) -> Packet {
    UdpPacketBuilder::new("[2001:db8::2]:50000".parse().unwrap(), "[2606:4700::1111]:443".parse().unwrap())
        .payload(payload.to_vec())
        .build()
}

pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + 3) as u8).collect()
}

/// Reassembles IPv4 fragments (in any order) into the original datagram.
pub fn reassemble_v4(fragments: &[Packet]) -> Vec<u8> {
    let mut parts: Vec<(usize, Vec<u8>, bool)> = fragments
        .iter()
        .map(|f| {
            let b = f.as_bytes();
            let ihl = usize::from(b[0] & 0x0f) * 4;
            let field = u16::from_be_bytes([b[6], b[7]]);
            (usize::from(field & 0x1fff) * 8, b[ihl..].to_vec(), field & 0x2000 != 0)
        })
        .collect();
    parts.sort_by_key(|p| p.0);
    let first =
        fragments.iter().find(|f| u16::from_be_bytes([f.as_bytes()[6], f.as_bytes()[7]]) & 0x1fff == 0).unwrap();
    let fb = first.as_bytes();
    let ihl = usize::from(fb[0] & 0x0f) * 4;
    let mut out = fb[..ihl].to_vec();
    let mut expected = 0;
    for (offset, data, _) in &parts {
        assert_eq!(*offset, expected, "fragments must be contiguous");
        out.extend_from_slice(data);
        expected += data.len();
    }
    assert!(!parts.last().unwrap().2, "last fragment must clear MF");
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    out[10..12].fill(0);
    let sum = !(ones_sum(&out[..ihl]) as u16);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    out
}

/// Reassembles IPv6 fragments that carry a Fragment header directly after
/// the fixed header.
pub fn reassemble_v6(fragments: &[Packet]) -> Vec<u8> {
    let mut parts: Vec<(usize, Vec<u8>, u8, u32)> = fragments
        .iter()
        .map(|f| {
            let b = f.as_bytes();
            assert_eq!(b[6], 44, "fragment header follows the fixed header");
            let field = u16::from_be_bytes([b[42], b[43]]);
            let id = u32::from_be_bytes([b[44], b[45], b[46], b[47]]);
            (usize::from(field >> 3) * 8, b[48..].to_vec(), b[40], id)
        })
        .collect();
    parts.sort_by_key(|p| p.0);
    assert!(parts.windows(2).all(|w| w[0].3 == w[1].3), "identification must match");
    let mut out = fragments[0].as_bytes()[..40].to_vec();
    out[6] = parts[0].2;
    for (_, data, _, _) in &parts {
        out.extend_from_slice(data);
    }
    let payload = (out.len() - 40) as u16;
    out[4..6].copy_from_slice(&payload.to_be_bytes());
    out
}
