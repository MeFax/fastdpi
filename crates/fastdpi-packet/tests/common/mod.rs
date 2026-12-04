//! Helpers shared by the integration tests.
#![allow(dead_code)]

use fastdpi_packet::{
    IpVersion, Packet, PacketInfo, TcpFlags, TcpPacketBuilder, Transport, UdpPacketBuilder, parse,
};
use std::net::SocketAddr;

pub const V4_SRC: &str = "192.168.1.10:51234";
pub const V4_DST: &str = "93.184.216.34:443";
pub const V6_SRC: &str = "[2001:db8::1]:51234";
pub const V6_DST: &str = "[2001:4860:4860::8888]:443";

pub fn sa(s: &str) -> SocketAddr {
    s.parse().expect("valid socket address literal")
}

/// Deterministic, non-trivial payload.
pub fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + 7) as u8).collect()
}

pub fn tcp(v6: bool, payload_len: usize) -> Packet {
    let (s, d) = if v6 {
        (V6_SRC, V6_DST)
    } else {
        (V4_SRC, V4_DST)
    };
    TcpPacketBuilder::new(sa(s), sa(d))
        .seq(0x1000_0000)
        .ack(0x2000_0000)
        .ip_id(0x4242)
        .payload(payload(payload_len))
        .build()
}

pub fn udp(v6: bool, payload_len: usize) -> Packet {
    let (s, d) = if v6 {
        (V6_SRC, V6_DST)
    } else {
        (V4_SRC, V4_DST)
    };
    UdpPacketBuilder::new(sa(s), sa(d))
        .ip_id(0x4242)
        .payload(payload(payload_len))
        .build()
}

/// The four basic shapes: TCP/UDP over IPv4/IPv6.
pub fn samples(payload_len: usize) -> Vec<Packet> {
    vec![
        tcp(false, payload_len),
        tcp(true, payload_len),
        udp(false, payload_len),
        udp(true, payload_len),
    ]
}

/// Asserts that `info()` matches a fresh parse of the bytes and that the
/// structural invariants hold.
pub fn assert_consistent(p: &Packet) {
    let reparsed = parse(p.as_bytes()).expect("mutated packet must still parse");
    assert_eq!(&reparsed, p.info(), "info out of sync with buffer");
    assert_invariants(p.info(), p.len());
}

pub fn assert_invariants(info: &PacketInfo, buf_len: usize) {
    assert!(info.total_len <= buf_len);
    assert_eq!(info.ip_header_len, info.transport_offset);
    assert!(info.transport_offset <= info.payload_offset);
    assert!(info.payload_offset + info.payload_len <= info.total_len);
    match info.version {
        IpVersion::V4 => {
            assert!(info.ip_header_len >= 20 && info.ip_header_len <= 60);
        }
        IpVersion::V6 => {
            assert!(info.ip_header_len >= 40);
            assert_eq!(info.ip_id, 0);
        }
    }
    match info.transport {
        Transport::Tcp(h) => {
            assert_eq!(info.protocol, 6);
            assert!(h.header_len >= 20 && h.header_len <= 60 && h.header_len % 4 == 0);
            assert_eq!(info.payload_offset, info.transport_offset + h.header_len);
            assert_eq!(info.payload_offset + info.payload_len, info.total_len);
        }
        Transport::Udp { length } => {
            assert_eq!(info.protocol, 17);
            assert!(length >= 8);
            assert_eq!(info.payload_offset, info.transport_offset + 8);
            if !info.is_fragment {
                assert_eq!(usize::from(length), 8 + info.payload_len);
            }
        }
        Transport::Other(proto) => {
            assert_eq!(proto, info.protocol);
            assert_eq!((info.src_port, info.dst_port), (0, 0));
            assert_eq!(info.payload_offset, info.transport_offset);
            assert_eq!(info.payload_offset + info.payload_len, info.total_len);
        }
    }
}

/// Straightforward reference implementation of the internet checksum.
pub fn naive_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        let hi = u32::from(data[i]);
        let lo = if i + 1 < data.len() {
            u32::from(data[i + 1])
        } else {
            0
        };
        sum += (hi << 8) | lo;
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        i += 2;
    }
    !(sum as u16)
}

pub fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Stored transport checksum of a TCP/UDP packet.
pub fn stored_transport_checksum(p: &Packet) -> u16 {
    let t = p.info().transport_offset;
    match p.info().transport {
        Transport::Tcp(_) => be16(p.as_bytes(), t + 16),
        Transport::Udp { .. } => be16(p.as_bytes(), t + 6),
        Transport::Other(_) => panic!("no transport checksum"),
    }
}

/// Reassembles IPv4 fragments (any order) into one datagram using the first
/// fragment's header.
pub fn reassemble_v4(frags: &[Packet]) -> Vec<u8> {
    let first = frags
        .iter()
        .find(|f| be16(f.as_bytes(), 6) & 0x1FFF == 0)
        .expect("first fragment present");
    let ihl = first.info().ip_header_len;
    let mut data: Vec<Option<u8>> = Vec::new();
    for f in frags {
        let b = f.as_bytes();
        let fihl = usize::from(b[0] & 0x0F) * 4;
        let off = usize::from(be16(b, 6) & 0x1FFF) * 8;
        let chunk = &b[fihl..];
        if data.len() < off + chunk.len() {
            data.resize(off + chunk.len(), None);
        }
        for (i, &byte) in chunk.iter().enumerate() {
            assert!(data[off + i].is_none(), "overlapping fragments");
            data[off + i] = Some(byte);
        }
    }
    let mut out = first.as_bytes()[..ihl].to_vec();
    out.extend(
        data.into_iter()
            .map(|b| b.expect("hole in reassembled datagram")),
    );
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out[6..8].copy_from_slice(&0u16.to_be_bytes());
    out[10..12].copy_from_slice(&[0, 0]);
    let c = naive_checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&c.to_be_bytes());
    out
}

/// Location of the Fragment header in an IPv6 packet: (offset of the byte
/// that names it, offset of the fragment header).
pub fn find_v6_fragment_header(b: &[u8]) -> (usize, usize) {
    let mut next = b[6];
    let mut next_at = 6;
    let mut off = 40;
    loop {
        match next {
            44 => return (next_at, off),
            0 | 43 | 60 => {
                next_at = off;
                next = b[off];
                off += (usize::from(b[off + 1]) + 1) * 8;
            }
            51 => {
                next_at = off;
                next = b[off];
                off += (usize::from(b[off + 1]) + 2) * 4;
            }
            other => panic!("no fragment header (found {other})"),
        }
    }
}

/// Reassembles IPv6 fragments into the original packet. Also checks that
/// all fragments share the identification and chain to the same header.
pub fn reassemble_v6(frags: &[Packet]) -> Vec<u8> {
    let mut parts = Vec::new();
    let mut ident = None;
    let mut unfrag: Option<Vec<u8>> = None;
    for f in frags {
        let b = f.as_bytes();
        let (next_at, fh) = find_v6_fragment_header(b);
        let field = be16(b, fh + 2);
        let off = usize::from(field >> 3) * 8;
        let id = be32(b, fh + 4);
        assert_eq!(*ident.get_or_insert(id), id, "identification differs");
        let mut u = b[..fh].to_vec();
        u[next_at] = b[fh];
        // The payload length legitimately differs per fragment.
        u[4] = 0;
        u[5] = 0;
        if let Some(prev) = &unfrag {
            assert_eq!(prev, &u, "unfragmentable parts differ");
        } else {
            unfrag = Some(u);
        }
        parts.push((off, field & 1 == 1, b[fh + 8..].to_vec()));
    }
    parts.sort_by_key(|p| p.0);
    let mut out = unfrag.expect("at least one fragment");
    let base = out.len();
    for (i, (off, more, data)) in parts.iter().enumerate() {
        assert_eq!(base + off, out.len(), "fragment offsets must be contiguous");
        assert_eq!(
            *more,
            i + 1 != parts.len(),
            "M flag only on non-last fragments"
        );
        out.extend_from_slice(data);
    }
    let pl = (out.len() - 40) as u16;
    out[4..6].copy_from_slice(&pl.to_be_bytes());
    out
}

/// Inserts IPv6 extension headers (kind, total length in bytes) between the
/// fixed header and the transport header of `p`, zero-filled. Checksums are
/// recomputed.
pub fn with_v6_ext(p: &Packet, exts: &[(u8, usize)]) -> Packet {
    let b = p.as_bytes();
    assert_eq!(b[0] >> 4, 6);
    let transport_proto = b[6];
    let mut out = b[..40].to_vec();
    let mut kinds: Vec<u8> = exts.iter().map(|e| e.0).collect();
    kinds.push(transport_proto);
    out[6] = kinds[0];
    for (i, &(kind, len)) in exts.iter().enumerate() {
        let mut e = vec![0u8; len];
        e[0] = kinds[i + 1];
        e[1] = if kind == 51 {
            (len / 4 - 2) as u8
        } else {
            (len / 8 - 1) as u8
        };
        out.extend_from_slice(&e);
    }
    out.extend_from_slice(&b[40..]);
    let pl = (out.len() - 40) as u16;
    out[4..6].copy_from_slice(&pl.to_be_bytes());
    let mut p = Packet::parse(out).expect("extension header packet parses");
    p.recompute_checksums();
    p
}

pub fn flags(bits: u8) -> TcpFlags {
    TcpFlags(bits)
}
