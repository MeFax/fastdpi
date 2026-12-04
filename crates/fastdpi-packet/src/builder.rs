//! Builders for synthetic packets (tests, probes, injected packets).
//!
//! IPv4 packets are built with a 20-byte header, TOS 0 and DF set; IPv6
//! packets with traffic class 0, flow label 0 and no extension headers. TCP
//! packets have urgent pointer 0. All checksums are valid.

use crate::{PROTO_TCP, PROTO_UDP, Packet, TcpFlags};
use std::net::{IpAddr, SocketAddr};

/// Maximum TCP option bytes (60-byte header minus the 20-byte fixed part).
const MAX_TCP_OPTIONS: usize = 40;

/// Builds a TCP/IP packet from scratch. Address families of `src` and `dst`
/// must match (IPv4 or IPv6); the result has valid checksums.
#[derive(Debug, Clone)]
pub struct TcpPacketBuilder {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub ttl: u8,
    pub ip_id: u16,
    /// Raw TCP options (padded to a multiple of 4 by the builder).
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

impl TcpPacketBuilder {
    /// Defaults: seq/ack 0, flags ACK|PSH, window 64240, ttl 64, ip_id 1,
    /// no options, empty payload.
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            src,
            dst,
            seq: 0,
            ack: 0,
            flags: TcpFlags(TcpFlags::ACK | TcpFlags::PSH),
            window: 64240,
            ttl: 64,
            ip_id: 1,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }
    pub fn seq(mut self, v: u32) -> Self {
        self.seq = v;
        self
    }
    pub fn ack(mut self, v: u32) -> Self {
        self.ack = v;
        self
    }
    pub fn flags(mut self, v: TcpFlags) -> Self {
        self.flags = v;
        self
    }
    pub fn window(mut self, v: u16) -> Self {
        self.window = v;
        self
    }
    pub fn ttl(mut self, v: u8) -> Self {
        self.ttl = v;
        self
    }
    pub fn ip_id(mut self, v: u16) -> Self {
        self.ip_id = v;
        self
    }
    pub fn options(mut self, v: Vec<u8>) -> Self {
        self.options = v;
        self
    }
    pub fn payload(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.payload = v.into();
        self
    }
    /// Panics if the address families differ or options exceed 40 bytes.
    ///
    /// Also panics if the packet would exceed the maximum IP length (65535
    /// bytes for IPv4, a 65535-byte payload for IPv6). Options are padded
    /// with zero bytes (End of Option List).
    pub fn build(&self) -> Packet {
        assert!(
            self.options.len() <= MAX_TCP_OPTIONS,
            "TCP options exceed {MAX_TCP_OPTIONS} bytes ({} given)",
            self.options.len()
        );
        let options_len = self.options.len().div_ceil(4) * 4;
        let header_len = 20 + options_len;
        let mut buf = ip_header(
            self.src.ip(),
            self.dst.ip(),
            PROTO_TCP,
            self.ttl,
            self.ip_id,
            header_len + self.payload.len(),
        );
        buf.extend_from_slice(&self.src.port().to_be_bytes());
        buf.extend_from_slice(&self.dst.port().to_be_bytes());
        buf.extend_from_slice(&self.seq.to_be_bytes());
        buf.extend_from_slice(&self.ack.to_be_bytes());
        // header_len <= 60, so the data offset fits in the upper nibble.
        buf.extend_from_slice(&[((header_len / 4) as u8) << 4, self.flags.0]);
        buf.extend_from_slice(&self.window.to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
        buf.extend_from_slice(&self.options);
        buf.resize(buf.len() + options_len - self.options.len(), 0);
        buf.extend_from_slice(&self.payload);
        finish(buf)
    }
}

/// Builds a UDP/IP packet from scratch (valid checksums).
#[derive(Debug, Clone)]
pub struct UdpPacketBuilder {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub ttl: u8,
    pub ip_id: u16,
    pub payload: Vec<u8>,
}

impl UdpPacketBuilder {
    pub fn new(src: SocketAddr, dst: SocketAddr) -> Self {
        Self {
            src,
            dst,
            ttl: 64,
            ip_id: 1,
            payload: Vec::new(),
        }
    }
    pub fn ttl(mut self, v: u8) -> Self {
        self.ttl = v;
        self
    }
    pub fn ip_id(mut self, v: u16) -> Self {
        self.ip_id = v;
        self
    }
    pub fn payload(mut self, v: impl Into<Vec<u8>>) -> Self {
        self.payload = v.into();
        self
    }
    /// Panics if the address families differ.
    ///
    /// Also panics if the datagram would exceed the maximum UDP/IP length.
    pub fn build(&self) -> Packet {
        let udp_len = u16::try_from(8 + self.payload.len())
            .expect("UDP datagram exceeds the 65535-byte UDP length limit");
        let mut buf = ip_header(
            self.src.ip(),
            self.dst.ip(),
            PROTO_UDP,
            self.ttl,
            self.ip_id,
            usize::from(udp_len),
        );
        buf.extend_from_slice(&self.src.port().to_be_bytes());
        buf.extend_from_slice(&self.dst.port().to_be_bytes());
        buf.extend_from_slice(&udp_len.to_be_bytes());
        buf.extend_from_slice(&[0, 0]); // checksum
        buf.extend_from_slice(&self.payload);
        finish(buf)
    }
}

/// IPv4 (DF set) or IPv6 (flow label 0) header for an upper-layer packet of
/// `l4_len` bytes, in a buffer with room for the whole packet. The IPv4
/// header checksum is left zero (filled in by [`finish`]).
fn ip_header(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    ttl: u8,
    ip_id: u16,
    l4_len: usize,
) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total =
                u16::try_from(20 + l4_len).expect("packet exceeds the 65535-byte IPv4 limit");
            let mut b = Vec::with_capacity(usize::from(total));
            b.extend_from_slice(&[0x45, 0x00]);
            b.extend_from_slice(&total.to_be_bytes());
            b.extend_from_slice(&ip_id.to_be_bytes());
            b.extend_from_slice(&[0x40, 0x00, ttl, protocol, 0, 0]); // DF, no offset
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let payload_len =
                u16::try_from(l4_len).expect("packet exceeds the 65535-byte IPv6 payload limit");
            let mut b = Vec::with_capacity(40 + l4_len);
            b.extend_from_slice(&[0x60, 0, 0, 0]);
            b.extend_from_slice(&payload_len.to_be_bytes());
            b.extend_from_slice(&[protocol, ttl]);
            b.extend_from_slice(&s.octets());
            b.extend_from_slice(&d.octets());
            b
        }
        _ => panic!("source ({src}) and destination ({dst}) address families differ"),
    }
}

fn finish(buf: Vec<u8>) -> Packet {
    let mut packet = Packet::parse(buf).expect("builder produced a packet that does not parse");
    packet.recompute_checksums();
    packet
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{IpVersion, Transport};

    fn v4(a: &str) -> SocketAddr {
        a.parse().unwrap()
    }

    #[test]
    fn tcp_v4_layout() {
        let p = TcpPacketBuilder::new(v4("10.0.0.1:1234"), v4("10.0.0.2:443"))
            .seq(7)
            .ack(9)
            .options(vec![2, 4, 5, 0xb4, 1])
            .payload(b"hi".to_vec())
            .build();
        let b = p.as_bytes();
        assert_eq!(b.len(), 20 + 28 + 2);
        assert_eq!(b[0], 0x45);
        assert_eq!(&b[6..8], &[0x40, 0x00], "DF set");
        assert_eq!(b[20 + 12] >> 4, 7, "data offset");
        // Options padded with zeros.
        assert_eq!(&b[40..48], &[2, 4, 5, 0xb4, 1, 0, 0, 0]);
        assert_eq!(p.info().version, IpVersion::V4);
        assert_eq!(p.payload(), b"hi");
        assert!(p.verify_checksums());
    }

    #[test]
    fn udp_v6_layout() {
        let p = UdpPacketBuilder::new(
            "[2001:db8::1]:53".parse().unwrap(),
            "[2001:db8::2]:5353".parse().unwrap(),
        )
        .ttl(3)
        .payload(vec![1, 2, 3])
        .build();
        let b = p.as_bytes();
        assert_eq!(&b[0..4], &[0x60, 0, 0, 0], "traffic class and flow label 0");
        assert_eq!(b[7], 3);
        assert_eq!(p.info().transport, Transport::Udp { length: 11 });
        assert!(p.verify_checksums());
    }

    #[test]
    #[should_panic(expected = "address families differ")]
    fn mixed_families_panic() {
        let _ = UdpPacketBuilder::new(v4("10.0.0.1:1"), "[::1]:2".parse().unwrap()).build();
    }

    #[test]
    #[should_panic(expected = "TCP options exceed")]
    fn oversized_options_panic() {
        let _ = TcpPacketBuilder::new(v4("10.0.0.1:1"), v4("10.0.0.2:2"))
            .options(vec![1; 41])
            .build();
    }
}
