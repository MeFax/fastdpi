//! Builders for synthetic packets (tests, probes, injected packets).

use crate::{PROTO_TCP, PROTO_UDP, Packet, TcpFlags};
use std::net::{IpAddr, SocketAddr};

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
    /// Panics if the address families differ, options exceed 40 bytes or
    /// the packet would exceed 65535 bytes.
    pub fn build(&self) -> Packet {
        assert!(self.options.len() <= 40, "TCP options exceed 40 bytes");
        let mut options = self.options.clone();
        // Pad with End-of-Option-List bytes to a 32-bit boundary.
        options.resize(options.len().next_multiple_of(4), 0);
        let header_len = 20 + options.len();

        let mut segment = Vec::with_capacity(header_len + self.payload.len());
        segment.extend_from_slice(&self.src.port().to_be_bytes());
        segment.extend_from_slice(&self.dst.port().to_be_bytes());
        segment.extend_from_slice(&self.seq.to_be_bytes());
        segment.extend_from_slice(&self.ack.to_be_bytes());
        segment.push(((header_len / 4) as u8) << 4);
        segment.push(self.flags.0);
        segment.extend_from_slice(&self.window.to_be_bytes());
        segment.extend_from_slice(&[0, 0, 0, 0]); // checksum, urgent pointer
        segment.extend_from_slice(&options);
        segment.extend_from_slice(&self.payload);
        // Real TCP stacks set DF; a packet without it would stand out.
        ip_packet(self.src.ip(), self.dst.ip(), PROTO_TCP, self.ttl, self.ip_id, true, &segment)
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
        Self { src, dst, ttl: 64, ip_id: 1, payload: Vec::new() }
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
    /// Panics if the address families differ or the packet would exceed
    /// 65535 bytes.
    pub fn build(&self) -> Packet {
        let length = u16::try_from(8 + self.payload.len()).expect("UDP datagram exceeds 65535 bytes");
        let mut segment = Vec::with_capacity(usize::from(length));
        segment.extend_from_slice(&self.src.port().to_be_bytes());
        segment.extend_from_slice(&self.dst.port().to_be_bytes());
        segment.extend_from_slice(&length.to_be_bytes());
        segment.extend_from_slice(&[0, 0]); // checksum
        segment.extend_from_slice(&self.payload);
        ip_packet(self.src.ip(), self.dst.ip(), PROTO_UDP, self.ttl, self.ip_id, false, &segment)
    }
}

/// Wraps a transport segment in an IPv4 or IPv6 header and fills in every
/// length and checksum.
fn ip_packet(
    src: IpAddr,
    dst: IpAddr,
    protocol: u8,
    ttl: u8,
    ip_id: u16,
    dont_fragment: bool,
    segment: &[u8],
) -> Packet {
    let mut buf = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = u16::try_from(20 + segment.len()).expect("IPv4 packet exceeds 65535 bytes");
            let flags: u16 = if dont_fragment { 0x4000 } else { 0 };
            let mut h = Vec::with_capacity(usize::from(total));
            h.extend_from_slice(&[0x45, 0]);
            h.extend_from_slice(&total.to_be_bytes());
            h.extend_from_slice(&ip_id.to_be_bytes());
            h.extend_from_slice(&flags.to_be_bytes());
            h.extend_from_slice(&[ttl, protocol, 0, 0]);
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&d.octets());
            h
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let payload_len = u16::try_from(segment.len()).expect("IPv6 payload exceeds 65535 bytes");
            let mut h = Vec::with_capacity(40 + segment.len());
            h.extend_from_slice(&[0x60, 0, 0, 0]);
            h.extend_from_slice(&payload_len.to_be_bytes());
            h.extend_from_slice(&[protocol, ttl]);
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&d.octets());
            h
        }
        _ => panic!("source and destination address families differ"),
    };
    buf.extend_from_slice(segment);
    let mut packet = Packet::parse(buf).expect("builder produced an unparsable packet");
    packet.recompute_checksums();
    packet
}
