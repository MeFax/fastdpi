//! IPv4/IPv6 + TCP/UDP packet parsing, mutation and construction.
//!
//! This crate is the lowest layer of fastdpi. Everything here operates on raw
//! IP packets exactly as WinDivert hands them over (starting at the IP header,
//! no link-layer header). It must be:
//!
//! * **panic free** on arbitrary input (packets come from the network),
//! * **allocation-light** (`parse` never allocates),
//! * **correct**: every constructor/mutator leaves IP and transport checksums
//!   valid unless the method explicitly says otherwise.
//!
//! IPv6 extension headers (hop-by-hop, routing, destination options, fragment)
//! are skipped while locating the transport header.

use std::net::{IpAddr, SocketAddr};

pub mod builder;
pub mod checksum;

pub use builder::{TcpPacketBuilder, UdpPacketBuilder};

/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

/// Errors produced while parsing or transforming packets.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("packet is truncated")]
    Truncated,
    #[error("unsupported IP version {0}")]
    UnsupportedVersion(u8),
    #[error("malformed packet: {0}")]
    Malformed(&'static str),
    #[error("operation is not valid for this packet: {0}")]
    Invalid(&'static str),
}

/// IP version of a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpVersion {
    V4,
    V6,
}

/// TCP flag bits (the low 8 bits of the flags field).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TcpFlags(pub u8);

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
    pub const URG: u8 = 0x20;
    pub const ECE: u8 = 0x40;
    pub const CWR: u8 = 0x80;

    /// True when every bit of `mask` is set.
    pub fn contains(self, mask: u8) -> bool {
        self.0 & mask == mask
    }
    pub fn syn(self) -> bool {
        self.contains(Self::SYN)
    }
    pub fn ack(self) -> bool {
        self.contains(Self::ACK)
    }
    pub fn rst(self) -> bool {
        self.contains(Self::RST)
    }
    pub fn fin(self) -> bool {
        self.contains(Self::FIN)
    }
    pub fn psh(self) -> bool {
        self.contains(Self::PSH)
    }
    /// Returns a copy with `mask` set (`on == true`) or cleared.
    pub fn with(self, mask: u8, on: bool) -> Self {
        if on { Self(self.0 | mask) } else { Self(self.0 & !mask) }
    }
}

impl std::fmt::Debug for TcpFlags {
    /// Compact form such as `TcpFlags(SA)` / `TcpFlags(PA)` / `TcpFlags(-)`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = [
            (Self::FIN, 'F'),
            (Self::SYN, 'S'),
            (Self::RST, 'R'),
            (Self::PSH, 'P'),
            (Self::ACK, 'A'),
            (Self::URG, 'U'),
            (Self::ECE, 'E'),
            (Self::CWR, 'C'),
        ];
        let s: String = names.iter().filter(|(m, _)| self.contains(*m)).map(|(_, c)| *c).collect();
        write!(f, "TcpFlags({})", if s.is_empty() { "-" } else { &s })
    }
}

/// Decoded fixed part of a TCP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub urgent: u16,
    /// Header length in bytes including options (data offset * 4).
    pub header_len: usize,
}

/// Transport layer summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp(TcpHeader),
    /// `length` is the UDP length field (header + payload).
    Udp { length: u16 },
    /// Any other protocol; ports are reported as 0.
    Other(u8),
}

/// Result of [`parse`]: offsets and decoded header fields of one IP packet.
///
/// All offsets are relative to the start of the buffer (the IP header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketInfo {
    pub version: IpVersion,
    /// Bytes from the start of the packet to the transport header. For IPv6
    /// this includes every extension header that precedes the transport.
    pub ip_header_len: usize,
    /// Transport protocol number (6 = TCP, 17 = UDP, ...).
    pub protocol: u8,
    /// IPv4 TTL or IPv6 hop limit.
    pub ttl: u8,
    /// IPv4 identification field, 0 for IPv6.
    pub ip_id: u16,
    /// True for an IPv4 fragment (MF set or non-zero offset) or an IPv6
    /// packet carrying a Fragment extension header.
    pub is_fragment: bool,
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 0 when the protocol has no ports or the packet is a non-first fragment.
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: Transport,
    pub transport_offset: usize,
    pub payload_offset: usize,
    pub payload_len: usize,
    /// Total packet length as declared by the IP header. Always `<= buf.len()`.
    pub total_len: usize,
}

impl PacketInfo {
    pub fn is_tcp(&self) -> bool {
        matches!(self.transport, Transport::Tcp(_))
    }
    pub fn is_udp(&self) -> bool {
        matches!(self.transport, Transport::Udp { .. })
    }
    pub fn tcp(&self) -> Option<&TcpHeader> {
        match &self.transport {
            Transport::Tcp(h) => Some(h),
            _ => None,
        }
    }
    pub fn src_socket(&self) -> SocketAddr {
        SocketAddr::new(self.src, self.src_port)
    }
    pub fn dst_socket(&self) -> SocketAddr {
        SocketAddr::new(self.dst, self.dst_port)
    }
}

/// Parses an IP packet without allocating.
///
/// Fails with [`PacketError::Truncated`] when declared lengths exceed the
/// buffer, and with [`PacketError::Malformed`] for impossible header values
/// (IHL < 5, TCP data offset < 5, UDP length < 8, ...). Trailing bytes beyond
/// the IP total length are ignored (`total_len` reports the declared length).
pub fn parse(buf: &[u8]) -> Result<PacketInfo, PacketError> {
    let _ = buf;
    todo!("fastdpi-packet: parse")
}

/// An owned, parsed IP packet. The buffer always holds exactly
/// `info().total_len` bytes and `info()` always describes the buffer.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet {
    buf: Vec<u8>,
    info: PacketInfo,
}

impl std::fmt::Debug for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packet").field("len", &self.buf.len()).field("info", &self.info).finish()
    }
}

impl Packet {
    /// Parses `buf`, truncating it to the IP total length.
    pub fn parse(buf: Vec<u8>) -> Result<Self, PacketError> {
        let _ = buf;
        todo!("fastdpi-packet: Packet::parse")
    }

    /// Copies and parses `buf`.
    pub fn from_slice(buf: &[u8]) -> Result<Self, PacketError> {
        Self::parse(buf.to_vec())
    }

    pub fn info(&self) -> &PacketInfo {
        &self.info
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
    pub fn len(&self) -> usize {
        self.buf.len()
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn payload(&self) -> &[u8] {
        &self.buf[self.info.payload_offset..self.info.payload_offset + self.info.payload_len]
    }
    pub fn tcp(&self) -> Option<&TcpHeader> {
        self.info.tcp()
    }
    pub fn src(&self) -> SocketAddr {
        self.info.src_socket()
    }
    pub fn dst(&self) -> SocketAddr {
        self.info.dst_socket()
    }

    /// Direction-normalized flow key. `outbound == true` means this host is
    /// the source of the packet.
    pub fn flow(&self, outbound: bool) -> FlowKey {
        FlowKey::from_info(&self.info, outbound)
    }

    // ------------------------------------------------------------------
    // Constructors. All of them return packets with valid checksums.
    // ------------------------------------------------------------------

    /// Same IP/transport headers (including TCP options) with a new payload.
    /// IP total length / IPv6 payload length / UDP length are updated. TCP
    /// sequence number and flags are unchanged.
    pub fn with_payload(&self, payload: &[u8]) -> Packet {
        let _ = payload;
        todo!("fastdpi-packet: with_payload")
    }

    /// TCP only: a segment carrying `payload[start..end]` of this packet.
    /// `seq` becomes `seq + start` (wrapping). FIN is kept only on the segment
    /// that ends at the original payload end; PSH is kept only on that last
    /// segment as well. Errors with [`PacketError::Invalid`] for non-TCP packets
    /// or `start >= end` / `end > payload_len`.
    pub fn tcp_segment(&self, start: usize, end: usize) -> Result<Packet, PacketError> {
        let _ = (start, end);
        todo!("fastdpi-packet: tcp_segment")
    }

    /// IP-level fragmentation into exactly two fragments.
    ///
    /// `offset` counts bytes of the IP payload (transport header included)
    /// that go into the first fragment; it is rounded **down** to a multiple
    /// of 8 and must leave at least 8 bytes in each fragment, otherwise
    /// [`PacketError::Invalid`]. IPv4: MF/offset fields, same IP ID on both
    /// fragments (if the original ID is 0 a non-zero one is chosen). IPv6: a
    /// Fragment extension header is inserted with a fresh identification.
    /// The transport checksum is computed over the whole datagram before
    /// splitting. Already-fragmented packets are rejected.
    pub fn ip_fragment(&self, offset: usize) -> Result<[Packet; 2], PacketError> {
        let _ = offset;
        todo!("fastdpi-packet: ip_fragment")
    }

    // ------------------------------------------------------------------
    // In-place mutators. Each keeps `info()` in sync and re-computes the
    // affected checksums before returning.
    // ------------------------------------------------------------------

    pub fn set_ttl(&mut self, ttl: u8) {
        let _ = ttl;
        todo!("fastdpi-packet: set_ttl")
    }
    /// No-op for IPv6.
    pub fn set_ip_id(&mut self, id: u16) {
        let _ = id;
        todo!("fastdpi-packet: set_ip_id")
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_seq(&mut self, seq: u32) {
        let _ = seq;
        todo!("fastdpi-packet: set_tcp_seq")
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_ack(&mut self, ack: u32) {
        let _ = ack;
        todo!("fastdpi-packet: set_tcp_ack")
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_flags(&mut self, flags: TcpFlags) {
        let _ = flags;
        todo!("fastdpi-packet: set_tcp_flags")
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_window(&mut self, window: u16) {
        let _ = window;
        todo!("fastdpi-packet: set_tcp_window")
    }
    /// Rewrites source address and port. The address family must match the
    /// packet, otherwise [`PacketError::Invalid`]. Port is ignored for
    /// protocols without ports.
    pub fn set_src(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        let _ = addr;
        todo!("fastdpi-packet: set_src")
    }
    /// Rewrites destination address and port (same rules as [`Self::set_src`]).
    pub fn set_dst(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        let _ = addr;
        todo!("fastdpi-packet: set_dst")
    }

    /// Mutable payload access. The caller must call
    /// [`Self::recompute_checksums`] afterwards.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        let (o, l) = (self.info.payload_offset, self.info.payload_len);
        &mut self.buf[o..o + l]
    }

    /// TCP only: appends a TCP-MD5 signature option (kind 19, length 18,
    /// pseudo-random digest) plus two NOPs, growing the header by 20 bytes.
    /// Fails if the resulting header would exceed 60 bytes.
    pub fn add_tcp_md5_option(&mut self) -> Result<(), PacketError> {
        todo!("fastdpi-packet: add_tcp_md5_option")
    }

    /// Recomputes the IPv4 header checksum and the TCP/UDP checksum.
    pub fn recompute_checksums(&mut self) {
        todo!("fastdpi-packet: recompute_checksums")
    }

    /// Deliberately breaks the TCP/UDP checksum ("badsum" fooling). Must be
    /// called after any other mutation. For UDP never produces 0 (which would
    /// mean "no checksum" on IPv4).
    pub fn corrupt_transport_checksum(&mut self) {
        todo!("fastdpi-packet: corrupt_transport_checksum")
    }

    /// True when the IPv4 header checksum (if any) and transport checksum are
    /// valid. Intended for tests and diagnostics.
    pub fn verify_checksums(&self) -> bool {
        todo!("fastdpi-packet: verify_checksums")
    }
}

/// Direction-normalized 5-tuple; `local` is always the endpoint on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub protocol: u8,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

impl FlowKey {
    /// Builds the key from parsed info. `outbound == true` means `src` is local.
    pub fn from_info(info: &PacketInfo, outbound: bool) -> FlowKey {
        if outbound {
            FlowKey { protocol: info.protocol, local: info.src_socket(), remote: info.dst_socket() }
        } else {
            FlowKey { protocol: info.protocol, local: info.dst_socket(), remote: info.src_socket() }
        }
    }
}

impl std::fmt::Display for FlowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let p = match self.protocol {
            PROTO_TCP => "tcp",
            PROTO_UDP => "udp",
            _ => "ip",
        };
        write!(f, "{p} {} -> {}", self.local, self.remote)
    }
}

/// Small, fast, deterministic PRNG (SplitMix64) shared by fastdpi crates for
/// non-cryptographic randomness (fake payloads, IP IDs, ...).
#[derive(Debug, Clone)]
pub struct SplitMix64(pub u64);

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}
