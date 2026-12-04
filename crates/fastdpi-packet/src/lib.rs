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
//! IPv6 extension headers (hop-by-hop, routing, destination options, fragment
//! and authentication header) are skipped while locating the transport header.
//!
//! # Fragments
//!
//! A non-first fragment carries no transport header: [`parse`] reports it as
//! [`Transport::Other`] with ports 0 and the whole fragment data as payload. A
//! first fragment is decoded as TCP/UDP when the complete transport header is
//! present in it (otherwise it is reported like a non-first fragment). Since
//! the transport checksum of a fragment covers the whole datagram, it is never
//! recomputed or verified per fragment; mutators that touch checksummed
//! transport fields of a first fragment update it incrementally (RFC 1624).
//!
//! # Example
//!
//! ```
//! use fastdpi_packet::{Packet, TcpPacketBuilder};
//!
//! let hello = TcpPacketBuilder::new("10.0.0.1:50000".parse()?, "93.184.216.34:443".parse()?)
//!     .seq(1000)
//!     .payload(b"\x16\x03\x01\x02\x00".to_vec())
//!     .build();
//!
//! // Split the payload in two TCP segments ...
//! let head = hello.tcp_segment(0, 2)?;
//! let tail = hello.tcp_segment(2, 5)?;
//! assert_eq!(tail.tcp().map(|h| h.seq), Some(1002));
//!
//! // ... and send a fake with a low TTL and a broken checksum.
//! let mut fake = head.with_payload(&[0u8; 2]);
//! fake.set_ttl(3);
//! fake.corrupt_transport_checksum();
//! assert!(head.verify_checksums() && tail.verify_checksums() && !fake.verify_checksums());
//!
//! // Raw bytes round-trip through the parser.
//! assert_eq!(Packet::from_slice(head.as_bytes())?, head);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub mod builder;
pub mod checksum;

pub use builder::{TcpPacketBuilder, UdpPacketBuilder};

/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

/// IPv6 Hop-by-Hop Options extension header.
const IPV6_HOP_BY_HOP: u8 = 0;
/// IPv6 Routing extension header.
const IPV6_ROUTING: u8 = 43;
/// IPv6 Fragment extension header.
const IPV6_FRAGMENT: u8 = 44;
/// IPsec Authentication Header (length in 4-octet units minus 2).
const IPV6_AUTH: u8 = 51;
/// IPv6 Destination Options extension header.
const IPV6_DEST_OPTS: u8 = 60;

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const IPV6_FRAG_HEADER: usize = 8;
const TCP_MIN_HEADER: usize = 20;
const TCP_MAX_HEADER: usize = 60;
const UDP_HEADER: usize = 8;

const IPV4_FLAG_RESERVED: u16 = 0x8000;
const IPV4_FLAG_MF: u16 = 0x2000;
const IPV4_OFFSET_MASK: u16 = 0x1FFF;

/// Offset of the checksum field inside the TCP header.
const TCP_CHECKSUM_AT: usize = 16;
/// Offset of the checksum field inside the UDP header.
const UDP_CHECKSUM_AT: usize = 6;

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

impl IpVersion {
    /// Largest total packet length representable by the IP header.
    const fn max_total_len(self) -> usize {
        match self {
            IpVersion::V4 => u16::MAX as usize,
            IpVersion::V6 => IPV6_HEADER + u16::MAX as usize,
        }
    }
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
        if on {
            Self(self.0 | mask)
        } else {
            Self(self.0 & !mask)
        }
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
        let s: String = names
            .iter()
            .filter(|(m, _)| self.contains(*m))
            .map(|(_, c)| *c)
            .collect();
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
    Udp {
        length: u16,
    },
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

// ----------------------------------------------------------------------
// Byte helpers
// ----------------------------------------------------------------------

/// Fixed-size view of `b[at..at + N]`, `None` when out of bounds.
#[inline]
fn array_at<const N: usize>(b: &[u8], at: usize) -> Option<&[u8; N]> {
    b.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// Big-endian u16 at `at`; 0 when out of bounds (only used on validated
/// buffers, where it never is).
#[inline]
fn rd16(b: &[u8], at: usize) -> u16 {
    array_at::<2>(b, at).map_or(0, |a| u16::from_be_bytes(*a))
}

/// Copies `v` to `b[at..]`. Out-of-bounds writes are impossible on validated
/// packets; they are ignored (and flagged in debug builds) rather than
/// panicking.
#[inline]
fn put(b: &mut [u8], at: usize, v: &[u8]) {
    let dst = at.checked_add(v.len()).and_then(|end| b.get_mut(at..end));
    debug_assert!(
        dst.is_some(),
        "fastdpi-packet: internal write out of bounds"
    );
    if let Some(dst) = dst {
        dst.copy_from_slice(v);
    }
}

#[inline]
fn put16(b: &mut [u8], at: usize, v: u16) {
    put(b, at, &v.to_be_bytes());
}

/// Pseudo-header sum read straight from the IP header in `buf`.
fn pseudo_sum(buf: &[u8], version: IpVersion, protocol: u8, len: usize) -> u32 {
    let addrs = match version {
        IpVersion::V4 => buf.get(12..20),
        IpVersion::V6 => buf.get(8..40),
    };
    // Transport lengths are bounded by the IP length fields (< 2^17).
    let len = len as u32;
    checksum::sum(0, addrs.unwrap_or_default()) + u32::from(protocol) + (len >> 16) + (len & 0xFFFF)
}

/// Process-wide source of non-cryptographic randomness (IP IDs, fragment
/// identifications, fake MD5 digests). Seeded once from the std hasher's
/// per-process random keys, then advanced with SplitMix64.
fn fresh_random() -> u64 {
    use std::hash::BuildHasher;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEED: OnceLock<u64> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let seed = *SEED.get_or_init(|| {
        std::collections::hash_map::RandomState::new().hash_one(std::process::id())
    });
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    SplitMix64::new(seed.wrapping_add(n.wrapping_mul(0x9E37_79B9_7F4A_7C15))).next_u64()
}

/// Uniform-ish value in `1..=0xFFFF`.
fn nonzero_u16() -> u16 {
    (fresh_random() % 0xFFFF) as u16 + 1
}

/// Uniform-ish value in `1..=0xFFFF_FFFF`.
fn nonzero_u32() -> u32 {
    (fresh_random() % 0xFFFF_FFFF) as u32 + 1
}

// ----------------------------------------------------------------------
// Parsing
// ----------------------------------------------------------------------

/// IP-layer facts gathered before the transport header is decoded.
struct IpLayer {
    version: IpVersion,
    /// Offset of the transport header (end of all IP / extension headers).
    transport_offset: usize,
    protocol: u8,
    ttl: u8,
    ip_id: u16,
    is_fragment: bool,
    /// False for non-first fragments.
    has_transport_header: bool,
    src: IpAddr,
    dst: IpAddr,
    total_len: usize,
}

/// Decoded transport header.
struct L4 {
    src_port: u16,
    dst_port: u16,
    transport: Transport,
    payload_offset: usize,
    payload_len: usize,
}

/// Parses an IP packet without allocating.
///
/// Fails with [`PacketError::Truncated`] when declared lengths exceed the
/// buffer, and with [`PacketError::Malformed`] for impossible header values
/// (IHL < 5, TCP data offset < 5, UDP length < 8, ...). Trailing bytes beyond
/// the IP total length are ignored (`total_len` reports the declared length).
///
/// Lengths are taken from the headers, never from the buffer: `payload_len`
/// for TCP is the IP-declared length minus all headers, for UDP the UDP
/// length minus 8 (which must fit in the IP payload). For fragments see the
/// crate-level documentation.
pub fn parse(buf: &[u8]) -> Result<PacketInfo, PacketError> {
    let first = *buf.first().ok_or(PacketError::Truncated)?;
    let ip = match first >> 4 {
        4 => parse_ipv4(buf)?,
        6 => parse_ipv6(buf)?,
        v => return Err(PacketError::UnsupportedVersion(v)),
    };
    // Both IP parsers guarantee `total_len <= buf.len()`.
    let datagram = buf.get(..ip.total_len).ok_or(PacketError::Truncated)?;
    parse_transport(datagram, ip)
}

fn parse_ipv4(buf: &[u8]) -> Result<IpLayer, PacketError> {
    let h: &[u8; IPV4_MIN_HEADER] = array_at(buf, 0).ok_or(PacketError::Truncated)?;
    let ihl = usize::from(h[0] & 0x0F) * 4;
    if ihl < IPV4_MIN_HEADER {
        return Err(PacketError::Malformed("IPv4 header length (IHL) below 5"));
    }
    let total_len = usize::from(u16::from_be_bytes([h[2], h[3]]));
    if total_len < ihl {
        return Err(PacketError::Malformed(
            "IPv4 total length smaller than its header",
        ));
    }
    if total_len > buf.len() {
        return Err(PacketError::Truncated);
    }
    let frag = u16::from_be_bytes([h[6], h[7]]);
    let more_fragments = frag & IPV4_FLAG_MF != 0;
    let frag_offset = frag & IPV4_OFFSET_MASK;
    Ok(IpLayer {
        version: IpVersion::V4,
        transport_offset: ihl,
        protocol: h[9],
        ttl: h[8],
        ip_id: u16::from_be_bytes([h[4], h[5]]),
        is_fragment: more_fragments || frag_offset != 0,
        has_transport_header: frag_offset == 0,
        src: IpAddr::V4(Ipv4Addr::new(h[12], h[13], h[14], h[15])),
        dst: IpAddr::V4(Ipv4Addr::new(h[16], h[17], h[18], h[19])),
        total_len,
    })
}

fn parse_ipv6(buf: &[u8]) -> Result<IpLayer, PacketError> {
    let h: &[u8; IPV6_HEADER] = array_at(buf, 0).ok_or(PacketError::Truncated)?;
    let total_len = IPV6_HEADER + usize::from(u16::from_be_bytes([h[4], h[5]]));
    let datagram = buf.get(..total_len).ok_or(PacketError::Truncated)?;

    let mut next = h[6];
    let mut off = IPV6_HEADER;
    let mut is_fragment = false;
    let mut has_transport_header = true;
    // Every iteration advances `off` by at least 8 bytes and `off` never
    // exceeds the datagram length, so the walk always terminates.
    loop {
        match next {
            IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DEST_OPTS | IPV6_AUTH => {
                let e: &[u8; 2] = array_at(datagram, off).ok_or(PacketError::Truncated)?;
                let len = if next == IPV6_AUTH {
                    (usize::from(e[1]) + 2) * 4
                } else {
                    (usize::from(e[1]) + 1) * 8
                };
                if datagram.len() - off < len {
                    return Err(PacketError::Truncated);
                }
                next = e[0];
                off += len;
            }
            IPV6_FRAGMENT => {
                let e: &[u8; IPV6_FRAG_HEADER] =
                    array_at(datagram, off).ok_or(PacketError::Truncated)?;
                next = e[0];
                off += IPV6_FRAG_HEADER;
                is_fragment = true;
                if u16::from_be_bytes([e[2], e[3]]) >> 3 != 0 {
                    // Non-first fragment: what follows is fragment data.
                    has_transport_header = false;
                    break;
                }
            }
            _ => break,
        }
    }

    let mut src = [0u8; 16];
    src.copy_from_slice(&h[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&h[24..40]);
    Ok(IpLayer {
        version: IpVersion::V6,
        transport_offset: off,
        protocol: next,
        ttl: h[7],
        ip_id: 0,
        is_fragment,
        has_transport_header,
        src: IpAddr::V6(Ipv6Addr::from(src)),
        dst: IpAddr::V6(Ipv6Addr::from(dst)),
        total_len,
    })
}

/// `datagram` is the buffer cut to the IP-declared total length.
fn parse_transport(datagram: &[u8], ip: IpLayer) -> Result<PacketInfo, PacketError> {
    let t = ip.transport_offset;
    let mut info = PacketInfo {
        version: ip.version,
        ip_header_len: t,
        protocol: ip.protocol,
        ttl: ip.ttl,
        ip_id: ip.ip_id,
        is_fragment: ip.is_fragment,
        src: ip.src,
        dst: ip.dst,
        src_port: 0,
        dst_port: 0,
        transport: Transport::Other(ip.protocol),
        transport_offset: t,
        payload_offset: t,
        payload_len: datagram.len().saturating_sub(t),
        total_len: datagram.len(),
    };
    if !ip.has_transport_header {
        return Ok(info);
    }
    let decoded = match ip.protocol {
        PROTO_TCP => parse_tcp(datagram, t),
        PROTO_UDP => parse_udp(datagram, t, ip.is_fragment),
        _ => return Ok(info),
    };
    match decoded {
        Ok(l4) => {
            info.src_port = l4.src_port;
            info.dst_port = l4.dst_port;
            info.transport = l4.transport;
            info.payload_offset = l4.payload_offset;
            info.payload_len = l4.payload_len;
            Ok(info)
        }
        // A first fragment may legitimately cut the transport header; it is
        // then treated like any other fragment data.
        Err(_) if ip.is_fragment => Ok(info),
        Err(e) => Err(e),
    }
}

fn parse_tcp(datagram: &[u8], t: usize) -> Result<L4, PacketError> {
    let h: &[u8; TCP_MIN_HEADER] = array_at(datagram, t).ok_or(PacketError::Truncated)?;
    let header_len = usize::from(h[12] >> 4) * 4;
    if header_len < TCP_MIN_HEADER {
        return Err(PacketError::Malformed("TCP data offset below 5"));
    }
    let payload_offset = t + header_len;
    if payload_offset > datagram.len() {
        return Err(PacketError::Truncated);
    }
    Ok(L4 {
        src_port: u16::from_be_bytes([h[0], h[1]]),
        dst_port: u16::from_be_bytes([h[2], h[3]]),
        transport: Transport::Tcp(TcpHeader {
            seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
            flags: TcpFlags(h[13]),
            window: u16::from_be_bytes([h[14], h[15]]),
            urgent: u16::from_be_bytes([h[18], h[19]]),
            header_len,
        }),
        payload_offset,
        payload_len: datagram.len() - payload_offset,
    })
}

fn parse_udp(datagram: &[u8], t: usize, fragmented: bool) -> Result<L4, PacketError> {
    let h: &[u8; UDP_HEADER] = array_at(datagram, t).ok_or(PacketError::Truncated)?;
    let length = u16::from_be_bytes([h[4], h[5]]);
    let len = usize::from(length);
    if len < UDP_HEADER {
        return Err(PacketError::Malformed("UDP length below 8"));
    }
    let available = datagram.len() - t;
    let payload_len = if fragmented {
        // The UDP length describes the whole datagram, not this fragment.
        available - UDP_HEADER
    } else if len > available {
        return Err(PacketError::Truncated);
    } else {
        len - UDP_HEADER
    };
    Ok(L4 {
        src_port: u16::from_be_bytes([h[0], h[1]]),
        dst_port: u16::from_be_bytes([h[2], h[3]]),
        transport: Transport::Udp { length },
        payload_offset: t + UDP_HEADER,
        payload_len,
    })
}

/// Position of the End-of-Option-List option inside TCP `options`, or the
/// options length when there is none (or the options are malformed).
fn tcp_options_end(options: &[u8]) -> usize {
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        match kind {
            0 => return i,
            1 => i += 1,
            _ => match options.get(i + 1) {
                Some(&len) if len >= 2 => i += usize::from(len),
                _ => break,
            },
        }
    }
    options.len()
}

/// Appends the IPv4 options of `options` whose "copied" flag is set (RFC 791:
/// those must be repeated in every fragment) to `out`, padded with zeros to a
/// multiple of 4 bytes.
fn copy_ipv4_fragment_options(options: &[u8], out: &mut Vec<u8>) {
    let start = out.len();
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        match kind {
            0 => break,
            1 => i += 1,
            _ => {
                let Some(opt) = options
                    .get(i + 1)
                    .map(|&l| usize::from(l))
                    .filter(|&l| l >= 2)
                    .and_then(|l| options.get(i..i + l))
                else {
                    break;
                };
                if kind & 0x80 != 0 {
                    out.extend_from_slice(opt);
                }
                i += opt.len();
            }
        }
    }
    let copied = out.len() - start;
    out.resize(start + copied.div_ceil(4) * 4, 0);
}

// ----------------------------------------------------------------------
// Packet
// ----------------------------------------------------------------------

/// An owned, parsed IP packet. The buffer always holds exactly
/// `info().total_len` bytes and `info()` always describes the buffer.
#[derive(Clone, PartialEq, Eq)]
pub struct Packet {
    buf: Vec<u8>,
    info: PacketInfo,
}

impl std::fmt::Debug for Packet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Packet")
            .field("len", &self.buf.len())
            .field("info", &self.info)
            .finish()
    }
}

impl Packet {
    /// Parses `buf`, truncating it to the IP total length.
    pub fn parse(mut buf: Vec<u8>) -> Result<Self, PacketError> {
        let info = parse(&buf)?;
        buf.truncate(info.total_len);
        Ok(Self { buf, info })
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
    ///
    /// A payload that would push the packet beyond the maximum IP length
    /// (65535 bytes for IPv4, 65535 + 40 for IPv6) is truncated to fit.
    pub fn with_payload(&self, payload: &[u8]) -> Packet {
        let po = self.info.payload_offset;
        let room = self.info.version.max_total_len().saturating_sub(po);
        let payload = payload.get(..room).unwrap_or(payload);
        let mut buf = Vec::with_capacity(po + payload.len());
        buf.extend_from_slice(&self.buf[..po]);
        buf.extend_from_slice(payload);
        let mut p = Packet {
            buf,
            info: self.info,
        };
        p.sync_lengths();
        p.recompute_checksums();
        p
    }

    /// TCP only: a segment carrying `payload[start..end]` of this packet.
    /// `seq` becomes `seq + start` (wrapping). FIN is kept only on the segment
    /// that ends at the original payload end; PSH is kept only on that last
    /// segment as well. Errors with [`PacketError::Invalid`] for non-TCP packets
    /// or `start >= end` / `end > payload_len`.
    ///
    /// IP fragments are rejected as well. All other header fields (IPv4 ID
    /// included) are copied unchanged; lengths and checksums are updated.
    pub fn tcp_segment(&self, start: usize, end: usize) -> Result<Packet, PacketError> {
        let Some(tcp) = self.info.tcp().copied() else {
            return Err(PacketError::Invalid("not a TCP packet"));
        };
        if self.info.is_fragment {
            return Err(PacketError::Invalid("cannot segment an IP fragment"));
        }
        if start >= end || end > self.info.payload_len {
            return Err(PacketError::Invalid(
                "segment range is empty or out of bounds",
            ));
        }
        let po = self.info.payload_offset;
        let mut buf = Vec::with_capacity(po + (end - start));
        buf.extend_from_slice(&self.buf[..po]);
        buf.extend_from_slice(&self.buf[po + start..po + end]);

        let seq = tcp.seq.wrapping_add(start as u32);
        let flags = if end == self.info.payload_len {
            tcp.flags
        } else {
            tcp.flags.with(TcpFlags::FIN | TcpFlags::PSH, false)
        };
        let t = self.info.transport_offset;
        put(&mut buf, t + 4, &seq.to_be_bytes());
        put(&mut buf, t + 13, &[flags.0]);

        let mut info = self.info;
        info.transport = Transport::Tcp(TcpHeader { seq, flags, ..tcp });
        let mut p = Packet { buf, info };
        p.sync_lengths();
        p.recompute_checksums();
        Ok(p)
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
    ///
    /// Details: IPv4 fragments have DF cleared; the second fragment only
    /// repeats the IP options whose "copied" flag is set. For IPv6, "IP
    /// payload" means the fragmentable part (everything after the IPv6
    /// header and any Hop-by-Hop / Routing headers), which for a packet
    /// without extension headers is exactly transport header + payload.
    pub fn ip_fragment(&self, offset: usize) -> Result<[Packet; 2], PacketError> {
        if self.info.is_fragment {
            return Err(PacketError::Invalid("packet is already fragmented"));
        }
        let (data_start, next_header_at) = match self.info.version {
            IpVersion::V4 => (self.info.ip_header_len, 0),
            IpVersion::V6 => self.ipv6_unfragmentable(),
        };
        let data = &self.buf[data_start..];
        let off = offset & !7;
        if off < 8 || off > data.len().saturating_sub(8) {
            return Err(PacketError::Invalid(
                "fragment offset must leave at least 8 bytes in each fragment",
            ));
        }
        let (mut f1, mut f2) = match self.info.version {
            IpVersion::V4 => self.ipv4_fragment_headers(off),
            IpVersion::V6 => self.ipv6_fragment_headers(data_start, next_header_at, off)?,
        };
        let (h1, h2) = (f1.len(), f2.len());
        f1.extend_from_slice(&data[..off]);
        f2.extend_from_slice(&data[off..]);

        // Patch in the transport checksum of the complete datagram. The
        // stored one may be stale (e.g. NIC checksum offload).
        if let Some((field, value)) = self.transport_checksum_to_store() {
            for (i, byte) in value.to_be_bytes().into_iter().enumerate() {
                let Some(d) = (field + i).checked_sub(data_start) else {
                    continue;
                };
                if d < off {
                    put(&mut f1, h1 + d, &[byte]);
                } else {
                    put(&mut f2, h2 + d - off, &[byte]);
                }
            }
        }

        let version = self.info.version;
        finalize_fragment(&mut f1, version);
        finalize_fragment(&mut f2, version);
        Ok([Packet::parse(f1)?, Packet::parse(f2)?])
    }

    // ------------------------------------------------------------------
    // In-place mutators. Each keeps `info()` in sync and re-computes the
    // affected checksums before returning.
    // ------------------------------------------------------------------

    pub fn set_ttl(&mut self, ttl: u8) {
        match self.info.version {
            IpVersion::V4 => {
                put(&mut self.buf, 8, &[ttl]);
                self.recompute_ipv4_header_checksum();
            }
            // The hop limit is not part of any checksum.
            IpVersion::V6 => put(&mut self.buf, 7, &[ttl]),
        }
        self.info.ttl = ttl;
    }
    /// No-op for IPv6.
    pub fn set_ip_id(&mut self, id: u16) {
        if self.info.version == IpVersion::V4 {
            put16(&mut self.buf, 4, id);
            self.info.ip_id = id;
            self.recompute_ipv4_header_checksum();
        }
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_seq(&mut self, seq: u32) {
        let Transport::Tcp(h) = &mut self.info.transport else {
            return;
        };
        h.seq = seq;
        self.write_covered(self.info.transport_offset + 4, &seq.to_be_bytes());
        self.refresh_transport_checksum();
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_ack(&mut self, ack: u32) {
        let Transport::Tcp(h) = &mut self.info.transport else {
            return;
        };
        h.ack = ack;
        self.write_covered(self.info.transport_offset + 8, &ack.to_be_bytes());
        self.refresh_transport_checksum();
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_flags(&mut self, flags: TcpFlags) {
        let Transport::Tcp(h) = &mut self.info.transport else {
            return;
        };
        h.flags = flags;
        // Rewrite the whole (aligned) data-offset/flags word so incremental
        // checksum updates stay word aligned.
        let at = self.info.transport_offset + 12;
        let word = [self.buf.get(at).copied().unwrap_or_default(), flags.0];
        self.write_covered(at, &word);
        self.refresh_transport_checksum();
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_window(&mut self, window: u16) {
        let Transport::Tcp(h) = &mut self.info.transport else {
            return;
        };
        h.window = window;
        self.write_covered(self.info.transport_offset + 14, &window.to_be_bytes());
        self.refresh_transport_checksum();
    }
    /// Rewrites source address and port. The address family must match the
    /// packet, otherwise [`PacketError::Invalid`]. Port is ignored for
    /// protocols without ports.
    pub fn set_src(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        self.set_endpoint(addr, true)
    }
    /// Rewrites destination address and port (same rules as [`Self::set_src`]).
    pub fn set_dst(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        self.set_endpoint(addr, false)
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
    ///
    /// The option is placed before an End-of-Option-List marker if the
    /// existing options contain one (anything after it would be ignored by
    /// the receiver). IP fragments and packets that would exceed the maximum
    /// IP length are rejected with [`PacketError::Invalid`].
    pub fn add_tcp_md5_option(&mut self) -> Result<(), PacketError> {
        const GROWTH: usize = 20;
        let Some(tcp) = self.info.tcp().copied() else {
            return Err(PacketError::Invalid("not a TCP packet"));
        };
        if self.info.is_fragment {
            return Err(PacketError::Invalid(
                "cannot add TCP options to an IP fragment",
            ));
        }
        let header_len = tcp.header_len + GROWTH;
        if header_len > TCP_MAX_HEADER {
            return Err(PacketError::Invalid("TCP header would exceed 60 bytes"));
        }
        if self.buf.len() + GROWTH > self.info.version.max_total_len() {
            return Err(PacketError::Invalid(
                "packet would exceed the maximum IP length",
            ));
        }

        let t = self.info.transport_offset;
        let options = &self.buf[t + TCP_MIN_HEADER..t + tcp.header_len];
        let insert_at = t + TCP_MIN_HEADER + tcp_options_end(options);

        let mut option = [0u8; GROWTH];
        option[0] = 19; // TCP-MD5 signature (RFC 2385)
        option[1] = 18;
        SplitMix64::new(fresh_random()).fill(&mut option[2..18]);
        option[18] = 1; // NOP
        option[19] = 1; // NOP

        let old_len = self.buf.len();
        self.buf.resize(old_len + GROWTH, 0);
        self.buf.copy_within(insert_at..old_len, insert_at + GROWTH);
        put(&mut self.buf, insert_at, &option);

        let reserved = self.buf.get(t + 12).map_or(0, |b| b & 0x0F);
        put(
            &mut self.buf,
            t + 12,
            &[(((header_len / 4) as u8) << 4) | reserved],
        );
        self.info.transport = Transport::Tcp(TcpHeader { header_len, ..tcp });
        self.info.payload_offset += GROWTH;
        self.sync_lengths();
        self.recompute_checksums();
        Ok(())
    }

    /// Recomputes the IPv4 header checksum and the TCP/UDP checksum.
    ///
    /// For IP fragments only the IPv4 header checksum is recomputed: the
    /// transport checksum covers the whole datagram and cannot be derived
    /// from one fragment.
    pub fn recompute_checksums(&mut self) {
        self.resync_undecoded_fragment();
        self.recompute_ipv4_header_checksum();
        self.recompute_transport_checksum();
    }

    /// Deliberately breaks the TCP/UDP checksum ("badsum" fooling). Must be
    /// called after any other mutation. For UDP never produces 0 (which would
    /// mean "no checksum" on IPv4).
    ///
    /// The stored value is the correct checksum XOR `0x5555` (`0xAAAA` if
    /// that would be 0 for UDP), which is never ones-complement-equivalent to
    /// the correct one. For a first fragment the stored value is used as the
    /// reference instead; packets without a TCP/UDP header are unchanged.
    pub fn corrupt_transport_checksum(&mut self) {
        let Some((field, is_udp)) = self.checksum_field() else {
            return;
        };
        let correct = match self.compute_transport_checksum() {
            Some((_, raw, _)) => raw,
            None => rd16(&self.buf, field),
        };
        let mut bad = correct ^ 0x5555;
        if is_udp && bad == 0 {
            bad = correct ^ 0xAAAA;
        }
        put16(&mut self.buf, field, bad);
    }

    /// True when the IPv4 header checksum (if any) and transport checksum are
    /// valid. Intended for tests and diagnostics.
    ///
    /// A UDP checksum of 0 is accepted on IPv4 ("no checksum") but not on
    /// IPv6, where it is mandatory. The transport checksum of fragments is
    /// not checked.
    pub fn verify_checksums(&self) -> bool {
        if self.info.version == IpVersion::V4 {
            match self.buf.get(..self.info.ip_header_len) {
                Some(h) if checksum::internet_checksum(h) == 0 => {}
                _ => return false,
            }
        }
        if self.info.is_fragment {
            return true;
        }
        let Some((field, is_udp)) = self.checksum_field() else {
            return true;
        };
        if is_udp && rd16(&self.buf, field) == 0 {
            return self.info.version == IpVersion::V4;
        }
        let Some(segment) = self.transport_segment() else {
            return false;
        };
        let acc = pseudo_sum(
            &self.buf,
            self.info.version,
            self.info.protocol,
            segment.len(),
        );
        checksum::fold(checksum::sum(acc, segment)) == 0
    }
}

// Private helpers.
impl Packet {
    /// Rewrites the IP length fields (and the UDP length of an unfragmented
    /// UDP packet) from the buffer length and updates `info` accordingly.
    /// Callers guarantee the buffer fits the IP length limits and that the
    /// payload extends to the end of the buffer.
    fn sync_lengths(&mut self) {
        let total = self.buf.len();
        match self.info.version {
            IpVersion::V4 => put16(&mut self.buf, 2, total as u16),
            IpVersion::V6 => put16(&mut self.buf, 4, total.saturating_sub(IPV6_HEADER) as u16),
        }
        self.info.total_len = total;
        self.info.payload_len = total - self.info.payload_offset;
        if !self.info.is_fragment {
            if let Transport::Udp { length } = &mut self.info.transport {
                let t = self.info.transport_offset;
                *length = (total - t) as u16;
                put16(&mut self.buf, t + 4, *length);
            }
        }
    }

    /// A first fragment whose TCP/UDP header could not be decoded reports its
    /// would-be header bytes as payload; once those bytes change (through
    /// [`Self::with_payload`] or [`Self::payload_mut`]) the header may become
    /// decodable, so `info` is re-derived. This only re-parses headers and
    /// only ever runs for such fragments.
    fn resync_undecoded_fragment(&mut self) {
        if self.info.is_fragment
            && matches!(self.info.transport, Transport::Other(PROTO_TCP | PROTO_UDP))
        {
            if let Ok(info) = parse(&self.buf) {
                self.info = info;
            }
        }
    }

    /// Absolute offset of the transport checksum field and whether it is UDP.
    fn checksum_field(&self) -> Option<(usize, bool)> {
        match self.info.transport {
            Transport::Tcp(_) => Some((self.info.transport_offset + TCP_CHECKSUM_AT, false)),
            Transport::Udp { .. } => Some((self.info.transport_offset + UDP_CHECKSUM_AT, true)),
            Transport::Other(_) => None,
        }
    }

    /// Bytes covered by the transport checksum (header + payload).
    fn transport_segment(&self) -> Option<&[u8]> {
        self.buf
            .get(self.info.transport_offset..self.info.payload_offset + self.info.payload_len)
    }

    /// Correct transport checksum of an unfragmented TCP/UDP packet as
    /// `(field offset, folded checksum, is_udp)`, computed as if the field
    /// were zero. The UDP `0 -> 0xFFFF` substitution is not applied yet.
    fn compute_transport_checksum(&self) -> Option<(usize, u16, bool)> {
        if self.info.is_fragment {
            return None;
        }
        let (field, is_udp) = self.checksum_field()?;
        let segment = self.transport_segment()?;
        let rel = field - self.info.transport_offset;
        let mut acc = pseudo_sum(
            &self.buf,
            self.info.version,
            self.info.protocol,
            segment.len(),
        );
        // `rel` is even, so both halves keep their word alignment.
        acc = checksum::sum(acc, segment.get(..rel)?);
        acc = checksum::sum(acc, segment.get(rel + 2..)?);
        Some((field, checksum::fold(acc), is_udp))
    }

    /// Correct transport checksum ready to be stored: `(field, value)`.
    fn transport_checksum_to_store(&self) -> Option<(usize, u16)> {
        self.compute_transport_checksum()
            .map(|(field, raw, is_udp)| (field, if is_udp && raw == 0 { 0xFFFF } else { raw }))
    }

    fn recompute_transport_checksum(&mut self) {
        if let Some((field, value)) = self.transport_checksum_to_store() {
            put16(&mut self.buf, field, value);
        }
    }

    /// Full transport checksum refresh after a field change; fragments were
    /// already handled incrementally by [`Self::write_covered`].
    fn refresh_transport_checksum(&mut self) {
        if !self.info.is_fragment {
            self.recompute_transport_checksum();
        }
    }

    fn recompute_ipv4_header_checksum(&mut self) {
        if self.info.version != IpVersion::V4 {
            return;
        }
        let ihl = self.info.ip_header_len;
        put16(&mut self.buf, 10, 0);
        let value = checksum::internet_checksum(self.buf.get(..ihl).unwrap_or_default());
        put16(&mut self.buf, 10, value);
    }

    /// Writes `bytes` (an even-length, word-aligned region of the TCP/UDP
    /// header or of the pseudo header, at most 16 bytes) at `at`.
    ///
    /// For a first fragment that carries the transport checksum, the checksum
    /// is adjusted incrementally since it covers data in other fragments. For
    /// unfragmented packets the caller recomputes it afterwards.
    fn write_covered(&mut self, at: usize, bytes: &[u8]) {
        debug_assert!(bytes.len() <= 16 && bytes.len() % 2 == 0);
        let field = if self.info.is_fragment {
            self.checksum_field()
        } else {
            None
        };
        let Some((field, is_udp)) = field else {
            put(&mut self.buf, at, bytes);
            return;
        };
        let n = bytes.len().min(16);
        let mut old = [0u8; 16];
        if let Some(src) = self.buf.get(at..at + n) {
            old[..n].copy_from_slice(src);
        }
        put(&mut self.buf, at, &bytes[..n]);
        let stored = rd16(&self.buf, field);
        if is_udp && stored == 0 && self.info.version == IpVersion::V4 {
            // UDP over IPv4 without checksum: keep it disabled.
            return;
        }
        let mut value = checksum::update(stored, &old[..n], &bytes[..n]);
        if is_udp && value == 0 {
            value = 0xFFFF;
        }
        put16(&mut self.buf, field, value);
    }

    fn set_endpoint(&mut self, addr: SocketAddr, source: bool) -> Result<(), PacketError> {
        match (self.info.version, addr.ip()) {
            (IpVersion::V4, IpAddr::V4(a)) => {
                self.write_covered(if source { 12 } else { 16 }, &a.octets());
            }
            (IpVersion::V6, IpAddr::V6(a)) => {
                self.write_covered(if source { 8 } else { 24 }, &a.octets());
            }
            _ => {
                return Err(PacketError::Invalid(
                    "address family does not match the packet",
                ));
            }
        }
        let has_ports = !matches!(self.info.transport, Transport::Other(_));
        if has_ports {
            let at = self.info.transport_offset + if source { 0 } else { 2 };
            self.write_covered(at, &addr.port().to_be_bytes());
        }
        let port = if has_ports { addr.port() } else { 0 };
        if source {
            self.info.src = addr.ip();
            self.info.src_port = port;
        } else {
            self.info.dst = addr.ip();
            self.info.dst_port = port;
        }
        self.recompute_ipv4_header_checksum();
        self.refresh_transport_checksum();
        Ok(())
    }

    /// IPv6: end of the unfragmentable part (IPv6 header plus everything up
    /// to and including the last Hop-by-Hop / Routing header, RFC 8200
    /// section 4.5) and the offset of the Next Header byte that names the
    /// first fragmentable header.
    fn ipv6_unfragmentable(&self) -> (usize, usize) {
        let b = &self.buf;
        let mut next = b.get(6).copied().unwrap_or_default();
        let mut off = IPV6_HEADER;
        let (mut unfrag_end, mut next_header_at) = (IPV6_HEADER, 6);
        while off < self.info.transport_offset {
            let Some(&[nh, len]) = array_at::<2>(b, off) else {
                break;
            };
            let len = match next {
                IPV6_HOP_BY_HOP | IPV6_ROUTING | IPV6_DEST_OPTS => (usize::from(len) + 1) * 8,
                IPV6_AUTH => (usize::from(len) + 2) * 4,
                _ => break,
            };
            if matches!(next, IPV6_HOP_BY_HOP | IPV6_ROUTING) {
                unfrag_end = off + len;
                next_header_at = off;
            }
            next = nh;
            off += len;
        }
        (unfrag_end, next_header_at)
    }

    /// Headers of the two IPv4 fragments (lengths/checksum filled in later).
    fn ipv4_fragment_headers(&self, off: usize) -> (Vec<u8>, Vec<u8>) {
        let ihl = self.info.ip_header_len;
        let id = if self.info.ip_id != 0 {
            self.info.ip_id
        } else {
            nonzero_u16()
        };
        let reserved = rd16(&self.buf, 6) & IPV4_FLAG_RESERVED;
        let rest = self.buf.len() - ihl - off;

        let mut h1 = Vec::with_capacity(ihl + off);
        h1.extend_from_slice(&self.buf[..ihl]);
        put16(&mut h1, 4, id);
        put16(&mut h1, 6, reserved | IPV4_FLAG_MF);

        let mut h2 = Vec::with_capacity(ihl + rest);
        h2.extend_from_slice(&self.buf[..IPV4_MIN_HEADER]);
        copy_ipv4_fragment_options(&self.buf[IPV4_MIN_HEADER..ihl], &mut h2);
        let ihl2 = h2.len();
        put(&mut h2, 0, &[0x40 | (ihl2 / 4) as u8]);
        put16(&mut h2, 4, id);
        put16(&mut h2, 6, reserved | (off / 8) as u16);
        (h1, h2)
    }

    /// Headers of the two IPv6 fragments: unfragmentable part with the
    /// chaining byte pointing at a new Fragment header.
    fn ipv6_fragment_headers(
        &self,
        unfrag_end: usize,
        next_header_at: usize,
        off: usize,
    ) -> Result<(Vec<u8>, Vec<u8>), PacketError> {
        let data_len = self.buf.len() - unfrag_end;
        let max = IpVersion::V6.max_total_len();
        if unfrag_end + IPV6_FRAG_HEADER + off.max(data_len - off) > max {
            return Err(PacketError::Invalid(
                "fragment would exceed the maximum IPv6 length",
            ));
        }
        let first_fragmentable = self.buf.get(next_header_at).copied().unwrap_or_default();
        let ident = nonzero_u32().to_be_bytes();
        let build = |frag_field: u16, data: usize| {
            let mut h = Vec::with_capacity(unfrag_end + IPV6_FRAG_HEADER + data);
            h.extend_from_slice(&self.buf[..unfrag_end]);
            put(&mut h, next_header_at, &[IPV6_FRAGMENT]);
            let field = frag_field.to_be_bytes();
            h.extend_from_slice(&[first_fragmentable, 0, field[0], field[1]]);
            h.extend_from_slice(&ident);
            h
        };
        // Fragment offset in 8-octet units in the upper 13 bits, M flag in bit 0.
        let h1 = build(1, off);
        let h2 = build(((off / 8) as u16) << 3, data_len - off);
        Ok((h1, h2))
    }
}

/// Writes the IP length fields (and IPv4 header checksum) of a freshly
/// assembled fragment.
fn finalize_fragment(buf: &mut [u8], version: IpVersion) {
    let total = buf.len();
    match version {
        IpVersion::V4 => {
            put16(buf, 2, total as u16);
            put16(buf, 10, 0);
            let ihl = usize::from(buf.first().map_or(0, |b| b & 0x0F)) * 4;
            let value = checksum::internet_checksum(buf.get(..ihl).unwrap_or_default());
            put16(buf, 10, value);
        }
        IpVersion::V6 => put16(buf, 4, total.saturating_sub(IPV6_HEADER) as u16),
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
            FlowKey {
                protocol: info.protocol,
                local: info.src_socket(),
                remote: info.dst_socket(),
            }
        } else {
            FlowKey {
                protocol: info.protocol,
                local: info.dst_socket(),
                remote: info.src_socket(),
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_options_end_finds_eol() {
        assert_eq!(tcp_options_end(&[]), 0);
        assert_eq!(tcp_options_end(&[1, 1, 1, 1]), 4);
        assert_eq!(tcp_options_end(&[2, 4, 5, 0xb4, 0, 0, 0, 0]), 4);
        assert_eq!(tcp_options_end(&[1, 0, 0, 0]), 1);
        // Malformed length: no EOL can be located, append at the end.
        assert_eq!(tcp_options_end(&[8, 1, 0, 0]), 4);
        assert_eq!(tcp_options_end(&[8]), 1);
        // Option length running past the end.
        assert_eq!(tcp_options_end(&[8, 10, 0, 0]), 4);
    }

    #[test]
    fn ipv4_fragment_options_only_copied_ones() {
        // NOP, Record Route (7, not copied, len 7), Security (130, copied, len 4), EOL.
        let opts = [1, 7, 7, 4, 0, 0, 0, 0, 130, 4, 0xAA, 0xBB, 0, 0, 0, 0];
        let mut out = Vec::new();
        copy_ipv4_fragment_options(&opts, &mut out);
        assert_eq!(out, vec![130, 4, 0xAA, 0xBB]);

        // Copied option of odd length is zero padded to 4 bytes.
        let mut out = vec![0xEE];
        copy_ipv4_fragment_options(&[0x83, 3, 9, 0], &mut out);
        assert_eq!(out, vec![0xEE, 0x83, 3, 9, 0]);

        // Malformed length stops the scan without panicking.
        let mut out = Vec::new();
        copy_ipv4_fragment_options(&[0x83, 1, 0, 0], &mut out);
        assert!(out.is_empty());
        copy_ipv4_fragment_options(&[0x83, 40], &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn fresh_random_values_differ() {
        let a = fresh_random();
        let b = fresh_random();
        assert_ne!(a, b);
        for _ in 0..1000 {
            assert_ne!(nonzero_u16(), 0);
            assert_ne!(nonzero_u32(), 0);
        }
    }

    #[test]
    fn array_at_bounds() {
        let b = [1u8, 2, 3];
        assert_eq!(array_at::<2>(&b, 1), Some(&[2, 3]));
        assert_eq!(array_at::<2>(&b, 2), None);
        assert_eq!(array_at::<2>(&b, usize::MAX), None);
        assert_eq!(rd16(&b, 0), 0x0102);
        assert_eq!(rd16(&b, 5), 0);
    }
}
