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
//!
//! Fragments are a special case throughout: the transport checksum of a
//! fragment covers the whole reassembled datagram, which a single fragment
//! cannot see, so mutators leave it untouched on fragments.

use std::net::{IpAddr, SocketAddr};

pub mod builder;
pub mod checksum;
mod fragment;
mod parse;

pub use builder::{TcpPacketBuilder, UdpPacketBuilder};

/// IP protocol number for TCP.
pub const PROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const PROTO_UDP: u8 = 17;

/// Largest packet an IP length field can describe: IPv4's total length
/// counts the whole packet. See [`MAX_PACKET_LEN_V6`].
pub const MAX_PACKET_LEN: usize = 65535;
/// Largest IPv6 packet: its payload length leaves out the 40-byte fixed
/// header, so it can be 40 bytes longer than [`MAX_PACKET_LEN`]. WinDivert
/// hands such packets over too.
pub const MAX_PACKET_LEN_V6: usize = 40 + 65535;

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

/// Parses an IP packet without allocating.
///
/// Fails with [`PacketError::Truncated`] when declared lengths exceed the
/// buffer, and with [`PacketError::Malformed`] for impossible header values
/// (IHL < 5, TCP data offset < 5, UDP length < 8, ...). Trailing bytes beyond
/// the IP total length are ignored (`total_len` reports the declared length).
///
/// A first fragment whose transport header is cut short is reported with
/// [`Transport::Other`] rather than as an error, because that is legal on the
/// wire; later fragments are always [`Transport::Other`].
pub fn parse(buf: &[u8]) -> Result<PacketInfo, PacketError> {
    parse::parse(buf)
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
    pub fn parse(mut buf: Vec<u8>) -> Result<Self, PacketError> {
        let info = parse::parse(&buf)?;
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
    /// # Panics
    ///
    /// If the resulting packet would exceed what its IP length field can
    /// describe ([`MAX_PACKET_LEN`], [`MAX_PACKET_LEN_V6`]); a payload no
    /// longer than the current one always fits. Code that handles packets
    /// from the network uses [`Self::try_with_payload`].
    pub fn with_payload(&self, payload: &[u8]) -> Packet {
        self.try_with_payload(payload).expect("packet with the new payload exceeds the IP length limit")
    }

    /// Fallible [`Self::with_payload`]: [`PacketError::Invalid`] instead of a
    /// panic when the packet would be too long for its IP length field. Code
    /// that builds packets from network-sized inputs (fakes, segments) uses
    /// this.
    pub fn try_with_payload(&self, payload: &[u8]) -> Result<Packet, PacketError> {
        let headers = self.info.payload_offset;
        if headers + payload.len() > self.max_len() {
            return Err(PacketError::Invalid("packet would exceed the IP length limit"));
        }
        let mut buf = Vec::with_capacity(headers + payload.len());
        buf.extend_from_slice(&self.buf[..headers]);
        buf.extend_from_slice(payload);
        let mut info = self.info;
        info.payload_len = payload.len();
        info.total_len = buf.len();
        let mut packet = Packet { buf, info };
        packet.write_lengths()?;
        packet.recompute_checksums();
        Ok(packet)
    }

    /// TCP only: a segment carrying `payload[start..end]` of this packet.
    /// `seq` becomes `seq + start` (wrapping). FIN is kept only on the segment
    /// that ends at the original payload end; PSH is kept only on that last
    /// segment as well. URG is kept only on the segment that carries the
    /// urgent byte (the one before the urgent pointer, as BSD and Windows
    /// read it), with the pointer rebased onto it, or on the last segment
    /// when the pointer reaches past the payload; elsewhere it is cleared
    /// and the pointer zeroed. Errors with [`PacketError::Invalid`] for
    /// non-TCP packets or `start >= end` / `end > payload_len`.
    pub fn tcp_segment(&self, start: usize, end: usize) -> Result<Packet, PacketError> {
        let Transport::Tcp(header) = self.info.transport else {
            return Err(PacketError::Invalid("not a TCP packet"));
        };
        if self.info.is_fragment {
            return Err(PacketError::Invalid("cannot segment an IP fragment"));
        }
        if start >= end || end > self.info.payload_len {
            return Err(PacketError::Invalid("segment range is empty or exceeds the payload"));
        }
        let mut segment = self.try_with_payload(&self.payload()[start..end])?;
        let last = end == self.info.payload_len;
        let mut flags = if last { header.flags } else { header.flags.with(TcpFlags::FIN | TcpFlags::PSH, false) };
        let pointer = usize::from(header.urgent);
        let urgent_here = (start < pointer && pointer <= end) || (last && pointer > end);
        let urgent = if header.flags.contains(TcpFlags::URG) && urgent_here {
            (pointer - start) as u16
        } else {
            flags = flags.with(TcpFlags::URG, false);
            0
        };
        segment.update_tcp(|h| {
            h.seq = header.seq.wrapping_add(start as u32);
            h.flags = flags;
            h.urgent = urgent;
        });
        Ok(segment)
    }

    /// Where the fragmentable part of the packet starts, from which
    /// [`Packet::ip_fragment`] counts its `offset`: behind the headers that
    /// every fragment repeats. IPv4: the IP header. IPv6: the fixed header
    /// and the extension headers that nodes on the way process (RFC 8200
    /// §4.5: Hop-by-Hop Options, a Routing header and the Destination
    /// Options in front of it). Extension headers past those (Destination
    /// Options for the final destination, an Authentication header) belong
    /// to the fragmentable part, ahead of the transport header, which is why
    /// this can be less than [`PacketInfo::transport_offset`]. None when the
    /// IPv6 header chain runs past the packet.
    pub fn fragmentable_offset(&self) -> Option<usize> {
        match self.info.version {
            IpVersion::V4 => Some(self.info.ip_header_len),
            IpVersion::V6 => fragment::v6_per_fragment(&self.buf).ok().map(|(_, end)| end),
        }
    }

    /// IP-level fragmentation into exactly two fragments.
    ///
    /// `offset` counts bytes of the fragmentable part (see
    /// [`Packet::fragmentable_offset`]: the IP payload, transport header
    /// included, less the IPv6 extension headers that every fragment
    /// repeats) that go into the first fragment; it is rounded **down** to a
    /// multiple of 8 and must leave at least 8 bytes in each fragment,
    /// otherwise [`PacketError::Invalid`]. IPv4: MF/offset fields, same IP
    /// ID on both fragments (if the original ID is 0 a non-zero one is
    /// chosen). IPv6: a Fragment extension header is inserted with a fresh
    /// identification. The transport checksum is computed over the whole
    /// datagram before splitting. Already-fragmented packets are rejected.
    ///
    /// IPv4 options without the "copied" bit stay in the first fragment only
    /// (RFC 791); IPv6 hop-by-hop and routing headers (and destination
    /// options in front of a routing header) form the unfragmentable part
    /// and are repeated in both fragments (RFC 8200).
    ///
    /// A cut inside the transport header is allowed (tests build such tiny
    /// fragments, RFC 1858), but a caller that sends fragments should keep
    /// the whole header in the first one: many firewalls drop the others.
    pub fn ip_fragment(&self, offset: usize) -> Result<[Packet; 2], PacketError> {
        if self.info.is_fragment {
            return Err(PacketError::Invalid("packet is already fragmented"));
        }
        let mut whole = self.clone();
        whole.recompute_checksums();
        match whole.info.version {
            IpVersion::V4 => fragment::split_v4(&whole.buf, whole.info.ip_header_len, offset),
            IpVersion::V6 => fragment::split_v6(&whole.buf, offset),
        }
    }

    // ------------------------------------------------------------------
    // In-place mutators. Each keeps `info()` in sync and re-computes the
    // affected checksums before returning.
    // ------------------------------------------------------------------

    pub fn set_ttl(&mut self, ttl: u8) {
        match self.info.version {
            IpVersion::V4 => self.buf[8] = ttl,
            IpVersion::V6 => self.buf[7] = ttl,
        }
        self.info.ttl = ttl;
        self.recompute_ip_checksum();
    }
    /// No-op for IPv6.
    pub fn set_ip_id(&mut self, id: u16) {
        if self.info.version == IpVersion::V4 {
            self.put_u16(4, id);
            self.info.ip_id = id;
            self.recompute_ip_checksum();
        }
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_seq(&mut self, seq: u32) {
        self.update_tcp(|h| h.seq = seq);
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_ack(&mut self, ack: u32) {
        self.update_tcp(|h| h.ack = ack);
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_flags(&mut self, flags: TcpFlags) {
        self.update_tcp(|h| h.flags = flags);
    }
    /// No-op for non-TCP packets.
    pub fn set_tcp_window(&mut self, window: u16) {
        self.update_tcp(|h| h.window = window);
    }
    /// Rewrites source address and port. The address family must match the
    /// packet, otherwise [`PacketError::Invalid`]. Port is ignored for
    /// protocols without ports.
    pub fn set_src(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        let range = self.address_range(addr.ip(), true)?;
        write_ip(&mut self.buf[range], addr.ip());
        self.info.src = addr.ip();
        if self.has_ports() {
            self.put_u16(self.info.transport_offset, addr.port());
            self.info.src_port = addr.port();
        }
        self.recompute_checksums();
        Ok(())
    }
    /// Rewrites destination address and port (same rules as [`Self::set_src`]).
    pub fn set_dst(&mut self, addr: SocketAddr) -> Result<(), PacketError> {
        let range = self.address_range(addr.ip(), false)?;
        write_ip(&mut self.buf[range], addr.ip());
        self.info.dst = addr.ip();
        if self.has_ports() {
            self.put_u16(self.info.transport_offset + 2, addr.port());
            self.info.dst_port = addr.port();
        }
        self.recompute_checksums();
        Ok(())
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
    /// The NOPs come first so the option ends on a 4-byte boundary. An
    /// End-of-Option-List already present is turned into NOPs, otherwise the
    /// new option would sit behind it and be ignored by the receiver.
    pub fn add_tcp_md5_option(&mut self) -> Result<(), PacketError> {
        let Transport::Tcp(mut header) = self.info.transport else {
            return Err(PacketError::Invalid("not a TCP packet"));
        };
        if self.info.is_fragment {
            return Err(PacketError::Invalid("cannot add TCP options to an IP fragment"));
        }
        const OPTION_LEN: usize = 20;
        if header.header_len + OPTION_LEN > 60 {
            return Err(PacketError::Invalid("TCP header would exceed 60 bytes"));
        }
        if self.buf.len() + OPTION_LEN > self.max_len() {
            return Err(PacketError::Invalid("packet would exceed the IP length limit"));
        }

        let t = self.info.transport_offset;
        let options_end = t + header.header_len;
        neutralize_end_of_options(&mut self.buf[t + 20..options_end]);

        let mut option = [0u8; OPTION_LEN];
        option[..4].copy_from_slice(&[1, 1, 19, 18]);
        SplitMix64::new(random_u64()).fill(&mut option[4..]);
        self.buf.splice(options_end..options_end, option);

        header.header_len += OPTION_LEN;
        self.buf[t + 12] = (self.buf[t + 12] & 0x0f) | (((header.header_len / 4) as u8) << 4);
        self.info.transport = Transport::Tcp(header);
        self.info.payload_offset += OPTION_LEN;
        self.info.total_len += OPTION_LEN;
        self.write_lengths()?;
        self.recompute_checksums();
        Ok(())
    }

    /// TCP only: TSval of the Timestamps option (kind 8, RFC 7323), if the
    /// header carries one.
    pub fn tcp_timestamp(&self) -> Option<u32> {
        let at = self.timestamp_offset()?;
        Some(u32::from_be_bytes([self.buf[at], self.buf[at + 1], self.buf[at + 2], self.buf[at + 3]]))
    }

    /// TCP only: rewrites TSval of the Timestamps option and fixes the
    /// checksum. [`PacketError::Invalid`] when there is no such option.
    pub fn set_tcp_timestamp(&mut self, tsval: u32) -> Result<(), PacketError> {
        let at = self.timestamp_offset().ok_or(PacketError::Invalid("no TCP timestamp option"))?;
        self.put_u32(at, tsval);
        self.recompute_transport_checksum();
        Ok(())
    }

    /// Offset of TSval inside the buffer.
    fn timestamp_offset(&self) -> Option<usize> {
        let Transport::Tcp(header) = self.info.transport else { return None };
        let start = self.info.transport_offset + 20;
        let end = self.info.transport_offset + header.header_len;
        let mut i = start;
        while i < end {
            match self.buf[i] {
                0 => return None,
                1 => i += 1,
                kind => {
                    let len = usize::from(*self.buf.get(i + 1)?);
                    if len < 2 || i + len > end {
                        return None;
                    }
                    if kind == 8 && len == 10 {
                        return Some(i + 2);
                    }
                    i += len;
                }
            }
        }
        None
    }

    /// Recomputes the IPv4 header checksum and the TCP/UDP checksum.
    ///
    /// The transport checksum of a fragment is left as is: it covers the
    /// whole datagram, which a single fragment does not contain.
    pub fn recompute_checksums(&mut self) {
        self.recompute_ip_checksum();
        self.recompute_transport_checksum();
    }

    /// Deliberately breaks the TCP/UDP checksum ("badsum" fooling). Must be
    /// called after any other mutation. For UDP never produces 0 (which would
    /// mean "no checksum" on IPv4).
    pub fn corrupt_transport_checksum(&mut self) {
        let Some(at) = self.checksum_field() else { return };
        let old = u16::from_be_bytes([self.buf[at], self.buf[at + 1]]);
        // XOR with a constant other than 0xffff can never turn a checksum
        // into its ones-complement twin (0x0000 <-> 0xffff), so the result
        // is always invalid rather than an equivalent encoding.
        let mut bad = old ^ 0x5a5a;
        if bad == 0 && self.info.is_udp() {
            bad = old ^ 0xa5a5;
        }
        self.put_u16(at, bad);
    }

    /// True when the IPv4 header checksum (if any) and transport checksum are
    /// valid. Intended for tests and diagnostics.
    pub fn verify_checksums(&self) -> bool {
        if self.info.version == IpVersion::V4 && checksum::internet_checksum(&self.buf[..self.info.ip_header_len]) != 0
        {
            return false;
        }
        if self.info.is_fragment {
            return true;
        }
        let Some(at) = self.checksum_field() else { return true };
        if self.info.is_udp() && self.info.version == IpVersion::V4 && self.buf[at] == 0 && self.buf[at + 1] == 0 {
            // UDP over IPv4 may omit the checksum.
            return true;
        }
        let (start, end) = self.segment_range();
        let acc = checksum::sum(self.pseudo_header_sum(end - start), &self.buf[start..end]);
        checksum::fold(acc) == 0
    }

    // ------------------------------------------------------------------
    // Internals.
    // ------------------------------------------------------------------

    fn put_u16(&mut self, at: usize, value: u16) {
        self.buf[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }

    fn put_u32(&mut self, at: usize, value: u32) {
        self.buf[at..at + 4].copy_from_slice(&value.to_be_bytes());
    }

    /// Longest packet of this IP version.
    fn max_len(&self) -> usize {
        match self.info.version {
            IpVersion::V4 => MAX_PACKET_LEN,
            IpVersion::V6 => MAX_PACKET_LEN_V6,
        }
    }

    fn has_ports(&self) -> bool {
        matches!(self.info.transport, Transport::Tcp(_) | Transport::Udp { .. })
    }

    /// Applies `edit` to the decoded TCP header, writes the fixed header
    /// fields back and fixes the checksum. No-op for non-TCP packets.
    fn update_tcp(&mut self, edit: impl FnOnce(&mut TcpHeader)) {
        let Transport::Tcp(mut header) = self.info.transport else { return };
        edit(&mut header);
        let t = self.info.transport_offset;
        self.put_u32(t + 4, header.seq);
        self.put_u32(t + 8, header.ack);
        self.buf[t + 13] = header.flags.0;
        self.put_u16(t + 14, header.window);
        self.put_u16(t + 18, header.urgent);
        self.info.transport = Transport::Tcp(header);
        self.recompute_transport_checksum();
    }

    /// Byte range of the source or destination address, after checking that
    /// `ip` has the packet's address family.
    fn address_range(&self, ip: IpAddr, source: bool) -> Result<std::ops::Range<usize>, PacketError> {
        match (self.info.version, ip, source) {
            (IpVersion::V4, IpAddr::V4(_), true) => Ok(12..16),
            (IpVersion::V4, IpAddr::V4(_), false) => Ok(16..20),
            (IpVersion::V6, IpAddr::V6(_), true) => Ok(8..24),
            (IpVersion::V6, IpAddr::V6(_), false) => Ok(24..40),
            _ => Err(PacketError::Invalid("address family does not match the packet")),
        }
    }

    /// Writes the IP (and UDP) length fields from the buffer length.
    fn write_lengths(&mut self) -> Result<(), PacketError> {
        let total = self.buf.len();
        let too_long = PacketError::Invalid("packet would exceed the IP length limit");
        match self.info.version {
            IpVersion::V4 => self.put_u16(2, u16::try_from(total).map_err(|_| too_long)?),
            IpVersion::V6 => self.put_u16(4, u16::try_from(total - 40).map_err(|_| too_long)?),
        }
        if let Transport::Udp { length } = &mut self.info.transport
            && !self.info.is_fragment
        {
            let t = self.info.transport_offset;
            // Fits: the IP length check above already bounds it.
            *length = (total - t) as u16;
            let value = *length;
            self.put_u16(t + 4, value);
        }
        Ok(())
    }

    fn recompute_ip_checksum(&mut self) {
        if self.info.version == IpVersion::V4 {
            let ihl = self.info.ip_header_len;
            self.put_u16(10, 0);
            let sum = checksum::internet_checksum(&self.buf[..ihl]);
            self.put_u16(10, sum);
        }
    }

    fn recompute_transport_checksum(&mut self) {
        if self.info.is_fragment {
            return;
        }
        let Some(at) = self.checksum_field() else { return };
        self.put_u16(at, 0);
        let (start, end) = self.segment_range();
        let acc = checksum::sum(self.pseudo_header_sum(end - start), &self.buf[start..end]);
        let mut sum = checksum::fold(acc);
        if sum == 0 && self.info.is_udp() {
            // RFC 768: a computed zero is sent as all ones.
            sum = 0xffff;
        }
        self.put_u16(at, sum);
    }

    /// Offset of the TCP/UDP checksum field, if the packet has one.
    fn checksum_field(&self) -> Option<usize> {
        let t = self.info.transport_offset;
        match self.info.transport {
            Transport::Tcp(_) => Some(t + 16),
            Transport::Udp { .. } => Some(t + 6),
            Transport::Other(_) => None,
        }
    }

    /// Bytes covered by the transport checksum (header + payload).
    fn segment_range(&self) -> (usize, usize) {
        (self.info.transport_offset, self.info.payload_offset + self.info.payload_len)
    }

    /// Ones-complement sum of the RFC 793 / RFC 8200 pseudo-header.
    ///
    /// For IPv6 its destination is the final one: with a Routing header that
    /// still has segments left, the last address of the route rather than
    /// the fixed header's next hop (RFC 8200 §8.1).
    fn pseudo_header_sum(&self, segment_len: usize) -> u32 {
        let len = segment_len as u32;
        // Seed the accumulator with the small terms; adding them after the
        // address sum could overflow a nearly full accumulator (`sum` folds
        // its result back into 32 bits, so chaining it is safe).
        let seed = u32::from(self.info.protocol) + (len >> 16) + (len & 0xffff);
        match self.info.version {
            IpVersion::V4 => checksum::sum(seed, &self.buf[12..20]),
            IpVersion::V6 => {
                let routed = (self.info.ip_header_len > 40)
                    .then(|| parse::v6_final_destination(&self.buf, self.info.ip_header_len))
                    .flatten();
                match routed {
                    Some(destination) => checksum::sum(checksum::sum(seed, &self.buf[8..24]), &destination),
                    None => checksum::sum(seed, &self.buf[8..40]),
                }
            }
        }
    }
}

fn write_ip(dst: &mut [u8], ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => dst.copy_from_slice(&a.octets()),
        IpAddr::V6(a) => dst.copy_from_slice(&a.octets()),
    }
}

/// Replaces an End-of-Option-List and the padding after it with NOPs so that
/// options appended later are still parsed.
fn neutralize_end_of_options(options: &mut [u8]) {
    let mut i = 0;
    while i < options.len() {
        match options[i] {
            0 => {
                options[i..].fill(1);
                return;
            }
            1 => i += 1,
            _ => match options.get(i + 1) {
                Some(&len) if len >= 2 => i += usize::from(len),
                // Malformed option list: leave it alone.
                _ => return,
            },
        }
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

/// Process-wide non-cryptographic random value, different on every call and
/// in every process. Used for IP IDs, fragment identifications and fake
/// option contents, where predictability is harmless but repetition is not.
pub fn random_u64() -> u64 {
    use std::hash::{BuildHasher, RandomState};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEED: OnceLock<u64> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    // `RandomState` is seeded from the OS, which saves a dependency.
    let seed = *SEED.get_or_init(|| RandomState::new().hash_one(std::process::id()));
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    SplitMix64::new(seed ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)).next_u64()
}
