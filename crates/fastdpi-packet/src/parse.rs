//! Zero-allocation IPv4/IPv6 + TCP/UDP header parser behind [`crate::parse`].
//!
//! Every read goes through a bounds-checked accessor, so arbitrary input can
//! only produce an error, never a panic.

use crate::{IpVersion, PROTO_TCP, PROTO_UDP, PacketError, PacketInfo, TcpFlags, TcpHeader, Transport};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;

/// IPv6 extension header numbers that are walked to find the transport.
pub(crate) const EXT_HOP_BY_HOP: u8 = 0;
pub(crate) const EXT_ROUTING: u8 = 43;
pub(crate) const EXT_FRAGMENT: u8 = 44;
pub(crate) const EXT_AUTH: u8 = 51;
pub(crate) const EXT_DEST_OPTS: u8 = 60;

/// Upper bound on the extension header chain; real traffic has at most a
/// handful, and the bound keeps hostile input from looping long.
const MAX_EXT_HEADERS: usize = 16;

fn byte(buf: &[u8], at: usize) -> Result<u8, PacketError> {
    buf.get(at).copied().ok_or(PacketError::Truncated)
}

fn be16(buf: &[u8], at: usize) -> Result<u16, PacketError> {
    match buf.get(at..at + 2) {
        Some(&[a, b]) => Ok(u16::from_be_bytes([a, b])),
        _ => Err(PacketError::Truncated),
    }
}

fn be32(buf: &[u8], at: usize) -> Result<u32, PacketError> {
    match buf.get(at..at + 4) {
        Some(&[a, b, c, d]) => Ok(u32::from_be_bytes([a, b, c, d])),
        _ => Err(PacketError::Truncated),
    }
}

fn array<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N], PacketError> {
    buf.get(at..at + N).and_then(|s| s.try_into().ok()).ok_or(PacketError::Truncated)
}

/// Network-layer facts gathered before the transport header is decoded.
struct Network {
    version: IpVersion,
    ip_header_len: usize,
    protocol: u8,
    ttl: u8,
    ip_id: u16,
    is_fragment: bool,
    /// Fragment with a non-zero offset: it carries no transport header.
    later_fragment: bool,
    src: IpAddr,
    dst: IpAddr,
    total_len: usize,
}

pub(crate) fn parse(buf: &[u8]) -> Result<PacketInfo, PacketError> {
    let net = match byte(buf, 0)? >> 4 {
        4 => network_v4(buf)?,
        6 => network_v6(buf)?,
        v => return Err(PacketError::UnsupportedVersion(v)),
    };
    // Every transport read is confined to the declared IP length so trailing
    // link-layer padding is never mistaken for payload.
    transport(&buf[..net.total_len], net)
}

fn network_v4(buf: &[u8]) -> Result<Network, PacketError> {
    if buf.len() < IPV4_MIN_HEADER {
        return Err(PacketError::Truncated);
    }
    let ihl = usize::from(byte(buf, 0)? & 0x0f) * 4;
    if ihl < IPV4_MIN_HEADER {
        return Err(PacketError::Malformed("IPv4 header length below 20 bytes"));
    }
    let total_len = usize::from(be16(buf, 2)?);
    if total_len < ihl {
        return Err(PacketError::Malformed("IPv4 total length shorter than its header"));
    }
    if total_len > buf.len() {
        return Err(PacketError::Truncated);
    }
    let frag = be16(buf, 6)?;
    let more_fragments = frag & 0x2000 != 0;
    let frag_offset = frag & 0x1fff;
    Ok(Network {
        version: IpVersion::V4,
        ip_header_len: ihl,
        protocol: byte(buf, 9)?,
        ttl: byte(buf, 8)?,
        ip_id: be16(buf, 4)?,
        is_fragment: more_fragments || frag_offset != 0,
        later_fragment: frag_offset != 0,
        src: IpAddr::V4(Ipv4Addr::from(array::<4>(buf, 12)?)),
        dst: IpAddr::V4(Ipv4Addr::from(array::<4>(buf, 16)?)),
        total_len,
    })
}

fn network_v6(buf: &[u8]) -> Result<Network, PacketError> {
    if buf.len() < IPV6_HEADER {
        return Err(PacketError::Truncated);
    }
    // A payload length of 0 with a hop-by-hop header would be a jumbogram;
    // those never reach WinDivert, and the walk below rejects them as
    // truncated because the extension headers cannot fit in 40 bytes.
    let total_len = IPV6_HEADER + usize::from(be16(buf, 4)?);
    if total_len > buf.len() {
        return Err(PacketError::Truncated);
    }
    let packet = &buf[..total_len];

    let mut next = byte(packet, 6)?;
    let mut offset = IPV6_HEADER;
    let mut is_fragment = false;
    let mut later_fragment = false;
    let mut walked = 0;
    loop {
        let header_len = match next {
            EXT_HOP_BY_HOP | EXT_ROUTING | EXT_DEST_OPTS => (usize::from(byte(packet, offset + 1)?) + 1) * 8,
            EXT_AUTH => (usize::from(byte(packet, offset + 1)?) + 2) * 4,
            EXT_FRAGMENT => {
                let frag_offset = be16(packet, offset + 2)? >> 3;
                is_fragment = true;
                later_fragment = frag_offset != 0;
                8
            }
            _ => break,
        };
        walked += 1;
        if walked > MAX_EXT_HEADERS {
            return Err(PacketError::Malformed("too many IPv6 extension headers"));
        }
        next = byte(packet, offset)?;
        offset += header_len;
        if offset > packet.len() {
            return Err(PacketError::Truncated);
        }
        if later_fragment {
            // The rest of the chain lives in the first fragment.
            break;
        }
    }

    Ok(Network {
        version: IpVersion::V6,
        ip_header_len: offset,
        protocol: next,
        ttl: byte(packet, 7)?,
        ip_id: 0,
        is_fragment,
        later_fragment,
        src: IpAddr::V6(Ipv6Addr::from(array::<16>(packet, 8)?)),
        dst: IpAddr::V6(Ipv6Addr::from(array::<16>(packet, 24)?)),
        total_len,
    })
}

/// The destination address of an IPv6 transport pseudo-header when it is
/// not the fixed header's (RFC 8200 §8.1): the final destination of a
/// Routing header that still has segments left, as the sending node writes
/// it, where the fixed header holds the next hop. `header_len` is the
/// length of the fixed and extension headers ([`PacketInfo::ip_header_len`]).
///
/// The last address of a type 0 (RFC 5095) or type 2 (RFC 6275) header,
/// Segment List[0] of a type 4 (segment routing, RFC 8754), the last
/// address of a type 3 (RPL, RFC 6554) with its elided first octets taken
/// from the fixed header. None without a routing header, with no segments
/// left (the packet is at its final destination), or with a type no node
/// would forward (RFC 8200 §4.4).
///
/// [`PacketInfo::ip_header_len`]: crate::PacketInfo::ip_header_len
pub(crate) fn v6_final_destination(packet: &[u8], header_len: usize) -> Option<[u8; 16]> {
    let headers = packet.get(..header_len)?;
    let mut next = *headers.get(6)?;
    let mut offset = IPV6_HEADER;
    while offset < header_len {
        let len = match next {
            EXT_HOP_BY_HOP | EXT_ROUTING | EXT_DEST_OPTS => (usize::from(*headers.get(offset + 1)?) + 1) * 8,
            EXT_AUTH => (usize::from(*headers.get(offset + 1)?) + 2) * 4,
            EXT_FRAGMENT => 8,
            _ => return None,
        };
        if next == EXT_ROUTING {
            return routing_final_destination(headers, headers.get(offset..offset + len)?);
        }
        next = *headers.get(offset)?;
        offset += len;
    }
    None
}

/// See [`v6_final_destination`]; `rh` is the whole routing header.
fn routing_final_destination(packet: &[u8], rh: &[u8]) -> Option<[u8; 16]> {
    let (kind, segments_left) = (*rh.get(2)?, *rh.get(3)?);
    if segments_left == 0 {
        return None;
    }
    let address = |at: usize| rh.get(at..at + 16).and_then(|a| a.try_into().ok());
    match kind {
        // Reserved bytes, then the route's addresses: the last is final.
        0 | 2 => {
            let count = (rh.len() - 8) / 16;
            address(8 + 16 * count.checked_sub(1)?)
        }
        // Last entry, flags, tag, then the segments, the last one first.
        4 => address(8),
        // CmprI, CmprE, Pad: every address but the last has its first CmprI
        // octets elided, the last its first CmprE, and Pad octets follow.
        3 => {
            let elided = usize::from(rh.get(4)? & 0x0F);
            let pad = usize::from(rh.get(5)? >> 4);
            let start = rh.len().checked_sub(pad + 16 - elided).filter(|&start| start >= 8)?;
            let mut out = [0; 16];
            out[..elided].copy_from_slice(packet.get(24..24 + elided)?);
            out[elided..].copy_from_slice(rh.get(start..start + 16 - elided)?);
            Some(out)
        }
        _ => None,
    }
}

/// Decodes the transport header. `packet` is exactly the declared IP length.
fn transport(packet: &[u8], net: Network) -> Result<PacketInfo, PacketError> {
    let t = net.ip_header_len;
    let rest = packet.len() - t;

    // A first fragment may be cut inside the transport header; that is legal
    // on the wire, so such fragments degrade to `Other` instead of failing.
    let opaque = |net: &Network| PacketInfo {
        version: net.version,
        ip_header_len: t,
        protocol: net.protocol,
        ttl: net.ttl,
        ip_id: net.ip_id,
        is_fragment: net.is_fragment,
        src: net.src,
        dst: net.dst,
        src_port: 0,
        dst_port: 0,
        transport: Transport::Other(net.protocol),
        transport_offset: t,
        payload_offset: t,
        payload_len: rest,
        total_len: packet.len(),
    };

    if net.later_fragment {
        return Ok(opaque(&net));
    }

    let (transport, header_len, payload_len) = match net.protocol {
        PROTO_TCP => {
            if rest < TCP_MIN_HEADER {
                return if net.is_fragment { Ok(opaque(&net)) } else { Err(PacketError::Truncated) };
            }
            let header_len = usize::from(byte(packet, t + 12)? >> 4) * 4;
            if header_len < TCP_MIN_HEADER {
                return Err(PacketError::Malformed("TCP data offset below 5"));
            }
            if header_len > rest {
                return if net.is_fragment { Ok(opaque(&net)) } else { Err(PacketError::Truncated) };
            }
            let header = TcpHeader {
                seq: be32(packet, t + 4)?,
                ack: be32(packet, t + 8)?,
                flags: TcpFlags(byte(packet, t + 13)?),
                window: be16(packet, t + 14)?,
                urgent: be16(packet, t + 18)?,
                header_len,
            };
            (Transport::Tcp(header), header_len, rest - header_len)
        }
        PROTO_UDP => {
            if rest < UDP_HEADER {
                return if net.is_fragment { Ok(opaque(&net)) } else { Err(PacketError::Truncated) };
            }
            let length = be16(packet, t + 4)?;
            if usize::from(length) < UDP_HEADER {
                return Err(PacketError::Malformed("UDP length below 8"));
            }
            // In a first fragment the UDP length describes the whole
            // datagram; only the bytes present here are payload.
            let payload_len = if net.is_fragment {
                rest - UDP_HEADER
            } else if usize::from(length) > rest {
                return Err(PacketError::Truncated);
            } else {
                usize::from(length) - UDP_HEADER
            };
            (Transport::Udp { length }, UDP_HEADER, payload_len)
        }
        _ => return Ok(opaque(&net)),
    };

    Ok(PacketInfo {
        version: net.version,
        ip_header_len: t,
        protocol: net.protocol,
        ttl: net.ttl,
        ip_id: net.ip_id,
        is_fragment: net.is_fragment,
        src: net.src,
        dst: net.dst,
        src_port: be16(packet, t)?,
        dst_port: be16(packet, t + 2)?,
        transport,
        transport_offset: t,
        payload_offset: t + header_len,
        payload_len,
        total_len: packet.len(),
    })
}
