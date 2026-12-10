//! Two-way IP fragmentation behind [`crate::Packet::ip_fragment`].
//!
//! Both functions take a complete, unfragmented packet whose checksums are
//! already valid; the transport checksum is carried over unchanged inside the
//! first fragment, which is exactly what the receiver verifies after
//! reassembly.

use crate::parse::{EXT_DEST_OPTS, EXT_FRAGMENT, EXT_HOP_BY_HOP, EXT_ROUTING};
use crate::{Packet, PacketError, checksum, random_u64};

/// Rounds `offset` down to a multiple of 8 and checks that both fragments
/// carry at least 8 bytes.
fn split_point(offset: usize, data_len: usize) -> Result<usize, PacketError> {
    let cut = offset & !7;
    if cut < 8 || data_len < cut + 8 {
        return Err(PacketError::Invalid("fragment offset must leave at least 8 bytes in each fragment"));
    }
    Ok(cut)
}

fn nonzero_u16() -> u16 {
    loop {
        let v = random_u64() as u16;
        if v != 0 {
            return v;
        }
    }
}

fn nonzero_u32() -> u32 {
    loop {
        let v = random_u64() as u32;
        if v != 0 {
            return v;
        }
    }
}

/// IPv4: both fragments reuse the header; the second keeps only options with
/// the "copied" flag set.
pub(crate) fn split_v4(buf: &[u8], ihl: usize, offset: usize) -> Result<[Packet; 2], PacketError> {
    let (header, data) = buf.split_at(ihl);
    let cut = split_point(offset, data.len())?;
    let id = match u16::from_be_bytes([header[4], header[5]]) {
        0 => nonzero_u16(),
        id => id,
    };

    // Fragment offset is in 8-byte units; `cut` is a multiple of 8 and at
    // most 65535, so the shifted value fits the 13-bit field.
    const MORE_FRAGMENTS: u16 = 0x2000;
    let first = v4_fragment(header, &data[..cut], id, MORE_FRAGMENTS);
    let second = v4_fragment(&copied_options_header(header), &data[cut..], id, (cut / 8) as u16);
    Ok([Packet::parse(first)?, Packet::parse(second)?])
}

/// Builds one IPv4 fragment. DF is cleared: a fragment with DF set is a
/// contradiction that some middleboxes drop.
fn v4_fragment(header: &[u8], data: &[u8], id: u16, flags_and_offset: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(header.len() + data.len());
    out.extend_from_slice(header);
    out.extend_from_slice(data);
    let total = out.len() as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out[4..6].copy_from_slice(&id.to_be_bytes());
    out[6..8].copy_from_slice(&flags_and_offset.to_be_bytes());
    out[10..12].fill(0);
    let sum = checksum::internet_checksum(&out[..header.len()]);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    out
}

/// IPv4 header for non-first fragments: options whose type has the copied
/// bit (0x80) are kept, the rest are dropped (RFC 791 section 3.2).
fn copied_options_header(header: &[u8]) -> Vec<u8> {
    let mut out = header[..20].to_vec();
    let options = &header[20..];
    let mut i = 0;
    while let Some(&kind) = options.get(i) {
        match kind {
            0 => break,
            1 => i += 1,
            _ => {
                let Some(&len) = options.get(i + 1) else { break };
                let len = usize::from(len);
                let Some(option) = options.get(i..i + len).filter(|_| len >= 2) else { break };
                if kind & 0x80 != 0 {
                    out.extend_from_slice(option);
                }
                i += len;
            }
        }
    }
    out.resize(out.len().next_multiple_of(4), 0);
    out[0] = 0x40 | (out.len() / 4) as u8;
    out
}

/// The unfragmentable (per-fragment) part of the IPv6 packet `buf`: the
/// fixed header, hop-by-hop, routing, and destination options that precede
/// routing (RFC 8200 §4.5). Returns the offset of the byte that names the
/// header following it, and where it ends.
pub(crate) fn v6_per_fragment(buf: &[u8]) -> Result<(usize, usize), PacketError> {
    let mut next_at = 6;
    let mut end = 40;
    loop {
        let next = *buf.get(next_at).ok_or(PacketError::Truncated)?;
        let unfragmentable = match next {
            EXT_HOP_BY_HOP | EXT_ROUTING => true,
            EXT_DEST_OPTS => buf.get(end) == Some(&EXT_ROUTING),
            _ => false,
        };
        if !unfragmentable {
            return Ok((next_at, end));
        }
        let len = buf.get(end + 1).map(|&l| (usize::from(l) + 1) * 8).ok_or(PacketError::Truncated)?;
        next_at = end;
        end += len;
        if end > buf.len() {
            return Err(PacketError::Truncated);
        }
    }
}

/// IPv6: a Fragment header is inserted after the unfragmentable part
/// (see [`v6_per_fragment`]).
pub(crate) fn split_v6(buf: &[u8], offset: usize) -> Result<[Packet; 2], PacketError> {
    // `next_at` is the byte that names the header following the
    // unfragmentable part; it will point at the new Fragment header.
    let (next_at, end) = v6_per_fragment(buf)?;
    let (unfragmentable, data) = buf.split_at(end);
    let cut = split_point(offset, data.len())?;
    let next_header = buf[next_at];
    let id = nonzero_u32();

    let build = |part: &[u8], offset_units: u16, more: bool| -> Result<Packet, PacketError> {
        let mut out = Vec::with_capacity(unfragmentable.len() + 8 + part.len());
        out.extend_from_slice(unfragmentable);
        out[next_at] = EXT_FRAGMENT;
        out.extend_from_slice(&[next_header, 0]);
        out.extend_from_slice(&((offset_units << 3) | u16::from(more)).to_be_bytes());
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(part);
        let payload_len =
            u16::try_from(out.len() - 40).map_err(|_| PacketError::Invalid("packet would exceed 65535 bytes"))?;
        out[4..6].copy_from_slice(&payload_len.to_be_bytes());
        Packet::parse(out)
    };
    Ok([build(&data[..cut], 0, true)?, build(&data[cut..], (cut / 8) as u16, false)?])
}
