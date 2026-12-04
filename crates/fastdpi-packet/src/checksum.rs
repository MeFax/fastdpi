//! RFC 1071 internet checksum helpers.
//!
//! The internet checksum is the ones-complement of the ones-complement sum of
//! the data interpreted as big-endian 16-bit words. The helpers here are split
//! into an accumulating [`sum`] (which can be chained over several slices, e.g.
//! a pseudo header followed by a segment) and a final [`fold`].
//!
//! When chaining, every slice except the last must have an even length,
//! otherwise the word alignment of the following slice is lost.

use std::net::IpAddr;

/// Adds `data` (big-endian 16-bit words, odd trailing byte padded with zero)
/// to a running 32-bit ones-complement accumulator.
///
/// The returned value is `initial` plus the sum of all words; carries out of
/// 32 bits (only possible for multi-gigabyte inputs or huge `initial` values)
/// are folded back in with end-around carry, which preserves the
/// ones-complement result.
pub fn sum(initial: u32, data: &[u8]) -> u32 {
    let mut acc = u64::from(initial);

    // Eight bytes per iteration: four 16-bit words added into a 64-bit
    // accumulator. Each iteration adds at most 4 * 0xFFFF, so the accumulator
    // cannot overflow for any realistic input length.
    let mut blocks = data.chunks_exact(8);
    for block in &mut blocks {
        let bytes: [u8; 8] = block.try_into().unwrap_or_default();
        let w = u64::from_be_bytes(bytes);
        acc += (w >> 48) + ((w >> 32) & 0xFFFF) + ((w >> 16) & 0xFFFF) + (w & 0xFFFF);
    }

    let mut words = blocks.remainder().chunks_exact(2);
    for word in &mut words {
        if let [hi, lo] = *word {
            acc += u64::from(u16::from_be_bytes([hi, lo]));
        }
    }
    if let [last] = *words.remainder() {
        acc += u64::from(last) << 8;
    }

    while acc >> 32 != 0 {
        acc = (acc & 0xFFFF_FFFF) + (acc >> 32);
    }
    acc as u32
}

/// Folds a 32-bit accumulator into the final 16-bit checksum (already
/// complemented, ready to store in a header).
pub fn fold(acc: u32) -> u16 {
    // Two rounds are always enough: after the first one the value is at most
    // 0xFFFF + 0xFFFF = 0x1FFFE, after the second it fits in 16 bits.
    let mut a = (acc & 0xFFFF) + (acc >> 16);
    a = (a & 0xFFFF) + (a >> 16);
    !(a as u16)
}

/// Complete internet checksum of `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold(sum(0, data))
}

/// Sum of the TCP/UDP pseudo header (RFC 793 / RFC 768 for IPv4, RFC 8200
/// section 8.1 for IPv6): source and destination address, protocol and the
/// upper-layer length. Feed the result to [`sum`] as `initial`.
///
/// `src` and `dst` should belong to the same address family; mixed families
/// produce a meaningless (but non-panicking) result.
pub fn pseudo_header_sum(src: IpAddr, dst: IpAddr, protocol: u8, length: u32) -> u32 {
    let acc = sum_addr(sum_addr(0, src), dst);
    // At most 16 address words plus three small terms: cannot overflow.
    acc + u32::from(protocol) + (length >> 16) + (length & 0xFFFF)
}

fn sum_addr(acc: u32, addr: IpAddr) -> u32 {
    match addr {
        IpAddr::V4(a) => sum(acc, &a.octets()),
        IpAddr::V6(a) => sum(acc, &a.octets()),
    }
}

/// Incrementally updates a stored `checksum` after the bytes `old` of the
/// checksummed data were replaced by `new` (RFC 1624, equation 3:
/// `HC' = ~(~HC + ~m + m')`).
///
/// `old` and `new` must have the same length and start at an even offset of
/// the checksummed data (so that they cover whole 16-bit words). The result
/// is exactly what a full recomputation would yield, up to the
/// ones-complement equivalence of `0x0000` and `0xFFFF`.
pub fn update(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
    debug_assert_eq!(
        old.len(),
        new.len(),
        "incremental checksum update with mismatched lengths"
    );
    // `fold` returns the complemented folded sum, i.e. exactly `~m`.
    let base = u32::from(!checksum) + u32::from(fold(sum(0, old)));
    fold(sum(base, new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1071_example() {
        // RFC 1071 section 3: the words 0001 f203 f4f5 f6f7 sum to 0x2ddf0,
        // folding gives 0xddf2 and the checksum is its complement.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(sum(0, &data), 0x2_ddf0);
        assert_eq!(fold(0x2_ddf0), !0xddf2);
        assert_eq!(internet_checksum(&data), 0x220d);
    }

    #[test]
    fn odd_length_is_zero_padded() {
        assert_eq!(sum(0, &[0xAB]), 0xAB00);
        assert_eq!(sum(0, &[0x12, 0x34, 0x56]), 0x1234 + 0x5600);
        assert_eq!(
            sum(0, &[1, 2, 3, 4, 5, 6, 7, 8, 9]),
            0x0102 + 0x0304 + 0x0506 + 0x0708 + 0x0900
        );
    }

    #[test]
    fn fold_edge_cases() {
        assert_eq!(fold(0), 0xFFFF);
        assert_eq!(fold(0xFFFF), 0);
        assert_eq!(fold(0x1_FFFE), 0);
        assert_eq!(fold(u32::MAX), 0);
    }

    #[test]
    fn sum_never_loses_carries() {
        let data = [0xFF; 64];
        let s = sum(u32::MAX, &data);
        // u32::MAX ≡ 0 (mod 0xFFFF) and 0xFFFF words ≡ 0 as well, so the
        // ones-complement sum is "negative zero" (0xFFFF) and folds to 0.
        assert_eq!(fold(s), 0);
    }

    #[test]
    fn rfc1624_example() {
        // RFC 1624 section 4: HC = 0xdd2f, m = 0x5555, m' = 0x3285 -> 0x0000.
        assert_eq!(update(0xdd2f, &[0x55, 0x55], &[0x32, 0x85]), 0x0000);
    }
}
