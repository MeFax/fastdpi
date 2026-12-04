//! RFC 1071 internet checksum helpers.

/// Adds `data` (big-endian 16-bit words, odd trailing byte padded with zero)
/// to a running 32-bit ones-complement accumulator.
///
/// The words are summed four bytes at a time into a 64-bit register and the
/// carries are folded back in at the end. Because `2^16 ≡ 1 (mod 0xffff)`,
/// summing 32-bit big-endian words yields the same ones-complement result as
/// summing 16-bit words, with half the additions.
///
/// Chaining calls (pseudo-header, then segment) is only correct when every
/// slice except the last has an even length.
pub fn sum(initial: u32, data: &[u8]) -> u32 {
    let mut acc = u64::from(initial);
    let mut words = data.chunks_exact(4);
    for w in &mut words {
        acc += u64::from(u32::from_be_bytes([w[0], w[1], w[2], w[3]]));
    }
    match *words.remainder() {
        [a, b, c] => acc += u64::from(u32::from_be_bytes([a, b, c, 0])),
        [a, b] => acc += u64::from(u16::from_be_bytes([a, b])),
        [a] => acc += u64::from(a) << 8,
        _ => {}
    }
    // Fold the 64-bit register into 32 bits with end-around carry. A packet
    // is at most 64 KiB, so two rounds always suffice; loop for clarity.
    while acc > u64::from(u32::MAX) {
        acc = (acc & 0xffff_ffff) + (acc >> 32);
    }
    acc as u32
}

/// Folds a 32-bit accumulator into the final 16-bit checksum (already
/// complemented, ready to store in a header).
pub fn fold(acc: u32) -> u16 {
    let mut acc = (acc & 0xffff) + (acc >> 16);
    acc = (acc & 0xffff) + (acc >> 16);
    !(acc as u16)
}

/// Complete internet checksum of `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold(sum(0, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Straightforward 16-bit reference implementation.
    fn reference(data: &[u8]) -> u16 {
        let mut acc: u32 = 0;
        for pair in data.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            acc += u32::from(word);
            acc = (acc & 0xffff) + (acc >> 16);
        }
        !(acc as u16)
    }

    #[test]
    fn rfc1071_example() {
        // RFC 1071 section 3: the sum of these words is 0xddf2.
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum(0, &data)), !0xddf2);
    }

    #[test]
    fn matches_reference_for_every_length() {
        let mut rng = crate::SplitMix64::new(7);
        for len in 0..300 {
            let mut data = vec![0u8; len];
            rng.fill(&mut data);
            assert_eq!(internet_checksum(&data), reference(&data), "len {len}");
        }
    }

    #[test]
    fn all_ones_does_not_overflow() {
        let data = vec![0xff; 65535];
        assert_eq!(internet_checksum(&data), reference(&data));
    }

    #[test]
    fn chaining_equals_one_shot() {
        let data: Vec<u8> = (0..=255).collect();
        let chained = sum(sum(0, &data[..100]), &data[100..]);
        assert_eq!(fold(chained), internet_checksum(&data));
    }

    #[test]
    fn checksum_over_data_with_checksum_is_zero() {
        // The IPv4 header example from RFC 791 era textbooks (checksum b861).
        let header = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0x00, 0x01, 0xc0, 0xa8,
            0x00, 0xc7,
        ];
        assert_eq!(internet_checksum(&header), 0);
        let mut zeroed = header;
        zeroed[10] = 0;
        zeroed[11] = 0;
        assert_eq!(internet_checksum(&zeroed), 0xb861);
    }
}
