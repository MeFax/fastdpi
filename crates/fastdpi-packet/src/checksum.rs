//! RFC 1071 internet checksum helpers.

/// Adds `data` (big-endian 16-bit words, odd trailing byte padded with zero)
/// to a running 32-bit ones-complement accumulator.
pub fn sum(initial: u32, data: &[u8]) -> u32 {
    let _ = (initial, data);
    todo!("fastdpi-packet: checksum::sum")
}

/// Folds a 32-bit accumulator into the final 16-bit checksum (already
/// complemented, ready to store in a header).
pub fn fold(acc: u32) -> u16 {
    let _ = acc;
    todo!("fastdpi-packet: checksum::fold")
}

/// Complete internet checksum of `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    fold(sum(0, data))
}
