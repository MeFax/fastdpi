//! Bounds-checked big-endian readers and writers shared by the parsers.
//!
//! Nothing in here panics: every read returns `None` when the requested bytes
//! are not available, so callers can turn truncation into a graceful result.

/// Forward-only cursor over a byte slice.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Starts reading `buf` at `pos` (clamped to the end).
    pub(crate) fn at(buf: &'a [u8], pos: usize) -> Self {
        Self {
            buf,
            pos: pos.min(buf.len()),
        }
    }

    /// Current offset from the start of the underlying slice.
    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    /// Bytes not consumed yet.
    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let out = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(out)
    }

    pub(crate) fn u8(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2).map(be16)
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// QUIC variable-length integer (RFC 9000 §16).
    pub(crate) fn varint(&mut self) -> Option<u64> {
        let first = *self.buf.get(self.pos)?;
        let len = 1usize << (first >> 6);
        let bytes = self.take(len)?;
        let mut v = u64::from(first & 0x3f);
        for &b in bytes.get(1..)? {
            v = (v << 8) | u64::from(b);
        }
        Some(v)
    }
}

/// Big-endian u16 from the first two bytes. Callers guarantee `b.len() >= 2`
/// (only used on slices produced by [`Reader::take`] or after a length check).
#[inline]
pub(crate) fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Big-endian u24 from the first three bytes (`b.len() >= 3`).
#[inline]
pub(crate) fn be24(b: &[u8]) -> usize {
    (usize::from(b[0]) << 16) | (usize::from(b[1]) << 8) | usize::from(b[2])
}

/// Appends a QUIC varint using the shortest encoding. Values above
/// 2^62 - 1 are clamped (they are not representable).
pub(crate) fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..=0x3f => out.push(v as u8),
        0x40..=0x3fff => out.extend_from_slice(&(0x4000 | v as u16).to_be_bytes()),
        0x4000..=0x3fff_ffff => out.extend_from_slice(&(0x8000_0000 | v as u32).to_be_bytes()),
        _ => out.extend_from_slice(
            &(0xc000_0000_0000_0000 | v.min(0x3fff_ffff_ffff_ffff)).to_be_bytes(),
        ),
    }
}

/// Encoded size of [`put_varint`] for `v`.
pub(crate) fn varint_len(v: u64) -> usize {
    match v {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Appends `value` as a big-endian u16, saturating at `u16::MAX`.
pub(crate) fn put_u16(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&u16::try_from(value).unwrap_or(u16::MAX).to_be_bytes());
}

/// Writes a big-endian u16 length at `at`. Returns false when the value does
/// not fit or `at` is out of bounds.
pub(crate) fn patch_u16(buf: &mut [u8], at: usize, value: usize) -> bool {
    let (Ok(v), Some(dst)) = (u16::try_from(value), buf.get_mut(at..at.saturating_add(2))) else {
        return false;
    };
    dst.copy_from_slice(&v.to_be_bytes());
    true
}

/// Writes a big-endian u24 length at `at`. Returns false when the value does
/// not fit or `at` is out of bounds.
pub(crate) fn patch_u24(buf: &mut [u8], at: usize, value: usize) -> bool {
    if value > 0x00ff_ffff {
        return false;
    }
    let Some(dst) = buf.get_mut(at..at.saturating_add(3)) else {
        return false;
    };
    dst.copy_from_slice(&(value as u32).to_be_bytes()[1..]);
    true
}

/// Position of the first occurrence of `needle` in `hay`.
pub(crate) fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let last_start = hay.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        // Skip quickly to the next candidate first byte.
        let off = hay[i..=last_start].iter().position(|&b| b == first)?;
        i += off;
        if hay[i..i + needle.len()] == *needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip() {
        for v in [
            0u64,
            1,
            63,
            64,
            16383,
            16384,
            0x3fff_ffff,
            0x4000_0000,
            0x3fff_ffff_ffff_ffff,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, v);
            assert_eq!(buf.len(), varint_len(v));
            assert_eq!(Reader::new(&buf).varint(), Some(v));
        }
        // RFC 9000 §A.1 examples.
        assert_eq!(
            Reader::new(&[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]).varint(),
            Some(151_288_809_941_952_652)
        );
        assert_eq!(
            Reader::new(&[0x9d, 0x7f, 0x3e, 0x7d]).varint(),
            Some(494_878_333)
        );
        assert_eq!(Reader::new(&[0x7b, 0xbd]).varint(), Some(15_293));
        assert_eq!(Reader::new(&[0x25]).varint(), Some(37));
        assert_eq!(Reader::new(&[0x40, 0x25]).varint(), Some(37));
        assert_eq!(Reader::new(&[0x40]).varint(), None);
        assert_eq!(Reader::new(&[]).varint(), None);
    }

    #[test]
    fn reader_bounds() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u16(), Some(0x0102));
        assert_eq!(r.u16(), None);
        assert_eq!(r.u8(), Some(3));
        assert_eq!(r.u8(), None);
        assert_eq!(r.take(usize::MAX), None);
        assert_eq!(Reader::at(&[1], 10).remaining(), 0);
    }

    #[test]
    fn find_works() {
        assert_eq!(find(b"abc\r\n\r\nx", b"\r\n\r\n"), Some(3));
        assert_eq!(find(b"\r\n\r", b"\r\n\r\n"), None);
        assert_eq!(find(b"", b"a"), None);
        assert_eq!(find(b"aaab", b"ab"), Some(2));
        assert_eq!(find(b"ab", b""), None);
    }

    #[test]
    fn patch_bounds() {
        let mut b = [0u8; 4];
        assert!(patch_u16(&mut b, 2, 0x1234));
        assert_eq!(b, [0, 0, 0x12, 0x34]);
        assert!(!patch_u16(&mut b, 3, 1));
        assert!(!patch_u16(&mut b, usize::MAX, 1));
        assert!(!patch_u16(&mut b, 0, 0x1_0000));
        assert!(patch_u24(&mut b, 1, 0x0a0b0c));
        assert_eq!(b, [0, 0x0a, 0x0b, 0x0c]);
        assert!(!patch_u24(&mut b, 0, 0x100_0000));
        assert!(!patch_u24(&mut b, 2, 1));
    }
}
