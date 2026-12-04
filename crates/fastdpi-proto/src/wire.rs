//! Bounds-checked big-endian readers and writers shared by the parsers.

use crate::ProtoError;

/// Cursor over captured bytes that tracks the *declared* end of the
/// structure being read separately from the end of the capture.
///
/// Running past the declared limit means the message contradicts its own
/// length fields ([`ProtoError::Malformed`]); running past the captured bytes
/// only means the capture stopped early, which callers report as missing
/// data (`Ok(None)`) rather than as an error.
#[derive(Debug, Clone)]
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    limit: usize,
}

impl<'a> Reader<'a> {
    /// Reader over `buf` starting at `pos` for a structure declared to end
    /// at `limit` (which may lie beyond `buf`).
    pub(crate) fn new(buf: &'a [u8], pos: usize, limit: usize) -> Self {
        Self { buf, pos, limit }
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn at_limit(&self) -> bool {
        self.pos >= self.limit
    }

    /// Next `n` bytes; `Ok(None)` if they were not captured.
    pub(crate) fn take(&mut self, n: usize, what: &'static str) -> Result<Option<&'a [u8]>, ProtoError> {
        let end = self.end_of(n, what)?;
        let Some(bytes) = self.buf.get(self.pos..end) else {
            return Ok(None);
        };
        self.pos = end;
        Ok(Some(bytes))
    }

    pub(crate) fn array<const N: usize>(&mut self, what: &'static str) -> Result<Option<[u8; N]>, ProtoError> {
        Ok(self.take(N, what)?.and_then(|b| b.try_into().ok()))
    }

    pub(crate) fn u8(&mut self, what: &'static str) -> Result<Option<u8>, ProtoError> {
        Ok(self.array::<1>(what)?.map(|[b]| b))
    }

    pub(crate) fn u16(&mut self, what: &'static str) -> Result<Option<u16>, ProtoError> {
        Ok(self.array(what)?.map(u16::from_be_bytes))
    }

    /// Splits off a reader for the next `n` bytes (declared, not necessarily
    /// captured) and moves past them.
    pub(crate) fn sub(&mut self, n: usize, what: &'static str) -> Result<Reader<'a>, ProtoError> {
        let end = self.end_of(n, what)?;
        let sub = Reader { buf: self.buf, pos: self.pos, limit: end };
        self.pos = end;
        Ok(sub)
    }

    fn end_of(&self, n: usize, what: &'static str) -> Result<usize, ProtoError> {
        self.pos.checked_add(n).filter(|&end| end <= self.limit).ok_or(ProtoError::Malformed(what))
    }
}

pub(crate) fn get_u16(buf: &[u8], at: usize) -> Option<u16> {
    let bytes = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(bytes.try_into().ok()?))
}

pub(crate) fn get_u24(buf: &[u8], at: usize) -> Option<usize> {
    let bytes = buf.get(at..at.checked_add(3)?)?;
    let [a, b, c]: [u8; 3] = bytes.try_into().ok()?;
    Some(usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c))
}

pub(crate) fn get_u32(buf: &[u8], at: usize) -> Option<u32> {
    let bytes = buf.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

/// Overwrites a big-endian u16 in place; `None` if it does not fit.
pub(crate) fn put_u16(buf: &mut [u8], at: usize, value: usize) -> Option<()> {
    let value = u16::try_from(value).ok()?;
    buf.get_mut(at..at.checked_add(2)?)?.copy_from_slice(&value.to_be_bytes());
    Some(())
}

/// Overwrites a big-endian u24 in place; `None` if it does not fit.
pub(crate) fn put_u24(buf: &mut [u8], at: usize, value: usize) -> Option<()> {
    if value > 0xFF_FFFF {
        return None;
    }
    let [_, _, _, _, _, a, b, c] = (value as u64).to_be_bytes();
    buf.get_mut(at..at.checked_add(3)?)?.copy_from_slice(&[a, b, c]);
    Some(())
}

/// Reads a QUIC variable-length integer (RFC 9000 §16) and advances `pos`.
pub(crate) fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *buf.get(*pos)?;
    let len = 1usize << (first >> 6);
    let end = pos.checked_add(len)?;
    let rest = buf.get(pos.checked_add(1)?..end)?;
    let value = rest.iter().fold(u64::from(first & 0x3F), |acc, &b| acc << 8 | u64::from(b));
    *pos = end;
    Some(value)
}

/// Largest value a QUIC varint can carry.
pub(crate) const VARINT_MAX: u64 = (1 << 62) - 1;

pub(crate) fn varint_len(value: u64) -> usize {
    match value {
        0..=0x3F => 1,
        0x40..=0x3FFF => 2,
        0x4000..=0x3FFF_FFFF => 4,
        _ => 8,
    }
}

/// Appends `value` in its shortest varint encoding. Values above
/// [`VARINT_MAX`] are clamped; callers never produce them.
pub(crate) fn write_varint(out: &mut Vec<u8>, value: u64) {
    let value = value.min(VARINT_MAX);
    let bytes = value.to_be_bytes();
    let (tag, len) = match varint_len(value) {
        1 => (0x00, 1),
        2 => (0x40, 2),
        4 => (0x80, 4),
        _ => (0xC0, 8),
    };
    let start = out.len();
    out.extend(bytes.iter().skip(8 - len));
    if let Some(first) = out.get_mut(start) {
        *first |= tag;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_round_trip_rfc9000_examples() {
        // RFC 9000 Appendix A.1 sample encodings.
        let cases: [(&[u8], u64); 4] = [
            (&[0xC2, 0x19, 0x7C, 0x5E, 0xFF, 0x14, 0xE8, 0x8C], 151_288_809_941_952_652),
            (&[0x9D, 0x7F, 0x3E, 0x7D], 494_878_333),
            (&[0x7B, 0xBD], 15_293),
            (&[0x25], 37),
        ];
        for (wire, value) in cases {
            let mut pos = 0;
            assert_eq!(read_varint(wire, &mut pos), Some(value));
            assert_eq!(pos, wire.len());
            let mut out = Vec::new();
            write_varint(&mut out, value);
            assert_eq!(out, wire);
        }
        // Non-minimal encodings still decode.
        let mut pos = 0;
        assert_eq!(read_varint(&[0x40, 0x25], &mut pos), Some(37));
    }

    #[test]
    fn varint_truncated() {
        let mut pos = 0;
        assert_eq!(read_varint(&[0x9D, 0x7F], &mut pos), None);
        assert_eq!(pos, 0);
        assert_eq!(read_varint(&[], &mut pos), None);
    }

    #[test]
    fn reader_distinguishes_truncation_from_overflow() {
        let buf = [0x00, 0x05, 0xAA];
        let mut r = Reader::new(&buf, 0, 10);
        assert_eq!(r.u16("x"), Ok(Some(5)));
        // Declared (limit 10) but not captured.
        assert_eq!(r.take(5, "x"), Ok(None));
        // Beyond the declared limit.
        assert_eq!(r.take(9, "x"), Err(ProtoError::Malformed("x")));
        assert_eq!(r.take(usize::MAX, "x"), Err(ProtoError::Malformed("x")));
    }

    #[test]
    fn put_helpers_reject_overflow() {
        let mut buf = [0u8; 4];
        assert_eq!(put_u16(&mut buf, 0, 0x1_0000), None);
        assert_eq!(put_u16(&mut buf, 3, 1), None);
        assert_eq!(put_u24(&mut buf, 1, 0x01_0203), Some(()));
        assert_eq!(buf, [0, 1, 2, 3]);
        assert_eq!(get_u24(&buf, 1), Some(0x01_0203));
        assert_eq!(put_u24(&mut buf, 0, 0x100_0000), None);
    }
}
