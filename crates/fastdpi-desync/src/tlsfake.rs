//! Modifications of fake TLS ClientHellos (`tlsmod=` and `tlsrec=`).
//!
//! Every function works on a complete ClientHello record produced by the
//! fake builders; anything that does not have the expected shape is left
//! unchanged, never panics.

use crate::plan::resolve_pos;
use crate::strategy::{Pos, TlsMod};
use fastdpi_packet::SplitMix64;
use fastdpi_proto::{L7, tls};

/// Offsets inside a ClientHello record (record header included).
struct Layout {
    /// Start of the 32-byte random.
    random: usize,
    session_id: std::ops::Range<usize>,
    /// Offset of the 2-byte extensions length.
    extensions_len_at: usize,
    /// `(type, offset of the type field, data length)` in wire order.
    extensions: Vec<(u16, usize, usize)>,
}

fn u16_at(b: &[u8], at: usize) -> Option<usize> {
    b.get(at..at + 2).map(|s| usize::from(u16::from_be_bytes([s[0], s[1]])))
}

fn layout(hello: &[u8]) -> Option<Layout> {
    if hello.first() != Some(&0x16) || hello.get(5) != Some(&1) {
        return None;
    }
    let record_end = 5 + u16_at(hello, 3)?;
    if hello.len() < record_end {
        return None;
    }
    let random = 11;
    let sid_len = usize::from(*hello.get(43)?);
    let session_id = 44..44 + sid_len;
    let mut p = session_id.end;
    p += 2 + u16_at(hello, p)?;
    p += 1 + usize::from(*hello.get(p)?);
    let extensions_len_at = p;
    let end = p + 2 + u16_at(hello, p)?;
    if end > record_end {
        return None;
    }
    p += 2;
    let mut extensions = Vec::new();
    while p + 4 <= end {
        let (kind, len) = (u16_at(hello, p)?, u16_at(hello, p + 2)?);
        if p + 4 + len > end {
            return None;
        }
        extensions.push((kind as u16, p, len));
        p += 4 + len;
    }
    Some(Layout { random, session_id, extensions_len_at, extensions })
}

/// Adds `delta` to a big-endian length field of `width` bytes; false (and no
/// change) on overflow.
fn grow(b: &mut [u8], at: usize, width: usize, delta: usize) -> bool {
    let Some(field) = b.get_mut(at..at + width) else { return false };
    let value = field.iter().fold(0usize, |acc, &x| acc << 8 | usize::from(x));
    let Some(new) = value.checked_add(delta).filter(|v| *v < 1 << (8 * width)) else { return false };
    for (i, byte) in field.iter_mut().enumerate() {
        *byte = (new >> (8 * (width - 1 - i))) as u8;
    }
    true
}

const EXT_PADDING: u16 = 0x0015;

/// Gives a fake hello a random session id of the same length (an empty one
/// stays empty), so it never carries the real hello's.
pub(crate) fn fresh_session_id(fake: &mut [u8], seed: u64) {
    if let Some(l) = layout(fake) {
        SplitMix64::new(seed ^ 0x5e55_10d0_f4ce_0001).fill(&mut fake[l.session_id]);
    }
}

/// Applies `mods` to a fake hello. `real` is the real payload the fake
/// stands in for.
pub(crate) fn apply_mods(fake: &mut [u8], mods: &[TlsMod], real: &[u8], seed: u64) {
    let mut rng = SplitMix64::new(seed ^ 0x7115_0d5e_ed00_0001);
    for m in mods {
        let Some(l) = layout(fake) else { return };
        match m {
            TlsMod::Rnd => {
                rng.fill(&mut fake[l.random..l.random + 32]);
                rng.fill(&mut fake[l.session_id.clone()]);
            }
            TlsMod::RndSni => {
                if let Ok(info) = tls::parse_client_hello(fake) {
                    // Same length and dot positions, so no length field
                    // moves. Byte by byte: a record header may sit inside
                    // the name.
                    for at in (0..).map_while(|i| info.sni_byte(i)) {
                        if let Some(byte) = fake.get_mut(at)
                            && *byte != b'.'
                        {
                            *byte = b'a' + (rng.next_u64() % 26) as u8;
                        }
                    }
                }
            }
            TlsMod::DupSid => {
                if let Some(r) = layout(real)
                    && r.session_id.len() == l.session_id.len()
                {
                    fake[l.session_id.clone()].copy_from_slice(&real[r.session_id]);
                }
            }
            TlsMod::PadEncap => {
                // Only when padding is the last extension: then lengthening it
                // makes the real hello, which follows at the same sequence
                // number, look like the rest of the padding.
                if let Some(&(EXT_PADDING, at, _)) = l.extensions.last() {
                    let delta = real.len();
                    let mut copy = fake.to_vec();
                    let ok = grow(&mut copy, at + 2, 2, delta)
                        && grow(&mut copy, l.extensions_len_at, 2, delta)
                        && grow(&mut copy, 6, 3, delta)
                        && grow(&mut copy, 3, 2, delta);
                    if ok {
                        fake.copy_from_slice(&copy);
                    }
                }
            }
        }
    }
}

/// Splits the fake hello into two TLS records at `pos` (resolved against
/// the fake itself); unchanged when the position does not resolve.
pub(crate) fn split_record_at(fake: Vec<u8>, pos: &Pos) -> Vec<u8> {
    let Ok(info) = tls::parse_client_hello(&fake) else { return fake };
    let Some(at) = resolve_pos(pos, &L7::Tls(info), fake.len()) else { return fake };
    tls::split_record(&fake, at).unwrap_or(fake)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastdpi_proto::tls::FakeClientHelloOptions;

    fn hello(sni: &str, seed: u64, pad_to: Option<usize>) -> Vec<u8> {
        tls::build_client_hello(&FakeClientHelloOptions { sni: sni.into(), seed, pad_to })
    }

    #[test]
    fn rnd_changes_random_and_session_id_only() {
        let original = hello("www.google.com", 1, Some(517));
        let mut fake = original.clone();
        apply_mods(&mut fake, &[TlsMod::Rnd], &[], 9);
        assert_eq!(fake.len(), original.len());
        assert_ne!(fake[11..43], original[11..43]);
        let info = tls::parse_client_hello(&fake).unwrap();
        assert_eq!(info.sni.unwrap().host, "www.google.com");
        assert!(info.complete);
    }

    #[test]
    fn fresh_session_id_keeps_the_length() {
        let real = hello("discord.com", 7, None);
        let mut fake = real.clone();
        fresh_session_id(&mut fake, 1);
        let (r, f) = (layout(&real).unwrap(), layout(&fake).unwrap());
        assert_eq!(f.session_id, r.session_id, "same place and length");
        assert_ne!(&fake[f.session_id.clone()], &real[r.session_id.clone()]);
        assert_eq!(fake[..44], real[..44]);
        assert_eq!(fake[76..], real[76..]);
        let mut other = real.clone();
        fresh_session_id(&mut other, 2);
        assert_ne!(other, fake, "seed matters");
        for mut junk in [vec![], vec![0x16, 3, 1, 0, 9, 1], vec![0xab; 100]] {
            let before = junk.clone();
            fresh_session_id(&mut junk, 1);
            assert_eq!(junk, before);
        }
    }

    #[test]
    fn rndsni_keeps_the_shape() {
        let mut fake = hello("www.google.com", 1, Some(517));
        apply_mods(&mut fake, &[TlsMod::RndSni], &[], 3);
        let host = tls::parse_client_hello(&fake).unwrap().sni.unwrap().host;
        assert_ne!(host, "www.google.com");
        assert_eq!(host.len(), 14);
        assert_eq!(host.matches('.').count(), 2);
    }

    #[test]
    fn dupsid_copies_the_real_session_id() {
        let real = hello("discord.com", 7, None);
        let mut fake = hello("www.google.com", 8, Some(517));
        apply_mods(&mut fake, &[TlsMod::DupSid], &real, 1);
        let (r, f) = (layout(&real).unwrap(), layout(&fake).unwrap());
        assert_eq!(&fake[f.session_id], &real[r.session_id]);
    }

    #[test]
    fn padencap_covers_the_real_hello() {
        let real = hello("discord.com", 7, None);
        let original = hello("www.google.com", 8, Some(517));
        let mut fake = original.clone();
        apply_mods(&mut fake, &[TlsMod::PadEncap], &real, 1);
        assert_eq!(fake.len(), original.len(), "no bytes added");
        let record_len = usize::from(u16::from_be_bytes([fake[3], fake[4]]));
        assert_eq!(record_len, original.len() - 5 + real.len());
        // A stream reader that concatenates fake + real sees one record.
        let mut stream = fake.clone();
        stream.extend_from_slice(&real);
        let info = tls::parse_client_hello(&stream).unwrap();
        assert!(info.complete);
        assert_eq!(info.sni.unwrap().host, "www.google.com");
    }

    #[test]
    fn tls_record_split_at_sni() {
        let fake = hello("www.google.com", 1, Some(517));
        let split = split_record_at(fake.clone(), &"sni".parse().unwrap());
        assert_eq!(split.len(), fake.len() + 5);
        assert_eq!(split_record_at(fake.clone(), &"99999".parse().unwrap()), fake);
    }

    #[test]
    fn garbage_is_left_alone() {
        for mut junk in [vec![], vec![0x16], vec![0x16, 3, 1, 0xff, 0xff, 1], vec![0xab; 600]] {
            let before = junk.clone();
            apply_mods(&mut junk, &TlsMod::ALL, &before, 1);
            assert_eq!(junk, before);
            assert_eq!(split_record_at(junk.clone(), &"sni".parse().unwrap()), before);
        }
    }
}
