//! Client Initial packet protection (RFC 9001 §5, RFC 9369 §3.3).
//!
//! Initial keys are derived from public values (a per-version salt and the
//! client's Destination Connection ID), so they protect against nothing but
//! accidental ossification; anyone on the path can derive them, and so can we.

use super::{QUIC_V1, QUIC_V2};
use crate::ProtoError;
use ring::aead::quic::{AES_128, HeaderProtectionKey};
use ring::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf;

/// RFC 9001 §5.2.
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f,
    0x0a,
];
/// RFC 9369 §3.3.1.
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e,
    0xd9,
];

pub(super) const TAG_LEN: usize = 16;
pub(super) const SAMPLE_LEN: usize = 16;

/// Raw client Initial secrets. Kept apart from the ring key objects (which
/// hide their bytes) so the RFC test vectors can be checked directly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Secrets {
    pub(super) secret: [u8; 32],
    pub(super) key: [u8; 16],
    pub(super) iv: [u8; 12],
    pub(super) hp: [u8; 16],
}

impl Secrets {
    pub(super) fn client(version: u32, dcid: &[u8]) -> Result<Self, ProtoError> {
        let (salt, prefix): (&[u8], &[u8]) = match version {
            QUIC_V1 => (&SALT_V1, b"quic "),
            QUIC_V2 => (&SALT_V2, b"quicv2 "),
            _ => return Err(ProtoError::Unsupported("QUIC version")),
        };
        let initial = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(dcid);
        let mut s = Secrets { secret: [0; 32], key: [0; 16], iv: [0; 12], hp: [0; 16] };
        expand_label(&initial, b"client in", &mut s.secret)?;
        let client = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, &s.secret);
        expand_label(&client, &[prefix, b"key"].concat(), &mut s.key)?;
        expand_label(&client, &[prefix, b"iv"].concat(), &mut s.iv)?;
        expand_label(&client, &[prefix, b"hp"].concat(), &mut s.hp)?;
        Ok(s)
    }
}

/// Ready-to-use AEAD and header-protection keys for one direction.
pub(super) struct Keys {
    aead: LessSafeKey,
    iv: [u8; 12],
    hp: HeaderProtectionKey,
}

impl Keys {
    pub(super) fn client(version: u32, dcid: &[u8]) -> Result<Self, ProtoError> {
        let s = Secrets::client(version, dcid)?;
        let aead = UnboundKey::new(&AES_128_GCM, &s.key).map_err(|_| ProtoError::Decrypt)?;
        let hp = HeaderProtectionKey::new(&AES_128, &s.hp).map_err(|_| ProtoError::Decrypt)?;
        Ok(Self { aead: LessSafeKey::new(aead), iv: s.iv, hp })
    }

    /// Header protection mask for a 16-byte ciphertext sample.
    pub(super) fn mask(&self, sample: &[u8]) -> Result<[u8; 5], ProtoError> {
        self.hp.new_mask(sample).map_err(|_| ProtoError::Decrypt)
    }

    /// Decrypts `payload` (ciphertext + tag) in place and returns the
    /// plaintext part of it.
    pub(super) fn open<'a>(&self, pn: u64, header: &[u8], payload: &'a mut [u8]) -> Result<&'a mut [u8], ProtoError> {
        self.aead.open_in_place(self.nonce(pn), Aad::from(header), payload).map_err(|_| ProtoError::Decrypt)
    }

    /// Encrypts `payload` in place and appends the tag.
    pub(super) fn seal(&self, pn: u64, header: &[u8], payload: &mut Vec<u8>) -> Result<(), ProtoError> {
        self.aead.seal_in_place_append_tag(self.nonce(pn), Aad::from(header), payload).map_err(|_| ProtoError::Decrypt)
    }

    /// RFC 9001 §5.3: the IV XORed with the packet number, right-aligned.
    fn nonce(&self, pn: u64) -> Nonce {
        let mut nonce = self.iv;
        for (n, p) in nonce.iter_mut().rev().zip(pn.to_le_bytes()) {
            *n ^= p;
        }
        Nonce::assume_unique_for_key(nonce)
    }
}

/// TLS 1.3 HkdfLabel (RFC 8446 §7.1) with an empty context.
fn hkdf_label(len: usize, label: &[u8]) -> Option<Vec<u8>> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&u16::try_from(len).ok()?.to_be_bytes());
    info.push(u8::try_from(6 + label.len()).ok()?);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    Some(info)
}

struct OkmLen(usize);

impl hkdf::KeyType for OkmLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand_label(prk: &hkdf::Prk, label: &[u8], out: &mut [u8]) -> Result<(), ProtoError> {
    let info = hkdf_label(out.len(), label).ok_or(ProtoError::Decrypt)?;
    prk.expand(&[&info], OkmLen(out.len())).and_then(|okm| okm.fill(out)).map_err(|_| ProtoError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2).unwrap(), 16).unwrap()).collect()
    }

    const DCID: &str = "8394c8f03e515708";

    #[test]
    fn rfc9001_a1_labels() {
        assert_eq!(hkdf_label(32, b"client in").unwrap(), hex("00200f746c73313320636c69656e7420696e00"));
        assert_eq!(hkdf_label(16, b"quic key").unwrap(), hex("00100e746c7331332071756963206b657900"));
        assert_eq!(hkdf_label(12, b"quic iv").unwrap(), hex("000c0d746c733133207175696320697600"));
        assert_eq!(hkdf_label(16, b"quic hp").unwrap(), hex("00100d746c733133207175696320687000"));
    }

    #[test]
    fn rfc9369_a1_labels() {
        assert_eq!(hkdf_label(16, b"quicv2 key").unwrap(), hex("001010746c73313320717569637632206b657900"));
        assert_eq!(hkdf_label(12, b"quicv2 iv").unwrap(), hex("000c0f746c7331332071756963763220697600"));
        assert_eq!(hkdf_label(16, b"quicv2 hp").unwrap(), hex("00100f746c7331332071756963763220687000"));
    }

    #[test]
    fn rfc9001_a1_client_keys() {
        let s = Secrets::client(QUIC_V1, &hex(DCID)).unwrap();
        assert_eq!(s.secret.to_vec(), hex("c00cf151ca5be075ed0ebfb5c80323c4 2d6b7db67881289af4008f1f6c357aea"));
        assert_eq!(s.key.to_vec(), hex("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(s.iv.to_vec(), hex("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(s.hp.to_vec(), hex("9f50449e04a0e810283a1e9933adedd2"));
    }

    #[test]
    fn rfc9369_a1_client_keys() {
        let s = Secrets::client(QUIC_V2, &hex(DCID)).unwrap();
        assert_eq!(s.secret.to_vec(), hex("14ec9d6eb9fd7af83bf5a668bc17a7e2 83766aade7ecd0891f70f9ff7f4bf47b"));
        assert_eq!(s.key.to_vec(), hex("8b1a0bc121284290a29e0971b5cd045d"));
        assert_eq!(s.iv.to_vec(), hex("91f73e2351d8fa91660e909f"));
        assert_eq!(s.hp.to_vec(), hex("45b95e15235d6f45a6b19cbcb0294ba9"));
    }

    #[test]
    fn header_protection_masks() {
        // RFC 9001 A.2 and RFC 9369 A.2 samples and masks.
        let v1 = Keys::client(QUIC_V1, &hex(DCID)).unwrap();
        assert_eq!(v1.mask(&hex("d1b1c98dd7689fb8ec11d242b123dc9b")).unwrap().to_vec(), hex("437b9aec36"));
        let v2 = Keys::client(QUIC_V2, &hex(DCID)).unwrap();
        assert_eq!(v2.mask(&hex("ffe67b6abcdb4298b485dd04de806071")).unwrap().to_vec(), hex("94a0c95e80"));
        assert_eq!(v1.mask(&[0; 15]).map(|_| ()), Err(ProtoError::Decrypt));
    }

    #[test]
    fn unknown_version() {
        assert!(matches!(Secrets::client(0xff00_001d, &[1; 8]), Err(ProtoError::Unsupported(_))));
    }
}
