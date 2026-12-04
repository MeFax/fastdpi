//! A small, fast, per-list seeded hasher for short host names.
//!
//! Host names are short (typically 10-40 bytes), so the general-purpose
//! SipHash used by `std` spends most of its time on setup and finalisation.
//! This hasher consumes eight bytes per step with a folded 64x64->128 bit
//! multiply (the construction used by wyhash/foldhash) and is seeded from
//! `std`'s per-process random keys, so bucket placement is not predictable
//! from outside the process.
//!
//! It is not a cryptographic hash. Keys stored in a [`crate::HostList`] come
//! from configuration, while lookups (which may be attacker-controlled host
//! names) cannot degrade a SwissTable on their own, so this trade-off is
//! appropriate here.

use std::hash::{BuildHasher, Hasher, RandomState};

/// Multipliers: arbitrary odd 64-bit constants with good bit dispersion
/// (fractional digits of pi).
const MUL_A: u64 = 0x243f_6a88_85a3_08d3;
const MUL_B: u64 = 0x1319_8a2e_0370_7345;
const MUL_C: u64 = 0xa409_3822_299f_31d1;

/// Value hashed with `std`'s random keys to derive a seed.
const SEED_INPUT: u64 = 0x6661_7374_6470_6921; // "fastdpi!"

#[inline(always)]
fn folded_multiply(a: u64, b: u64) -> u64 {
    let full = u128::from(a) * u128::from(b);
    (full as u64) ^ ((full >> 64) as u64)
}

/// [`BuildHasher`] for [`HostHasher`]; every instance gets a random seed.
#[derive(Clone, Copy)]
pub(crate) struct HostHashState {
    seed: u64,
}

impl HostHashState {
    /// A state with a fixed seed (used by tests).
    #[cfg(test)]
    pub(crate) const fn with_seed(seed: u64) -> Self {
        Self { seed }
    }
}

impl Default for HostHashState {
    fn default() -> Self {
        Self {
            seed: RandomState::new().hash_one(SEED_INPUT),
        }
    }
}

impl BuildHasher for HostHashState {
    type Hasher = HostHasher;

    #[inline]
    fn build_hasher(&self) -> HostHasher {
        HostHasher { acc: self.seed }
    }
}

/// Streaming hasher produced by [`HostHashState`].
pub(crate) struct HostHasher {
    acc: u64,
}

impl Hasher for HostHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut acc = self.acc;
        let mut chunks = bytes.chunks_exact(8);
        for chunk in chunks.by_ref() {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            acc = folded_multiply(acc ^ u64::from_le_bytes(word), MUL_A);
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            for (dst, src) in word.iter_mut().zip(rest) {
                *dst = *src;
            }
            // The length prefix written by `[u8]: Hash` disambiguates the
            // zero padding ("ab" vs "ab\0").
            acc = folded_multiply(acc ^ u64::from_le_bytes(word), MUL_B);
        }
        self.acc = acc;
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.write_u64(u64::from(i));
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.acc = folded_multiply(self.acc ^ i, MUL_B);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.write_u64(i as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        folded_multiply(self.acc ^ MUL_A, MUL_C)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn hash_bytes(state: &HostHashState, bytes: &[u8]) -> u64 {
        state.hash_one(bytes)
    }

    #[test]
    fn deterministic_for_one_state() {
        let s = HostHashState::default();
        assert_eq!(
            hash_bytes(&s, b"discord.com"),
            hash_bytes(&s, b"discord.com")
        );
        let boxed: Box<[u8]> = b"discord.com".to_vec().into_boxed_slice();
        // Box<[u8]> and [u8] must hash identically for HashMap lookups.
        assert_eq!(s.hash_one(&boxed), s.hash_one(&b"discord.com"[..]));
    }

    #[test]
    fn seed_changes_output() {
        let a = HostHashState::with_seed(1);
        let b = HostHashState::with_seed(2);
        assert_ne!(
            hash_bytes(&a, b"example.com"),
            hash_bytes(&b, b"example.com")
        );
    }

    #[test]
    fn padding_and_length_are_distinguished() {
        let s = HostHashState::with_seed(7);
        assert_ne!(hash_bytes(&s, b"ab"), hash_bytes(&s, b"ab\0"));
        assert_ne!(hash_bytes(&s, b""), hash_bytes(&s, b"\0"));
        assert_ne!(hash_bytes(&s, b"abcdefgh"), hash_bytes(&s, b"abcdefgh\0"));
    }

    #[test]
    fn no_collisions_on_many_similar_names() {
        let s = HostHashState::with_seed(0xdead_beef);
        let mut seen = HashSet::new();
        let mut buckets = HashSet::new();
        for i in 0..50_000u32 {
            let name = format!("host{i}.example.com");
            assert!(
                seen.insert(hash_bytes(&s, name.as_bytes())),
                "collision at {name}"
            );
            // Low bits (bucket index) and top 7 bits (SwissTable tag) must
            // both vary.
            buckets.insert(hash_bytes(&s, name.as_bytes()) & 0xfff);
        }
        assert!(
            buckets.len() > 4000,
            "poor low-bit dispersion: {}",
            buckets.len()
        );
        let tags: HashSet<u64> = (0..10_000u32)
            .map(|i| hash_bytes(&s, format!("{i}.net").as_bytes()) >> 57)
            .collect();
        assert_eq!(tags.len(), 128, "poor high-bit dispersion");
    }
}
