//! Tiny deterministic PRNG for fake payload synthesis.
//!
//! Fakes only need bytes that *look* random to a middlebox; they never carry
//! secrets, so a seeded SplitMix64 is the right tool: fast, reproducible from
//! a profile seed, and dependency free.

#[derive(Debug, Clone)]
pub(crate) struct SplitMix64(u64);

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        // Decorrelate small seeds (0, 1, 2, ...) from each other.
        Self(seed ^ 0x6a09_e667_f3bc_c908)
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }

    pub(crate) fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_seed_dependent() {
        let a: [u8; 32] = SplitMix64::new(1).bytes();
        let b: [u8; 32] = SplitMix64::new(1).bytes();
        let c: [u8; 32] = SplitMix64::new(2).bytes();
        assert_eq!(a, b);
        assert_ne!(a, c);
        let mut odd = [0u8; 13];
        SplitMix64::new(0).fill(&mut odd);
        assert!(odd.iter().any(|&b| b != 0));
    }
}
