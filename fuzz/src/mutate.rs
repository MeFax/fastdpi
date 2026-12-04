//! A small deterministic mutator, so the fuzz targets can run on the stable
//! toolchain without libFuzzer: bit flips, interesting values, length-field
//! tweaks, truncations, insertions, deletions and splices with other seeds,
//! driven by a seeded SplitMix64.

/// SplitMix64: tiny, fast and good enough to pick mutations.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish in `0..n` (0 when `n` is 0).
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next_u64() % n as u64) as usize }
    }
}

/// Longest input a mutation may produce.
const MAX_LEN: usize = 64 * 1024;

/// Bytes worth trying anywhere: boundaries of signed and unsigned fields,
/// TLS/QUIC type bytes, ASCII separators.
const INTERESTING: [u8; 16] =
    [0x00, 0x01, 0x02, 0x03, 0x05, 0x06, 0x16, 0x20, 0x2e, 0x3f, 0x40, 0x7f, 0x80, 0xc0, 0xfe, 0xff];

/// A mutated copy of `seed`: one to four mutations, `others` (the rest of
/// the target's corpus) as splice material.
pub fn mutate(rng: &mut Rng, seed: &[u8], others: &[Vec<u8>]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        match rng.below(10) {
            0 | 1 => {
                // A bit flip, half the time in the first 64 bytes, where the
                // headers and length fields are.
                if let Some(i) = position(rng, &v) {
                    v[i] ^= 1 << rng.below(8);
                }
            }
            2 => {
                if let Some(i) = position(rng, &v) {
                    v[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
            }
            3 | 4 => tweak_length(rng, &mut v),
            5 => {
                // Truncation, often close to the end.
                let keep =
                    if rng.below(2) == 0 { rng.below(v.len() + 1) } else { v.len().saturating_sub(rng.below(8)) };
                v.truncate(keep);
            }
            6 => {
                // Deletion of a short range.
                if !v.is_empty() {
                    let start = rng.below(v.len());
                    let end = (start + 1 + rng.below(16)).min(v.len());
                    v.drain(start..end);
                }
            }
            7 => {
                // Duplication of a short range in place.
                if !v.is_empty() {
                    let start = rng.below(v.len());
                    let end = (start + 1 + rng.below(16)).min(v.len());
                    let chunk = v[start..end].to_vec();
                    let at = rng.below(v.len() + 1);
                    v.splice(at..at, chunk);
                }
            }
            8 => {
                // Splice: a range of another seed, inserted or overwriting.
                if let Some(other) = others.get(rng.below(others.len())).filter(|o| !o.is_empty()) {
                    let start = rng.below(other.len());
                    let end = (start + 1 + rng.below(64)).min(other.len());
                    let chunk = &other[start..end];
                    let at = rng.below(v.len() + 1);
                    if rng.below(2) == 0 {
                        v.splice(at..at, chunk.iter().copied());
                    } else {
                        let end = (at + chunk.len()).min(v.len());
                        v.splice(at..end, chunk.iter().copied());
                    }
                }
            }
            _ => {
                // Random bytes, inserted.
                let at = rng.below(v.len() + 1);
                let len = 1 + rng.below(8);
                let bytes: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
                v.splice(at..at, bytes);
            }
        }
    }
    v.truncate(MAX_LEN);
    v
}

/// A byte index, biased towards the start of the input.
fn position(rng: &mut Rng, v: &[u8]) -> Option<usize> {
    if v.is_empty() {
        return None;
    }
    let range = if rng.below(2) == 0 { v.len().min(64) } else { v.len() };
    Some(rng.below(range))
}

/// Treats the bytes at a position as a 1-, 2- or 3-byte big-endian length
/// (TLS, QUIC and DNS all use those) and nudges it: off by one or two,
/// zero, all ones, or a random value.
fn tweak_length(rng: &mut Rng, v: &mut [u8]) {
    let width = 1 + rng.below(3);
    if v.len() < width {
        return;
    }
    let range = if rng.below(2) == 0 { v.len().min(80) } else { v.len() };
    let at = rng.below(range.saturating_sub(width - 1));
    let field = &mut v[at..at + width];
    let mut value = field.iter().fold(0u32, |acc, &b| acc << 8 | u32::from(b));
    let max = (1u32 << (8 * width)) - 1;
    value = match rng.below(6) {
        0 => value.wrapping_add(1),
        1 => value.wrapping_sub(1),
        2 => value.wrapping_add(2),
        3 => value.wrapping_sub(2),
        4 => [0, max][rng.below(2)],
        _ => rng.next_u64() as u32,
    } & max;
    for (i, b) in field.iter_mut().enumerate() {
        *b = (value >> (8 * (width - 1 - i))) as u8;
    }
}
