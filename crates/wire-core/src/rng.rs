//! Deterministic seeded pseudo-random number generation for reproducible simulations.

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha8Rng;
use sha2::{Digest, Sha256};

/// Cross-platform deterministic RNG backed by `ChaCha8Rng`.
#[derive(Debug, Clone)]
pub struct DeterministicRng {
    seed: u64,
    inner: ChaCha8Rng,
}

impl DeterministicRng {
    pub fn new(seed: u64) -> Self {
        Self {
            seed,
            inner: ChaCha8Rng::seed_from_u64(seed),
        }
    }

    pub fn from_seed_and_pos(seed: u64, word_pos: u128) -> Self {
        let mut inner = ChaCha8Rng::seed_from_u64(seed);
        inner.set_word_pos(word_pos);
        Self { seed, inner }
    }

    pub fn word_pos(&self) -> u128 {
        self.inner.get_word_pos()
    }

    /// Derives an independent child RNG stream for a specific component (e.g. link id).
    pub fn derive(&self, label: &str) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(self.seed.to_le_bytes());
        hasher.update(b":");
        hasher.update(label.as_bytes());
        let digest = hasher.finalize();
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&digest[..8]);
        Self::new(u64::from_le_bytes(bytes))
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Uniform float in `[0.0, 1.0)`.
    pub fn next_f64(&mut self) -> f64 {
        self.inner.gen::<f64>()
    }

    /// Returns `true` with probability `prob` in `[0.0, 1.0]`.
    pub fn bernoulli(&mut self, prob: f64) -> bool {
        if prob <= 0.0 {
            return false;
        }
        if prob >= 1.0 {
            return true;
        }
        self.next_f64() < prob
    }

    /// Uniform integer in `[low, high]`.
    pub fn range_u64(&mut self, low: u64, high: u64) -> u64 {
        if low >= high {
            return low;
        }
        self.inner.gen_range(low..=high)
    }

    /// Box-Muller standard normal sample N(0, 1), clamped to `[-3.0, 3.0]` for bounded link jitter.
    pub fn bounded_gaussian(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        let z = (-2.0 * u1.ln()).sqrt() * (2.0 * std::f64::consts::PI * u2).cos();
        z.clamp(-3.0, 3.0)
    }

    /// Random byte in `0..=255`.
    pub fn next_u8(&mut self) -> u8 {
        self.inner.gen::<u8>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_sequences_match_for_same_seed() {
        let mut a = DeterministicRng::new(42);
        let mut b = DeterministicRng::new(42);
        for _ in 0..100 {
            assert_eq!(a.next_f64(), b.next_f64());
        }
        let pos = a.word_pos();
        let mut restored = DeterministicRng::from_seed_and_pos(42, pos);
        for _ in 0..25 {
            assert_eq!(a.next_f64(), restored.next_f64());
        }
        let mut c = DeterministicRng::new(43);
        assert_ne!(DeterministicRng::new(42).next_f64(), c.next_f64());
    }
}
