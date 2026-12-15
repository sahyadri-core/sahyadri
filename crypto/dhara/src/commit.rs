// commit.rs
// Ajtai commitment scheme (Definition 8): com = (Setup, Commit).
// pp is a random kappa x m matrix over R_F. Commit(pp, z) = pp * z.

use crate::field::Fp;
use crate::ring::{RingElem, D};

pub struct AjtaiParams {
    pub kappa: usize,
    pub m: usize,
    pub matrix: Vec<Vec<RingElem>>, // kappa rows, m cols
}

impl AjtaiParams {
    /// Deterministic setup from a seed (use a real CSPRNG seed in production;
    /// never hand-roll randomness for commitment parameters).
    pub fn setup(kappa: usize, m: usize, seed: [u8; 32]) -> Self {
        let mut matrix = Vec::with_capacity(kappa);
        let mut rng = Shake256Rng::new(seed);
        for _ in 0..kappa {
            let mut row = Vec::with_capacity(m);
            for _ in 0..m {
                row.push(rng.next_ring_elem());
            }
            matrix.push(row);
        }
        AjtaiParams { kappa, m, matrix }
    }

    /// c = M * z, a ring matrix-vector product. z must have length m.
    pub fn commit(&self, z: &[RingElem]) -> Vec<RingElem> {
        assert_eq!(z.len(), self.m, "witness length must match pp.m");
        let mut c = vec![RingElem::ZERO; self.kappa];
        for i in 0..self.kappa {
            let mut acc = RingElem::ZERO;
            for j in 0..self.m {
                acc = acc.add(&self.matrix[i][j].mul(&z[j]));
            }
            c[i] = acc;
        }
        c
    }

    /// Homomorphism check helper: Commit is RF-linear, so callers fold
    /// commitments the same way they fold witnesses (c + delta*c').
    pub fn combine(c1: &[RingElem], c2: &[RingElem], delta: RingElem) -> Vec<RingElem> {
        assert_eq!(c1.len(), c2.len());
        c1.iter()
            .zip(c2.iter())
            .map(|(a, b)| a.add(&delta.mul(b)))
            .collect()
    }
}

// Minimal SHAKE256-backed deterministic RNG for matrix generation.
// Swap for your existing SHAKE256 implementation if sahyadri already has one —
// do not maintain two hash backends.
pub struct Shake256Rng {
    state: [u8; 32],
    counter: u64,
}

impl Shake256Rng {
    pub fn new(seed: [u8; 32]) -> Self {
        Shake256Rng { state: seed, counter: 0 }
    }

    fn next_u64(&mut self) -> u64 {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut buf = [0u8; 40];
        buf[..32].copy_from_slice(&self.state);
        buf[32..].copy_from_slice(&self.counter.to_le_bytes());
        self.counter += 1;
        let mut h = sha3::Shake256::default();
        h.update(&buf);
        let mut out = [0u8; 8];
        h.finalize_xof().read(&mut out);
        u64::from_le_bytes(out)
    }

    fn next_fp(&mut self) -> Fp {
        Fp::new(self.next_u64())
    }

    fn next_ring_elem(&mut self) -> RingElem {
        let mut coeffs = [Fp::ZERO; D];
        for c in coeffs.iter_mut() {
            *c = self.next_fp();
        }
        RingElem { coeffs }
    }
}
