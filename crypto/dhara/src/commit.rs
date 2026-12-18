use rayon::prelude::*;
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
        let matrix: Vec<Vec<RingElem>> = (0..kappa)
            .into_par_iter()
            .map(|i| {
                let mut rng = Shake256Rng {
                    state: seed,
                    counter: (i * m * D) as u64,
                };
                let mut row = Vec::with_capacity(m);
                for _ in 0..m {
                    row.push(rng.next_ring_elem());
                }
                row
            })
            .collect();
        AjtaiParams { kappa, m, matrix }
    }

    /// c = M * z, a ring matrix-vector product. z must have length m.
    pub fn commit(&self, z: &[RingElem]) -> Vec<RingElem> {
        assert_eq!(z.len(), self.m, "witness length must match pp.m");
        if self.kappa >= 8 && self.m >= 64 {
            self.matrix
                .par_iter()
                .map(|row| {
                    let mut acc = RingElem::ZERO;
                    for j in 0..self.m {
                        if z[j] != RingElem::ZERO {
                            acc = acc.add(&row[j].mul(&z[j]));
                        }
                    }
                    acc
                })
                .collect()
        } else {
            let mut c = vec![RingElem::ZERO; self.kappa];
            for i in 0..self.kappa {
                let mut acc = RingElem::ZERO;
                for j in 0..self.m {
                    if z[j] != RingElem::ZERO {
                        acc = acc.add(&self.matrix[i][j].mul(&z[j]));
                    }
                }
                c[i] = acc;
            }
            c
        }
    }

    /// Homomorphism check helper: Commit is RF-linear, so callers fold
    /// commitments the same way they fold witnesses (c + delta*c').
    pub fn setup_col0(kappa: usize, m: usize, seed: [u8; 32]) -> Vec<RingElem> {
        let mut col0 = Vec::with_capacity(kappa);
        for i in 0..kappa {
            let mut rng = Shake256Rng {
                state: seed,
                counter: (i * m * D) as u64,
            };
            col0.push(rng.next_ring_elem());
        }
        col0
    }

    pub fn col0(&self) -> Vec<RingElem> {
        self.matrix.iter().map(|row| row[0]).collect()
    }

    pub fn commit_private_len(&self, z: &[RingElem], pub_len: usize) -> Vec<RingElem> {
        let mut z_priv = z.to_vec();
        for i in 0..pub_len.min(D) {
            z_priv[0].coeffs[i] = Fp::ZERO;
        }
        self.commit(&z_priv)
    }

    pub fn commit_private(&self, z: &[RingElem]) -> Vec<RingElem> {
        assert_eq!(z.len(), self.m, "witness length must match pp.m");
        if self.kappa >= 8 && self.m >= 64 {
            self.matrix
                .par_iter()
                .map(|row| {
                    let mut acc = RingElem::ZERO;
                    for j in 1..self.m {
                        if z[j] != RingElem::ZERO {
                            acc = acc.add(&row[j].mul(&z[j]));
                        }
                    }
                    acc
                })
                .collect()
        } else {
            let mut c = vec![RingElem::ZERO; self.kappa];
            for i in 0..self.kappa {
                let mut acc = RingElem::ZERO;
                for j in 1..self.m {
                    if z[j] != RingElem::ZERO {
                        acc = acc.add(&self.matrix[i][j].mul(&z[j]));
                    }
                }
                c[i] = acc;
            }
            c
        }
    }

    pub fn combine_public_commitment(
        col0: &[RingElem],
        public_inputs: &[Fp],
        private_comm: &[RingElem],
    ) -> Result<Vec<RingElem>, &'static str> {
        if public_inputs.len() > D || col0.len() != private_comm.len() {
            return Err("public input or commitment shape mismatch");
        }
        let mut buf = [Fp::ZERO; D];
        buf[..public_inputs.len()].copy_from_slice(public_inputs);
        let pub_ring = crate::embed::pack_f(&buf)[0];
        Ok(col0
            .iter()
            .zip(private_comm.iter())
            .map(|(a0, cp)| cp.add(&a0.mul(&pub_ring)))
            .collect())
    }


    /// Reduce a wide `i128` polynomial accumulator mod (X^D + X^(D/2) + 1) and mod Goldilocks P.
    #[inline]
    fn reduce_wide_i128(wide: &[i128; 2 * D - 1]) -> RingElem {
        let mut w = *wide;
        for i in (D..w.len()).rev() {
            let c = w[i];
            if c == 0 {
                continue;
            }
            w[i] = 0;
            let lo = i - D;
            w[lo + 27] -= c;
            w[lo] -= c;
        }
        let p = crate::field::P as i128;
        let mut coeffs = [Fp::ZERO; D];
        for i in 0..D {
            let r = w[i].rem_euclid(p);
            coeffs[i] = Fp(r as u64);
        }
        RingElem { coeffs }
    }

    /// Fast Ajtai commitment for small-norm witnesses (`|c| <= 16384`, e.g. decider/decomposed).
    /// Accumulates the entire `m`-element ring dot product in `i128` with 0 modular reductions
    /// inside the inner 54x54 loop (max |wide| <= 2^100 << 2^127).
    pub fn commit_small_norm(&self, z: &[RingElem]) -> Vec<RingElem> {
        assert_eq!(z.len(), self.m, "witness length must match pp.m");
        let z_signed: Vec<Option<[i128; D]>> = z
            .iter()
            .map(|elem| {
                if *elem == RingElem::ZERO {
                    None
                } else {
                    let mut arr = [0i128; D];
                    for k in 0..D {
                        arr[k] = elem.coeffs[k].to_signed_repr();
                    }
                    Some(arr)
                }
            })
            .collect();

        self.matrix
            .par_iter()
            .map(|row| {
                let mut wide = [0i128; 2 * D - 1];
                for j in 0..self.m {
                    if let Some(ref zb) = z_signed[j] {
                        let a = &row[j].coeffs;
                        for i in 0..D {
                            let ai = a[i].0 as i128;
                            if ai == 0 {
                                continue;
                            }
                            for k in 0..D {
                                wide[i + k] += ai * zb[k];
                            }
                        }
                    }
                }
                Self::reduce_wide_i128(&wide)
            })
            .collect()
    }

    /// Zero-matrix streaming Ajtai commitment for `sahyadri-light` verifiers.
    /// Computes `M * z` directly from `seed` with 0 bytes of stored Ajtai matrix RAM.
    pub fn commit_streaming_small_norm(
        kappa: usize,
        m: usize,
        seed: [u8; 32],
        z: &[RingElem],
    ) -> Vec<RingElem> {
        assert_eq!(z.len(), m, "witness length must match pp.m");
        let z_signed: Vec<Option<[i128; D]>> = z
            .iter()
            .map(|elem| {
                if *elem == RingElem::ZERO {
                    None
                } else {
                    let mut arr = [0i128; D];
                    for k in 0..D {
                        arr[k] = elem.coeffs[k].to_signed_repr();
                    }
                    Some(arr)
                }
            })
            .collect();

        #[cfg(not(target_arch = "wasm32"))]
        let iter = (0..kappa).into_par_iter();
        #[cfg(target_arch = "wasm32")]
        let iter = 0..kappa;
        iter.map(|row_idx| {
                let mut rng = Shake256Rng {
                    state: seed,
                    counter: (row_idx * m * D) as u64,
                };
                let mut wide = [0i128; 2 * D - 1];
                for j in 0..m {
                    if let Some(ref zb) = z_signed[j] {
                        let a = rng.next_ring_elem();
                        for i in 0..D {
                            let ai = a.coeffs[i].0 as i128;
                            if ai == 0 {
                                continue;
                            }
                            for k in 0..D {
                                wide[i + k] += ai * zb[k];
                            }
                        }
                    } else {
                        rng.counter += D as u64;
                    }
                }
                Self::reduce_wide_i128(&wide)
            })
            .collect()
    }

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


#[cfg(test)]
mod tests {
    use super::*;
    use crate::embed::pack_f;
    use crate::field::Fp;

    #[test]
    fn test_commitment_is_homomorphic() {
        // Commit(z1 + delta*z2) == Commit(z1) + delta*Commit(z2), the
        // property fold_step's correctness depends on at every step.
        let seed = [1u8; 32];
        let witness_len_ring = 2;
        let ajtai = AjtaiParams::setup(3, witness_len_ring, seed);

        let z1_flat: Vec<Fp> = (0..witness_len_ring * crate::ring::D)
            .map(|i| Fp::new((i % 5) as u64))
            .collect();
        let z2_flat: Vec<Fp> = (0..witness_len_ring * crate::ring::D)
            .map(|i| Fp::new(((i * 3 + 1) % 7) as u64))
            .collect();
        let z1 = pack_f(&z1_flat);
        let z2 = pack_f(&z2_flat);

        let delta = RingElem::from_const(Fp::new(5));

        let z_combined: Vec<RingElem> = z1.iter().zip(z2.iter())
            .map(|(a, b)| a.add(&delta.mul(b)))
            .collect();

        let c1 = ajtai.commit(&z1);
        let c2 = ajtai.commit(&z2);
        let c_combined_direct = ajtai.commit(&z_combined);
        let c_combined_via_homomorphism = AjtaiParams::combine(&c1, &c2, delta);

        assert_eq!(
            c_combined_direct, c_combined_via_homomorphism,
            "Ajtai commitment is not homomorphic — fold_step's commitment combining is unsound"
        );
    }

    #[test]
    fn test_commitment_is_deterministic_and_distinct() {
        let seed = [2u8; 32];
        let ajtai = AjtaiParams::setup(3, 2, seed);

        let z_flat: Vec<Fp> = (0..2 * crate::ring::D).map(|i| Fp::new(i as u64)).collect();
        let z = pack_f(&z_flat);

        let c1 = ajtai.commit(&z);
        let c2 = ajtai.commit(&z);
        assert_eq!(c1, c2, "committing the same witness twice must give the same commitment");

        let mut z_flat_diff = z_flat.clone();
        z_flat_diff[0] = z_flat_diff[0].add(Fp::new(1));
        let z_diff = pack_f(&z_flat_diff);
        let c3 = ajtai.commit(&z_diff);
        assert_ne!(c1, c3, "different witnesses must not collide trivially");
    }
}
