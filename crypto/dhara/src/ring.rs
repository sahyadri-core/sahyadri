// ring.rs
// Ring R_F := F[X] / Phi(X), Phi(X) = X^54 + X^27 + 1 (Goldilocks-compatible, d = 54).
// Elements stored as 54 field coefficients, low degree first.

use crate::field::Fp;

pub const D: usize = 54;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingElem {
    pub coeffs: [Fp; D],
}

impl RingElem {
    pub const ZERO: RingElem = RingElem { coeffs: [Fp::ZERO; D] };

    pub fn from_coeffs(c: &[Fp]) -> Self {
        assert!(c.len() <= D, "coefficient slice longer than ring degree");
        let mut coeffs = [Fp::ZERO; D];
        coeffs[..c.len()].copy_from_slice(c);
        RingElem { coeffs }
    }

    pub fn from_const(c: Fp) -> Self {
        let mut coeffs = [Fp::ZERO; D];
        coeffs[0] = c;
        RingElem { coeffs }
    }

    pub fn x() -> Self {
        let mut coeffs = [Fp::ZERO; D];
        coeffs[1] = Fp::ONE;
        RingElem { coeffs }
    }

    pub fn constant_term(&self) -> Fp {
        self.coeffs[0]
    }

    pub fn add(&self, other: &RingElem) -> RingElem {
        let mut out = [Fp::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].add(other.coeffs[i]);
        }
        RingElem { coeffs: out }
    }

    pub fn sub(&self, other: &RingElem) -> RingElem {
        let mut out = [Fp::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].sub(other.coeffs[i]);
        }
        RingElem { coeffs: out }
    }

    pub fn neg(&self) -> RingElem {
        let mut out = [Fp::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].neg();
        }
        RingElem { coeffs: out }
    }

    pub fn scale(&self, s: Fp) -> RingElem {
        let mut out = [Fp::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].mul(s);
        }
        RingElem { coeffs: out }
    }

    // Schoolbook multiply, then reduce mod Phi(X) = X^54 + X^27 + 1.
    // X^54 = -(X^27 + 1), so for exponent i >= 54:
    //   X^i = -(X^(i-27) + X^(i-54))
    // Folding from the highest degree down is safe because every target
    // index (i-27, i-54) is strictly smaller than i.
    #[inline]
    pub fn mul_acc_wide(
        &self,
        other: &RingElem,
        lo: &mut [u128; 2 * D - 1],
        hi: &mut [u64; 2 * D - 1],
    ) {
        for i in 0..D {
            let a = self.coeffs[i].0;
            if a == 0 {
                continue;
            }
            let a128 = a as u128;
            for j in 0..D {
                let prod = a128 * (other.coeffs[j].0 as u128);
                let idx = i + j;
                let (sum, carry) = lo[idx].overflowing_add(prod);
                lo[idx] = sum;
                hi[idx] += carry as u64;
            }
        }
    }

    #[inline]
    pub fn reduce_wide(lo: &[u128; 2 * D - 1], hi: &[u64; 2 * D - 1]) -> RingElem {
        let mut wide = [Fp::ZERO; 2 * D - 1];
        for k in 0..(2 * D - 1) {
            wide[k] = Fp(crate::field::reduce192(lo[k], hi[k]));
        }
        for i in (D..wide.len()).rev() {
            let c = wide[i];
            if c == Fp::ZERO {
                continue;
            }
            let lo_idx = i - D;
            wide[lo_idx + 27] = wide[lo_idx + 27].sub(c);
            wide[lo_idx] = wide[lo_idx].sub(c);
        }
        RingElem::from_coeffs(&wide[0..D])
    }

    pub fn mul(&self, other: &RingElem) -> RingElem {
        let mut lo = [0u128; 2 * D - 1];
        let mut hi = [0u64; 2 * D - 1];
        self.mul_acc_wide(other, &mut lo, &mut hi);
        Self::reduce_wide(&lo, &hi)
    }

    pub fn pow(&self, mut exp: u64) -> RingElem {
        let mut base = *self;
        let mut result = RingElem::from_const(Fp::ONE);
        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul(&base);
            }
            base = base.mul(&base);
            exp >>= 1;
        }
        result
    }
}

pub fn ring_vec_add(a: &[RingElem], b: &[RingElem]) -> Vec<RingElem> {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b.iter()).map(|(x, y)| x.add(y)).collect()
}

pub fn ring_vec_scale(a: &[RingElem], s: Fp) -> Vec<RingElem> {
    a.iter().map(|x| x.scale(s)).collect()
}


// ── R_K variant: ring elements with coefficients in the extension field ──
// Needed because y, y_rel (Definition 21) live in R_K, not R_F. The plain
// RingElem above is R_F-only (base field coefficients); folding and
// evaluation results that cross into the extension field need this
// instead, or they silently truncate to the base-field component.

use crate::field::Fp2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingElemK {
    pub coeffs: [Fp2; D],
}

impl RingElemK {
    pub const ZERO: RingElemK = RingElemK { coeffs: [Fp2::ZERO; D] };

    pub fn from_ring_elem(r: &RingElem) -> Self {
        let mut coeffs = [Fp2::ZERO; D];
        for i in 0..D {
            coeffs[i] = Fp2::from_base(r.coeffs[i]);
        }
        RingElemK { coeffs }
    }

    pub fn constant_term(&self) -> Fp2 {
        self.coeffs[0]
    }

    pub fn add(&self, other: &RingElemK) -> RingElemK {
        let mut out = [Fp2::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].add(other.coeffs[i]);
        }
        RingElemK { coeffs: out }
    }

    pub fn scale(&self, s: Fp2) -> RingElemK {
        let mut out = [Fp2::ZERO; D];
        for i in 0..D {
            out[i] = self.coeffs[i].mul(s);
        }
        RingElemK { coeffs: out }
    }

    // Same reduction rule as RingElem::mul (X^54 = -(X^27 + 1)), lifted
    // to Fp2 coefficients.
    pub fn mul(&self, other: &RingElemK) -> RingElemK {
        let mut wide = [Fp2::ZERO; 2 * D - 1];
        for i in 0..D {
            if self.coeffs[i] == Fp2::ZERO {
                continue;
            }
            for j in 0..D {
                wide[i + j] = wide[i + j].add(self.coeffs[i].mul(other.coeffs[j]));
            }
        }
        for i in (D..wide.len()).rev() {
            let c = wide[i];
            if c == Fp2::ZERO {
                continue;
            }
            wide[i] = Fp2::ZERO;
            let lo = i - D;
            wide[lo + 27] = wide[lo + 27].sub(c);
            wide[lo] = wide[lo].sub(c);
        }
        let mut coeffs = [Fp2::ZERO; D];
        coeffs.copy_from_slice(&wide[0..D]);
        RingElemK { coeffs }
    }

    pub fn mul_base(&self, other: &RingElem) -> RingElemK {
        self.mul(&RingElemK::from_ring_elem(other))
    }
}

#[cfg(test)]
mod lazy_mul_tests {
    use super::*;
    use crate::field::P;

    fn naive_ring_mul(a: &RingElem, b: &RingElem) -> RingElem {
        let mut wide = [Fp::ZERO; 2 * D - 1];
        for i in 0..D {
            for j in 0..D {
                wide[i + j] = wide[i + j].add(a.coeffs[i].mul(b.coeffs[j]));
            }
        }
        for i in (D..wide.len()).rev() {
            let c = wide[i];
            let lo = i - D;
            wide[lo + 27] = wide[lo + 27].sub(c);
            wide[lo] = wide[lo].sub(c);
        }
        RingElem::from_coeffs(&wide[0..D])
    }

    #[test]
    fn test_lazy_ring_mul_and_reduce192_bit_exact() {
        // Max edge case: all coeffs = P - 1 (forces carries into hi)
        let max_r = RingElem::from_coeffs(&[Fp(P - 1); D]);
        assert_eq!(max_r.mul(&max_r), naive_ring_mul(&max_r, &max_r));

        // Multi-term accumulation across 32 worst-case pairs
        let mut lo = [0u128; 2 * D - 1];
        let mut hi = [0u64; 2 * D - 1];
        let mut naive_acc = RingElem::ZERO;
        let mut s = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..32 {
            let mut a = [Fp::ZERO; D];
            let mut b = [Fp::ZERO; D];
            for k in 0..D {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                a[k] = Fp::new(s);
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                b[k] = Fp::new(s);
            }
            let ra = RingElem::from_coeffs(&a);
            let rb = RingElem::from_coeffs(&b);
            assert_eq!(ra.mul(&rb), naive_ring_mul(&ra, &rb));
            ra.mul_acc_wide(&rb, &mut lo, &mut hi);
            naive_acc = naive_acc.add(&naive_ring_mul(&ra, &rb));
        }
        assert_eq!(RingElem::reduce_wide(&lo, &hi), naive_acc);
    }
}
