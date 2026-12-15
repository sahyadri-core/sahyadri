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
    pub fn mul(&self, other: &RingElem) -> RingElem {
        let mut wide = [Fp::ZERO; 2 * D - 1];
        for i in 0..D {
            if self.coeffs[i] == Fp::ZERO {
                continue;
            }
            for j in 0..D {
                wide[i + j] = wide[i + j].add(self.coeffs[i].mul(other.coeffs[j]));
            }
        }
        for i in (D..wide.len()).rev() {
            let c = wide[i];
            if c == Fp::ZERO {
                continue;
            }
            wide[i] = Fp::ZERO;
            let lo = i - D;
            wide[lo + 27] = wide[lo + 27].sub(c);
            wide[lo] = wide[lo].sub(c);
        }
        RingElem::from_coeffs(&wide[0..D])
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
