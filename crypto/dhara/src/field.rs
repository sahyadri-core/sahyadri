// field.rs
// Base field F (Goldilocks prime) and its degree-2 extension K,
// used for DHARA's folding arithmetic.

pub const P: u64 = 0xFFFFFFFF00000001; // 2^64 - 2^32 + 1

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fp(pub u64);

impl Fp {
    /// Interprets this field element as a signed integer in (-p/2, p/2],
    /// the representative used for norm bounds and base-b decomposition.
    pub fn to_signed_repr(self) -> i128 {
        let half = (P / 2) as i128;
        let v = self.0 as i128;
        if v > half { v - P as i128 } else { v }
    }

    /// Inverse of to_signed_repr: wraps a signed value back into Fp.
    pub fn from_signed(v: i128) -> Fp {
        let p = P as i128;
        let reduced = ((v % p) + p) % p;
        Fp(reduced as u64)
    }

    pub const ZERO: Fp = Fp(0);
    pub const ONE: Fp = Fp(1);

    pub fn new(x: u64) -> Self {
        Fp(x % P)
    }

    #[inline(always)]
    pub fn add(self, other: Fp) -> Fp {
        let (sum, carry) = self.0.overflowing_add(other.0);
        let sum = if carry || sum >= P { sum.wrapping_sub(P) } else { sum };
        Fp(sum)
    }

    #[inline(always)]
    pub fn sub(self, other: Fp) -> Fp {
        let (diff, borrow) = self.0.overflowing_sub(other.0);
        let diff = if borrow { diff.wrapping_add(P) } else { diff };
        Fp(diff)
    }

    #[inline(always)]
    pub fn neg(self) -> Fp {
        if self.0 == 0 { self } else { Fp(P - self.0) }
    }

    #[inline(always)]
    pub fn mul(self, other: Fp) -> Fp {
        let product = (self.0 as u128) * (other.0 as u128);
        Fp(reduce128(product))
    }

    #[inline(always)]
    pub fn square(self) -> Fp {
        self.mul(self)
    }

    // a^(p-2) mod p, by Fermat's little theorem
    pub fn inv(self) -> Option<Fp> {
        if self.0 == 0 {
            return None;
        }
        Some(self.pow(P - 2))
    }

    pub fn pow(self, mut exp: u64) -> Fp {
        let mut base = self;
        let mut result = Fp::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul(base);
            }
            base = base.square();
            exp >>= 1;
        }
        result
    }
}

// Fast reduction for the Goldilocks prime p = 2^64 - 2^32 + 1.
// For a 128-bit product x = hi*2^64 + lo, split hi into hi_hi (top 32 bits)
// and hi_lo (bottom 32 bits), then fold using 2^64 = 2^32 - 1 (mod p).
#[inline(always)]
pub fn reduce192(lo: u128, hi: u64) -> u64 {
    let lo_red = Fp(reduce128(lo));
    if hi == 0 {
        return lo_red.0;
    }
    // Goldilocks identity: 2^96 = -1 (mod P) => 2^128 = -2^32 (mod P).
    let hi_red = Fp(reduce128((hi as u128) << 32));
    lo_red.sub(hi_red).0
}

#[inline(always)]
fn reduce128(x: u128) -> u64 {
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    let hi_hi = hi >> 32;
    let hi_lo = hi & 0xFFFFFFFF;

    let (mut t0, borrow) = lo.overflowing_sub(hi_hi);
    if borrow {
        t0 = t0.wrapping_sub(0xFFFFFFFF); // wrap correction for p
    }

    let t1 = hi_lo << 32;
    let t1 = t1.wrapping_sub(hi_lo); // t1 * (2^32 - 1)

    let (mut result, carry) = t0.overflowing_add(t1);
    if carry {
        result = result.wrapping_add(0xFFFFFFFF);
    }
    if result >= P {
        result -= P;
    }
    result
}

// Degree-2 extension K = F[u] / (u^2 - NON_RESIDUE), for sum-check challenges.
// 7 is a non-residue in the Goldilocks field.
const NON_RESIDUE: u64 = 7;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

impl Fp2 {
    pub fn pow(self, mut exp: u64) -> Fp2 {
        let mut base = self;
        let mut result = Fp2::ONE;
        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul(base);
            }
            base = base.mul(base);
            exp >>= 1;
        }
        result
    }

    pub const ZERO: Fp2 = Fp2 { c0: Fp::ZERO, c1: Fp::ZERO };
    pub const ONE: Fp2 = Fp2 { c0: Fp::ONE, c1: Fp::ZERO };

    pub fn from_base(x: Fp) -> Fp2 {
        Fp2 { c0: x, c1: Fp::ZERO }
    }

    pub fn add(self, other: Fp2) -> Fp2 {
        Fp2 { c0: self.c0.add(other.c0), c1: self.c1.add(other.c1) }
    }

    pub fn sub(self, other: Fp2) -> Fp2 {
        Fp2 { c0: self.c0.sub(other.c0), c1: self.c1.sub(other.c1) }
    }

    pub fn mul(self, other: Fp2) -> Fp2 {
        // (a0 + a1*u)(b0 + b1*u) = (a0*b0 + nr*a1*b1) + (a0*b1 + a1*b0)*u
        let nr = Fp::new(NON_RESIDUE);
        let c0 = self.c0.mul(other.c0).add(nr.mul(self.c1.mul(other.c1)));
        let c1 = self.c0.mul(other.c1).add(self.c1.mul(other.c0));
        Fp2 { c0, c1 }
    }

    pub fn inv(self) -> Option<Fp2> {
        let nr = Fp::new(NON_RESIDUE);
        let norm = self.c0.square().sub(nr.mul(self.c1.square()));
        let norm_inv = norm.inv()?;
        Some(Fp2 {
            c0: self.c0.mul(norm_inv),
            c1: self.c1.neg().mul(norm_inv),
        })
    }
}


#[cfg(test)]
mod fp2_tests {
    use super::*;

    #[test]
    fn test_fp2_add_sub_roundtrip() {
        let vals = [0u64, 1, 2, 7, 12345, P - 1];
        for &a0 in &vals {
            for &a1 in &vals {
                for &b0 in &vals {
                    for &b1 in &vals {
                        let a = Fp2 { c0: Fp::new(a0), c1: Fp::new(a1) };
                        let b = Fp2 { c0: Fp::new(b0), c1: Fp::new(b1) };
                        let sum = a.add(b);
                        let back = sum.sub(b);
                        assert_eq!(back, a, "fp2 add/sub roundtrip failed: a=({a0},{a1}), b=({b0},{b1})");
                    }
                }
            }
        }
    }

    #[test]
    fn test_fp2_mul_distributes_and_identity() {
        let vals = [0u64, 1, 2, 7, 12345, P - 1];
        for &a0 in &vals {
            for &a1 in &vals {
                let a = Fp2 { c0: Fp::new(a0), c1: Fp::new(a1) };
                assert_eq!(a.mul(Fp2::ONE), a, "fp2 identity failed for a=({a0},{a1})");
                for &b0 in &vals {
                    for &b1 in &vals {
                        let b = Fp2 { c0: Fp::new(b0), c1: Fp::new(b1) };
                        for &c0 in &vals {
                            for &c1 in &vals {
                                let c = Fp2 { c0: Fp::new(c0), c1: Fp::new(c1) };
                                let lhs = a.add(b).mul(c);
                                let rhs = a.mul(c).add(b.mul(c));
                                assert_eq!(lhs, rhs, "fp2 distributivity failed: a=({a0},{a1}), b=({b0},{b1}), c=({c0},{c1})");
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_fp2_mul_against_manual_reference() {
        // (a0 + a1*u)(b0 + b1*u) with u^2 = 7 (NON_RESIDUE):
        // c0 = a0*b0 + 7*a1*b1, c1 = a0*b1 + a1*b0
        let vals = [0u64, 1, 2, 7, 12345, P - 1, P / 2];
        for &a0 in &vals {
            for &a1 in &vals {
                for &b0 in &vals {
                    for &b1 in &vals {
                        let a = Fp2 { c0: Fp::new(a0), c1: Fp::new(a1) };
                        let b = Fp2 { c0: Fp::new(b0), c1: Fp::new(b1) };
                        let got = a.mul(b);

                        let nr = 7u128;
                        let p = P as u128;
                        let expected_c0 = ((a0 as u128 * b0 as u128 % p) + (nr * (a1 as u128 * b1 as u128 % p) % p)) % p;
                        let expected_c1 = ((a0 as u128 * b1 as u128 % p) + (a1 as u128 * b0 as u128 % p)) % p;

                        assert_eq!(got.c0.0 as u128, expected_c0, "fp2 mul c0 mismatch: a=({a0},{a1}), b=({b0},{b1})");
                        assert_eq!(got.c1.0 as u128, expected_c1, "fp2 mul c1 mismatch: a=({a0},{a1}), b=({b0},{b1})");
                    }
                }
            }
        }
    }

    #[test]
    fn test_fp2_inverse_correctness() {
        let vals = [(1u64, 0u64), (0, 1), (1, 1), (7, 3), (12345, 54321), (P - 1, 2)];
        for &(c0, c1) in &vals {
            let a = Fp2 { c0: Fp::new(c0), c1: Fp::new(c1) };
            let inv = a.inv().expect("nonzero fp2 should be invertible");
            let prod = a.mul(inv);
            assert_eq!(prod, Fp2::ONE, "fp2 inverse failed for a=({c0},{c1})");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_sub_roundtrip() {
        for a in [0u64, 1, P - 1, P / 2, 12345, u32::MAX as u64, u64::MAX / 2] {
            for b in [0u64, 1, P - 1, 999999, 7, P - 2] {
                let fa = Fp::new(a);
                let fb = Fp::new(b);
                let sum = fa.add(fb);
                let back = sum.sub(fb);
                assert_eq!(back, fa, "add/sub roundtrip failed for a={a}, b={b}");
            }
        }
    }

    #[test]
    fn test_mul_distributes_over_add() {
        // (a + b) * c == a*c + b*c, for many value combinations.
        let vals: Vec<u64> = vec![0, 1, 2, 7, 12345, P - 1, P - 2, P / 2, u32::MAX as u64];
        for &a in &vals {
            for &b in &vals {
                for &c in &vals {
                    let fa = Fp::new(a);
                    let fb = Fp::new(b);
                    let fc = Fp::new(c);
                    let lhs = fa.add(fb).mul(fc);
                    let rhs = fa.mul(fc).add(fb.mul(fc));
                    assert_eq!(lhs, rhs, "distributivity failed: a={a}, b={b}, c={c}");
                }
            }
        }
    }

    #[test]
    fn test_mul_associative_and_identity() {
        let vals: Vec<u64> = vec![0, 1, 2, 7, 12345, P - 1, P - 2, P / 2];
        for &a in &vals {
            let fa = Fp::new(a);
            assert_eq!(fa.mul(Fp::ONE), fa, "identity failed for a={a}");
            for &b in &vals {
                for &c in &vals {
                    let fb = Fp::new(b);
                    let fc = Fp::new(c);
                    let lhs = fa.mul(fb).mul(fc);
                    let rhs = fa.mul(fb.mul(fc));
                    assert_eq!(lhs, rhs, "associativity failed: a={a}, b={b}, c={c}");
                }
            }
        }
    }

    #[test]
    fn test_known_products_against_u128_reference() {
        // Cross-check reduce128 against plain u128 modular arithmetic
        // for random-ish large values, including near-P edge cases.
        let vals: Vec<u64> = vec![
            P - 1, P - 2, 1, 2, u32::MAX as u64, u64::MAX, u64::MAX - 1,
            0xFFFFFFFF00000000, 0x123456789ABCDEF0, 3037000500,
        ];
        for &a in &vals {
            for &b in &vals {
                let expected = ((a as u128 % P as u128) * (b as u128 % P as u128)) % P as u128;
                let got = Fp::new(a).mul(Fp::new(b));
                assert_eq!(got.0 as u128, expected, "mul mismatch for a={a}, b={b}: got {}, expected {}", got.0, expected);
            }
        }
    }

    #[test]
    fn test_inverse_correctness() {
        for a in [1u64, 2, 7, 12345, P - 1, P / 2] {
            let fa = Fp::new(a);
            let inv = fa.inv().expect("nonzero should be invertible");
            assert_eq!(fa.mul(inv), Fp::ONE, "inverse failed for a={a}");
        }
        assert!(Fp::ZERO.inv().is_none());
    }
}
