//! GF(2^128) in the polynomial basis, modulus x^128 + x^7 + x^2 + x + 1.
//! Bit i of the u128 is the coefficient of x^i.
use core::ops::{Add, Mul};

/// x^128 reduces to this: x^7 + x^2 + x + 1.
const R: u128 = 0x87;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Gf128(pub u128);

impl Gf128 {
    pub const ZERO: Gf128 = Gf128(0);
    pub const ONE: Gf128 = Gf128(1);

    /// a^(2^128 - 2); zero maps to zero.
    pub fn inv(self) -> Self {
        let mut r = Self::ONE;
        let mut s = self;
        for _ in 1..128 {
            s = s * s;
            r = r * s;
        }
        r
    }
}

impl Add for Gf128 {
    type Output = Gf128;
    fn add(self, o: Gf128) -> Gf128 {
        Gf128(self.0 ^ o.0)
    }
}

impl Mul for Gf128 {
    type Output = Gf128;
    fn mul(self, o: Gf128) -> Gf128 {
        Gf128(mul(self.0, o.0))
    }
}

fn mul(a: u128, b: u128) -> u128 {
    let (hi, lo) = clmul(a, b);
    // hi * x^128 = hi * R, which can spill 7 bits past 128; fold those once more
    let (t_hi, t_lo) = clmul(hi, R);
    let (_, u) = clmul(t_hi, R);
    lo ^ t_lo ^ u
}

fn clmul(a: u128, b: u128) -> (u128, u128) {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("pclmulqdq") {
            return unsafe { clmul_hw(a, b) };
        }
    }
    clmul_soft(a, b)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
unsafe fn clmul_hw(a: u128, b: u128) -> (u128, u128) {
    use core::arch::x86_64::{__m128i, _mm_clmulepi64_si128};
    use core::mem::transmute;
    let va: __m128i = transmute(a);
    let vb: __m128i = transmute(b);
    let lo: u128 = transmute(_mm_clmulepi64_si128::<0x00>(va, vb));
    let hi: u128 = transmute(_mm_clmulepi64_si128::<0x11>(va, vb));
    let m1: u128 = transmute(_mm_clmulepi64_si128::<0x10>(va, vb));
    let m2: u128 = transmute(_mm_clmulepi64_si128::<0x01>(va, vb));
    let mid = m1 ^ m2;
    (hi ^ (mid >> 64), lo ^ (mid << 64))
}

fn clmul_soft(a: u128, b: u128) -> (u128, u128) {
    let (mut hi, mut lo) = (0u128, 0u128);
    for i in 0..128 {
        if (b >> i) & 1 == 1 {
            lo ^= a << i;
            if i > 0 {
                hi ^= a >> (128 - i);
            }
        }
    }
    (hi, lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn next(s: &mut u128) -> u128 {
        *s ^= *s << 13;
        *s ^= *s >> 7;
        *s ^= *s << 17;
        *s
    }

    // shift-and-add reference, reduces as it goes, shares nothing with clmul
    fn mul_ref(a: u128, b: u128) -> u128 {
        let (mut acc, mut cur) = (0u128, a);
        for i in 0..128 {
            if (b >> i) & 1 == 1 {
                acc ^= cur;
            }
            let carry = cur >> 127;
            cur <<= 1;
            if carry == 1 {
                cur ^= R;
            }
        }
        acc
    }

    #[test]
    fn x_times_x127_reduces() {
        assert_eq!(Gf128(2) * Gf128(1u128 << 127), Gf128(R));
    }

    #[test]
    fn clmul_paths_agree() {
        let mut s = 0x9e3779b97f4a7c15f39cc0605cedc835u128;
        for _ in 0..2000 {
            let (a, b) = (next(&mut s), next(&mut s));
            assert_eq!(clmul(a, b), clmul_soft(a, b));
        }
    }

    #[test]
    fn mul_matches_reference() {
        let mut s = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        for _ in 0..1000 {
            let (a, b) = (next(&mut s), next(&mut s));
            assert_eq!((Gf128(a) * Gf128(b)).0, mul_ref(a, b));
        }
    }

    #[test]
    fn field_laws() {
        let mut s = 0x1234_5678_9abc_def0_0fed_cba9_8765_4321u128;
        for _ in 0..300 {
            let (a, b, c) = (Gf128(next(&mut s)), Gf128(next(&mut s)), Gf128(next(&mut s)));
            assert_eq!(a * b, b * a);
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a * Gf128::ONE, a);
            if a != Gf128::ZERO {
                assert_eq!(a * a.inv(), Gf128::ONE);
            }
        }
    }

    #[test]
    #[ignore]
    fn mul_speed() {
        let mut x = Gf128(0x1234_5678_9abc_def0_1357_9bdf_2468_ace0);
        let y = Gf128(0x0fed_cba9_8765_4321_0246_8ace_1357_9bdf);
        let n = 5_000_000u32;
        let t = std::time::Instant::now();
        for _ in 0..n {
            x = x * y;
        }
        let ns = t.elapsed().as_nanos() as f64 / n as f64;
        eprintln!("[gf128] {:.1} ns per chained mul (x={:?})", ns, x);
    }
}
