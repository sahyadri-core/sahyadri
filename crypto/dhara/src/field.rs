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

    pub fn add(self, other: Fp) -> Fp {
        let (sum, carry) = self.0.overflowing_add(other.0);
        let sum = if carry || sum >= P { sum.wrapping_sub(P) } else { sum };
        Fp(sum)
    }

    pub fn sub(self, other: Fp) -> Fp {
        let (diff, borrow) = self.0.overflowing_sub(other.0);
        let diff = if borrow { diff.wrapping_add(P) } else { diff };
        Fp(diff)
    }

    pub fn neg(self) -> Fp {
        if self.0 == 0 { self } else { Fp(P - self.0) }
    }

    pub fn mul(self, other: Fp) -> Fp {
        let product = (self.0 as u128) * (other.0 as u128);
        Fp(reduce128(product))
    }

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
