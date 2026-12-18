use crate::field::{Fp, Fp2};
use crate::poseidon2::{permute_w12, WIDTH_12};
use crate::ring::{RingElem, D};

pub const SPONGE_RATE: usize = 6;
pub const SPONGE_CAP: usize = 6;

pub const DOMAIN_IVC_INIT: u64 = 0x4448_4152_415F_0001;
pub const DOMAIN_SUMCHECK_ROUND: u64 = 0x4448_4152_415F_0002;
pub const DOMAIN_EVAL_CLAIMS: u64 = 0x4448_4152_415F_0003;
pub const DOMAIN_RLC_CHALL: u64 = 0x4448_4152_415F_0004;
pub const DOMAIN_ACC_DIGEST: u64 = 0x4448_4152_415F_0005;
pub const DOMAIN_TERMINAL: u64 = 0x4448_4152_415F_0006;

#[derive(Clone)]
pub struct Poseidon2Sponge {
    pub state: [Fp; WIDTH_12],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2Sponge {
    pub fn new(domain_tag: u64) -> Self {
        let mut state = [Fp::ZERO; WIDTH_12];
        state[SPONGE_RATE] = Fp::new(domain_tag);
        state[SPONGE_RATE + 1] = Fp::new(WIDTH_12 as u64);
        state[SPONGE_RATE + 2] = Fp::new(SPONGE_RATE as u64);
        permute_w12(&mut state);
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    #[inline]
    pub fn absorb_fp(&mut self, x: Fp) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == SPONGE_RATE {
            permute_w12(&mut self.state);
            self.pos = 0;
        }
    }

    #[inline]
    pub fn absorb_slice(&mut self, xs: &[Fp]) {
        for &x in xs {
            self.absorb_fp(x);
        }
    }

    #[inline]
    pub fn absorb_fp2(&mut self, x: Fp2) {
        self.absorb_fp(x.c0);
        self.absorb_fp(x.c1);
    }

    #[inline]
    pub fn absorb_ring(&mut self, r: &RingElem) {
        self.absorb_slice(&r.coeffs);
    }

    #[inline]
    pub fn absorb_phase(&mut self, phase_tag: u64, index: u64) {
        self.absorb_fp(Fp::new(phase_tag));
        self.absorb_fp(Fp::new(index));
    }

    #[inline]
    fn finish_absorb(&mut self) {
        if !self.squeezing {
            self.state[self.pos] = self.state[self.pos].add(Fp::ONE);
            permute_w12(&mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
    }

    #[inline]
    pub fn squeeze_fp(&mut self) -> Fp {
        self.finish_absorb();
        if self.pos == SPONGE_RATE {
            permute_w12(&mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos];
        self.pos += 1;
        out
    }

    #[inline]
    pub fn challenge_fp2(&mut self) -> Fp2 {
        let c0 = self.squeeze_fp();
        let c1 = self.squeeze_fp();
        Fp2 { c0, c1 }
    }

    pub fn challenge_ring_b2(&mut self) -> RingElem {
        let mut coeffs = [Fp::ZERO; D];
        let mut produced = 0usize;
        while produced < D {
            let mut word = self.squeeze_fp().0;
            for _ in 0..16 {
                if produced == D {
                    break;
                }
                let b0 = (word & 1) as i64;
                let b1 = ((word >> 1) & 1) as i64;
                let b2 = ((word >> 2) & 1) as i64;
                let b3 = ((word >> 3) & 1) as i64;
                word >>= 4;
                let signed = (b0 + b1) - (b2 + b3);
                coeffs[produced] = Fp::from_signed(signed as i128);
                produced += 1;
            }
        }
        RingElem { coeffs }
    }

    pub fn squeeze_digest(&mut self) -> [Fp; 4] {
        [
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
        ]
    }
}

pub fn hash_w12(domain_tag: u64, inputs: &[Fp]) -> [Fp; 4] {
    let mut s = Poseidon2Sponge::new(domain_tag);
    s.absorb_slice(inputs);
    s.squeeze_digest()
}

pub const SPONGE_RATE_R8: usize = 8;

#[derive(Clone, Debug)]
pub struct Poseidon2SpongeR8 {
    pub state: [Fp; WIDTH_12],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2SpongeR8 {
    pub fn new(domain_tag: u64) -> Self {
        let mut state = [Fp::ZERO; WIDTH_12];
        state[SPONGE_RATE_R8] = Fp::new(domain_tag);
        permute_w12(&mut state);
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    #[inline]
    pub fn absorb_fp(&mut self, x: Fp) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == SPONGE_RATE_R8 {
            permute_w12(&mut self.state);
            self.pos = 0;
        }
    }

    #[inline]
    pub fn absorb_fp2(&mut self, x: Fp2) {
        self.absorb_fp(x.c0);
        self.absorb_fp(x.c1);
    }

    #[inline]
    pub fn absorb_ring(&mut self, r: &RingElem) {
        for &c in &r.coeffs {
            self.absorb_fp(c);
        }
    }

    #[inline]
    pub fn squeeze_fp(&mut self) -> Fp {
        if !self.squeezing {
            if self.pos > 0 {
                permute_w12(&mut self.state);
            }
            self.pos = 0;
            self.squeezing = true;
        }
        if self.pos == SPONGE_RATE_R8 {
            permute_w12(&mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos];
        self.pos += 1;
        out
    }

    #[inline]
    pub fn squeeze_digest(&mut self) -> [Fp; 4] {
        [
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
        ]
    }
}

pub const SPONGE_RATE_R20: usize = 20;

#[derive(Clone, Debug)]
pub struct Poseidon2SpongeR20 {
    pub state: [Fp; crate::poseidon2::WIDTH_24],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2SpongeR20 {
    pub fn new(domain_tag: u64) -> Self {
        let mut state = [Fp::ZERO; crate::poseidon2::WIDTH_24];
        state[SPONGE_RATE_R20] = Fp::new(domain_tag);
        crate::poseidon2::permute_w24(&mut state);
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    #[inline]
    pub fn absorb_fp(&mut self, x: Fp) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == SPONGE_RATE_R20 {
            crate::poseidon2::permute_w24(&mut self.state);
            self.pos = 0;
        }
    }

    #[inline]
    pub fn absorb_fp2(&mut self, x: Fp2) {
        self.absorb_fp(x.c0);
        self.absorb_fp(x.c1);
    }

    #[inline]
    pub fn absorb_ring(&mut self, r: &RingElem) {
        for &c in &r.coeffs {
            self.absorb_fp(c);
        }
    }

    #[inline]
    pub fn squeeze_fp(&mut self) -> Fp {
        if !self.squeezing {
            if self.pos > 0 {
                crate::poseidon2::permute_w24(&mut self.state);
            }
            self.pos = 0;
            self.squeezing = true;
        }
        if self.pos == SPONGE_RATE_R20 {
            crate::poseidon2::permute_w24(&mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos];
        self.pos += 1;
        out
    }

    #[inline]
    pub fn squeeze_digest(&mut self) -> [Fp; 4] {
        [
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
            self.squeeze_fp(),
        ]
    }
}
