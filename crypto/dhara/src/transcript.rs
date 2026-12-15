// transcript.rs
// Fiat-Shamir transcript: deterministic challenge derivation from a
// running SHAKE256 state over every message absorbed so far. Replaces
// the placeholder LCG that was only ever meant for local wiring tests.

use crate::field::{Fp, Fp2};
use crate::ring::RingElem;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake256;

pub struct Transcript {
    hasher: Shake256,
}

impl Transcript {
    pub fn new(domain_tag: &[u8]) -> Self {
        let mut hasher = Shake256::default();
        hasher.update(domain_tag);
        Transcript { hasher }
    }

    pub fn absorb_fp(&mut self, x: Fp) {
        self.hasher.update(&x.0.to_le_bytes());
    }

    pub fn absorb_fp2(&mut self, x: Fp2) {
        self.absorb_fp(x.c0);
        self.absorb_fp(x.c1);
    }

    pub fn absorb_ring(&mut self, r: &RingElem) {
        for c in r.coeffs.iter() {
            self.absorb_fp(*c);
        }
    }

    pub fn absorb_ring_vec(&mut self, v: &[RingElem]) {
        for r in v {
            self.absorb_ring(r);
        }
    }

    pub fn absorb_bytes(&mut self, b: &[u8]) {
        self.hasher.update(b);
    }

    /// Squeezes a single Fp2 challenge without consuming the rest of the
    /// transcript — clones the running state so later absorbs still see
    /// everything squeezed so far reflected in subsequent challenges.
    pub fn challenge_fp2(&mut self) -> Fp2 {
        let mut reader = self.hasher.clone().finalize_xof();
        let mut buf = [0u8; 16];
        reader.read(&mut buf);
        let c0 = Fp::new(u64::from_le_bytes(buf[0..8].try_into().unwrap()));
        let c1 = Fp::new(u64::from_le_bytes(buf[8..16].try_into().unwrap()));
        // Mix the squeezed challenge back in so repeated calls diverge.
        self.hasher.update(&buf);
        Fp2 { c0, c1 }
    }

    /// Squeezes a ring-element challenge from a strong sampling set C
    /// (small signed coefficients, matching Definition 6's requirement).
    /// coeff_bound caps |coeff| — e.g. 2 for the paper's Goldilocks param.
    pub fn challenge_ring(&mut self, coeff_bound: i64) -> RingElem {
        use crate::ring::D;
        let mut reader = self.hasher.clone().finalize_xof();
        let mut coeffs = [Fp::ZERO; D];
        let span = (2 * coeff_bound + 1) as u64;
        let mut byte_buf = [0u8; 8 * D];
        reader.read(&mut byte_buf);
        for i in 0..D {
            let raw = u64::from_le_bytes(byte_buf[i * 8..i * 8 + 8].try_into().unwrap());
            let signed = (raw % span) as i64 - coeff_bound;
            coeffs[i] = Fp::from_signed(signed as i128);
        }
        self.hasher.update(&byte_buf);
        RingElem { coeffs }
    }
}
