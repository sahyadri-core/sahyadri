use crate::field::{Fp, Fp2};
use crate::poseidon2::{permute_w12, WIDTH_12};
use crate::poseidon2_sponge::{Poseidon2Sponge, SPONGE_RATE};
use crate::ring::{RingElem, D};

pub struct Transcript {
    sponge: Poseidon2Sponge,
}

impl Transcript {
    pub fn new(domain_tag: &[u8]) -> Self {
        let mut state = [Fp::ZERO; WIDTH_12];
        state[SPONGE_RATE] = Fp::new(domain_tag.len() as u64);
        let mut idx = 0usize;
        let mut slot = SPONGE_RATE + 1;
        while idx < domain_tag.len() && slot < WIDTH_12 {
            let end = (idx + 7).min(domain_tag.len());
            let mut buf = [0u8; 8];
            buf[..end - idx].copy_from_slice(&domain_tag[idx..end]);
            state[slot] = Fp::new(u64::from_le_bytes(buf));
            idx = end;
            slot += 1;
        }
        permute_w12(&mut state);
        let mut sponge = Poseidon2Sponge {
            state,
            pos: 0,
            squeezing: false,
        };
        while idx < domain_tag.len() {
            let end = (idx + 7).min(domain_tag.len());
            let mut buf = [0u8; 8];
            buf[..end - idx].copy_from_slice(&domain_tag[idx..end]);
            sponge.absorb_fp(Fp::new(u64::from_le_bytes(buf)));
            idx = end;
        }
        Self { sponge }
    }

    pub fn new_domain(domain_tag: u64) -> Self {
        Self {
            sponge: Poseidon2Sponge::new(domain_tag),
        }
    }

    #[inline]
    pub fn absorb_fp(&mut self, x: Fp) {
        self.sponge.absorb_fp(x);
    }

    #[inline]
    pub fn absorb_fp2(&mut self, x: Fp2) {
        self.sponge.absorb_fp2(x);
    }

    #[inline]
    pub fn absorb_ring(&mut self, r: &RingElem) {
        self.sponge.absorb_ring(r);
    }

    #[inline]
    pub fn absorb_ring_vec(&mut self, v: &[RingElem]) {
        for r in v {
            self.sponge.absorb_ring(r);
        }
    }

    #[inline]
    pub fn absorb_phase(&mut self, phase_tag: u64, index: u64) {
        self.sponge.absorb_phase(phase_tag, index);
    }

    pub fn absorb_bytes(&mut self, b: &[u8]) {
        self.sponge.absorb_fp(Fp::new(b.len() as u64));
        for chunk in b.chunks(7) {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            self.sponge.absorb_fp(Fp::new(u64::from_le_bytes(buf)));
        }
    }

    #[inline]
    pub fn challenge_fp2(&mut self) -> Fp2 {
        self.sponge.challenge_fp2()
    }

    pub fn challenge_ring(&mut self, coeff_bound: i64) -> RingElem {
        if coeff_bound == 2 {
            return self.sponge.challenge_ring_b2();
        }
        let span = (2 * coeff_bound + 1) as u64;
        let mut coeffs = [Fp::ZERO; D];
        for c in &mut coeffs {
            let raw = self.sponge.squeeze_fp().0;
            let signed = (raw % span) as i64 - coeff_bound;
            *c = Fp::from_signed(signed as i128);
        }
        RingElem { coeffs }
    }

    #[inline]
    pub fn squeeze_digest(&mut self) -> [Fp; 4] {
        self.sponge.squeeze_digest()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2_sponge::DOMAIN_IVC_INIT;

    #[test]
    fn test_transcript_poseidon2_deterministic_and_domain_separated() {
        let mut t1 = Transcript::new(b"dhara-ivc-v1");
        let mut t2 = Transcript::new(b"dhara-ivc-v1");
        let mut t3 = Transcript::new(b"dhara-ivc-v2");

        t1.absorb_fp(Fp::new(42));
        t2.absorb_fp(Fp::new(42));
        t3.absorb_fp(Fp::new(42));

        let c1 = t1.challenge_fp2();
        let c2 = t2.challenge_fp2();
        let c3 = t3.challenge_fp2();
        assert_eq!(c1, c2);
        assert_ne!(c1, c3);

        let r1 = t1.challenge_ring(2);
        let r2 = t2.challenge_ring(2);
        assert_eq!(r1, r2);
        for c in r1.coeffs {
            assert!(c.to_signed_repr().abs() <= 2);
        }

        let mut td = Transcript::new_domain(DOMAIN_IVC_INIT);
        let mut sp = Poseidon2Sponge::new(DOMAIN_IVC_INIT);
        td.absorb_fp(Fp::new(999));
        sp.absorb_fp(Fp::new(999));
        assert_eq!(td.challenge_fp2(), sp.challenge_fp2());
        assert_eq!(td.challenge_ring(2), sp.challenge_ring_b2());
    }
}
