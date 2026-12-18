// rlc_reduce.rs
// Pi_RLC (Section 7.4): combines K+k CCS evaluation claims, all at the
// same point r, into a single claim at larger norm bound B, via a random
// linear combination with challenges from a strong sampling set C.

use crate::field::{Fp, Fp2};
use crate::ring::{RingElem, RingElemK};

pub struct CcsEvalClaim {
    pub commitment: Vec<RingElem>,   // c
    pub public_input: Vec<Fp>,       // flattened x (pre-pack)
    pub point: Vec<Fp2>,             // r
    pub y: RingElemK,                // flattened-witness eval, in R_K
    pub y_rel: Vec<RingElemK>,       // {y_j} relation evals, one per CCS matrix, in R_K
    pub witness: Vec<RingElem>,      // z, packed ring vector (prover-only)
}

/// Challenges rho_1..rho_n must come from a strong sampling set C
/// (Definition 6) — do not sample them as arbitrary ring elements.
/// Wire this to whatever strong-sampling-set sampler commit.rs ends up with.
pub fn rlc_reduce(
    claims: &[CcsEvalClaim],
    challenges: &[RingElem], // rho_i, one per claim, from C
) -> CcsEvalClaim {
    assert_eq!(claims.len(), challenges.len());
    assert!(!claims.is_empty());

    // all claims must share the same evaluation point r — this is a
    // precondition from ΠCCS's output, not something this function checks
    // for you beyond length; callers must guarantee it.
    let r = claims[0].point.clone();
    let kappa = claims[0].commitment.len();
    let n_in = claims[0].public_input.len();
    let t = claims[0].y_rel.len();
    let m = claims[0].witness.len();

    let mut c = vec![RingElem::ZERO; kappa];
    let mut x = vec![Fp::ZERO; n_in];
    let mut y = RingElemK::ZERO;
    let mut y_rel = vec![RingElemK::ZERO; t];
    let mut z = vec![RingElem::ZERO; m];

    for (claim, &rho) in claims.iter().zip(challenges.iter()) {
        for i in 0..kappa {
            c[i] = c[i].add(&rho.mul(&claim.commitment[i]));
        }
        // x combines over F, not the ring — rho acts as its constant-term
        // projection when x is a plain field vector. If x itself needs
        // ring-level combination post-packing, combine x in packed form
        // instead and unpack at the end; keeping it flat here assumes x
        // is combined the same way the packed witness is.
        for i in 0..n_in {
            x[i] = x[i].add(rho.constant_term().mul(claim.public_input[i]));
        }
        let rho_k = RingElemK::from_ring_elem(&rho);
        y = y.add(&rho_k.mul(&claim.y));
        for j in 0..t {
            y_rel[j] = y_rel[j].add(&rho_k.mul(&claim.y_rel[j]));
        }
        for i in 0..m {
            z[i] = z[i].add(&rho.mul(&claim.witness[i]));
        }
    }

    CcsEvalClaim {
        commitment: c,
        public_input: x,
        point: r,
        y,
        y_rel,
        witness: z,
    }
}
