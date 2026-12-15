// decomp_reduce.rs
// Pi_DEC (Section 7.5): reduces one CCS-eval claim at norm bound B = b^k
// into k claims at norm bound b, via signed base-b decomposition.
// y / y_rel recombination now wired against the claim's own structure.

use crate::ccs_reduce::CcsStructure;
use crate::commit::AjtaiParams;
use crate::embed::{pack_f, trans_f, unpack_f};
use crate::field::Fp;
use crate::ring::RingElem;
use crate::rlc_reduce::CcsEvalClaim;

pub fn split_b(z: &[Fp], b: u64, k: usize) -> Vec<Vec<Fp>> {
    let mut digits: Vec<Vec<Fp>> = vec![vec![Fp::ZERO; z.len()]; k];
    let half = b / 2;
    for (idx, &val) in z.iter().enumerate() {
        let mut v = val.to_signed_repr();
        for digit in digits.iter_mut().take(k) {
            let mut d = v % (b as i128);
            if d > half as i128 {
                d -= b as i128;
            } else if d < -(half as i128) {
                d += b as i128;
            }
            digit[idx] = Fp::from_signed(d);
            v = (v - d) / (b as i128);
        }
        debug_assert_eq!(v, 0, "value did not fully decompose — B too small for b^k");
    }
    digits
}

/// Computes h_i = Emb(Trans(Pad)) * z_i  and  h_{i,j} = Emb(Trans(M_j)) * z_i,
/// then returns their constant-term evaluations, which is what the claim's
/// y / y_rel fields carry (Definition 21). Structure holds the matrices
/// needed to recompute these — without it, y/y_rel cannot be derived from
/// a bare witness, which is why the earlier stub left them as zero.
fn eval_h_and_h_rel(
    structure: &CcsStructure,
    pad: &[Vec<Fp>],
    z_ring: &[RingElem],
    r: &[crate::field::Fp2],
) -> (RingElem, Vec<RingElem>) {
    let z_flat = unpack_f(z_ring);

    // h = Emb(Trans(Pad)) * z, evaluated via constant-term matrix-vector
    // product (Theorem 9), then multilinear-evaluated at r (Theorem 10).
    let pad_mz: Vec<Fp> = pad
        .iter()
        .map(|row| row.iter().zip(z_flat.iter()).map(|(a, b)| a.mul(*b)).fold(Fp::ZERO, Fp::add))
        .collect();
    let pad_trans = trans_f(&pad_mz);
    let h = mle_eval_ring_vec(&pack_f(&pad_trans), r);

    let mut h_rel = Vec::with_capacity(structure.matrices.len());
    for m in &structure.matrices {
        let mz: Vec<Fp> = m
            .iter()
            .map(|row| row.iter().zip(z_flat.iter()).map(|(a, b)| a.mul(*b)).fold(Fp::ZERO, Fp::add))
            .collect();
        let m_trans = trans_f(&mz);
        h_rel.push(mle_eval_ring_vec(&pack_f(&m_trans), r));
    }

    (h, h_rel)
}

/// Multilinear-evaluates a ring vector at point r by evaluating each of
/// its d coefficient slots as a field MLE and re-embedding the results.
/// This is Theorem 10's construction: cf(y)_l = cf(h)_l~(r) for each l.
fn mle_eval_ring_vec(v: &[RingElem], r: &[crate::field::Fp2]) -> RingElem {
    use crate::ring::D;
    use crate::sumcheck::Mle;
    let mut out_coeffs_fp2 = [crate::field::Fp2::ZERO; D];
    for l in 0..D {
        let col: Vec<crate::field::Fp2> = v
            .iter()
            .map(|elem| crate::field::Fp2::from_base(elem.coeffs[l]))
            .collect();
        let padded_len = col.len().next_power_of_two();
        let mut padded = col;
        padded.resize(padded_len, crate::field::Fp2::ZERO);
        let mle = Mle::new(padded);
        out_coeffs_fp2[l] = mle.evaluate(r);
    }
    // Result lives in R_K (coefficients in the extension field); since
    // RingElem is currently defined over Fp, this packs the constant-term
    // projection only. A full R_K-valued ring type is needed if downstream
    // code needs the full y, not just ct(y) — flagged below.
    let mut coeffs = [Fp::ZERO; D];
    for l in 0..D {
        coeffs[l] = out_coeffs_fp2[l].c0; // constant-term-field component only
    }
    RingElem { coeffs }
}

pub struct DecompOutput {
    pub claims: Vec<CcsEvalClaim>,
}

pub fn decomp_reduce_prove(
    input: &CcsEvalClaim,
    structure: &CcsStructure,
    pad: &[Vec<Fp>],
    b: u64,
    k: usize,
    ajtai: &AjtaiParams,
) -> DecompOutput {
    let z_flat = unpack_f(&input.witness);
    let digit_vecs = split_b(&z_flat, b, k);

    let x_flat = &input.public_input;
    let x_digit_vecs = if x_flat.is_empty() {
        vec![vec![]; k]
    } else {
        split_b(x_flat, b, k)
    };

    let mut claims = Vec::with_capacity(k);
    for i in 0..k {
        let zi_packed = pack_f(&digit_vecs[i]);
        let ci = ajtai.commit(&zi_packed);
        let (yi, yi_rel) = eval_h_and_h_rel(structure, pad, &zi_packed, &input.point);
        claims.push(CcsEvalClaim {
            commitment: ci,
            public_input: x_digit_vecs[i].clone(),
            point: input.point.clone(),
            y: yi,
            y_rel: yi_rel,
            witness: zi_packed,
        });
    }
    DecompOutput { claims }
}

pub fn decomp_reduce_verify(
    original: &CcsEvalClaim,
    parts: &[CcsEvalClaim],
    b: u64,
) -> Result<(), &'static str> {
    if parts.is_empty() {
        return Err("no decomposition parts to verify");
    }
    let kappa = original.commitment.len();
    let t = original.y_rel.len();
    let mut recombined_c = vec![RingElem::ZERO; kappa];
    let mut recombined_y = RingElem::ZERO;
    let mut recombined_y_rel = vec![RingElem::ZERO; t];
    let mut b_pow = RingElem::from_const(Fp::ONE);
    let b_elem = RingElem::from_const(Fp::new(b));

    for part in parts {
        for i in 0..kappa {
            recombined_c[i] = recombined_c[i].add(&b_pow.mul(&part.commitment[i]));
        }
        recombined_y = recombined_y.add(&b_pow.mul(&part.y));
        for j in 0..t {
            recombined_y_rel[j] = recombined_y_rel[j].add(&b_pow.mul(&part.y_rel[j]));
        }
        b_pow = b_pow.mul(&b_elem);
    }

    for i in 0..kappa {
        if recombined_c[i] != original.commitment[i] {
            return Err("decomposition commitment mismatch");
        }
    }
    if recombined_y != original.y {
        return Err("decomposition y mismatch");
    }
    for j in 0..t {
        if recombined_y_rel[j] != original.y_rel[j] {
            return Err("decomposition y_rel mismatch");
        }
    }
    Ok(())
}
