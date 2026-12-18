use crate::ccs_reduce::{build_q, CcsReduceInput, CcsStructure};
use crate::commit::AjtaiParams;
use crate::decomp_reduce::{
    decomp_reduce_prove, decomp_reduce_prove_collapsed, decomp_reduce_prove_sparse,
    decomp_reduce_verify, eq_evals_for_sumcheck, eq_point_eval, CollapsedSparseCcs, DecompOutput,
};
use crate::field::{Fp, Fp2};
use crate::ring::{RingElem, RingElemK};
use crate::rlc_reduce::{rlc_reduce, CcsEvalClaim};
use crate::sparse::SparseCcs;
use crate::sumcheck::{interpolate, verify_round, SumCheckInstance};
use crate::transcript::Transcript;

pub struct FoldParams {
    pub b: u64,
    pub k: usize,
    pub ajtai: AjtaiParams,
}

#[derive(Clone)]
pub struct PublicEvalClaim {
    pub commitment: Vec<RingElem>,
    pub public_input: Vec<Fp>,
    pub point: Vec<Fp2>,
    pub y: RingElemK,
    pub y_rel: Vec<RingElemK>,
}

impl PublicEvalClaim {
    pub fn from_claim(c: &CcsEvalClaim) -> Self {
        Self {
            commitment: c.commitment.clone(),
            public_input: c.public_input.clone(),
            point: c.point.clone(),
            y: c.y,
            y_rel: c.y_rel.clone(),
        }
    }
}

pub struct FoldProof {
    pub claimed_sum: Fp2,
    pub sumcheck_rounds: Vec<Vec<Fp2>>,
    pub eval_claims: Vec<PublicEvalClaim>,
    pub decomp_claims: Vec<PublicEvalClaim>,
}

fn absorb_ring_k(transcript: &mut Transcript, elem: &RingElemK) {
    for c in &elem.coeffs {
        transcript.absorb_fp2(*c);
    }
}

fn absorb_public_evals(transcript: &mut Transcript, claims: &[PublicEvalClaim]) {
    for c in claims {
        absorb_ring_k(transcript, &c.y);
        for yr in &c.y_rel {
            absorb_ring_k(transcript, yr);
        }
    }
}

fn run_sumcheck(
    mut instance: SumCheckInstance,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let total_rounds = instance.ell;
    let mut challenges = Vec::with_capacity(total_rounds);
    let mut rounds = Vec::with_capacity(total_rounds);
    for _ in 0..total_rounds {
        let remaining = instance.ell;
        let evals = instance.round_evals(remaining);
        verify_round(claimed_sum, &evals)?;

        for e in &evals {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();

        claimed_sum = interpolate(&evals, r);
        instance.fold_round(r);
        challenges.push(r);
        rounds.push(evals);
    }
    Ok((challenges, claimed_sum, rounds))
}

pub fn fold_step(
    structure: &CcsStructure,
    pad: &[Vec<Fp>],
    reduce_input: CcsReduceInput,
    claimed_sum: Fp2,
    fresh_outputs: &[CcsEvalClaim],
    params: &FoldParams,
) -> Result<DecompOutput, &'static str> {
    let mut transcript = Transcript::new(b"SARAS_DHARA_FOLD_V1");

    let instance = build_q(&reduce_input);
    let (_point_prime, _final_eval, _) = run_sumcheck(instance, claimed_sum, &mut transcript)?;

    let rlc_challenges: Vec<RingElem> = (0..fresh_outputs.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(fresh_outputs, &rlc_challenges);

    let output = decomp_reduce_prove(&combined, structure, pad, params.b, params.k, &params.ajtai)?;
    decomp_reduce_verify(&combined, &output.claims, params.b)?;
    Ok(output)
}

pub fn fold_step_sparse(
    ccs: &SparseCcs,
    n_f: usize,
    reduce_input: CcsReduceInput,
    claimed_sum: Fp2,
    fresh_outputs: &[CcsEvalClaim],
    params: &FoldParams,
) -> Result<DecompOutput, &'static str> {
    let mut transcript = Transcript::new(b"SARAS_DHARA_FOLD_V1");

    let instance = build_q(&reduce_input);
    let (_point_prime, _final_eval, _) = run_sumcheck(instance, claimed_sum, &mut transcript)?;

    let rlc_challenges: Vec<RingElem> = (0..fresh_outputs.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(fresh_outputs, &rlc_challenges);

    let output =
        decomp_reduce_prove_sparse(&combined, ccs, n_f, params.b, params.k, &params.ajtai)?;
    decomp_reduce_verify(&combined, &output.claims, params.b)?;
    Ok(output)
}

pub struct FreshInstance {
    pub commitment: Vec<RingElem>,
    pub public_input: Vec<Fp>,
    pub witness: Vec<RingElem>,
}

pub fn prove_fold_step_sparse(
    ccs: &SparseCcs,
    n_f: usize,
    reduce_input: CcsReduceInput,
    claimed_sum: Fp2,
    instances: &[FreshInstance],
    params: &FoldParams,
) -> Result<(FoldProof, DecompOutput), &'static str> {
    let mut transcript = Transcript::new(b"SARAS_DHARA_FOLD_V1");

    let instance = build_q(&reduce_input);
    let (point_prime, _final_eval, sumcheck_rounds) =
        run_sumcheck(instance, claimed_sum, &mut transcript)?;

    let eq_vals = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_vals);

    let mut full_claims = Vec::with_capacity(instances.len());
    let mut eval_claims = Vec::with_capacity(instances.len());
    for inst in instances {
        let (y, y_rel) = collapsed.eval(&inst.witness);
        let claim = CcsEvalClaim {
            commitment: inst.commitment.clone(),
            public_input: inst.public_input.clone(),
            point: point_prime.clone(),
            y,
            y_rel,
            witness: inst.witness.clone(),
        };
        eval_claims.push(PublicEvalClaim::from_claim(&claim));
        full_claims.push(claim);
    }

    absorb_public_evals(&mut transcript, &eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..full_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(&full_claims, &rlc_challenges);

    let output =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = output
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    let proof = FoldProof {
        claimed_sum,
        sumcheck_rounds,
        eval_claims,
        decomp_claims,
    };
    Ok((proof, output))
}

fn rlc_reduce_public(claims: &[PublicEvalClaim], challenges: &[RingElem]) -> PublicEvalClaim {
    let r = claims[0].point.clone();
    let kappa = claims[0].commitment.len();
    let n_in = claims[0].public_input.len();
    let t = claims[0].y_rel.len();

    let mut c = vec![RingElem::ZERO; kappa];
    let mut x = vec![Fp::ZERO; n_in];
    let mut y = RingElemK::ZERO;
    let mut y_rel = vec![RingElemK::ZERO; t];

    for (claim, &rho) in claims.iter().zip(challenges.iter()) {
        for i in 0..kappa {
            c[i] = c[i].add(&rho.mul(&claim.commitment[i]));
        }
        for i in 0..n_in {
            x[i] = x[i].add(rho.constant_term().mul(claim.public_input[i]));
        }
        let rho_k = RingElemK::from_ring_elem(&rho);
        y = y.add(&rho_k.mul(&claim.y));
        for j in 0..t {
            y_rel[j] = y_rel[j].add(&rho_k.mul(&claim.y_rel[j]));
        }
    }

    PublicEvalClaim {
        commitment: c,
        public_input: x,
        point: r,
        y,
        y_rel,
    }
}

fn decomp_verify_public(
    original: &PublicEvalClaim,
    parts: &[PublicEvalClaim],
    b: u64,
) -> Result<(), &'static str> {
    if parts.is_empty() {
        return Err("no decomposition parts to verify");
    }
    let kappa = original.commitment.len();
    let t = original.y_rel.len();
    let mut recombined_c = vec![RingElem::ZERO; kappa];
    let mut recombined_y = RingElemK::ZERO;
    let mut recombined_y_rel = vec![RingElemK::ZERO; t];
    let mut b_pow = RingElem::from_const(Fp::ONE);
    let b_elem = RingElem::from_const(Fp::new(b));

    for part in parts {
        if part.commitment.len() != kappa || part.y_rel.len() != t {
            return Err("decomposition part shape mismatch");
        }
        for i in 0..kappa {
            recombined_c[i] = recombined_c[i].add(&b_pow.mul(&part.commitment[i]));
        }
        let b_pow_k = RingElemK::from_ring_elem(&b_pow);
        recombined_y = recombined_y.add(&b_pow_k.mul(&part.y));
        for j in 0..t {
            recombined_y_rel[j] = recombined_y_rel[j].add(&b_pow_k.mul(&part.y_rel[j]));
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

pub fn verify_fold_step_sparse(
    proof: &FoldProof,
    expected_commitments: &[Vec<RingElem>],
    k_fresh: usize,
    t: usize,
    b: u64,
    k: usize,
    alpha: &[Fp2],
    gamma: Fp2,
) -> Result<(), &'static str> {
    if proof.eval_claims.len() != k_fresh || expected_commitments.len() != k_fresh {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != alpha.len() {
        return Err("sumcheck round count mismatch");
    }
    for (claim, exp_c) in proof.eval_claims.iter().zip(expected_commitments.iter()) {
        if &claim.commitment != exp_c {
            return Err("commitment mismatch");
        }
        if claim.y_rel.len() != t {
            return Err("y_rel length mismatch");
        }
    }

    let mut transcript = Transcript::new(b"SARAS_DHARA_FOLD_V1");
    let mut cur_sum = proof.claimed_sum;
    let mut point_prime = Vec::with_capacity(proof.sumcheck_rounds.len());

    for evals in &proof.sumcheck_rounds {
        verify_round(cur_sum, evals)?;
        for e in evals {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        cur_sum = interpolate(evals, r);
        point_prime.push(r);
    }

    for c in proof.eval_claims.iter().chain(proof.decomp_claims.iter()) {
        if c.point != point_prime {
            return Err("evaluation point mismatch");
        }
    }

    let eq_alpha = eq_point_eval(&point_prime, alpha);
    let mut nc_sum = Fp2::ZERO;
    let mut gp_nc = Fp2::ONE;
    let b_i64 = b as i64;
    for claim in &proof.eval_claims {
        let z_eval = claim.y.coeffs[0];
        let mut prod = Fp2::ONE;
        for a in -(b_i64 - 1)..b_i64 {
            let shift = Fp::new(a.unsigned_abs());
            let shift = if a < 0 { shift } else { shift.neg() };
            prod = prod.mul(z_eval.add(Fp2::from_base(shift)));
        }
        nc_sum = nc_sum.add(gp_nc.mul(prod));
        gp_nc = gp_nc.mul(gamma);
    }

    let gamma_k = gamma.pow(k_fresh as u64);
    let expected_final = gamma_k.mul(eq_alpha).mul(nc_sum);
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    absorb_public_evals(&mut transcript, &proof.eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..proof.eval_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce_public(&proof.eval_claims, &rlc_challenges);
    decomp_verify_public(&combined, &proof.decomp_claims, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::embed::pack_f;
    use crate::ring::D;
    use crate::sparse::SparseMatrix;
    use crate::sumcheck::Mle;

    fn make_test_instance() -> (SparseCcs, usize, CcsReduceInput, Fp2, FreshInstance, Vec<Fp2>, Fp2, FoldParams) {
        let n_f = D;
        let m = 64;
        let ell = 6;
        let ccs = SparseCcs {
            m,
            n: n_f,
            matrices: vec![
                SparseMatrix::from_triplets(m, n_f, &[(0, 1, Fp::ONE)]),
                SparseMatrix::from_triplets(m, n_f, &[(0, 2, Fp::ONE)]),
                SparseMatrix::from_triplets(m, n_f, &[(0, 3, Fp::ONE)]),
            ],
            coeffs: vec![Fp::ONE, Fp::ONE.neg()],
            multisets: vec![vec![0, 1], vec![2]],
        };

        let mut z_flat = vec![Fp::ZERO; n_f];
        z_flat[0] = Fp::ONE;
        z_flat[1] = Fp::new(2);
        z_flat[2] = Fp::new(3);
        z_flat[3] = Fp::new(6);
        assert!(ccs.is_satisfied(&z_flat));

        let z_ring = pack_f(&z_flat);
        let ajtai = AjtaiParams::setup(4, z_ring.len(), [9u8; 32]);
        let commitment = ajtai.commit(&z_ring);

        let alpha: Vec<Fp2> = (0..ell)
            .map(|i| Fp2 { c0: Fp::new(i as u64 + 3), c1: Fp::new(i as u64 + 9) })
            .collect();
        let eq_alpha_vals = eq_evals_for_sumcheck(&alpha);
        let gamma = Fp2::from_base(Fp::new(7));

        let mut norm_vals = vec![Fp2::ZERO; m];
        for i in 0..n_f {
            norm_vals[i] = Fp2::from_base(z_flat[i]);
        }

        let reduce_input = CcsReduceInput {
            k_fresh: 1,
            k_running: 0,
            t: ccs.matrices.len(),
            d: D,
            b: 4,
            ccs_constraint_mle: vec![Mle::new(vec![Fp2::ZERO; m])],
            norm_mle: vec![Mle::new(norm_vals)],
            eval_k_coeff_mle: vec![],
            eval_a_coeff_mle: vec![],
            eq_point_r: Mle::new(eq_alpha_vals.clone()),
            eq_challenge_alpha: Mle::new(eq_alpha_vals),
            gamma,
        };

        let inst = build_q(&reduce_input);
        let claimed_sum = (0..m).fold(Fp2::ZERO, |acc, x| {
            let mut s = Fp2::ZERO;
            for term in &inst.terms {
                let mut prod = term.coeff;
                for factor in &term.factors {
                    prod = prod.mul(factor.vals[x]);
                }
                s = s.add(prod);
            }
            acc.add(s)
        });

        let fresh = FreshInstance {
            commitment,
            public_input: vec![],
            witness: z_ring,
        };
        let params = FoldParams { b: 4, k: 32, ajtai };
        (ccs, n_f, reduce_input, claimed_sum, fresh, alpha, gamma, params)
    }

    #[test]
    fn test_prove_and_verify_fold_step_sparse_soundness() {
        let (ccs, n_f, reduce_input, claimed_sum, fresh, alpha, gamma, params) = make_test_instance();
        let exp_c = vec![fresh.commitment.clone()];

        let (proof, out) = prove_fold_step_sparse(
            &ccs,
            n_f,
            reduce_input,
            claimed_sum,
            &[fresh],
            &params,
        )
        .expect("prove failed");
        assert_eq!(out.claims.len(), 32);

        verify_fold_step_sparse(&proof, &exp_c, 1, ccs.matrices.len(), 4, 32, &alpha, gamma)
            .expect("valid proof must verify");

        let mut bad_sum = FoldProof {
            claimed_sum: proof.claimed_sum.add(Fp2::ONE),
            sumcheck_rounds: proof.sumcheck_rounds.clone(),
            eval_claims: proof.eval_claims.clone(),
            decomp_claims: proof.decomp_claims.clone(),
        };
        assert!(verify_fold_step_sparse(&bad_sum, &exp_c, 1, ccs.matrices.len(), 4, 32, &alpha, gamma).is_err());

        bad_sum.claimed_sum = proof.claimed_sum;
        bad_sum.eval_claims[0].y.coeffs[0] = bad_sum.eval_claims[0].y.coeffs[0].add(Fp2::ONE);
        assert!(verify_fold_step_sparse(&bad_sum, &exp_c, 1, ccs.matrices.len(), 4, 32, &alpha, gamma).is_err());

        let mut bad_decomp = FoldProof {
            claimed_sum: proof.claimed_sum,
            sumcheck_rounds: proof.sumcheck_rounds.clone(),
            eval_claims: proof.eval_claims.clone(),
            decomp_claims: proof.decomp_claims.clone(),
        };
        bad_decomp.decomp_claims[0].y_rel[0].coeffs[0] =
            bad_decomp.decomp_claims[0].y_rel[0].coeffs[0].add(Fp2::ONE);
        assert!(verify_fold_step_sparse(&bad_decomp, &exp_c, 1, ccs.matrices.len(), 4, 32, &alpha, gamma).is_err());
    }
}
