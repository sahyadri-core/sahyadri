
/// The CCS structure: the matrices defining the state-transition relation
/// (Definition 19). f(.), the combining polynomial, is left as an
/// application-specific closure field rather than hardcoded, since
/// Sahyadri's actual PoSE statement (Ashwa block + state root transition)
/// still needs to be compiled into this shape — that mapping does not
/// exist yet and is a separate, not-yet-started piece of work.
pub struct CcsStructure {
    pub matrices: Vec<Vec<Vec<crate::field::Fp>>>, // M_1..M_t, each m x nL
}

// ccs_reduce.rs 
// Pi_CCS (Section 7.3), faithful to the paper's Q(X) construction.
// F, NC, EvalK, EvalA terms all present. Still needs a verified test
// vector before trusting this on real witnesses.

use crate::field::{Fp, Fp2};
use crate::sumcheck::{Mle, SumCheckInstance, Term};

pub struct CcsReduceInput {
    pub k_fresh: usize,   // K
    pub k_running: usize, // k
    pub t: usize,         // number of CCS matrices
    pub d: usize,         // ring degree (54 for Sahyadri's Goldilocks param)
    pub b: i64,           // norm bound
    // Per fresh instance i in [K]: f(M1 z_i~,...,Mt z_i~) as an MLE over {0,1}^log m
    pub ccs_constraint_mle: Vec<Mle>,
    // Per instance i in [K+k]: flattened-witness norm-check MLE (z_i^flat,pad~)
    pub norm_mle: Vec<Mle>,
    // Per running claim i in [K+1, K+k]: h_i coefficient MLEs, one per ring coeff l in [d]
    pub eval_k_coeff_mle: Vec<Vec<Mle>>, // [claim_idx][coeff_idx]
    // Per running claim i, per matrix j: h_{i,j} coefficient MLEs, one per l in [d]
    pub eval_a_coeff_mle: Vec<Vec<Vec<Mle>>>, // [claim_idx][matrix_idx][coeff_idx]
    pub eq_point_r: Mle,     // eq(X, r) — prior claims' shared point
    pub eq_challenge_alpha: Mle, // eq(X, alpha)
    pub gamma: Fp2,
}

/// gamma^exp as Fp2, computed once per needed exponent.
fn gamma_pow(gamma: Fp2, exp: u64) -> Fp2 {
    gamma.pow(exp)
}

fn index_k(i_offset: usize, l: usize, k_running: usize) -> u64 {
    // I_K(i, l) = (i - K - 1) + k*(l - 1), with i re-based to 0..k_running
    (i_offset + k_running * l) as u64
}

fn index_a(i_offset: usize, j: usize, l: usize, k_running: usize, t: usize) -> u64 {
    // I_A(i, j, l) = (i - K - 1) + k*(j - 1) + k*t*(l - 1)
    (i_offset + k_running * j + k_running * t * l) as u64
}

pub fn build_q(input: &CcsReduceInput) -> SumCheckInstance {
    let mut f_terms = Vec::new();
    let mut gp = Fp2::ONE;
    for claim_mle in &input.ccs_constraint_mle {
        f_terms.push(Term {
            coeff: gp,
            factors: vec![claim_mle.clone()],
        });
        gp = gp.mul(input.gamma);
    }

    let mut nc_terms = Vec::new();
    let mut gp_nc = Fp2::ONE;
    for witness_mle in &input.norm_mle {
        let mut factors = Vec::new();
        for a in -(input.b - 1)..input.b {
            let shift = Fp::new(a.unsigned_abs());
            let shift = if a < 0 { shift } else { shift.neg() };
            let shifted: Vec<Fp2> = witness_mle
                .vals
                .iter()
                .map(|v| v.add(Fp2::from_base(shift)))
                .collect();
            factors.push(Mle::new(shifted));
        }
        nc_terms.push(Term { coeff: gp_nc, factors });
        gp_nc = gp_nc.mul(input.gamma);
    }

    // EvalK(X) = eq(X,r) * sum_{i} sum_l gamma^{I_K(i,l)} * cf(h_i)_l~
    let mut eval_k_terms = Vec::new();
    for (i_offset, coeff_mles) in input.eval_k_coeff_mle.iter().enumerate() {
        for (l, coeff_mle) in coeff_mles.iter().enumerate() {
            let exp = index_k(i_offset, l, input.k_running);
            eval_k_terms.push(Term {
                coeff: gamma_pow(input.gamma, exp),
                factors: vec![coeff_mle.clone(), input.eq_point_r.clone()],
            });
        }
    }

    // EvalA(X) = eq(X,r) * sum_i sum_j sum_l gamma^{I_A(i,j,l)} * cf(h_{i,j})_l~
    let mut eval_a_terms = Vec::new();
    for (i_offset, per_matrix) in input.eval_a_coeff_mle.iter().enumerate() {
        for (j, coeff_mles) in per_matrix.iter().enumerate() {
            for (l, coeff_mle) in coeff_mles.iter().enumerate() {
                let exp = index_a(i_offset, j, l, input.k_running, input.t);
                eval_a_terms.push(Term {
                    coeff: gamma_pow(input.gamma, exp),
                    factors: vec![coeff_mle.clone(), input.eq_point_r.clone()],
                });
            }
        }
    }

    // Q(X) = EvalK + gamma^{kd} EvalA + gamma^{kd(t+1)} eq(X,alpha) (F + gamma^K NC)
    let kd = (input.k_running * input.d) as u64;
    let kd_t1 = (input.k_running * input.d * (input.t + 1)) as u64;
    let scale_a = gamma_pow(input.gamma, kd);
    let scale_fnc = gamma_pow(input.gamma, kd_t1);
    let gamma_k = gamma_pow(input.gamma, input.k_fresh as u64);

    let mut terms = Vec::new();
    terms.extend(eval_k_terms);
    for mut t in eval_a_terms {
        t.coeff = t.coeff.mul(scale_a);
        terms.push(t);
    }
    for mut t in f_terms {
        t.coeff = t.coeff.mul(scale_fnc);
        t.factors.push(input.eq_challenge_alpha.clone());
        terms.push(t);
    }
    for mut t in nc_terms {
        t.coeff = t.coeff.mul(scale_fnc).mul(gamma_k);
        t.factors.push(input.eq_challenge_alpha.clone());
        terms.push(t);
    }

    let ell = input.eq_challenge_alpha.num_vars;
    SumCheckInstance { ell, terms }
}
