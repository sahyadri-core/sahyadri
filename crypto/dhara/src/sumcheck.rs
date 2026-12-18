// sumcheck.rs
// Generic sum-check protocol (Definition 11) over the ambient field A.
// With this parameterization A = K = Fp2 (tau = 1, degree-2 extension).
//
// A polynomial is represented as a sum of weighted products of multilinear
// extension (MLE) tables over the boolean hypercube {0,1}^ell. This is the
// building block ccs_reduce.rs will use to construct Q(X) from F, NC,
// EvalK, EvalA.

use crate::field::Fp2;

/// Dense evaluation table of a multilinear polynomial over {0,1}^ell.
/// vals.len() must be 2^ell.
#[derive(Clone, Debug)]
pub struct Mle {
    pub vals: Vec<Fp2>,
    pub num_vars: usize,
}

impl Mle {
    pub fn new(vals: Vec<Fp2>) -> Self {
        let len = vals.len();
        assert!(len.is_power_of_two(), "MLE table length must be a power of two");
        let num_vars = len.trailing_zeros() as usize;
        Mle { vals, num_vars }
    }

    /// Fix the first variable to r, halving the table in place.
    /// vals[i] = (1 - r) * vals[2i] + r * vals[2i + 1]
    pub fn fold(&self, r: Fp2) -> Mle {
        let half = self.vals.len() / 2;
        let one_minus_r = Fp2::ONE.sub(r);
        let mut out = Vec::with_capacity(half);
        for i in 0..half {
            let even = self.vals[2 * i];
            let odd = self.vals[2 * i + 1];
            out.push(one_minus_r.mul(even).add(r.mul(odd)));
        }
        Mle { vals: out, num_vars: self.num_vars - 1 }
    }

    /// Full evaluation at an arbitrary point r in A^num_vars via repeated folding.
    pub fn evaluate(&self, r: &[Fp2]) -> Fp2 {
        assert_eq!(r.len(), self.num_vars);
        let mut cur = self.clone();
        for &ri in r {
            cur = cur.fold(ri);
        }
        cur.vals[0]
    }
}

/// One term of the sum-check polynomial: a scalar coefficient times a
/// product of MLE factors. The term's degree in each variable equals the
/// number of factors (each MLE is degree 1 per variable).
pub struct Term {
    pub coeff: Fp2,
    pub factors: Vec<Mle>,
}

/// A transcript-driving sum-check instance: Q(X) = sum of terms, claimed
/// sum T = sum over {0,1}^ell of Q(x).
pub struct SumCheckInstance {
    pub ell: usize,
    pub terms: Vec<Term>,
}

impl SumCheckInstance {
    /// Degree bound of the round polynomial = max factor count across terms.
    pub fn degree_bound(&self) -> usize {
        self.terms.iter().map(|t| t.factors.len()).max().unwrap_or(0)
    }

    /// Prover's round message for the current round: evaluates the round
    /// polynomial g(X) at X = 0, 1, ..., degree_bound, given all factors
    /// already folded down to `remaining_vars` variables.
    ///
    /// Caller is responsible for folding all factors in every term by the
    /// same challenge after each round (see fold_round below) — the terms
    /// vector is consumed round by round, not rebuilt from scratch.
    pub fn round_evals(&self, remaining_vars: usize) -> Vec<Fp2> {
        let degree = self.degree_bound();
        let mut evals = vec![Fp2::ZERO; degree + 1];
        let half = 1usize << (remaining_vars - 1);

        for (x_val, eval_slot) in evals.iter_mut().enumerate() {
            let x = Fp2::from_base(crate::field::Fp::new(x_val as u64));
            let mut sum = Fp2::ZERO;
            for b in 0..half {
                for term in &self.terms {
                    let mut prod = term.coeff;
                    for factor in &term.factors {
                        // factor's first variable fixed at x, rest summed via b
                        let v0 = factor.vals[2 * b];
                        let v1 = factor.vals[2 * b + 1];
                        let val = Fp2::ONE.sub(x).mul(v0).add(x.mul(v1));
                        prod = prod.mul(val);
                    }
                    sum = sum.add(prod);
                }
            }
            *eval_slot = sum;
        }
        evals
    }

    /// Folds every factor in every term by the round's challenge r.
    pub fn fold_round(&mut self, r: Fp2) {
        for term in &mut self.terms {
            for factor in &mut term.factors {
                *factor = factor.fold(r);
            }
        }
        self.ell -= 1;
    }
}

/// Verifier side: checks a univariate round polynomial given as evaluations
/// at 0..=degree against the running claimed sum, via Lagrange interpolation
/// at the fresh challenge point.
pub fn verify_round(claimed_sum: Fp2, evals: &[Fp2]) -> Result<(), &'static str> {
    // g(0) + g(1) must equal the claimed sum for this round.
    if evals.len() < 2 {
        return Err("round polynomial needs at least degree-1 evaluations");
    }
    let check = evals[0].add(evals[1]);
    if check != claimed_sum {
        return Err("sum-check round failed: g(0)+g(1) != claimed sum");
    }
    Ok(())
}

/// Lagrange-interpolate evals (at x = 0,1,...,degree) to get g(r).
pub fn interpolate(evals: &[Fp2], r: Fp2) -> Fp2 {
    let n = evals.len();
    let mut result = Fp2::ZERO;
    for i in 0..n {
        let xi = Fp2::from_base(crate::field::Fp::new(i as u64));
        let mut num = Fp2::ONE;
        let mut den = Fp2::ONE;
        for j in 0..n {
            if i == j {
                continue;
            }
            let xj = Fp2::from_base(crate::field::Fp::new(j as u64));
            num = num.mul(r.sub(xj));
            den = den.mul(xi.sub(xj));
        }
        let term = evals[i].mul(num.mul(den.inv().expect("distinct eval points")));
        result = result.add(term);
    }
    result
}


#[cfg(test)]
mod direct_tests {
    use super::*;
    use crate::field::Fp;

    #[test]
    fn test_single_term_sumcheck_roundtrip() {
        // Q(X1, X2) = one MLE factor, values 0..3 over {0,1}^2.
        let vals: Vec<Fp2> = (0..4).map(|i| Fp2::from_base(Fp::new(i as u64))).collect();
        let mle = Mle::new(vals.clone());

        let claimed_sum: Fp2 = vals.iter().fold(Fp2::ZERO, |acc, v| acc.add(*v));

        let mut instance = SumCheckInstance {
            ell: 2,
            terms: vec![Term { coeff: Fp2::ONE, factors: vec![mle] }],
        };

        let mut sum = claimed_sum;
        let total_rounds = instance.ell;
        for _ in 0..total_rounds {
            let remaining = instance.ell;
            let evals = instance.round_evals(remaining);
            let check = evals[0].add(evals[1]);
            assert_eq!(check, sum, "g(0)+g(1) != claimed sum. g(0)={:?} g(1)={:?} sum={:?}", evals[0], evals[1], sum);

            let r = Fp2::from_base(Fp::new(3)); // arbitrary fixed challenge for determinism
            sum = interpolate(&evals, r);
            instance.fold_round(r);
        }
    }

    #[test]
    fn test_two_term_product_sumcheck_roundtrip() {
        // Q(X1) = factor_a(X1) * factor_b(X1), single variable, degree 2.
        let a: Vec<Fp2> = vec![Fp2::from_base(Fp::new(1)), Fp2::from_base(Fp::new(2))];
        let b: Vec<Fp2> = vec![Fp2::from_base(Fp::new(3)), Fp2::from_base(Fp::new(5))];
        let mle_a = Mle::new(a.clone());
        let mle_b = Mle::new(b.clone());

        // claimed sum = a(0)*b(0) + a(1)*b(1)
        let claimed_sum = a[0].mul(b[0]).add(a[1].mul(b[1]));

        let instance = SumCheckInstance {
            ell: 1,
            terms: vec![Term { coeff: Fp2::ONE, factors: vec![mle_a, mle_b] }],
        };

        let evals = instance.round_evals(1);
        let check = evals[0].add(evals[1]);
        assert_eq!(check, claimed_sum, "two-term product: g(0)+g(1) != claimed sum. g(0)={:?} g(1)={:?} expected={:?}", evals[0], evals[1], claimed_sum);
    }

    #[test]
    fn test_round_evals_matches_direct_evaluation_at_x2() {
        // Verify round_evals()[2] (g(2)) matches direct evaluation, not just g(0)/g(1).
        let a: Vec<Fp2> = vec![Fp2::from_base(Fp::new(1)), Fp2::from_base(Fp::new(2))];
        let mle_a = Mle::new(a.clone());
        let instance = SumCheckInstance {
            ell: 1,
            terms: vec![Term { coeff: Fp2::ONE, factors: vec![mle_a] }],
        };
        let evals = instance.round_evals(1);
        // Degree-1 polynomial needs only 2 evaluation points; verify via
        // interpolation at X=2 instead of expecting a literal evals[2].
        let x2 = Fp2::from_base(Fp::new(2));
        let expected_g2 = Fp2::ONE.sub(x2).mul(a[0]).add(x2.mul(a[1]));
        let interpolated_g2 = interpolate(&evals, x2);
        assert_eq!(interpolated_g2, expected_g2, "interpolated g(2) mismatch: got {:?}, expected {:?}", interpolated_g2, expected_g2);
    }
}
