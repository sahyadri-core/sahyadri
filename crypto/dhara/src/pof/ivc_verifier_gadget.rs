use crate::field::{Fp, Fp2};
use crate::pof::poseidon2_gadget::{CcsSink, LinComb, Poseidon2SpongeGadget};
use crate::poseidon2_sponge::{DOMAIN_EVAL_CLAIMS, DOMAIN_RLC_CHALL, DOMAIN_SUMCHECK_ROUND};
use crate::ring::{RingElem, RingElemK, D};
use std::sync::OnceLock;

const MAX_DEGREE: usize = 8;

#[inline]
fn fp2_non_residue() -> Fp {
    Fp2 { c0: Fp::ZERO, c1: Fp::ONE }.mul(Fp2 { c0: Fp::ZERO, c1: Fp::ONE }).c0
}

fn vandermonde_inv_deg8() -> &'static [[Fp; MAX_DEGREE + 1]; MAX_DEGREE + 1] {
    static INV: OnceLock<[[Fp; MAX_DEGREE + 1]; MAX_DEGREE + 1]> = OnceLock::new();
    INV.get_or_init(|| {
        const N: usize = MAX_DEGREE + 1;
        let mut a = [[Fp::ZERO; N]; N];
        let mut inv = [[Fp::ZERO; N]; N];
        for i in 0..N {
            let x = Fp::new(i as u64);
            let mut p = Fp::ONE;
            for j in 0..N {
                a[i][j] = p;
                p = p.mul(x);
            }
            inv[i][i] = Fp::ONE;
        }
        for col in 0..N {
            let mut piv = col;
            while piv < N && a[piv][col] == Fp::ZERO {
                piv += 1;
            }
            if piv != col {
                a.swap(col, piv);
                inv.swap(col, piv);
            }
            let piv_inv = a[col][col].inv().unwrap();
            for j in 0..N {
                a[col][j] = a[col][j].mul(piv_inv);
                inv[col][j] = inv[col][j].mul(piv_inv);
            }
            for row in 0..N {
                if row == col || a[row][col] == Fp::ZERO {
                    continue;
                }
                let factor = a[row][col];
                for j in 0..N {
                    a[row][j] = a[row][j].sub(factor.mul(a[col][j]));
                    inv[row][j] = inv[row][j].sub(factor.mul(inv[col][j]));
                }
            }
        }
        inv
    })
}

#[derive(Clone, Debug)]
pub struct Fp2Lc {
    pub c0: LinComb,
    pub c1: LinComb,
}

impl Fp2Lc {
    pub fn zero() -> Self {
        Self {
            c0: LinComb::zero(),
            c1: LinComb::zero(),
        }
    }

    pub fn one() -> Self {
        Self {
            c0: LinComb::from_const(Fp::ONE),
            c1: LinComb::zero(),
        }
    }

    pub fn from_const(v: Fp2) -> Self {
        Self {
            c0: LinComb::from_const(v.c0),
            c1: LinComb::from_const(v.c1),
        }
    }

    pub fn from_base(c0: LinComb) -> Self {
        Self {
            c0,
            c1: LinComb::zero(),
        }
    }

    pub fn alloc<S: CcsSink>(sink: &mut S, val: Fp2) -> Self {
        let v0 = sink.alloc(|_| val.c0);
        let v1 = sink.alloc(|_| val.c1);
        Self {
            c0: LinComb::from_var(v0),
            c1: LinComb::from_var(v1),
        }
    }

    pub fn eval<S: CcsSink>(&self, sink: &S) -> Fp2 {
        Fp2 {
            c0: sink.eval_lc(&self.c0),
            c1: sink.eval_lc(&self.c1),
        }
    }

    pub fn add(&self, other: &Self) -> Self {
        Self {
            c0: self.c0.add(&other.c0),
            c1: self.c1.add(&other.c1),
        }
    }

    pub fn sub(&self, other: &Self) -> Self {
        Self {
            c0: self.c0.sub(&other.c0),
            c1: self.c1.sub(&other.c1),
        }
    }

    pub fn scale_fp(&self, k: Fp) -> Self {
        Self {
            c0: self.c0.scale(k),
            c1: self.c1.scale(k),
        }
    }

    pub fn mul<S: CcsSink>(&self, sink: &mut S, other: &Self) -> Self {
        let nr = fp2_non_residue();
        let t0 = sink.alloc(|s| s.eval_lc(&self.c0).mul(s.eval_lc(&other.c0)));
        sink.enforce_mul(self.c0.clone(), other.c0.clone(), LinComb::from_var(t0));

        let t1 = sink.alloc(|s| s.eval_lc(&self.c1).mul(s.eval_lc(&other.c1)));
        sink.enforce_mul(self.c1.clone(), other.c1.clone(), LinComb::from_var(t1));

        let sa = self.c0.add(&self.c1);
        let sb = other.c0.add(&other.c1);
        let t2 = sink.alloc(|s| s.eval_lc(&sa).mul(s.eval_lc(&sb)));
        sink.enforce_mul(sa, sb, LinComb::from_var(t2));

        let mut c0 = LinComb::from_var(t0);
        c0.add_scaled(&LinComb::from_var(t1), nr);
        let c1 = LinComb::from_var(t2)
            .sub(&LinComb::from_var(t0))
            .sub(&LinComb::from_var(t1));
        Self { c0, c1 }
    }

    pub fn mul_base<S: CcsSink>(&self, sink: &mut S, b: &LinComb) -> Self {
        let r0 = sink.alloc(|s| s.eval_lc(&self.c0).mul(s.eval_lc(b)));
        sink.enforce_mul(self.c0.clone(), b.clone(), LinComb::from_var(r0));
        let r1 = sink.alloc(|s| s.eval_lc(&self.c1).mul(s.eval_lc(b)));
        sink.enforce_mul(self.c1.clone(), b.clone(), LinComb::from_var(r1));
        Self {
            c0: LinComb::from_var(r0),
            c1: LinComb::from_var(r1),
        }
    }

    pub fn enforce_eq<S: CcsSink>(&self, sink: &mut S, other: &Self) {
        sink.enforce_zero(self.c0.sub(&other.c0));
        sink.enforce_zero(self.c1.sub(&other.c1));
    }

    pub fn enforce_eq_gated<S: CcsSink>(&self, sink: &mut S, other: &Self, active: &LinComb) {
        sink.enforce_mul(active.clone(), self.c0.sub(&other.c0), LinComb::zero());
        sink.enforce_mul(active.clone(), self.c1.sub(&other.c1), LinComb::zero());
    }
}

pub fn pow7_fp2_lc<S: CcsSink>(sink: &mut S, x: &Fp2Lc) -> Fp2Lc {
    let x2 = x.mul(sink, x);
    let x3 = x2.mul(sink, x);
    let x6 = x3.mul(sink, &x3);
    x6.mul(sink, x)
}


pub fn nc_poly_b6_lc<S: CcsSink>(sink: &mut S, v: &Fp2Lc) -> Fp2Lc {
    let v2 = v.mul(sink, v);
    let f1 = v2.sub(&Fp2Lc::one());
    let f4 = v2.sub(&Fp2Lc {
        c0: LinComb::from_const(Fp::new(4)),
        c1: LinComb::zero(),
    });
    let f9 = v2.sub(&Fp2Lc {
        c0: LinComb::from_const(Fp::new(9)),
        c1: LinComb::zero(),
    });
    let t1 = v.mul(sink, &f1);
    let t2 = f4.mul(sink, &f9);
    t1.mul(sink, &t2)
}

pub fn nc_poly_b4_lc<S: CcsSink>(sink: &mut S, x: &Fp2Lc) -> Fp2Lc {
    let x2 = x.mul(sink, x);
    let t1 = x2.sub(&Fp2Lc::one());
    let t2 = x2.sub(&Fp2Lc::from_const(Fp2::from_base(Fp::new(4))));
    let p = x.mul(sink, &t1);
    p.mul(sink, &t2)
}

pub fn interpolate_deg8_lc<S: CcsSink>(
    sink: &mut S,
    evals: &[Fp2Lc; MAX_DEGREE + 1],
    r: &Fp2Lc,
) -> Fp2Lc {
    let inv = vandermonde_inv_deg8();
    let mut coeffs: [Fp2Lc; MAX_DEGREE + 1] = std::array::from_fn(|_| Fp2Lc::zero());
    for i in 0..=MAX_DEGREE {
        let mut c0 = LinComb::zero();
        let mut c1 = LinComb::zero();
        for j in 0..=MAX_DEGREE {
            let w = inv[i][j];
            if w != Fp::ZERO {
                c0.add_scaled(&evals[j].c0, w);
                c1.add_scaled(&evals[j].c1, w);
            }
        }
        coeffs[i] = Fp2Lc { c0, c1 };
    }
    let mut acc = coeffs[MAX_DEGREE].clone();
    for i in (0..MAX_DEGREE).rev() {
        acc = acc.mul(sink, r).add(&coeffs[i]);
    }
    acc
}

pub fn eq_point_eval_lc<S: CcsSink>(sink: &mut S, a: &[Fp2Lc], b: &[Fp2Lc]) -> Fp2Lc {
    assert_eq!(a.len(), b.len());
    let mut acc = Fp2Lc::one();
    let one = Fp2Lc::one();
    for (ai, bi) in a.iter().zip(b.iter()) {
        let ab = ai.mul(sink, bi);
        let term = ab.add(&ab).sub(ai).sub(bi).add(&one);
        acc = acc.mul(sink, &term);
    }
    acc
}

pub fn absorb_fp2_lc<S: CcsSink>(
    sink: &mut S,
    sponge: &mut Poseidon2SpongeGadget,
    v: &Fp2Lc,
) {
    sponge.absorb_lc(sink, &v.c0);
    sponge.absorb_lc(sink, &v.c1);
}

pub fn squeeze_fp2_lc<S: CcsSink>(
    sink: &mut S,
    sponge: &mut Poseidon2SpongeGadget,
) -> Fp2Lc {
    let c0 = sponge.squeeze_lc(sink);
    let c1 = sponge.squeeze_lc(sink);
    Fp2Lc { c0, c1 }
}

pub fn verify_sumcheck_rounds_gadget<S: CcsSink>(
    sink: &mut S,
    sponge: &mut Poseidon2SpongeGadget,
    initial_sum: Fp2Lc,
    rounds: &[[Fp2Lc; MAX_DEGREE + 1]],
    active: &LinComb,
) -> (Vec<Fp2Lc>, Fp2Lc) {
    let mut cur_sum = initial_sum;
    let mut point_prime = Vec::with_capacity(rounds.len());
    for (j, evals) in rounds.iter().enumerate() {
        sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(DOMAIN_SUMCHECK_ROUND)));
        sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(j as u64)));
        let sum01 = evals[0].add(&evals[1]);
        sum01.enforce_eq_gated(sink, &cur_sum, active);
        for e in evals {
            absorb_fp2_lc(sink, sponge, e);
        }
        let r = squeeze_fp2_lc(sink, sponge);
        cur_sum = interpolate_deg8_lc(sink, evals, &r);
        point_prime.push(r);
    }
    (point_prime, cur_sum)
}

/// Computes native quotient polynomial Q(X) = (sum_i rho_i(X)*a_i(X) - sum_d b^d*decomp_d(X)) / Phi_81(X)
/// over Fp2[X], where Phi_81(X) = X^54 + X^27 + 1. Degree of Q(X) is <= 52.
pub fn compute_ring_rlc_quotient_fp2(
    rhos: &[RingElem],
    inputs: &[RingElemK],
    decomps: &[RingElemK],
    b: u64,
) -> [Fp2; D - 1] {
    let mut poly = [Fp2::ZERO; 2 * D - 1];
    for (rho, inp) in rhos.iter().zip(inputs.iter()) {
        for i in 0..D {
            let ri = rho.coeffs[i];
            if ri == Fp::ZERO {
                continue;
            }
            for j in 0..D {
                let v = inp.coeffs[j];
                if v != Fp2::ZERO {
                    poly[i + j].c0 = poly[i + j].c0.add(ri.mul(v.c0));
                    poly[i + j].c1 = poly[i + j].c1.add(ri.mul(v.c1));
                }
            }
        }
    }
    let mut bp = Fp::ONE;
    let b_fp = Fp::new(b);
    for d in decomps {
        for j in 0..D {
            let v = d.coeffs[j];
            if v != Fp2::ZERO {
                poly[j].c0 = poly[j].c0.sub(bp.mul(v.c0));
                poly[j].c1 = poly[j].c1.sub(bp.mul(v.c1));
            }
        }
        bp = bp.mul(b_fp);
    }

    let mut q = [Fp2::ZERO; D - 1];
    for deg in (D..(2 * D - 1)).rev() {
        let coeff = poly[deg];
        if coeff != Fp2::ZERO {
            let qi = deg - D;
            q[qi] = coeff;
            poly[deg] = Fp2::ZERO;
            poly[qi + D / 2] = poly[qi + D / 2].sub(coeff);
            poly[qi] = poly[qi].sub(coeff);
        }
    }
    q
}

pub fn compute_batched_quotient(
    rhos: &[RingElem],
    claim_rings: &[Vec<RingElemK>],
    decomp_rings: &[Vec<RingElemK>],
    b: u64,
    eta: Fp2,
) -> [Fp2; D - 1] {
    let num_checks = claim_rings.len();
    let mut q_batch = [Fp2::ZERO; D - 1];
    let mut ep = Fp2::ONE;
    for m in 0..num_checks {
        let qm = compute_ring_rlc_quotient_fp2(rhos, &claim_rings[m], &decomp_rings[m], b);
        for k in 0..(D - 1) {
            q_batch[k] = q_batch[k].add(ep.mul(qm[k]));
        }
        ep = ep.mul(eta);
    }
    q_batch
}

fn eval_poly_fp2_lc<S: CcsSink>(sink: &mut S, coeffs: &[Fp2Lc], tau_pows: &[Fp2Lc]) -> Fp2Lc {
    let mut acc = Fp2Lc::zero();
    for (c, tp) in coeffs.iter().zip(tau_pows.iter()) {
        let prod = c.mul(sink, tp);
        acc = acc.add(&prod);
    }
    acc
}

fn eval_poly_base_lc<S: CcsSink>(sink: &mut S, coeffs: &[LinComb; D], tau_pows: &[Fp2Lc]) -> Fp2Lc {
    let mut acc = Fp2Lc::zero();
    for i in 0..D {
        let prod = tau_pows[i].mul_base(sink, &coeffs[i]);
        acc = acc.add(&prod);
    }
    acc
}

/// Sound Schwartz-Zippel batched Ring RLC + Base-b Decomposition gadget.
/// Absorbs Q_batched(X) into sponge BEFORE squeezing evaluation point tau.
pub fn verify_sz_rlc_decomp_gadget<S: CcsSink>(
    sink: &mut S,
    sponge: &mut Poseidon2SpongeGadget,
    rhos: &[[LinComb; D]],
    claim_rings: &[Vec<[Fp2Lc; D]>],
    decomp_rings: &[Vec<[Fp2Lc; D]>],
    q_batched_witness: &[Fp2; D - 1],
    b: u64,
    active: &LinComb,
) {
    sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(DOMAIN_EVAL_CLAIMS)));
    let eta = squeeze_fp2_lc(sink, sponge);

    let q_lc: Vec<Fp2Lc> = q_batched_witness
        .iter()
        .map(|&v| Fp2Lc::alloc(sink, v))
        .collect();
    sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(DOMAIN_RLC_CHALL)));
    for qc in &q_lc {
        absorb_fp2_lc(sink, sponge, qc);
    }
    let tau = squeeze_fp2_lc(sink, sponge);

    let mut tau_pows = Vec::with_capacity(D + 1);
    tau_pows.push(Fp2Lc::one());
    tau_pows.push(tau.clone());
    for _ in 2..=D {
        let next = tau_pows.last().unwrap().mul(sink, &tau);
        tau_pows.push(next);
    }
    let phi_tau = tau_pows[D].add(&tau_pows[D / 2]).add(&Fp2Lc::one());

    let rho_evals: Vec<Fp2Lc> = rhos
        .iter()
        .map(|rho| eval_poly_base_lc(sink, rho, &tau_pows))
        .collect();

    let b_fp = Fp::new(b);
    let mut lhs_batched = Fp2Lc::zero();
    let mut ep = Fp2Lc::one();

    for m in 0..claim_rings.len() {
        let mut rlc_m = Fp2Lc::zero();
        for (i, inp) in claim_rings[m].iter().enumerate() {
            let inp_tau = eval_poly_fp2_lc(sink, inp, &tau_pows);
            let term = rho_evals[i].mul(sink, &inp_tau);
            rlc_m = rlc_m.add(&term);
        }

        let mut decomp_m = Fp2Lc::zero();
        let mut bp = Fp::ONE;
        for d in &decomp_rings[m] {
            let d_tau = eval_poly_fp2_lc(sink, d, &tau_pows);
            decomp_m = decomp_m.add(&d_tau.scale_fp(bp));
            bp = bp.mul(b_fp);
        }

        let diff_m = rlc_m.sub(&decomp_m);
        let weighted = ep.mul(sink, &diff_m);
        lhs_batched = lhs_batched.add(&weighted);
        if m + 1 < claim_rings.len() {
            ep = ep.mul(sink, &eta);
        }
    }

    let q_tau = eval_poly_fp2_lc(sink, &q_lc, &tau_pows);
    let rhs_batched = q_tau.mul(sink, &phi_tau);
    lhs_batched.enforce_eq_gated(sink, &rhs_batched, active);
}


pub fn compute_ring_rlc_quotient_base(
    rhos: &[RingElem],
    inputs: &[RingElem],
    decomps: &[RingElem],
    b: u64,
) -> [Fp2; D - 1] {
    let mut poly = [Fp::ZERO; 2 * D - 1];
    for (rho, inp) in rhos.iter().zip(inputs.iter()) {
        for i in 0..D {
            let ri = rho.coeffs[i];
            if ri == Fp::ZERO {
                continue;
            }
            for j in 0..D {
                let v = inp.coeffs[j];
                if v != Fp::ZERO {
                    poly[i + j] = poly[i + j].add(ri.mul(v));
                }
            }
        }
    }
    let mut bp = Fp::ONE;
    let b_fp = Fp::new(b);
    for d in decomps {
        for j in 0..D {
            let v = d.coeffs[j];
            if v != Fp::ZERO {
                poly[j] = poly[j].sub(bp.mul(v));
            }
        }
        bp = bp.mul(b_fp);
    }
    let mut q = [Fp2::ZERO; D - 1];
    for deg in (D..(2 * D - 1)).rev() {
        let coeff = poly[deg];
        if coeff != Fp::ZERO {
            let qi = deg - D;
            q[qi].c0 = coeff;
            poly[deg] = Fp::ZERO;
            poly[qi + D / 2] = poly[qi + D / 2].sub(coeff);
            poly[qi] = poly[qi].sub(coeff);
        }
    }
    q
}

pub fn compute_batched_quotient_mixed(
    rhos: &[RingElem],
    comm_claims: &[Vec<RingElem>],
    comm_decomps: &[Vec<RingElem>],
    eval_claims: &[Vec<RingElemK>],
    eval_decomps: &[Vec<RingElemK>],
    b: u64,
    eta: Fp2,
) -> [Fp2; D - 1] {
    let mut q_batch = [Fp2::ZERO; D - 1];
    let mut ep = Fp2::ONE;
    for m in 0..comm_claims.len() {
        let qm = compute_ring_rlc_quotient_base(rhos, &comm_claims[m], &comm_decomps[m], b);
        for k in 0..(D - 1) {
            q_batch[k] = q_batch[k].add(ep.mul(qm[k]));
        }
        ep = ep.mul(eta);
    }
    for m in 0..eval_claims.len() {
        let qm = compute_ring_rlc_quotient_fp2(rhos, &eval_claims[m], &eval_decomps[m], b);
        for k in 0..(D - 1) {
            q_batch[k] = q_batch[k].add(ep.mul(qm[k]));
        }
        ep = ep.mul(eta);
    }
    q_batch
}

pub fn verify_sz_rlc_decomp_mixed_gadget<S: CcsSink>(
    sink: &mut S,
    sponge: &mut Poseidon2SpongeGadget,
    rhos: &[[LinComb; D]],
    comm_claims: &[Vec<[LinComb; D]>],
    comm_decomps: &[Vec<[LinComb; D]>],
    eval_claims: &[Vec<[Fp2Lc; D]>],
    eval_decomps: &[Vec<[Fp2Lc; D]>],
    q_batched_witness: &[Fp2; D - 1],
    b: u64,
    active: &LinComb,
) {
    sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(DOMAIN_EVAL_CLAIMS)));
    let eta = squeeze_fp2_lc(sink, sponge);

    let q_lc: Vec<Fp2Lc> = q_batched_witness
        .iter()
        .map(|&v| Fp2Lc::alloc(sink, v))
        .collect();
    sponge.absorb_lc(sink, &LinComb::from_const(Fp::new(DOMAIN_RLC_CHALL)));
    for qc in &q_lc {
        absorb_fp2_lc(sink, sponge, qc);
    }
    let tau = squeeze_fp2_lc(sink, sponge);

    let mut tau_pows = Vec::with_capacity(D + 1);
    tau_pows.push(Fp2Lc::one());
    tau_pows.push(tau.clone());
    for _ in 2..=D {
        let next = tau_pows.last().unwrap().mul(sink, &tau);
        tau_pows.push(next);
    }
    let phi_tau = tau_pows[D].add(&tau_pows[D / 2]).add(&Fp2Lc::one());

    let rho_evals: Vec<Fp2Lc> = rhos
        .iter()
        .map(|rho| eval_poly_base_lc(sink, rho, &tau_pows))
        .collect();

    let b_fp = Fp::new(b);
    let mut lhs_batched = Fp2Lc::zero();
    let mut ep = Fp2Lc::one();

    for m in 0..comm_claims.len() {
        let mut rlc_m = Fp2Lc::zero();
        for (i, inp) in comm_claims[m].iter().enumerate() {
            let inp_tau = eval_poly_base_lc(sink, inp, &tau_pows);
            let term = rho_evals[i].mul(sink, &inp_tau);
            rlc_m = rlc_m.add(&term);
        }
        // Zero-row constant b^d LinComb folding across all decomposition digits
        let mut comb_d: [LinComb; D] = std::array::from_fn(|_| LinComb::zero());
        let mut bp = Fp::ONE;
        for d in &comm_decomps[m] {
            for c in 0..D {
                comb_d[c].add_scaled(&d[c], bp);
            }
            bp = bp.mul(b_fp);
        }
        let decomp_m = eval_poly_base_lc(sink, &comb_d, &tau_pows);
        let diff_m = rlc_m.sub(&decomp_m);
        lhs_batched = lhs_batched.add(&ep.mul(sink, &diff_m));
        ep = ep.mul(sink, &eta);
    }

    for m in 0..eval_claims.len() {
        let mut rlc_m = Fp2Lc::zero();
        for (i, inp) in eval_claims[m].iter().enumerate() {
            let inp_tau = eval_poly_fp2_lc(sink, inp, &tau_pows);
            let term = rho_evals[i].mul(sink, &inp_tau);
            rlc_m = rlc_m.add(&term);
        }
        let mut comb_d: [Fp2Lc; D] = std::array::from_fn(|_| Fp2Lc::zero());
        let mut bp = Fp::ONE;
        for d in &eval_decomps[m] {
            for c in 0..D {
                comb_d[c].c0.add_scaled(&d[c].c0, bp);
                comb_d[c].c1.add_scaled(&d[c].c1, bp);
            }
            bp = bp.mul(b_fp);
        }
        let decomp_m = eval_poly_fp2_lc(sink, &comb_d, &tau_pows);
        let diff_m = rlc_m.sub(&decomp_m);
        lhs_batched = lhs_batched.add(&ep.mul(sink, &diff_m));
        if m + 1 < eval_claims.len() {
            ep = ep.mul(sink, &eta);
        }
    }

    let q_tau = eval_poly_fp2_lc(sink, &q_lc, &tau_pows);
    let rhs_batched = q_tau.mul(sink, &phi_tau);
    lhs_batched.enforce_eq_gated(sink, &rhs_batched, active);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pof::poseidon2_gadget::{
        check_ccs_satisfied, CcsStructBuilder, CcsWitnessBuilder,
    };
    use crate::poseidon2_sponge::{Poseidon2Sponge, DOMAIN_IVC_INIT};
    use crate::sumcheck::interpolate;

    #[test]
    fn test_stage3_t10_t11_sumcheck_and_sz_rlc_adversarial() {
        let ell = 15usize;

        // Build valid synthetic degree-8 sumcheck transcript using native Poseidon2Sponge
        let mut sp_native = Poseidon2Sponge::new(DOMAIN_IVC_INIT);
        let init_sum = Fp2 { c0: Fp::new(12345), c1: Fp::new(67890) };
        let mut cur = init_sum;
        let mut rounds_val: Vec<[Fp2; MAX_DEGREE + 1]> = Vec::with_capacity(ell);
        let mut native_r = Vec::with_capacity(ell);

        for j in 0..ell {
            sp_native.absorb_fp(Fp::new(DOMAIN_SUMCHECK_ROUND));
            sp_native.absorb_fp(Fp::new(j as u64));
            let mut ev = [Fp2::ZERO; MAX_DEGREE + 1];
            ev[0] = Fp2 { c0: Fp::new((j as u64) + 11), c1: Fp::new((j as u64) + 29) };
            ev[1] = cur.sub(ev[0]);
            for x in 2..=MAX_DEGREE {
                ev[x] = Fp2 { c0: Fp::new((x * 17 + j) as u64), c1: Fp::new((x * 31 + j) as u64) };
            }
            for e in &ev {
                sp_native.absorb_fp2(*e);
            }
            let r = sp_native.challenge_fp2();
            cur = interpolate(&ev, r);
            rounds_val.push(ev);
            native_r.push(r);
        }
        let final_sum = cur;

        // Build valid Ring RLC + Base-4 Decomp instance (4 claims, 3 decomp digits, 2 ring checks)
        let n_claims = 4usize;
        let k_decomp = 3usize;
        let n_checks = 2usize;
        let b = 4u64;

        let mut rhos = Vec::with_capacity(n_claims);
        for _ in 0..n_claims {
            rhos.push(sp_native.challenge_ring_b2());
        }

        let mut claim_rings = vec![Vec::with_capacity(n_claims); n_checks];
        let mut decomp_rings = vec![Vec::with_capacity(k_decomp); n_checks];
        for m in 0..n_checks {
            let mut combined = RingElemK::ZERO;
            for i in 0..n_claims {
                let mut coeffs = [Fp2::ZERO; D];
                for c in 0..D {
                    coeffs[c] = Fp2 {
                        c0: Fp::new(((m + 1) * 100 + i * 7 + c) as u64),
                        c1: Fp::new(((m + 2) * 50 + i * 3 + c) as u64),
                    };
                }
                let rk = RingElemK { coeffs };
                let rho_k = RingElemK::from_ring_elem(&rhos[i]);
                combined = combined.add(&rho_k.mul(&rk));
                claim_rings[m].push(rk);
            }
            // Decompose combined = d0 + 4*d1 + 16*d2 trivially as d0 = combined - 4*d1 - 16*d2
            let d1 = RingElemK {
                coeffs: [Fp2 { c0: Fp::new(3), c1: Fp::new(5) }; D],
            };
            let d2 = RingElemK {
                coeffs: [Fp2 { c0: Fp::new(7), c1: Fp::new(11) }; D],
            };
            let mut d0_coeffs = [Fp2::ZERO; D];
            for c in 0..D {
                let sub_part = d1.coeffs[c]
                    .mul(Fp2::from_base(Fp::new(4)))
                    .add(d2.coeffs[c].mul(Fp2::from_base(Fp::new(16))));
                d0_coeffs[c] = combined.coeffs[c].sub(sub_part);
            }
            decomp_rings[m].push(RingElemK { coeffs: d0_coeffs });
            decomp_rings[m].push(d1);
            decomp_rings[m].push(d2);
        }

        sp_native.absorb_fp(Fp::new(DOMAIN_EVAL_CLAIMS));
        let eta = sp_native.challenge_fp2();
        let q_batch = compute_batched_quotient(&rhos, &claim_rings, &decomp_rings, b, eta);

        // Compile CCS structure
        let build_with = |sink: &mut dyn FnMut()| {
            sink();
        };
        let _ = build_with;

        let mut sb = CcsStructBuilder::new();
        {
            let active = LinComb::from_const(Fp::ONE);
            let mut sp_g = Poseidon2SpongeGadget::new(&mut sb, DOMAIN_IVC_INIT);
            let init_lc = Fp2Lc::alloc(&mut sb, Fp2::ZERO);
            let rounds_lc: Vec<[Fp2Lc; MAX_DEGREE + 1]> = (0..ell)
                .map(|_| std::array::from_fn(|_| Fp2Lc::alloc(&mut sb, Fp2::ZERO)))
                .collect();
            let (_pt, f_sum) =
                verify_sumcheck_rounds_gadget(&mut sb, &mut sp_g, init_lc, &rounds_lc, &active);
            let exp_final = Fp2Lc::alloc(&mut sb, Fp2::ZERO);
            f_sum.enforce_eq(&mut sb, &exp_final);
            let sc_rows = sb.num_rows;

            let rhos_lc: Vec<[LinComb; D]> = (0..n_claims)
                .map(|_| sp_g.challenge_ring_b2(&mut sb))
                .collect();
            let cr_lc: Vec<Vec<[Fp2Lc; D]>> = (0..n_checks)
                .map(|_| {
                    (0..n_claims)
                        .map(|_| std::array::from_fn(|_| Fp2Lc::alloc(&mut sb, Fp2::ZERO)))
                        .collect()
                })
                .collect();
            let dr_lc: Vec<Vec<[Fp2Lc; D]>> = (0..n_checks)
                .map(|_| {
                    (0..k_decomp)
                        .map(|_| std::array::from_fn(|_| Fp2Lc::alloc(&mut sb, Fp2::ZERO)))
                        .collect()
                })
                .collect();
            let zero_q = [Fp2::ZERO; D - 1];
            verify_sz_rlc_decomp_gadget(
                &mut sb, &mut sp_g, &rhos_lc, &cr_lc, &dr_lc, &zero_q, b, &active,
            );
            println!(
                "[STAGE 3 MEASURED] 15-round Sumcheck gadget: rows={} | +SZ-RLC-Decomp(4c,3d,2chk): total_rows={}, vars={}",
                sc_rows, sb.num_rows, sb.num_vars
            );
        }
        let ccs = sb.build();

        // Helper to synthesize witness with optional adversarial mutations
        let synth = |tamper_sumcheck: bool,
                     tamper_decomp: bool,
                     tamper_q: bool,
                     tamper_challenge_round: bool|
         -> Vec<Fp> {
            let mut wb = CcsWitnessBuilder::new(ccs.n);
            let active = LinComb::from_const(Fp::ONE);
            let mut sp_w = Poseidon2SpongeGadget::new(&mut wb, DOMAIN_IVC_INIT);
            let init_lc = Fp2Lc::alloc(&mut wb, init_sum);
            let rounds_lc: Vec<[Fp2Lc; MAX_DEGREE + 1]> = rounds_val
                .iter()
                .enumerate()
                .map(|(j, ev)| {
                    std::array::from_fn(|x| {
                        let mut v = ev[x];
                        if tamper_sumcheck && j == 3 && x == 0 {
                            v.c0 = v.c0.add(Fp::ONE);
                        }
                        if tamper_challenge_round && j == 7 && x == 5 {
                            v.c1 = v.c1.add(Fp::ONE);
                        }
                        Fp2Lc::alloc(&mut wb, v)
                    })
                })
                .collect();
            let (pt, f_sum) =
                verify_sumcheck_rounds_gadget(&mut wb, &mut sp_w, init_lc, &rounds_lc, &active);
            if !tamper_sumcheck && !tamper_challenge_round {
                for j in 0..ell {
                    assert_eq!(pt[j].eval(&wb), native_r[j]);
                }
            }
            let exp_final = Fp2Lc::alloc(&mut wb, final_sum);
            f_sum.enforce_eq(&mut wb, &exp_final);

            let rhos_lc: Vec<[LinComb; D]> = (0..n_claims)
                .map(|_| sp_w.challenge_ring_b2(&mut wb))
                .collect();
            let cr_lc: Vec<Vec<[Fp2Lc; D]>> = claim_rings
                .iter()
                .map(|chk| {
                    chk.iter()
                        .map(|rk| std::array::from_fn(|c| Fp2Lc::alloc(&mut wb, rk.coeffs[c])))
                        .collect()
                })
                .collect();
            let dr_lc: Vec<Vec<[Fp2Lc; D]>> = decomp_rings
                .iter()
                .enumerate()
                .map(|(m, chk)| {
                    chk.iter()
                        .enumerate()
                        .map(|(d, rk)| {
                            std::array::from_fn(|c| {
                                let mut v = rk.coeffs[c];
                                if tamper_decomp && m == 0 && d == 0 && c == 0 {
                                    v.c0 = v.c0.add(Fp::ONE);
                                }
                                Fp2Lc::alloc(&mut wb, v)
                            })
                        })
                        .collect()
                })
                .collect();
            let mut qb = q_batch;
            if tamper_q {
                qb[0].c0 = qb[0].c0.add(Fp::ONE);
            }
            verify_sz_rlc_decomp_gadget(
                &mut wb, &mut sp_w, &rhos_lc, &cr_lc, &dr_lc, &qb, b, &active,
            );
            wb.values
        };

        // Valid case MUST pass
        let z_ok = synth(false, false, false, false);
        check_ccs_satisfied(&ccs, &z_ok).expect("valid Stage 3 V_fold CCS failed");

        // T10a: Invalid sumcheck round poly (g(0)+g(1) != S) MUST fail
        let z_bad_sc = synth(true, false, false, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_sc).is_err(), "T10a failed");

        // T10b: Tampered RLC/decomp claim MUST fail
        let z_bad_dec = synth(false, true, false, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_dec).is_err(), "T10b failed");

        // T10c: Tampered quotient polynomial Q(X) MUST fail
        let z_bad_q = synth(false, false, true, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_q).is_err(), "T10c failed");

        // T11: Modified Poseidon2 transcript input / challenge drift MUST fail
        let z_bad_ch = synth(false, false, false, true);
        assert!(check_ccs_satisfied(&ccs, &z_bad_ch).is_err(), "T11 failed");
    }
}
