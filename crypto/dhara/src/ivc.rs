use rayon::prelude::*;
use crate::decomp_reduce::{
    decomp_reduce_prove_collapsed, eq_evals_for_sumcheck, eq_point_eval, CollapsedSparseCcs,
};
use crate::embed::{pack_f, trans_f, unpack_f};
use crate::field::{Fp, Fp2};
use crate::fold::{FoldParams, FreshInstance, PublicEvalClaim};
use crate::ring::{RingElem, RingElemK, D};
use crate::rlc_reduce::{rlc_reduce, CcsEvalClaim};
use crate::sparse::{SparseCcs, SparseMatrix};
use crate::sumcheck::{interpolate, verify_round};
use crate::transcript::Transcript;

const MAX_DEGREE: usize = 8;

pub struct IvcAccumulator {
    pub point: Vec<Fp2>,
    pub claims: Vec<CcsEvalClaim>,
}

#[derive(Clone)]
pub struct PublicAccumulator {
    pub point: Vec<Fp2>,
    pub claims: Vec<PublicEvalClaim>,
}

impl PublicAccumulator {
    pub fn from_prover(acc: &IvcAccumulator) -> Self {
        Self {
            point: acc.point.clone(),
            claims: acc.claims.iter().map(PublicEvalClaim::from_claim).collect(),
        }
    }
}

#[derive(Clone)]
pub struct IvcStepProof {
    pub sumcheck_rounds: Vec<Vec<Fp2>>,
    pub eval_claims: Vec<PublicEvalClaim>,
    pub decomp_claims: Vec<PublicEvalClaim>,
}

impl IvcStepProof {
    pub fn approx_bytes(&self) -> usize {
        let sc = self.sumcheck_rounds.iter().map(|r| r.len() * 16).sum::<usize>();
        let claim_sz = |c: &PublicEvalClaim| {
            c.commitment.len() * D * 8
                + c.public_input.len() * 8
                + c.point.len() * 16
                + (1 + c.y_rel.len()) * D * 16
        };
        let ev: usize = self.eval_claims.iter().map(claim_sz).sum();
        let dc: usize = self.decomp_claims.iter().map(claim_sz).sum();
        sc + ev + dc
    }
}

fn absorb_ring(transcript: &mut Transcript, elem: &RingElem) {
    transcript.absorb_ring(elem);
}

fn absorb_ring_k(transcript: &mut Transcript, elem: &RingElemK) {
    for c in &elem.coeffs {
        transcript.absorb_fp2(*c);
    }
}

fn absorb_commitment(transcript: &mut Transcript, comm: &[RingElem]) {
    for r in comm {
        absorb_ring(transcript, r);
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

fn unit_trans_table() -> [RingElem; D] {
    let mut table = [RingElem::ZERO; D];
    let mut unit = [Fp::ZERO; D];
    for o in 0..D {
        unit[o] = Fp::ONE;
        table[o] = pack_f(&trans_f(&unit))[0];
        unit[o] = Fp::ZERO;
    }
    table
}

#[inline]
fn add_scaled_fp_ring(acc: &mut RingElem, elem: &RingElem, scale: Fp) {
    for l in 0..D {
        let c = elem.coeffs[l];
        if c != Fp::ZERO {
            acc.coeffs[l] = acc.coeffs[l].add(scale.mul(c));
        }
    }
}

#[inline]
fn dot_ring_k_weights(r0: &RingElem, r1: &RingElem, w: &[Fp2; D]) -> Fp2 {
    let mut acc = Fp2::ZERO;
    for l in 0..D {
        let val = Fp2 {
            c0: r0.coeffs[l],
            c1: r1.coeffs[l],
        };
        if val != Fp2::ZERO {
            acc = acc.add(w[l].mul(val));
        }
    }
    acc
}

fn gamma_pow_array(base: Fp2) -> [Fp2; D] {
    let mut out = [Fp2::ZERO; D];
    let mut p = Fp2::ONE;
    for slot in &mut out {
        *slot = p;
        p = p.mul(base);
    }
    out
}

fn build_e_comb_table(
    ccs: &SparseCcs,
    n_f: usize,
    m_pow2: usize,
    running: &[CcsEvalClaim],
    gamma: Fp2,
) -> Vec<Fp2> {
    let k_run = running.len();
    let t = ccs.matrices.len();
    let n_r = n_f / D;

    let mut z_c0 = vec![RingElem::ZERO; n_r];
    let mut z_c1 = vec![RingElem::ZERO; n_r];
    let mut gp = Fp2::ONE;
    for claim in running {
        for b in 0..n_r {
            let zb = &claim.witness[b];
            if *zb == RingElem::ZERO {
                continue;
            }
            if gp.c0 != Fp::ZERO {
                add_scaled_fp_ring(&mut z_c0[b], zb, gp.c0);
            }
            if gp.c1 != Fp::ZERO {
                add_scaled_fp_ring(&mut z_c1[b], zb, gp.c1);
            }
        }
        gp = gp.mul(gamma);
    }

    let e_trans = unit_trans_table();
    let wk = gamma_pow_array(gamma.pow(k_run as u64));
    let wa = gamma_pow_array(gamma.pow((k_run * t) as u64));
    let scale_a = gamma.pow((k_run * D) as u64);

    let mut e_comb = vec![Fp2::ZERO; m_pow2];

    let pad_lim = n_f.min(m_pow2);
    for r in 0..pad_lim {
        let b = r / D;
        let o = r % D;
        let h0 = e_trans[o].mul(&z_c0[b]);
        let h1 = e_trans[o].mul(&z_c1[b]);
        e_comb[r] = dot_ring_k_weights(&h0, &h1, &wk);
    }

    let mut mat_scale = scale_a;
    let gamma_k = gamma.pow(k_run as u64);
    for mat in &ccs.matrices {
        add_sparse_mat_e_comb(mat, &z_c0, &z_c1, &e_trans, &wa, mat_scale, &mut e_comb);
        mat_scale = mat_scale.mul(gamma_k);
    }

    e_comb
}

fn add_sparse_mat_e_comb(
    mat: &SparseMatrix,
    z_c0: &[RingElem],
    z_c1: &[RingElem],
    e_trans: &[RingElem; D],
    wa: &[Fp2; D],
    mat_scale: Fp2,
    e_comb: &mut [Fp2],
) {
    let rows = mat.rows.min(e_comb.len());
    for r in 0..rows {
        let start = mat.row_ptr[r];
        let end = mat.row_ptr[r + 1];
        if start == end {
            continue;
        }
        let mut h0 = RingElem::ZERO;
        let mut h1 = RingElem::ZERO;
        let mut idx = start;
        while idx < end {
            let block = mat.col_idx[idx] / D;
            let mut row_blk = RingElem::ZERO;
            while idx < end && mat.col_idx[idx] / D == block {
                let o = mat.col_idx[idx] % D;
                add_scaled_fp_ring(&mut row_blk, &e_trans[o], mat.vals[idx]);
                idx += 1;
            }
            if row_blk != RingElem::ZERO {
                if z_c0[block] != RingElem::ZERO {
                    h0 = h0.add(&row_blk.mul(&z_c0[block]));
                }
                if z_c1[block] != RingElem::ZERO {
                    h1 = h1.add(&row_blk.mul(&z_c1[block]));
                }
            }
        }
        let contrib = dot_ring_k_weights(&h0, &h1, wa);
        if contrib != Fp2::ZERO {
            e_comb[r] = e_comb[r].add(mat_scale.mul(contrib));
        }
    }
}

pub(crate) fn eval_comb_public(claims: &[PublicEvalClaim], gamma: Fp2, t: usize) -> Fp2 {
    let k_run = claims.len();
    if k_run == 0 {
        return Fp2::ZERO;
    }
    let wk = gamma_pow_array(gamma.pow(k_run as u64));
    let wa = gamma_pow_array(gamma.pow((k_run * t) as u64));
    let gamma_k = gamma.pow(k_run as u64);
    let scale_a = gamma.pow((k_run * D) as u64);

    let mut total = Fp2::ZERO;
    let mut gp_i = Fp2::ONE;
    for claim in claims {
        let mut y_acc = Fp2::ZERO;
        for l in 0..D {
            y_acc = y_acc.add(wk[l].mul(claim.y.coeffs[l]));
        }
        total = total.add(gp_i.mul(y_acc));

        let mut m_scale = scale_a.mul(gp_i);
        for j in 0..t {
            let mut yr_acc = Fp2::ZERO;
            for l in 0..D {
                yr_acc = yr_acc.add(wa[l].mul(claim.y_rel[j].coeffs[l]));
            }
            total = total.add(m_scale.mul(yr_acc));
            m_scale = m_scale.mul(gamma_k);
        }
        gp_i = gp_i.mul(gamma);
    }
    total
}


#[inline]
fn pow7_fp(x: Fp) -> Fp {
    let x2 = x.mul(x);
    let x4 = x2.mul(x2);
    x4.mul(x2).mul(x)
}

#[inline]
fn pow7_fp2(x: Fp2) -> Fp2 {
    let x2 = x.mul(x);
    let x4 = x2.mul(x2);
    x4.mul(x2).mul(x)
}

fn fold_fp_to_fp2(vals: &[Fp], r: Fp2) -> Vec<Fp2> {
    let half = vals.len() / 2;
    let one_minus = Fp2::ONE.sub(r);
    let mut out = Vec::with_capacity(half);
    for i in 0..half {
        let e = vals[2 * i];
        let o = vals[2 * i + 1];
        if e == Fp::ZERO && o == Fp::ZERO {
            out.push(Fp2::ZERO);
        } else {
            out.push(Fp2 {
                c0: one_minus.c0.mul(e).add(r.c0.mul(o)),
                c1: one_minus.c1.mul(e).add(r.c1.mul(o)),
            });
        }
    }
    out
}

fn fold_i8_to_fp2(vals: &[i8], r: Fp2) -> Vec<Fp2> {
    let half = vals.len() / 2;
    let one_minus = Fp2::ONE.sub(r);
    let mut out = Vec::with_capacity(half);
    for i in 0..half {
        let e = vals[2 * i];
        let o = vals[2 * i + 1];
        if e == 0 && o == 0 {
            out.push(Fp2::ZERO);
        } else if e == o {
            out.push(Fp2::from_base(Fp::from_signed(e as i128)));
        } else {
            let ef = Fp::from_signed(e as i128);
            let of = Fp::from_signed(o as i128);
            out.push(Fp2 {
                c0: one_minus.c0.mul(ef).add(r.c0.mul(of)),
                c1: one_minus.c1.mul(ef).add(r.c1.mul(of)),
            });
        }
    }
    out
}

fn fold_vec(vals: &mut Vec<Fp2>, r: Fp2) {
    let half = vals.len() / 2;
    let one_minus = Fp2::ONE.sub(r);
    for i in 0..half {
        let even = vals[2 * i];
        let odd = vals[2 * i + 1];
        vals[i] = one_minus.mul(even).add(r.mul(odd));
    }
    vals.truncate(half);
}

fn run_pose_sumcheck(
    mut eq_alpha: Vec<Fp2>,
    m0z_fp: Vec<Fp>,
    m1z_fp: Vec<Fp>,
    m2z_fp: Vec<Fp>,
    m3z_fp: Vec<Fp>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut gp = gamma;
    for _ in 0..run_z_i8.len() {
        run_gammas.push(gp);
        gp = gp.mul(gamma);
    }

    // Round 0: base-field Fp + small-digit i8 fast path (halves peak RAM & cuts Round 0 work)
    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;

            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut v0 = m0z_fp[i0];
            let d_v0 = m0z_fp[i1].sub(v0);
            let mut v1 = m1z_fp[i0];
            let d_v1 = m1z_fp[i1].sub(v1);
            let mut v2 = m2z_fp[i0];
            let d_v2 = m2z_fp[i1].sub(v2);
            let mut v3 = m3z_fp[i0];
            let d_v3 = m3z_fp[i1].sub(v3);

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut f_evals = [Fp::ZERO; MAX_DEGREE + 1];
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                f_evals[x] = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
                v0 = v0.add(d_v0);
                v1 = v1.add(d_v1);
                v2 = v2.add(d_v2);
                v3 = v3.add(d_v3);
            }

            if !run_z_i8.is_empty() {
                let mut nc_acc = [Fp2::ZERO; MAX_DEGREE + 1];
                for (rz, &rg) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v128 = v as i128;
                        let v2_128 = v128 * v128;
                        let nc_fp = Fp::from_signed(v128 * (v2_128 - 1) * (v2_128 - 4) * (v2_128 - 9));
                        nc_acc[x].c0 = nc_acc[x].c0.add(rg.c0.mul(nc_fp));
                        nc_acc[x].c1 = nc_acc[x].c1.add(rg.c1.mul(nc_fp));
                    }
                }
                for x in 0..=MAX_DEGREE {
                    let mut inner = nc_acc[x];
                    inner.c0 = inner.c0.add(f_evals[x]);
                    evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner));
                }
            } else {
                for x in 0..=MAX_DEGREE {
                    let fv = f_evals[x];
                    let se = scale_fnc.mul(ea_vals[x]);
                    evals[x].c0 = evals[x].c0.add(se.c0.mul(fv));
                    evals[x].c1 = evals[x].c1.add(se.c1.mul(fv));
                }
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut acc, b| {
                        compute_b0(b, &mut acc);
                        acc
                    },
                )
                .reduce(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut a, b| {
                        for x in 0..=MAX_DEGREE {
                            a[x] = a[x].add(b[x]);
                        }
                        a
                    },
                )
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    let mut m0z = fold_fp_to_fp2(&m0z_fp, r0);
    drop(m0z_fp);
    let mut m1z = fold_fp_to_fp2(&m1z_fp, r0);
    drop(m1z_fp);
    let mut m2z = fold_fp_to_fp2(&m2z_fp, r0);
    drop(m2z_fp);
    let mut m3z = fold_fp_to_fp2(&m3z_fp, r0);
    drop(m3z_fp);
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for _ in 1..ell {
        let half = eq_alpha.len() / 2;
        let evals = {
            let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
                let i0 = 2 * b;
                let i1 = i0 + 1;

                let mut ea = eq_alpha[i0];
                let d_ea = eq_alpha[i1].sub(ea);
                let mut v0 = m0z[i0];
                let d_v0 = m0z[i1].sub(v0);
                let mut v1 = m1z[i0];
                let d_v1 = m1z[i1].sub(v1);
                let mut v2 = m2z[i0];
                let d_v2 = m2z[i1].sub(v2);
                let mut v3 = m3z[i0];
                let d_v3 = m3z[i1].sub(v3);

                let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                    (Some(er_t), Some(ec_t)) => (
                        er_t[i0],
                        er_t[i1].sub(er_t[i0]),
                        ec_t[i0],
                        ec_t[i1].sub(ec_t[i0]),
                    ),
                    _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
                };

                let mut f_evals = [Fp2::ZERO; MAX_DEGREE + 1];
                let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];
                for x in 0..=MAX_DEGREE {
                    ea_vals[x] = ea;
                    let f_val = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                    f_evals[x] = f_val;
                    if eq_r.is_some() {
                        evals[x] = evals[x].add(er.mul(ec));
                        er = er.add(d_er);
                        ec = ec.add(d_ec);
                    }
                    ea = ea.add(d_ea);
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }

                if !run_z.is_empty() {
                    let mut nc_acc = [Fp2::ZERO; MAX_DEGREE + 1];
                    for (rz, &rg) in run_z.iter().zip(run_gammas.iter()) {
                        let mut rv = rz[i0];
                        let d_rv = rz[i1].sub(rv);
                        for x in 0..=MAX_DEGREE {
                            nc_acc[x] = nc_acc[x].add(rg.mul(nc_poly_b6(rv)));
                            rv = rv.add(d_rv);
                        }
                    }
                    for x in 0..=MAX_DEGREE {
                        let term = scale_fnc.mul(ea_vals[x]).mul(f_evals[x].add(nc_acc[x]));
                        evals[x] = evals[x].add(term);
                    }
                } else {
                    for x in 0..=MAX_DEGREE {
                        let term = scale_fnc.mul(ea_vals[x]).mul(f_evals[x]);
                        evals[x] = evals[x].add(term);
                    }
                }
            };

            if half >= 128 {
                (0..half)
                    .into_par_iter()
                    .fold(
                        || [Fp2::ZERO; MAX_DEGREE + 1],
                        |mut acc, b| {
                            compute_b(b, &mut acc);
                            acc
                        },
                    )
                    .reduce(
                        || [Fp2::ZERO; MAX_DEGREE + 1],
                        |mut a, b| {
                            for x in 0..=MAX_DEGREE {
                                a[x] = a[x].add(b[x]);
                            }
                            a
                        },
                    )
            } else {
                let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
                for b in 0..half {
                    compute_b(b, &mut acc);
                }
                acc
            }
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);

        fold_vec(&mut eq_alpha, r);
        fold_vec(&mut m0z, r);
        fold_vec(&mut m1z, r);
        fold_vec(&mut m2z, r);
        fold_vec(&mut m3z, r);
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
        }
        for rz in &mut run_z {
            fold_vec(rz, r);
        }

        challenges.push(r);
        rounds.push(eval_vec);
    }

    Ok((challenges, claimed_sum, rounds))
}

pub(crate) fn rlc_reduce_public(claims: &[PublicEvalClaim], challenges: &[RingElem]) -> PublicEvalClaim {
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
    let mut b_pow = Fp::ONE;
    let b_elem = Fp::new(b);

    for part in parts {
        if part.commitment.len() != kappa || part.y_rel.len() != t {
            return Err("decomposition part shape mismatch");
        }
        for i in 0..kappa {
            for l in 0..D {
                recombined_c[i].coeffs[l] =
                    recombined_c[i].coeffs[l].add(b_pow.mul(part.commitment[i].coeffs[l]));
            }
        }
        for l in 0..D {
            recombined_y.coeffs[l].c0 =
                recombined_y.coeffs[l].c0.add(b_pow.mul(part.y.coeffs[l].c0));
            recombined_y.coeffs[l].c1 =
                recombined_y.coeffs[l].c1.add(b_pow.mul(part.y.coeffs[l].c1));
        }
        for j in 0..t {
            for l in 0..D {
                recombined_y_rel[j].coeffs[l].c0 =
                    recombined_y_rel[j].coeffs[l].c0.add(b_pow.mul(part.y_rel[j].coeffs[l].c0));
                recombined_y_rel[j].coeffs[l].c1 =
                    recombined_y_rel[j].coeffs[l].c1.add(b_pow.mul(part.y_rel[j].coeffs[l].c1));
            }
        }
        b_pow = b_pow.mul(b_elem);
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

fn init_ivc_transcript(
    fresh_comm: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    let mut transcript = Transcript::new(b"SAHYADRI_DHARA_IVC_V1");
    absorb_commitment(&mut transcript, fresh_comm);
    if let Some(prev) = prev_pub {
        for p in &prev.point {
            transcript.absorb_fp2(*p);
        }
        for c in &prev.claims {
            absorb_commitment(&mut transcript, &c.commitment);
        }
        absorb_public_evals(&mut transcript, &prev.claims);
    }
    let mut alpha = Vec::with_capacity(ell);
    for _ in 0..ell {
        alpha.push(transcript.challenge_fp2());
    }
    let gamma = transcript.challenge_fp2();
    (transcript, alpha, gamma)
}

pub fn prove_ivc_step(
    ccs: &SparseCcs,
    n_f: usize,
    fresh: &FreshInstance,
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6, "IVC norm check is specialized for b=6");
    assert_eq!(ccs.matrices.len(), 4, "PoF CCS expects 4 matrices");

    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);

    let (mut transcript, alpha, gamma) =
        init_ivc_transcript(&fresh.commitment, prev_pub.as_ref(), ell);

    let z_fresh_flat = unpack_f(&fresh.witness);
    let mut m_vecs: Vec<Vec<Fp>> = Vec::with_capacity(4);
    for mat in &ccs.matrices {
        let mut mv = mat.mul_vec(&z_fresh_flat[..ccs.n]);
        mv.resize(m_pow2, Fp::ZERO);
        m_vecs.push(mv);
    }
    let m3z = m_vecs.pop().unwrap();
    let m2z = m_vecs.pop().unwrap();
    let m1z = m_vecs.pop().unwrap();
    let m0z = m_vecs.pop().unwrap();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_sumcheck(
        eq_alpha,
        m0z,
        m1z,
        m2z,
        m3z,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(1 + k_run);
    let mut eval_claims = Vec::with_capacity(1 + k_run);

    let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
    let fresh_claim = CcsEvalClaim {
        commitment: fresh.commitment.clone(),
        public_input: fresh.public_input.clone(),
        point: point_prime.clone(),
        y: y_f,
        y_rel: y_rel_f,
        witness: fresh.witness.clone(),
    };
    eval_claims.push(PublicEvalClaim::from_claim(&fresh_claim));
    full_claims.push(fresh_claim);

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    absorb_public_evals(&mut transcript, &eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..full_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(&full_claims, &rlc_challenges);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    let proof = IvcStepProof {
        sumcheck_rounds,
        eval_claims,
        decomp_claims,
    };
    let next_acc = IvcAccumulator {
        point: point_prime,
        claims: decomp_out.claims,
    };
    Ok((proof, next_acc))
}

pub fn verify_ivc_step(
    proof: &IvcStepProof,
    expected_fresh_comm: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != 1 + k_run {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    if proof.eval_claims[0].commitment != expected_fresh_comm {
        return Err("fresh commitment mismatch");
    }
    if proof.eval_claims[0].y_rel.len() != 4 {
        return Err("fresh y_rel length mismatch");
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[1..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma) = init_ivc_transcript(expected_fresh_comm, prev_pub, ell);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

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

    let f_claim = &proof.eval_claims[0];
    let m0 = f_claim.y_rel[0].coeffs[0];
    let m1 = f_claim.y_rel[1].coeffs[0];
    let m2 = f_claim.y_rel[2].coeffs[0];
    let m3 = f_claim.y_rel[3].coeffs[0];
    let f_eval = m0.mul(m1).add(pow7_fp2(m2)).sub(m3);

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma;
    for rc in &proof.eval_claims[1..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[1..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    absorb_public_evals(&mut transcript, &proof.eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..proof.eval_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce_public(&proof.eval_claims, &rlc_challenges);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}


pub fn verify_ivc_step_bound(
    proof: &IvcStepProof,
    public_inputs: &[Fp],
    private_comm: &[RingElem],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    let expected_fresh_comm =
        crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, public_inputs, private_comm)?;
    verify_ivc_step(proof, &expected_fresh_comm, prev_pub, m_pow2, b, k)
}


fn init_ivc_batch_transcript(
    fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
) -> (Transcript, Vec<Fp2>, Fp2, Fp2) {
    let mut t = Transcript::new(b"dhara-ivc-batch-v1");
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(fresh_comms.len() as u64));
    for comm in fresh_comms {
        absorb_commitment(&mut t, comm);
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            for &p in &prev.point {
                t.absorb_fp2(p);
            }
            for c in &prev.claims {
                absorb_commitment(&mut t, &c.commitment);
                absorb_ring_k(&mut t, &c.y);
                for yr in &c.y_rel {
                    absorb_ring_k(&mut t, yr);
                }
            }
        }
        None => t.absorb_fp(Fp::ZERO),
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    let batch_beta = t.challenge_fp2();
    (t, alpha, gamma, batch_beta)
}

fn run_pose_sumcheck_batch(
    mut eq_alpha: Vec<Fp2>,
    fresh_mats_fp: Vec<[Vec<Fp>; 4]>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    batch_beta: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let p_cnt = fresh_mats_fp.len();
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut batch_betas = Vec::with_capacity(p_cnt);
    let mut bp = Fp2::ONE;
    for _ in 0..p_cnt {
        batch_betas.push(bp);
        bp = bp.mul(batch_beta);
    }

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut gp = gamma;
    for _ in 0..run_z_i8.len() {
        run_gammas.push(gp);
        gp = gp.mul(gamma);
    }

    // Round 0: base-field Fp (all P parallel blocks) + i8 (running claims)
    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;

            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for (mats, &bb) in fresh_mats_fp.iter().zip(batch_betas.iter()) {
                let mut v0 = mats[0][i0];
                let d_v0 = mats[0][i1].sub(v0);
                let mut v1 = mats[1][i0];
                let d_v1 = mats[1][i1].sub(v1);
                let mut v2 = mats[2][i0];
                let d_v2 = mats[2][i1].sub(v2);
                let mut v3 = mats[3][i0];
                let d_v3 = mats[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                    if fv != Fp::ZERO {
                        inner[x].c0 = inner[x].c0.add(bb.c0.mul(fv));
                        inner[x].c1 = inner[x].c1.add(bb.c1.mul(fv));
                    }
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            if !run_z_i8.is_empty() {
                for (rz, &rg) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v128 = v as i128;
                        let v2_128 = v128 * v128;
                        let nc_fp = Fp::from_signed(v128 * (v2_128 - 1) * (v2_128 - 4) * (v2_128 - 9));
                        inner[x].c0 = inner[x].c0.add(rg.c0.mul(nc_fp));
                        inner[x].c1 = inner[x].c1.add(rg.c1.mul(nc_fp));
                    }
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut acc, b| {
                        compute_b0(b, &mut acc);
                        acc
                    },
                )
                .reduce(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut a, b| {
                        for x in 0..=MAX_DEGREE {
                            a[x] = a[x].add(b[x]);
                        }
                        a
                    },
                )
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    let mut fresh_mats: Vec<[Vec<Fp2>; 4]> = fresh_mats_fp
        .par_iter()
        .map(|mats| {
            [
                fold_fp_to_fp2(&mats[0], r0),
                fold_fp_to_fp2(&mats[1], r0),
                fold_fp_to_fp2(&mats[2], r0),
                fold_fp_to_fp2(&mats[3], r0),
            ]
        })
        .collect();
    drop(fresh_mats_fp);
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for _ in 1..ell {
        let half = eq_alpha.len() / 2;
        let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;

            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for (mats, &bb) in fresh_mats.iter().zip(batch_betas.iter()) {
                let mut v0 = mats[0][i0];
                let d_v0 = mats[0][i1].sub(v0);
                let mut v1 = mats[1][i0];
                let d_v1 = mats[1][i1].sub(v1);
                let mut v2 = mats[2][i0];
                let d_v2 = mats[2][i1].sub(v2);
                let mut v3 = mats[3][i0];
                let d_v3 = mats[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                    inner[x] = inner[x].add(bb.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            for (rz, &rg) in run_z.iter().zip(run_gammas.iter()) {
                let mut rv = rz[i0];
                let d_rv = rz[i1].sub(rv);
                for x in 0..=MAX_DEGREE {
                    inner[x] = inner[x].add(rg.mul(nc_poly_b6(rv)));
                    rv = rv.add(d_rv);
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        let evals = if half >= 128 {
            (0..half)
                .into_par_iter()
                .fold(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut acc, b| {
                        compute_b(b, &mut acc);
                        acc
                    },
                )
                .reduce(
                    || [Fp2::ZERO; MAX_DEGREE + 1],
                    |mut a, b| {
                        for x in 0..=MAX_DEGREE {
                            a[x] = a[x].add(b[x]);
                        }
                        a
                    },
                )
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half {
                compute_b(b, &mut acc);
            }
            acc
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);
        challenges.push(r);
        rounds.push(eval_vec);

        fold_vec(&mut eq_alpha, r);
        fresh_mats.par_iter_mut().for_each(|mats| {
            for m in mats.iter_mut() {
                fold_vec(m, r);
            }
        });
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
        }
        run_z.par_iter_mut().for_each(|rz| {
            fold_vec(rz, r);
            if rz.len() >= 1024 && rz.capacity() >= rz.len() * 2 {
                rz.shrink_to_fit();
            }
        });
    }

    Ok((challenges, claimed_sum, rounds))
}

/// Parallel DAG multi-instance folding: folds P fresh blocks + running accumulator in ONE sumcheck + decomp pass.
pub fn prove_ivc_batch(
    ccs: &SparseCcs,
    n_f: usize,
    fresh_batch: &[FreshInstance],
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    if fresh_batch.is_empty() {
        return Err("empty fresh batch");
    }
    assert_eq!(params.b, 6, "IVC norm check is specialized for b=6");
    assert_eq!(ccs.matrices.len(), 4, "PoF CCS expects 4 matrices");

    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);
    let fresh_comms: Vec<Vec<RingElem>> =
        fresh_batch.iter().map(|f| f.commitment.clone()).collect();

    let (mut transcript, alpha, gamma, batch_beta) =
        init_ivc_batch_transcript(&fresh_comms, prev_pub.as_ref(), ell);

    let fresh_mats_fp: Vec<[Vec<Fp>; 4]> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let z_flat = unpack_f(&fresh.witness);
            let mut m0 = ccs.matrices[0].mul_vec(&z_flat[..ccs.n]);
            let mut m1 = ccs.matrices[1].mul_vec(&z_flat[..ccs.n]);
            let mut m2 = ccs.matrices[2].mul_vec(&z_flat[..ccs.n]);
            let mut m3 = ccs.matrices[3].mul_vec(&z_flat[..ccs.n]);
            m0.resize(m_pow2, Fp::ZERO);
            m1.resize(m_pow2, Fp::ZERO);
            m2.resize(m_pow2, Fp::ZERO);
            m3.resize(m_pow2, Fp::ZERO);
            [m0, m1, m2, m3]
        })
        .collect();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_sumcheck_batch(
        eq_alpha,
        fresh_mats_fp,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        batch_beta,
        claimed_sum,
        &mut transcript,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(fresh_batch.len() + k_run);
    let mut eval_claims = Vec::with_capacity(fresh_batch.len() + k_run);

    let fresh_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
            let fc = CcsEvalClaim {
                commitment: fresh.commitment.clone(),
                public_input: fresh.public_input.clone(),
                point: point_prime.clone(),
                y: y_f,
                y_rel: y_rel_f,
                witness: fresh.witness.clone(),
            };
            (PublicEvalClaim::from_claim(&fc), fc)
        })
        .collect();
    for (pub_c, full_c) in fresh_pairs {
        eval_claims.push(pub_c);
        full_claims.push(full_c);
    }

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    absorb_public_evals(&mut transcript, &eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..full_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(&full_claims, &rlc_challenges);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}

pub fn verify_ivc_batch(
    proof: &IvcStepProof,
    expected_fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if expected_fresh_comms.is_empty() {
        return Err("empty fresh batch");
    }
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let p_cnt = expected_fresh_comms.len();
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != p_cnt + k_run {
        return Err("batch eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    for (ev, exp_c) in proof.eval_claims[..p_cnt]
        .iter()
        .zip(expected_fresh_comms.iter())
    {
        if ev.commitment != *exp_c {
            return Err("batch fresh commitment mismatch");
        }
        if ev.y_rel.len() != 4 {
            return Err("batch fresh y_rel length mismatch");
        }
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[p_cnt..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma, batch_beta) =
        init_ivc_batch_transcript(expected_fresh_comms, prev_pub, ell);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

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

    let mut f_eval = Fp2::ZERO;
    let mut bp = Fp2::ONE;
    for fc in &proof.eval_claims[..p_cnt] {
        let m0 = fc.y_rel[0].coeffs[0];
        let m1 = fc.y_rel[1].coeffs[0];
        let m2 = fc.y_rel[2].coeffs[0];
        let m3 = fc.y_rel[3].coeffs[0];
        let fv = m0.mul(m1).add(pow7_fp2(m2)).sub(m3);
        f_eval = f_eval.add(bp.mul(fv));
        bp = bp.mul(batch_beta);
    }

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma;
    for rc in &proof.eval_claims[p_cnt..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[p_cnt..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("batch sumcheck final evaluation mismatch");
    }

    absorb_public_evals(&mut transcript, &proof.eval_claims);
    let rlc_challenges: Vec<RingElem> = (0..proof.eval_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce_public(&proof.eval_claims, &rlc_challenges);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}

pub fn verify_ivc_batch_bound(
    proof: &IvcStepProof,
    public_inputs_batch: &[[Fp; crate::pof::circuit::PUBLIC_INPUT_LEN]],
    private_comms: &[Vec<RingElem>],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if public_inputs_batch.len() != private_comms.len() || public_inputs_batch.is_empty() {
        return Err("batch public inputs and commitments count mismatch");
    }
    let mut expected_fresh_comms = Vec::with_capacity(public_inputs_batch.len());
    for (pub_in, priv_c) in public_inputs_batch.iter().zip(private_comms.iter()) {
        expected_fresh_comms.push(
            crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, pub_in, priv_c)?,
        );
    }
    verify_ivc_batch(proof, &expected_fresh_comms, prev_pub, m_pow2, b, k)
}


pub fn hash_commitment(comm: &[RingElem]) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2Sponge::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(comm.len() as u64));
    for r in comm {
        sp.absorb_ring(r);
    }
    sp.squeeze_digest()
}

pub fn hash_public_evals(claims: &[PublicEvalClaim]) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2Sponge::new(
        crate::poseidon2_sponge::DOMAIN_EVAL_CLAIMS,
    );
    sp.absorb_fp(Fp::new(claims.len() as u64));
    for c in claims {
        for &x in &c.y.coeffs {
            sp.absorb_fp2(x);
        }
        for yr in &c.y_rel {
            for &x in &yr.coeffs {
                sp.absorb_fp2(x);
            }
        }
    }
    sp.squeeze_digest()
}

pub fn hash_public_acc(acc: &PublicAccumulator) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2Sponge::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(acc.point.len() as u64));
    for &p in &acc.point {
        sp.absorb_fp2(p);
    }
    sp.absorb_fp(Fp::new(acc.claims.len() as u64));
    for c in &acc.claims {
        for r in &c.commitment {
            sp.absorb_ring(r);
        }
        for &x in &c.y.coeffs {
            sp.absorb_fp2(x);
        }
        for yr in &c.y_rel {
            for &x in &yr.coeffs {
                sp.absorb_fp2(x);
            }
        }
    }
    sp.squeeze_digest()
}

fn init_ivc_fs_transcript(
    fresh_comm: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    let mut t = Transcript::new_domain(crate::poseidon2_sponge::DOMAIN_IVC_INIT);
    t.absorb_fp(Fp::new(ell as u64));
    let fc_dig = hash_commitment(fresh_comm);
    for d in fc_dig {
        t.absorb_fp(d);
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            let pa_dig = hash_public_acc(prev);
            for d in pa_dig {
                t.absorb_fp(d);
            }
        }
        None => {
            t.absorb_fp(Fp::ZERO);
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    (t, alpha, gamma)
}

fn run_pose_sumcheck_fs(
    mut eq_alpha: Vec<Fp2>,
    m0_fp: Vec<Fp>,
    m1_fp: Vec<Fp>,
    m2_fp: Vec<Fp>,
    m3_fp: Vec<Fp>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut gp = gamma;
    for _ in 0..run_z_i8.len() {
        run_gammas.push(gp);
        gp = gp.mul(gamma);
    }

    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut v0 = m0_fp[i0];
            let d_v0 = m0_fp[i1].sub(v0);
            let mut v1 = m1_fp[i0];
            let d_v1 = m1_fp[i1].sub(v1);
            let mut v2 = m2_fp[i0];
            let d_v2 = m2_fp[i1].sub(v2);
            let mut v3 = m3_fp[i0];
            let d_v3 = m3_fp[i1].sub(v3);

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                let fv = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                inner[x] = Fp2::from_base(fv);
                ea = ea.add(d_ea);
                v0 = v0.add(d_v0);
                v1 = v1.add(d_v1);
                v2 = v2.add(d_v2);
                v3 = v3.add(d_v3);
            }

            if !run_z_i8.is_empty() {
                for (rz, &rg) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v128 = v as i128;
                        let v2_128 = v128 * v128;
                        let nc_fp = Fp::from_signed(v128 * (v2_128 - 1) * (v2_128 - 4) * (v2_128 - 9));
                        inner[x].c0 = inner[x].c0.add(rg.c0.mul(nc_fp));
                        inner[x].c1 = inner[x].c1.add(rg.c1.mul(nc_fp));
                    }
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b0(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, 0);
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    let mut m0 = fold_fp_to_fp2(&m0_fp, r0);
    let mut m1 = fold_fp_to_fp2(&m1_fp, r0);
    let mut m2 = fold_fp_to_fp2(&m2_fp, r0);
    let mut m3 = fold_fp_to_fp2(&m3_fp, r0);
    drop(m0_fp);
    drop(m1_fp);
    drop(m2_fp);
    drop(m3_fp);
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for round_idx in 1..ell {
        let half = eq_alpha.len() / 2;
        let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut v0 = m0[i0];
            let d_v0 = m0[i1].sub(v0);
            let mut v1 = m1[i0];
            let d_v1 = m1[i1].sub(v1);
            let mut v2 = m2[i0];
            let d_v2 = m2[i1].sub(v2);
            let mut v3 = m3[i0];
            let d_v3 = m3[i1].sub(v3);

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                inner[x] = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                ea = ea.add(d_ea);
                v0 = v0.add(d_v0);
                v1 = v1.add(d_v1);
                v2 = v2.add(d_v2);
                v3 = v3.add(d_v3);
            }

            for (rz, &rg) in run_z.iter().zip(run_gammas.iter()) {
                let mut rv = rz[i0];
                let d_rv = rz[i1].sub(rv);
                for x in 0..=MAX_DEGREE {
                    inner[x] = inner[x].add(rg.mul(nc_poly_b6(rv)));
                    rv = rv.add(d_rv);
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        let evals = if half >= 128 {
            (0..half)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half {
                compute_b(b, &mut acc);
            }
            acc
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        transcript.absorb_phase(
            crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND,
            round_idx as u64,
        );
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);
        challenges.push(r);
        rounds.push(eval_vec);

        fold_vec(&mut eq_alpha, r);
        fold_vec(&mut m0, r);
        fold_vec(&mut m1, r);
        fold_vec(&mut m2, r);
        fold_vec(&mut m3, r);
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
        }
        run_z.par_iter_mut().for_each(|rz| {
            fold_vec(rz, r);
            if rz.len() >= 1024 && rz.capacity() >= rz.len() * 2 {
                rz.shrink_to_fit();
            }
        });
    }

    Ok((challenges, claimed_sum, rounds))
}

pub fn prove_ivc_step_fs(
    ccs: &SparseCcs,
    n_f: usize,
    fresh: &FreshInstance,
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6);
    assert_eq!(ccs.matrices.len(), 4);

    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);

    let (mut transcript, alpha, gamma) =
        init_ivc_fs_transcript(&fresh.commitment, prev_pub.as_ref(), ell);

    let z_fresh_flat = unpack_f(&fresh.witness);
    let mut m_vecs: Vec<Vec<Fp>> = Vec::with_capacity(4);
    for mat in &ccs.matrices {
        let mut mv = mat.mul_vec(&z_fresh_flat[..ccs.n]);
        mv.resize(m_pow2, Fp::ZERO);
        m_vecs.push(mv);
    }
    let m3z = m_vecs.pop().unwrap();
    let m2z = m_vecs.pop().unwrap();
    let m1z = m_vecs.pop().unwrap();
    let m0z = m_vecs.pop().unwrap();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_sumcheck_fs(
        eq_alpha,
        m0z,
        m1z,
        m2z,
        m3z,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(1 + k_run);
    let mut eval_claims = Vec::with_capacity(1 + k_run);

    let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
    let fresh_claim = CcsEvalClaim {
        commitment: fresh.commitment.clone(),
        public_input: fresh.public_input.clone(),
        point: point_prime.clone(),
        y: y_f,
        y_rel: y_rel_f,
        witness: fresh.witness.clone(),
    };
    eval_claims.push(PublicEvalClaim::from_claim(&fresh_claim));
    full_claims.push(fresh_claim);

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    let ev_dig = hash_public_evals(&eval_claims);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let rlc_challenges: Vec<RingElem> = (0..full_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(&full_claims, &rlc_challenges);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}

pub fn verify_ivc_step_fs(
    proof: &IvcStepProof,
    expected_fresh_comm: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != 1 + k_run {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    if proof.eval_claims[0].commitment != expected_fresh_comm {
        return Err("fresh commitment mismatch");
    }
    if proof.eval_claims[0].y_rel.len() != 4 {
        return Err("fresh y_rel length mismatch");
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[1..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma) =
        init_ivc_fs_transcript(expected_fresh_comm, prev_pub, ell);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

    for (j, evals) in proof.sumcheck_rounds.iter().enumerate() {
        verify_round(cur_sum, evals)?;
        transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, j as u64);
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

    let f_claim = &proof.eval_claims[0];
    let m0 = f_claim.y_rel[0].coeffs[0];
    let m1 = f_claim.y_rel[1].coeffs[0];
    let m2 = f_claim.y_rel[2].coeffs[0];
    let m3 = f_claim.y_rel[3].coeffs[0];
    let f_eval = m0.mul(m1).add(pow7_fp2(m2)).sub(m3);

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma;
    for rc in &proof.eval_claims[1..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[1..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    let ev_dig = hash_public_evals(&proof.eval_claims);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let rlc_challenges: Vec<RingElem> = (0..proof.eval_claims.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce_public(&proof.eval_claims, &rlc_challenges);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}

pub fn verify_ivc_step_bound_fs(
    proof: &IvcStepProof,
    public_inputs: &[Fp],
    private_comm: &[RingElem],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    let expected_fresh_comm =
        crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, public_inputs, private_comm)?;
    verify_ivc_step_fs(proof, &expected_fresh_comm, prev_pub, m_pow2, b, k)
}


pub const IVC_FS_MAX_BATCH: usize = 4;

fn init_ivc_batch_fs_transcript(
    fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    assert!(!fresh_comms.is_empty() && fresh_comms.len() <= IVC_FS_MAX_BATCH);
    let mut t = Transcript::new_domain(crate::poseidon2_sponge::DOMAIN_IVC_INIT);
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(fresh_comms.len() as u64));
    for i in 0..IVC_FS_MAX_BATCH {
        if i < fresh_comms.len() {
            let fc_dig = hash_commitment(&fresh_comms[i]);
            for d in fc_dig {
                t.absorb_fp(d);
            }
        } else {
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            let pa_dig = hash_public_acc(prev);
            for d in pa_dig {
                t.absorb_fp(d);
            }
        }
        None => {
            t.absorb_fp(Fp::ZERO);
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    (t, alpha, gamma)
}

fn run_pose_batch_sumcheck_fs(
    mut eq_alpha: Vec<Fp2>,
    fresh_m_fp: Vec<[Vec<Fp>; 4]>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let p_cnt = fresh_m_fp.len();
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut fresh_gammas = Vec::with_capacity(p_cnt);
    let mut fg = Fp2::ONE;
    for _ in 0..p_cnt {
        fresh_gammas.push(fg);
        fg = fg.mul(gamma);
    }

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut rg = gamma.pow(IVC_FS_MAX_BATCH as u64);
    for _ in 0..run_z_i8.len() {
        run_gammas.push(rg);
        rg = rg.mul(gamma);
    }

    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m_fp.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                    inner[x].c0 = inner[x].c0.add(fg_k.c0.mul(fv));
                    inner[x].c1 = inner[x].c1.add(fg_k.c1.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            if !run_z_i8.is_empty() {
                for (rz, &rg_k) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v128 = v as i128;
                        let v2_128 = v128 * v128;
                        let nc_fp = Fp::from_signed(v128 * (v2_128 - 1) * (v2_128 - 4) * (v2_128 - 9));
                        inner[x].c0 = inner[x].c0.add(rg_k.c0.mul(nc_fp));
                        inner[x].c1 = inner[x].c1.add(rg_k.c1.mul(nc_fp));
                    }
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b0(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, 0);
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    let mut fresh_m: Vec<[Vec<Fp2>; 4]> = fresh_m_fp
        .into_par_iter()
        .map(|fm| {
            [
                fold_fp_to_fp2(&fm[0], r0),
                fold_fp_to_fp2(&fm[1], r0),
                fold_fp_to_fp2(&fm[2], r0),
                fold_fp_to_fp2(&fm[3], r0),
            ]
        })
        .collect();
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for round_idx in 1..ell {
        let half = eq_alpha.len() / 2;
        let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                    inner[x] = inner[x].add(fg_k.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            for (rz, &rg_k) in run_z.iter().zip(run_gammas.iter()) {
                let mut rv = rz[i0];
                let d_rv = rz[i1].sub(rv);
                for x in 0..=MAX_DEGREE {
                    inner[x] = inner[x].add(rg_k.mul(nc_poly_b6(rv)));
                    rv = rv.add(d_rv);
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        let evals = if half >= 128 {
            (0..half)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half {
                compute_b(b, &mut acc);
            }
            acc
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        transcript.absorb_phase(
            crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND,
            round_idx as u64,
        );
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);
        challenges.push(r);
        rounds.push(eval_vec);

        fold_vec(&mut eq_alpha, r);
        fresh_m.par_iter_mut().for_each(|fm| {
            for v in fm.iter_mut() {
                fold_vec(v, r);
            }
        });
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
        }
        run_z.par_iter_mut().for_each(|rz| {
            fold_vec(rz, r);
            if rz.len() >= 1024 && rz.capacity() >= rz.len() * 2 {
                rz.shrink_to_fit();
            }
        });
    }

    Ok((challenges, claimed_sum, rounds))
}

pub fn prove_ivc_batch_fs(
    ccs: &SparseCcs,
    n_f: usize,
    fresh_batch: &[FreshInstance],
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6);
    assert_eq!(ccs.matrices.len(), 4);
    if fresh_batch.is_empty() || fresh_batch.len() > IVC_FS_MAX_BATCH {
        return Err("invalid batch size");
    }

    let p_cnt = fresh_batch.len();
    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);
    let fresh_comms: Vec<Vec<RingElem>> =
        fresh_batch.iter().map(|f| f.commitment.clone()).collect();

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_fs_transcript(&fresh_comms, prev_pub.as_ref(), ell);

    let fresh_m_fp: Vec<[Vec<Fp>; 4]> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let z_flat = unpack_f(&fresh.witness);
            let mut m0 = ccs.matrices[0].mul_vec(&z_flat[..ccs.n]);
            let mut m1 = ccs.matrices[1].mul_vec(&z_flat[..ccs.n]);
            let mut m2 = ccs.matrices[2].mul_vec(&z_flat[..ccs.n]);
            let mut m3 = ccs.matrices[3].mul_vec(&z_flat[..ccs.n]);
            m0.resize(m_pow2, Fp::ZERO);
            m1.resize(m_pow2, Fp::ZERO);
            m2.resize(m_pow2, Fp::ZERO);
            m3.resize(m_pow2, Fp::ZERO);
            [m0, m1, m2, m3]
        })
        .collect();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_batch_sumcheck_fs(
        eq_alpha,
        fresh_m_fp,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(p_cnt + k_run);
    let mut eval_claims = Vec::with_capacity(p_cnt + k_run);

    let fresh_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
            let fc = CcsEvalClaim {
                commitment: fresh.commitment.clone(),
                public_input: fresh.public_input.clone(),
                point: point_prime.clone(),
                y: y_f,
                y_rel: y_rel_f,
                witness: fresh.witness.clone(),
            };
            (PublicEvalClaim::from_claim(&fc), fc)
        })
        .collect();
    for (pub_c, full_c) in fresh_pairs {
        eval_claims.push(pub_c);
        full_claims.push(full_c);
    }

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    let ev_dig = hash_public_evals(&eval_claims);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = IVC_FS_MAX_BATCH + params.k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[IVC_FS_MAX_BATCH..IVC_FS_MAX_BATCH + k_run]);
    }
    let combined = rlc_reduce(&full_claims, &active_rhos);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}

pub fn verify_ivc_batch_fs(
    proof: &IvcStepProof,
    expected_fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let p_cnt = expected_fresh_comms.len();
    if p_cnt == 0 || p_cnt > IVC_FS_MAX_BATCH {
        return Err("invalid batch size");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != p_cnt + k_run {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    for i in 0..p_cnt {
        if proof.eval_claims[i].commitment != expected_fresh_comms[i] {
            return Err("fresh commitment mismatch");
        }
        if proof.eval_claims[i].y_rel.len() != 4 {
            return Err("fresh y_rel length mismatch");
        }
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[p_cnt..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_fs_transcript(expected_fresh_comms, prev_pub, ell);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

    for (j, evals) in proof.sumcheck_rounds.iter().enumerate() {
        verify_round(cur_sum, evals)?;
        transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, j as u64);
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

    let mut f_eval = Fp2::ZERO;
    let mut fg = Fp2::ONE;
    for i in 0..p_cnt {
        let fc = &proof.eval_claims[i];
        let m0 = fc.y_rel[0].coeffs[0];
        let m1 = fc.y_rel[1].coeffs[0];
        let m2 = fc.y_rel[2].coeffs[0];
        let m3 = fc.y_rel[3].coeffs[0];
        f_eval = f_eval.add(fg.mul(m0.mul(m1).add(pow7_fp2(m2)).sub(m3)));
        fg = fg.mul(gamma);
    }

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma.pow(IVC_FS_MAX_BATCH as u64);
    for rc in &proof.eval_claims[p_cnt..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[p_cnt..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    let ev_dig = hash_public_evals(&proof.eval_claims);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = IVC_FS_MAX_BATCH + k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[IVC_FS_MAX_BATCH..IVC_FS_MAX_BATCH + k_run]);
    }
    let combined = rlc_reduce_public(&proof.eval_claims, &active_rhos);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}

pub fn verify_ivc_batch_bound_fs(
    proof: &IvcStepProof,
    public_inputs_batch: &[&[Fp]],
    private_comms: &[Vec<RingElem>],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if public_inputs_batch.len() != private_comms.len() || public_inputs_batch.is_empty() {
        return Err("batch public/private length mismatch");
    }
    let mut expected_comms = Vec::with_capacity(public_inputs_batch.len());
    for (pi, pc) in public_inputs_batch.iter().zip(private_comms.iter()) {
        expected_comms.push(
            crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, pi, pc)?,
        );
    }
    verify_ivc_batch_fs(proof, &expected_comms, prev_pub, m_pow2, b, k)
}


pub fn hash_commitment_r8(comm: &[RingElem]) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR8::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(comm.len() as u64));
    for r in comm {
        sp.absorb_ring(r);
    }
    sp.squeeze_digest()
}

pub fn hash_public_evals_r8_fixed(
    claims: &[PublicEvalClaim],
    p_cnt: usize,
    has_prev: bool,
    k_decomp: usize,
) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR8::new(
        crate::poseidon2_sponge::DOMAIN_EVAL_CLAIMS,
    );
    sp.absorb_fp(Fp::new(p_cnt as u64));
    sp.absorb_fp(Fp::new(has_prev as u64));
    for i in 0..IVC_FS_MAX_BATCH {
        if i < p_cnt {
            let c = &claims[i];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    for j in 0..k_decomp {
        if has_prev {
            let c = &claims[p_cnt + j];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    sp.squeeze_digest()
}

pub fn hash_public_acc_r8(acc: &PublicAccumulator) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR8::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(acc.point.len() as u64));
    for &p in &acc.point {
        sp.absorb_fp2(p);
    }
    sp.absorb_fp(Fp::new(acc.claims.len() as u64));
    for c in &acc.claims {
        for r in &c.commitment {
            sp.absorb_ring(r);
        }
        for &x in &c.y.coeffs {
            sp.absorb_fp2(x);
        }
        for yr in &c.y_rel {
            for &x in &yr.coeffs {
                sp.absorb_fp2(x);
            }
        }
    }
    sp.squeeze_digest()
}

fn init_ivc_batch_r8_transcript(
    fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    assert!(!fresh_comms.is_empty() && fresh_comms.len() <= IVC_FS_MAX_BATCH);
    let mut t = Transcript::new_domain(crate::poseidon2_sponge::DOMAIN_IVC_INIT);
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(fresh_comms.len() as u64));
    for i in 0..IVC_FS_MAX_BATCH {
        if i < fresh_comms.len() {
            let fc_dig = hash_commitment_r8(&fresh_comms[i]);
            for d in fc_dig {
                t.absorb_fp(d);
            }
        } else {
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            let pa_dig = hash_public_acc_r8(prev);
            for d in pa_dig {
                t.absorb_fp(d);
            }
        }
        None => {
            t.absorb_fp(Fp::ZERO);
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    (t, alpha, gamma)
}

pub fn prove_ivc_batch_r8(
    ccs: &SparseCcs,
    n_f: usize,
    fresh_batch: &[FreshInstance],
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6);
    assert_eq!(ccs.matrices.len(), 4);
    if fresh_batch.is_empty() || fresh_batch.len() > IVC_FS_MAX_BATCH {
        return Err("invalid batch size");
    }

    let p_cnt = fresh_batch.len();
    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);
    let fresh_comms: Vec<Vec<RingElem>> =
        fresh_batch.iter().map(|f| f.commitment.clone()).collect();

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_r8_transcript(&fresh_comms, prev_pub.as_ref(), ell);

    let fresh_m_fp: Vec<[Vec<Fp>; 4]> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let z_flat = unpack_f(&fresh.witness);
            let mut m0 = ccs.matrices[0].mul_vec(&z_flat[..ccs.n]);
            let mut m1 = ccs.matrices[1].mul_vec(&z_flat[..ccs.n]);
            let mut m2 = ccs.matrices[2].mul_vec(&z_flat[..ccs.n]);
            let mut m3 = ccs.matrices[3].mul_vec(&z_flat[..ccs.n]);
            m0.resize(m_pow2, Fp::ZERO);
            m1.resize(m_pow2, Fp::ZERO);
            m2.resize(m_pow2, Fp::ZERO);
            m3.resize(m_pow2, Fp::ZERO);
            [m0, m1, m2, m3]
        })
        .collect();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_batch_sumcheck_fs(
        eq_alpha,
        fresh_m_fp,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(p_cnt + k_run);
    let mut eval_claims = Vec::with_capacity(p_cnt + k_run);

    let fresh_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
            let fc = CcsEvalClaim {
                commitment: fresh.commitment.clone(),
                public_input: fresh.public_input.clone(),
                point: point_prime.clone(),
                y: y_f,
                y_rel: y_rel_f,
                witness: fresh.witness.clone(),
            };
            (PublicEvalClaim::from_claim(&fc), fc)
        })
        .collect();
    for (pub_c, full_c) in fresh_pairs {
        eval_claims.push(pub_c);
        full_claims.push(full_c);
    }

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    let ev_dig = hash_public_evals_r8_fixed(&eval_claims, p_cnt, prev_acc.is_some(), params.k);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = IVC_FS_MAX_BATCH + params.k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[IVC_FS_MAX_BATCH..IVC_FS_MAX_BATCH + k_run]);
    }
    let combined = rlc_reduce(&full_claims, &active_rhos);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}

pub fn verify_ivc_batch_r8(
    proof: &IvcStepProof,
    expected_fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let p_cnt = expected_fresh_comms.len();
    if p_cnt == 0 || p_cnt > IVC_FS_MAX_BATCH {
        return Err("invalid batch size");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != p_cnt + k_run {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    for i in 0..p_cnt {
        if proof.eval_claims[i].commitment != expected_fresh_comms[i] {
            return Err("fresh commitment mismatch");
        }
        if proof.eval_claims[i].y_rel.len() != 4 {
            return Err("fresh y_rel length mismatch");
        }
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[p_cnt..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_r8_transcript(expected_fresh_comms, prev_pub, ell);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

    for (j, evals) in proof.sumcheck_rounds.iter().enumerate() {
        verify_round(cur_sum, evals)?;
        transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, j as u64);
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

    let mut f_eval = Fp2::ZERO;
    let mut fg = Fp2::ONE;
    for i in 0..p_cnt {
        let fc = &proof.eval_claims[i];
        let m0 = fc.y_rel[0].coeffs[0];
        let m1 = fc.y_rel[1].coeffs[0];
        let m2 = fc.y_rel[2].coeffs[0];
        let m3 = fc.y_rel[3].coeffs[0];
        f_eval = f_eval.add(fg.mul(m0.mul(m1).add(pow7_fp2(m2)).sub(m3)));
        fg = fg.mul(gamma);
    }

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma.pow(IVC_FS_MAX_BATCH as u64);
    for rc in &proof.eval_claims[p_cnt..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[p_cnt..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    let ev_dig = hash_public_evals_r8_fixed(&proof.eval_claims, p_cnt, prev_pub.is_some(), k);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = IVC_FS_MAX_BATCH + k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[IVC_FS_MAX_BATCH..IVC_FS_MAX_BATCH + k_run]);
    }
    let combined = rlc_reduce_public(&proof.eval_claims, &active_rhos);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}

pub fn verify_ivc_batch_bound_r8(
    proof: &IvcStepProof,
    public_inputs_batch: &[&[Fp]],
    private_comms: &[Vec<RingElem>],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
) -> Result<PublicAccumulator, &'static str> {
    if public_inputs_batch.len() != private_comms.len() || public_inputs_batch.is_empty() {
        return Err("batch public/private length mismatch");
    }
    let mut expected_comms = Vec::with_capacity(public_inputs_batch.len());
    for (pi, pc) in public_inputs_batch.iter().zip(private_comms.iter()) {
        expected_comms.push(
            crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, pi, pc)?,
        );
    }
    verify_ivc_batch_r8(proof, &expected_comms, prev_pub, m_pow2, b, k)
}


pub const IVC_FAST_MAX_BATCH: usize = 16;

pub fn hash_public_evals_r8_fixed_cfg(
    claims: &[PublicEvalClaim],
    p_cnt: usize,
    has_prev: bool,
    k_decomp: usize,
    max_batch: usize,
) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR8::new(
        crate::poseidon2_sponge::DOMAIN_EVAL_CLAIMS,
    );
    sp.absorb_fp(Fp::new(p_cnt as u64));
    sp.absorb_fp(Fp::new(has_prev as u64));
    for i in 0..max_batch {
        if i < p_cnt {
            let c = &claims[i];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    for j in 0..k_decomp {
        if has_prev {
            let c = &claims[p_cnt + j];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    sp.squeeze_digest()
}

fn init_ivc_batch_r8_transcript_cfg(
    fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
    max_batch: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    assert!(!fresh_comms.is_empty() && fresh_comms.len() <= max_batch);
    let mut t = Transcript::new_domain(crate::poseidon2_sponge::DOMAIN_IVC_INIT);
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(fresh_comms.len() as u64));
    for i in 0..max_batch {
        if i < fresh_comms.len() {
            let fc_dig = hash_commitment_r8(&fresh_comms[i]);
            for d in fc_dig {
                t.absorb_fp(d);
            }
        } else {
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            let pa_dig = hash_public_acc_r8(prev);
            for d in pa_dig {
                t.absorb_fp(d);
            }
        }
        None => {
            t.absorb_fp(Fp::ZERO);
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    (t, alpha, gamma)
}

fn run_pose_batch_sumcheck_fs_cfg(
    mut eq_alpha: Vec<Fp2>,
    fresh_m_fp: Vec<[Vec<Fp>; 4]>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
    max_batch: usize,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let p_cnt = fresh_m_fp.len();
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut fresh_gammas = Vec::with_capacity(p_cnt);
    let mut fg = Fp2::ONE;
    for _ in 0..p_cnt {
        fresh_gammas.push(fg);
        fg = fg.mul(gamma);
    }

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut rg = gamma.pow(max_batch as u64);
    for _ in 0..run_z_i8.len() {
        run_gammas.push(rg);
        rg = rg.mul(gamma);
    }

    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m_fp.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                    inner[x].c0 = inner[x].c0.add(fg_k.c0.mul(fv));
                    inner[x].c1 = inner[x].c1.add(fg_k.c1.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            if !run_z_i8.is_empty() {
                for (rz, &rg_k) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v128 = v as i128;
                        let v2_128 = v128 * v128;
                        let nc_fp = Fp::from_signed(v128 * (v2_128 - 1) * (v2_128 - 4) * (v2_128 - 9));
                        inner[x].c0 = inner[x].c0.add(rg_k.c0.mul(nc_fp));
                        inner[x].c1 = inner[x].c1.add(rg_k.c1.mul(nc_fp));
                    }
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b0(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, 0);
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    eq_alpha.shrink_to_fit();
    let mut fresh_m: Vec<[Vec<Fp2>; 4]> = fresh_m_fp
        .into_par_iter()
        .map(|fm| {
            [
                fold_fp_to_fp2(&fm[0], r0),
                fold_fp_to_fp2(&fm[1], r0),
                fold_fp_to_fp2(&fm[2], r0),
                fold_fp_to_fp2(&fm[3], r0),
            ]
        })
        .collect();
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
        er_t.shrink_to_fit();
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
        ec_t.shrink_to_fit();
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for round_idx in 1..ell {
        let half = eq_alpha.len() / 2;
        let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                    inner[x] = inner[x].add(fg_k.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            for (rz, &rg_k) in run_z.iter().zip(run_gammas.iter()) {
                let mut rv = rz[i0];
                let d_rv = rz[i1].sub(rv);
                for x in 0..=MAX_DEGREE {
                    inner[x] = inner[x].add(rg_k.mul(nc_poly_b6(rv)));
                    rv = rv.add(d_rv);
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        let evals = if half >= 128 {
            (0..half)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half {
                compute_b(b, &mut acc);
            }
            acc
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        transcript.absorb_phase(
            crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND,
            round_idx as u64,
        );
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);
        challenges.push(r);
        rounds.push(eval_vec);

        fold_vec(&mut eq_alpha, r);
        if eq_alpha.len() >= 1024 && eq_alpha.capacity() >= eq_alpha.len() * 2 {
            eq_alpha.shrink_to_fit();
        }
        fresh_m.par_iter_mut().for_each(|fm| {
            for v in fm.iter_mut() {
                fold_vec(v, r);
                if v.len() >= 1024 && v.capacity() >= v.len() * 2 {
                    v.shrink_to_fit();
                }
            }
        });
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
            if er_t.len() >= 1024 && er_t.capacity() >= er_t.len() * 2 {
                er_t.shrink_to_fit();
            }
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
            if ec_t.len() >= 1024 && ec_t.capacity() >= ec_t.len() * 2 {
                ec_t.shrink_to_fit();
            }
        }
        run_z.par_iter_mut().for_each(|rz| {
            fold_vec(rz, r);
            if rz.len() >= 1024 && rz.capacity() >= rz.len() * 2 {
                rz.shrink_to_fit();
            }
        });
    }

    Ok((challenges, claimed_sum, rounds))
}

pub fn prove_ivc_batch_r8_cfg(
    ccs: &SparseCcs,
    n_f: usize,
    fresh_batch: &[FreshInstance],
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
    max_batch: usize,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6);
    assert_eq!(ccs.matrices.len(), 4);
    if fresh_batch.is_empty() || fresh_batch.len() > max_batch {
        return Err("invalid batch size");
    }

    let p_cnt = fresh_batch.len();
    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);
    let fresh_comms: Vec<Vec<RingElem>> =
        fresh_batch.iter().map(|f| f.commitment.clone()).collect();

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_r8_transcript_cfg(&fresh_comms, prev_pub.as_ref(), ell, max_batch);

    let fresh_m_fp: Vec<[Vec<Fp>; 4]> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let z_flat = unpack_f(&fresh.witness);
            let mut m0 = ccs.matrices[0].mul_vec(&z_flat[..ccs.n]);
            let mut m1 = ccs.matrices[1].mul_vec(&z_flat[..ccs.n]);
            let mut m2 = ccs.matrices[2].mul_vec(&z_flat[..ccs.n]);
            let mut m3 = ccs.matrices[3].mul_vec(&z_flat[..ccs.n]);
            m0.resize(m_pow2, Fp::ZERO);
            m1.resize(m_pow2, Fp::ZERO);
            m2.resize(m_pow2, Fp::ZERO);
            m3.resize(m_pow2, Fp::ZERO);
            [m0, m1, m2, m3]
        })
        .collect();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_batch_sumcheck_fs_cfg(
        eq_alpha,
        fresh_m_fp,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
        max_batch,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(p_cnt + k_run);
    let mut eval_claims = Vec::with_capacity(p_cnt + k_run);

    let fresh_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
            let fc = CcsEvalClaim {
                commitment: fresh.commitment.clone(),
                public_input: fresh.public_input.clone(),
                point: point_prime.clone(),
                y: y_f,
                y_rel: y_rel_f,
                witness: fresh.witness.clone(),
            };
            (PublicEvalClaim::from_claim(&fc), fc)
        })
        .collect();
    for (pub_c, full_c) in fresh_pairs {
        eval_claims.push(pub_c);
        full_claims.push(full_c);
    }

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    let ev_dig =
        hash_public_evals_r8_fixed_cfg(&eval_claims, p_cnt, prev_acc.is_some(), params.k, max_batch);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = max_batch + params.k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[max_batch..max_batch + k_run]);
    }
    let combined = rlc_reduce(&full_claims, &active_rhos);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}


#[inline]
fn nc_poly_b6(v: Fp2) -> Fp2 {
    let v2 = v.mul(v);
    let f1 = v2.sub(Fp2::ONE);
    let f4 = v2.sub(Fp2::from_base(Fp::new(4)));
    let f9 = v2.sub(Fp2::from_base(Fp::new(9)));
    v.mul(f1).mul(f4).mul(f9)
}

pub fn hash_commitment_r20(comm: &[RingElem]) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR20::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(comm.len() as u64));
    for r in comm {
        sp.absorb_ring(r);
    }
    sp.squeeze_digest()
}

pub fn hash_public_evals_r20_fixed_cfg(
    claims: &[PublicEvalClaim],
    p_cnt: usize,
    has_prev: bool,
    k_decomp: usize,
    max_batch: usize,
) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR20::new(
        crate::poseidon2_sponge::DOMAIN_EVAL_CLAIMS,
    );
    sp.absorb_fp(Fp::new(p_cnt as u64));
    sp.absorb_fp(Fp::new(has_prev as u64));
    for i in 0..max_batch {
        if i < p_cnt {
            let c = &claims[i];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    for j in 0..k_decomp {
        if has_prev {
            let c = &claims[p_cnt + j];
            for &x in &c.y.coeffs {
                sp.absorb_fp2(x);
            }
            for yr in &c.y_rel {
                for &x in &yr.coeffs {
                    sp.absorb_fp2(x);
                }
            }
        } else {
            for _ in 0..(5 * D) {
                sp.absorb_fp2(Fp2::ZERO);
            }
        }
    }
    sp.squeeze_digest()
}

pub fn hash_public_acc_r20(acc: &PublicAccumulator) -> crate::merkle::Digest {
    let mut sp = crate::poseidon2_sponge::Poseidon2SpongeR20::new(
        crate::poseidon2_sponge::DOMAIN_ACC_DIGEST,
    );
    sp.absorb_fp(Fp::new(acc.point.len() as u64));
    for &p in &acc.point {
        sp.absorb_fp2(p);
    }
    sp.absorb_fp(Fp::new(acc.claims.len() as u64));
    for c in &acc.claims {
        for r in &c.commitment {
            sp.absorb_ring(r);
        }
        for &x in &c.y.coeffs {
            sp.absorb_fp2(x);
        }
        for yr in &c.y_rel {
            for &x in &yr.coeffs {
                sp.absorb_fp2(x);
            }
        }
    }
    sp.squeeze_digest()
}

fn init_ivc_batch_r20_transcript_cfg(
    fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    ell: usize,
    max_batch: usize,
) -> (Transcript, Vec<Fp2>, Fp2) {
    assert!(!fresh_comms.is_empty() && fresh_comms.len() <= max_batch);
    let mut t = Transcript::new_domain(crate::poseidon2_sponge::DOMAIN_IVC_INIT);
    t.absorb_fp(Fp::new(ell as u64));
    t.absorb_fp(Fp::new(fresh_comms.len() as u64));
    for i in 0..max_batch {
        if i < fresh_comms.len() {
            let fc_dig = hash_commitment_r20(&fresh_comms[i]);
            for d in fc_dig {
                t.absorb_fp(d);
            }
        } else {
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    match prev_pub {
        Some(prev) => {
            t.absorb_fp(Fp::ONE);
            let pa_dig = hash_public_acc_r20(prev);
            for d in pa_dig {
                t.absorb_fp(d);
            }
        }
        None => {
            t.absorb_fp(Fp::ZERO);
            for _ in 0..4 {
                t.absorb_fp(Fp::ZERO);
            }
        }
    }
    let alpha: Vec<Fp2> = (0..ell).map(|_| t.challenge_fp2()).collect();
    let gamma = t.challenge_fp2();
    (t, alpha, gamma)
}

fn run_pose_batch_sumcheck_fs_b6(
    mut eq_alpha: Vec<Fp2>,
    fresh_m_fp: Vec<[Vec<Fp>; 4]>,
    mut eq_r: Option<Vec<Fp2>>,
    mut e_comb: Option<Vec<Fp2>>,
    run_z_i8: Vec<Vec<i8>>,
    scale_fnc: Fp2,
    gamma: Fp2,
    mut claimed_sum: Fp2,
    transcript: &mut Transcript,
    max_batch: usize,
) -> Result<(Vec<Fp2>, Fp2, Vec<Vec<Fp2>>), &'static str> {
    let ell = eq_alpha.len().trailing_zeros() as usize;
    let p_cnt = fresh_m_fp.len();
    let mut challenges = Vec::with_capacity(ell);
    let mut rounds = Vec::with_capacity(ell);

    let mut fresh_gammas = Vec::with_capacity(p_cnt);
    let mut fg = Fp2::ONE;
    for _ in 0..p_cnt {
        fresh_gammas.push(fg);
        fg = fg.mul(gamma);
    }

    let mut run_gammas = Vec::with_capacity(run_z_i8.len());
    let mut rg = gamma.pow(max_batch as u64);
    for _ in 0..run_z_i8.len() {
        run_gammas.push(rg);
        rg = rg.mul(gamma);
    }

    let half0 = eq_alpha.len() / 2;
    let evals0 = {
        let compute_b0 = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m_fp.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp(v2)).sub(v3);
                    inner[x].c0 = inner[x].c0.add(fg_k.c0.mul(fv));
                    inner[x].c1 = inner[x].c1.add(fg_k.c1.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            if !run_z_i8.is_empty() {
                for (rz, &rg_k) in run_z_i8.iter().zip(run_gammas.iter()) {
                    let rv0 = rz[i0];
                    let rv1 = rz[i1];
                    if rv0 == rv1 {
                        continue;
                    }
                    let diff = (rv1 as i64) - (rv0 as i64);
                    let r0_i64 = rv0 as i64;
                    for x in 2..=MAX_DEGREE {
                        let v = r0_i64 + (x as i64) * diff;
                        let v2 = v * v;
                        let nc_fp = Fp::from_signed((v * (v2 - 1) * (v2 - 4) * (v2 - 9)) as i128);
                        inner[x].c0 = inner[x].c0.add(rg_k.c0.mul(nc_fp));
                        inner[x].c1 = inner[x].c1.add(rg_k.c1.mul(nc_fp));
                    }
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        if half0 >= 128 {
            (0..half0)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b0(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half0 {
                compute_b0(b, &mut acc);
            }
            acc
        }
    };

    let eval_vec0 = evals0.to_vec();
    verify_round(claimed_sum, &eval_vec0)?;
    transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, 0);
    for e in &eval_vec0 {
        transcript.absorb_fp2(*e);
    }
    let r0 = transcript.challenge_fp2();
    claimed_sum = interpolate(&eval_vec0, r0);
    challenges.push(r0);
    rounds.push(eval_vec0);

    fold_vec(&mut eq_alpha, r0);
    eq_alpha.shrink_to_fit();
    let mut fresh_m: Vec<[Vec<Fp2>; 4]> = fresh_m_fp
        .into_par_iter()
        .map(|fm| {
            [
                fold_fp_to_fp2(&fm[0], r0),
                fold_fp_to_fp2(&fm[1], r0),
                fold_fp_to_fp2(&fm[2], r0),
                fold_fp_to_fp2(&fm[3], r0),
            ]
        })
        .collect();
    if let Some(ref mut er_t) = eq_r {
        fold_vec(er_t, r0);
        er_t.shrink_to_fit();
    }
    if let Some(ref mut ec_t) = e_comb {
        fold_vec(ec_t, r0);
        ec_t.shrink_to_fit();
    }
    let mut run_z: Vec<Vec<Fp2>> = run_z_i8.par_iter().map(|rz| fold_i8_to_fp2(rz, r0)).collect();
    drop(run_z_i8);

    for round_idx in 1..ell {
        let half = eq_alpha.len() / 2;
        let compute_b = |b: usize, evals: &mut [Fp2; MAX_DEGREE + 1]| {
            let i0 = 2 * b;
            let i1 = i0 + 1;
            let mut ea = eq_alpha[i0];
            let d_ea = eq_alpha[i1].sub(ea);
            let mut ea_vals = [Fp2::ZERO; MAX_DEGREE + 1];

            let (mut er, d_er, mut ec, d_ec) = match (&eq_r, &e_comb) {
                (Some(er_t), Some(ec_t)) => (
                    er_t[i0],
                    er_t[i1].sub(er_t[i0]),
                    ec_t[i0],
                    ec_t[i1].sub(ec_t[i0]),
                ),
                _ => (Fp2::ZERO, Fp2::ZERO, Fp2::ZERO, Fp2::ZERO),
            };

            let mut inner = [Fp2::ZERO; MAX_DEGREE + 1];
            for x in 0..=MAX_DEGREE {
                ea_vals[x] = ea;
                if eq_r.is_some() {
                    evals[x] = evals[x].add(er.mul(ec));
                    er = er.add(d_er);
                    ec = ec.add(d_ec);
                }
                ea = ea.add(d_ea);
            }

            for (fm, &fg_k) in fresh_m.iter().zip(fresh_gammas.iter()) {
                let mut v0 = fm[0][i0];
                let d_v0 = fm[0][i1].sub(v0);
                let mut v1 = fm[1][i0];
                let d_v1 = fm[1][i1].sub(v1);
                let mut v2 = fm[2][i0];
                let d_v2 = fm[2][i1].sub(v2);
                let mut v3 = fm[3][i0];
                let d_v3 = fm[3][i1].sub(v3);
                for x in 0..=MAX_DEGREE {
                    let fv = v0.mul(v1).add(pow7_fp2(v2)).sub(v3);
                    inner[x] = inner[x].add(fg_k.mul(fv));
                    v0 = v0.add(d_v0);
                    v1 = v1.add(d_v1);
                    v2 = v2.add(d_v2);
                    v3 = v3.add(d_v3);
                }
            }

            for (rz, &rg_k) in run_z.iter().zip(run_gammas.iter()) {
                let mut rv = rz[i0];
                let d_rv = rz[i1].sub(rv);
                for x in 0..=MAX_DEGREE {
                    inner[x] = inner[x].add(rg_k.mul(nc_poly_b6(rv)));
                    rv = rv.add(d_rv);
                }
            }

            for x in 0..=MAX_DEGREE {
                evals[x] = evals[x].add(scale_fnc.mul(ea_vals[x]).mul(inner[x]));
            }
        };

        let evals = if half >= 128 {
            (0..half)
                .into_par_iter()
                .fold(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut acc, b| {
                    compute_b(b, &mut acc);
                    acc
                })
                .reduce(|| [Fp2::ZERO; MAX_DEGREE + 1], |mut a, b| {
                    for x in 0..=MAX_DEGREE {
                        a[x] = a[x].add(b[x]);
                    }
                    a
                })
        } else {
            let mut acc = [Fp2::ZERO; MAX_DEGREE + 1];
            for b in 0..half {
                compute_b(b, &mut acc);
            }
            acc
        };

        let eval_vec = evals.to_vec();
        verify_round(claimed_sum, &eval_vec)?;
        transcript.absorb_phase(
            crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND,
            round_idx as u64,
        );
        for e in &eval_vec {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();
        claimed_sum = interpolate(&eval_vec, r);
        challenges.push(r);
        rounds.push(eval_vec);

        fold_vec(&mut eq_alpha, r);
        if eq_alpha.len() >= 1024 && eq_alpha.capacity() >= eq_alpha.len() * 2 {
            eq_alpha.shrink_to_fit();
        }
        fresh_m.par_iter_mut().for_each(|fm| {
            for v in fm.iter_mut() {
                fold_vec(v, r);
                if v.len() >= 1024 && v.capacity() >= v.len() * 2 {
                    v.shrink_to_fit();
                }
            }
        });
        if let Some(ref mut er_t) = eq_r {
            fold_vec(er_t, r);
            if er_t.len() >= 1024 && er_t.capacity() >= er_t.len() * 2 {
                er_t.shrink_to_fit();
            }
        }
        if let Some(ref mut ec_t) = e_comb {
            fold_vec(ec_t, r);
            if ec_t.len() >= 1024 && ec_t.capacity() >= ec_t.len() * 2 {
                ec_t.shrink_to_fit();
            }
        }
        run_z.par_iter_mut().for_each(|rz| {
            fold_vec(rz, r);
            if rz.len() >= 1024 && rz.capacity() >= rz.len() * 2 {
                rz.shrink_to_fit();
            }
        });
    }

    Ok((challenges, claimed_sum, rounds))
}

pub fn prove_ivc_batch_r20_cfg(
    ccs: &SparseCcs,
    n_f: usize,
    fresh_batch: &[FreshInstance],
    prev_acc: Option<&IvcAccumulator>,
    params: &FoldParams,
    max_batch: usize,
) -> Result<(IvcStepProof, IvcAccumulator), &'static str> {
    assert_eq!(params.b, 6);
    assert_eq!(ccs.matrices.len(), 4);
    if fresh_batch.is_empty() || fresh_batch.len() > max_batch {
        return Err("invalid batch size");
    }

    let p_cnt = fresh_batch.len();
    let m_pow2 = ccs.m.max(n_f).next_power_of_two();
    let ell = m_pow2.trailing_zeros() as usize;
    let prev_pub = prev_acc.map(PublicAccumulator::from_prover);
    let fresh_comms: Vec<Vec<RingElem>> =
        fresh_batch.iter().map(|f| f.commitment.clone()).collect();

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_r20_transcript_cfg(&fresh_comms, prev_pub.as_ref(), ell, max_batch);

    let fresh_m_fp: Vec<[Vec<Fp>; 4]> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let z_flat = unpack_f(&fresh.witness);
            let mut m0 = ccs.matrices[0].mul_vec(&z_flat[..ccs.n]);
            let mut m1 = ccs.matrices[1].mul_vec(&z_flat[..ccs.n]);
            let mut m2 = ccs.matrices[2].mul_vec(&z_flat[..ccs.n]);
            let mut m3 = ccs.matrices[3].mul_vec(&z_flat[..ccs.n]);
            m0.resize(m_pow2, Fp::ZERO);
            m1.resize(m_pow2, Fp::ZERO);
            m2.resize(m_pow2, Fp::ZERO);
            m3.resize(m_pow2, Fp::ZERO);
            [m0, m1, m2, m3]
        })
        .collect();

    let eq_alpha = eq_evals_for_sumcheck(&alpha);

    let (eq_r, e_comb, run_z, claimed_sum, scale_fnc) = if let Some(prev) = prev_acc {
        let k_run = prev.claims.len();
        let er = eq_evals_for_sumcheck(&prev.point);
        let ec = build_e_comb_table(ccs, n_f, m_pow2, &prev.claims, gamma);
        let rzs: Vec<Vec<i8>> = prev
            .claims
            .par_iter()
            .map(|c| {
                let flat = unpack_f(&c.witness);
                let mut padded = vec![0i8; m_pow2];
                for (i, &val) in flat.iter().take(n_f).enumerate() {
                    if val != Fp::ZERO {
                        padded[i] = val.to_signed_repr() as i8;
                    }
                }
                padded
            })
            .collect();
        let prev_pub_claims: Vec<PublicEvalClaim> =
            prev.claims.iter().map(PublicEvalClaim::from_claim).collect();
        let csum = eval_comb_public(&prev_pub_claims, gamma, 4);
        let sfnc = gamma.pow((k_run * D * 5) as u64);
        (Some(er), Some(ec), rzs, csum, sfnc)
    } else {
        (None, None, Vec::new(), Fp2::ZERO, Fp2::ONE)
    };

    let (point_prime, _final_eval, sumcheck_rounds) = run_pose_batch_sumcheck_fs_b6(
        eq_alpha,
        fresh_m_fp,
        eq_r,
        e_comb,
        run_z,
        scale_fnc,
        gamma,
        claimed_sum,
        &mut transcript,
        max_batch,
    )?;

    let eq_prime = eq_evals_for_sumcheck(&point_prime);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_prime);

    let k_run = prev_acc.map_or(0, |p| p.claims.len());
    let mut full_claims = Vec::with_capacity(p_cnt + k_run);
    let mut eval_claims = Vec::with_capacity(p_cnt + k_run);

    let fresh_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = fresh_batch
        .par_iter()
        .map(|fresh| {
            let (y_f, y_rel_f) = collapsed.eval(&fresh.witness);
            let fc = CcsEvalClaim {
                commitment: fresh.commitment.clone(),
                public_input: fresh.public_input.clone(),
                point: point_prime.clone(),
                y: y_f,
                y_rel: y_rel_f,
                witness: fresh.witness.clone(),
            };
            (PublicEvalClaim::from_claim(&fc), fc)
        })
        .collect();
    for (pub_c, full_c) in fresh_pairs {
        eval_claims.push(pub_c);
        full_claims.push(full_c);
    }

    if let Some(prev) = prev_acc {
        let run_pairs: Vec<(PublicEvalClaim, CcsEvalClaim)> = prev
            .claims
            .par_iter()
            .map(|rc| {
                let (y_r, y_rel_r) = collapsed.eval(&rc.witness);
                let run_claim = CcsEvalClaim {
                    commitment: rc.commitment.clone(),
                    public_input: rc.public_input.clone(),
                    point: point_prime.clone(),
                    y: y_r,
                    y_rel: y_rel_r,
                    witness: rc.witness.clone(),
                };
                (PublicEvalClaim::from_claim(&run_claim), run_claim)
            })
            .collect();
        for (pub_c, full_c) in run_pairs {
            eval_claims.push(pub_c);
            full_claims.push(full_c);
        }
    }

    let ev_dig =
        hash_public_evals_r20_fixed_cfg(&eval_claims, p_cnt, prev_acc.is_some(), params.k, max_batch);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = max_batch + params.k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[max_batch..max_batch + k_run]);
    }
    let combined = rlc_reduce(&full_claims, &active_rhos);

    let decomp_out =
        decomp_reduce_prove_collapsed(&combined, &collapsed, params.b, params.k, &params.ajtai)?;
    let decomp_claims: Vec<PublicEvalClaim> = decomp_out
        .claims
        .iter()
        .map(PublicEvalClaim::from_claim)
        .collect();

    Ok((
        IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        IvcAccumulator {
            point: point_prime,
            claims: decomp_out.claims,
        },
    ))
}

pub fn verify_ivc_batch_r20_cfg(
    proof: &IvcStepProof,
    expected_fresh_comms: &[Vec<RingElem>],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
    max_batch: usize,
) -> Result<PublicAccumulator, &'static str> {
    if b != 6 {
        return Err("unsupported norm bound b");
    }
    let p_cnt = expected_fresh_comms.len();
    if p_cnt == 0 || p_cnt > max_batch {
        return Err("invalid batch size");
    }
    let ell = m_pow2.trailing_zeros() as usize;
    let k_run = prev_pub.map_or(0, |p| p.claims.len());

    if proof.eval_claims.len() != p_cnt + k_run {
        return Err("eval claim count mismatch");
    }
    if proof.decomp_claims.len() != k {
        return Err("decomp claim count mismatch");
    }
    if proof.sumcheck_rounds.len() != ell {
        return Err("sumcheck round count mismatch");
    }
    for i in 0..p_cnt {
        if proof.eval_claims[i].commitment != expected_fresh_comms[i] {
            return Err("fresh commitment mismatch");
        }
        if proof.eval_claims[i].y_rel.len() != 4 {
            return Err("fresh y_rel length mismatch");
        }
    }
    if let Some(prev) = prev_pub {
        if prev.point.len() != ell {
            return Err("previous point length mismatch");
        }
        for (ev, pr) in proof.eval_claims[p_cnt..].iter().zip(prev.claims.iter()) {
            if ev.commitment != pr.commitment {
                return Err("running commitment mismatch");
            }
            if ev.y_rel.len() != 4 {
                return Err("running y_rel length mismatch");
            }
        }
    }

    let (mut transcript, alpha, gamma) =
        init_ivc_batch_r20_transcript_cfg(expected_fresh_comms, prev_pub, ell, max_batch);

    let mut cur_sum = match prev_pub {
        Some(prev) => eval_comb_public(&prev.claims, gamma, 4),
        None => Fp2::ZERO,
    };
    let mut point_prime = Vec::with_capacity(ell);

    for (j, evals) in proof.sumcheck_rounds.iter().enumerate() {
        verify_round(cur_sum, evals)?;
        transcript.absorb_phase(crate::poseidon2_sponge::DOMAIN_SUMCHECK_ROUND, j as u64);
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

    let mut f_eval = Fp2::ZERO;
    let mut fg = Fp2::ONE;
    for i in 0..p_cnt {
        let fc = &proof.eval_claims[i];
        let m0 = fc.y_rel[0].coeffs[0];
        let m1 = fc.y_rel[1].coeffs[0];
        let m2 = fc.y_rel[2].coeffs[0];
        let m3 = fc.y_rel[3].coeffs[0];
        f_eval = f_eval.add(fg.mul(m0.mul(m1).add(pow7_fp2(m2)).sub(m3)));
        fg = fg.mul(gamma);
    }

    let mut nc_eval = Fp2::ZERO;
    let mut gp = gamma.pow(max_batch as u64);
    for rc in &proof.eval_claims[p_cnt..] {
        nc_eval = nc_eval.add(gp.mul(nc_poly_b6(rc.y.coeffs[0])));
        gp = gp.mul(gamma);
    }

    let (eval_term, scale_fnc) = match prev_pub {
        Some(prev) => {
            let eq_r_val = eq_point_eval(&point_prime, &prev.point);
            let ec_val = eval_comb_public(&proof.eval_claims[p_cnt..], gamma, 4);
            let sfnc = gamma.pow((k_run * D * 5) as u64);
            (eq_r_val.mul(ec_val), sfnc)
        }
        None => (Fp2::ZERO, Fp2::ONE),
    };

    let eq_alpha_val = eq_point_eval(&point_prime, &alpha);
    let expected_final = eval_term.add(scale_fnc.mul(eq_alpha_val).mul(f_eval.add(nc_eval)));
    if cur_sum != expected_final {
        return Err("sumcheck final evaluation mismatch");
    }

    let ev_dig =
        hash_public_evals_r20_fixed_cfg(&proof.eval_claims, p_cnt, prev_pub.is_some(), k, max_batch);
    for d in ev_dig {
        transcript.absorb_fp(d);
    }
    let total_slots = max_batch + k;
    let all_rhos: Vec<RingElem> = (0..total_slots)
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let mut active_rhos = Vec::with_capacity(p_cnt + k_run);
    active_rhos.extend_from_slice(&all_rhos[..p_cnt]);
    if k_run > 0 {
        active_rhos.extend_from_slice(&all_rhos[max_batch..max_batch + k_run]);
    }
    let combined = rlc_reduce_public(&proof.eval_claims, &active_rhos);
    decomp_verify_public(&combined, &proof.decomp_claims, b)?;

    Ok(PublicAccumulator {
        point: point_prime,
        claims: proof.decomp_claims.clone(),
    })
}

pub fn verify_ivc_batch_bound_r20_cfg(
    proof: &IvcStepProof,
    public_inputs_batch: &[&[Fp]],
    private_comms: &[Vec<RingElem>],
    ajtai_col0: &[RingElem],
    prev_pub: Option<&PublicAccumulator>,
    m_pow2: usize,
    b: u64,
    k: usize,
    max_batch: usize,
) -> Result<PublicAccumulator, &'static str> {
    if public_inputs_batch.len() != private_comms.len() || public_inputs_batch.is_empty() {
        return Err("batch public/private length mismatch");
    }
    let mut expected_comms = Vec::with_capacity(public_inputs_batch.len());
    for (pi, pc) in public_inputs_batch.iter().zip(private_comms.iter()) {
        expected_comms.push(
            crate::commit::AjtaiParams::combine_public_commitment(ajtai_col0, pi, pc)?,
        );
    }
    verify_ivc_batch_r20_cfg(proof, &expected_comms, prev_pub, m_pow2, b, k, max_batch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::AjtaiParams;
    use crate::merkle::{hash_account_state, IndexedMerkleTree};
    use crate::pof::circuit::{PofAccountTransition, PofBlockWitness, PofCircuit};

    #[test]
    fn test_three_block_pose_ivc_chain_and_tamper_rejection() {
        let circuit = PofCircuit::compile(1);
        let n_r = (circuit.ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = circuit.ccs.m.max(n_f).next_power_of_two();
        let ajtai = AjtaiParams::setup(4, n_r, [42u8; 32]);
        let params = FoldParams { b: 6, k: 25, ajtai };

        let mut tree = IndexedMerkleTree::new();
        let mut prover_acc: Option<IvcAccumulator> = None;
        let mut verifier_pub: Option<PublicAccumulator> = None;

        for block in 0u32..3 {
            let parent_root = tree.root();
            let idx = block + 1;
            let sc = [(block + 10) as u8; 32];
            let sib = tree.prove(idx);
            let leaf = hash_account_state(500, 0, 0, &sc);
            let new_root = tree.update(idx, leaf);

            let witness = PofBlockWitness {
                parent_root,
                new_root,
                daa_score: (block + 1) as u64,
                supply_delta: 500,
                transitions: vec![PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists: false,
                    new_exists: true,
                    old_balance: 0,
                    new_balance: 500,
                    old_saras_index: 0,
                    new_saras_index: 0,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 0,
                    old_saras_commitment: [0u8; 32],
                    new_saras_commitment: sc,
                    siblings: sib,
                }],
            };

            let mut z_flat = circuit.synthesize(&witness);
            z_flat.resize(n_f, Fp::ZERO);
            let z_ring = pack_f(&z_flat);
            let comm = params.ajtai.commit(&z_ring);
            let fresh = FreshInstance {
                commitment: comm.clone(),
                public_input: vec![],
                witness: z_ring,
            };

            let (proof, next_acc) =
                prove_ivc_step(&circuit.ccs, n_f, &fresh, prover_acc.as_ref(), &params)
                    .expect("IVC prove must succeed");

            let pub_in = witness.public_inputs();
            let priv_comm = params.ajtai.commit_private(&fresh.witness);
            let col0 = params.ajtai.col0();
            let next_pub = verify_ivc_step_bound(
                &proof,
                &pub_in,
                &priv_comm,
                &col0,
                verifier_pub.as_ref(),
                m_pow2,
                params.b,
                params.k,
            )
            .expect("IVC bound verify must succeed");

            let mut forged_pub = pub_in;
            forged_pub[5] = forged_pub[5].add(Fp::ONE);
            assert!(verify_ivc_step_bound(
                &proof,
                &forged_pub,
                &priv_comm,
                &col0,
                verifier_pub.as_ref(),
                m_pow2,
                params.b,
                params.k,
            )
            .is_err());

            if block == 1 {
                let mut bad_proof = IvcStepProof {
                    sumcheck_rounds: proof.sumcheck_rounds.clone(),
                    eval_claims: proof.eval_claims.clone(),
                    decomp_claims: proof.decomp_claims.clone(),
                };
                bad_proof.eval_claims[0].y_rel[0].coeffs[0] =
                    bad_proof.eval_claims[0].y_rel[0].coeffs[0].add(Fp2::ONE);
                assert!(verify_ivc_step(
                    &bad_proof,
                    &comm,
                    verifier_pub.as_ref(),
                    m_pow2,
                    params.b,
                    params.k,
                )
                .is_err());
            }

            prover_acc = Some(next_acc);
            verifier_pub = Some(next_pub);
        }

        // Fake balance transition must fail proving/verification
        let bad_witness = PofBlockWitness {
            parent_root: tree.root(),
            new_root: tree.root(),
            daa_score: 4,
            supply_delta: 999,
            transitions: vec![PofAccountTransition {
                index: 99,
                is_active: true,
                old_exists: false,
                new_exists: true,
                old_balance: 0,
                new_balance: 500,
                old_saras_index: 0,
                new_saras_index: 0,
                old_saras_bitmap: 0,
                new_saras_bitmap: 0,
                old_saras_commitment: [0u8; 32],
                new_saras_commitment: [1u8; 32],
                siblings: tree.prove(99),
            }],
        };
        let mut bad_z = circuit.synthesize(&bad_witness);
        bad_z.resize(n_f, Fp::ZERO);
        let bad_ring = pack_f(&bad_z);
        let bad_comm = params.ajtai.commit(&bad_ring);
        let bad_fresh = FreshInstance {
            commitment: bad_comm.clone(),
            public_input: vec![],
            witness: bad_ring,
        };
        let res = prove_ivc_step(&circuit.ccs, n_f, &bad_fresh, prover_acc.as_ref(), &params);
        if let Ok((bad_proof, _)) = res {
            assert!(verify_ivc_step(
                &bad_proof,
                &bad_comm,
                verifier_pub.as_ref(),
                m_pow2,
                params.b,
                params.k,
            )
            .is_err());
        }
    }
}
