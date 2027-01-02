use rayon::prelude::*;
use crate::ccs_reduce::CcsStructure;
use crate::commit::AjtaiParams;
use crate::embed::{pack_f, trans_f, unpack_f};
use crate::field::{Fp, Fp2};
use crate::ring::{RingElem, RingElemK, D};
use crate::rlc_reduce::CcsEvalClaim;
use crate::sparse::{SparseCcs, SparseMatrix};
use crate::sumcheck::{Mle, SumCheckInstance, Term};

pub fn split_b(z: &[Fp], b: u64, k: usize) -> Result<Vec<Vec<Fp>>, &'static str> {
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
        if v != 0 {
            return Err("coordinate did not fully decompose: norm bound B too small for b^k");
        }
    }
    Ok(digits)
}

fn mat_vec_ring(matrix: &[Vec<Fp>], z_ring: &[RingElem]) -> Vec<RingElem> {
    let m = matrix.len();
    let mut h = vec![RingElem::ZERO; m];
    for i in 0..m {
        if matrix[i].iter().all(|v| *v == Fp::ZERO) {
            continue;
        }
        let row_trans = trans_f(&matrix[i]);
        let row_ring = pack_f(&row_trans);
        debug_assert_eq!(row_ring.len(), z_ring.len());
        let mut acc = RingElem::ZERO;
        for j in 0..row_ring.len() {
            if row_ring[j] == RingElem::ZERO {
                continue;
            }
            acc = acc.add(&row_ring[j].mul(&z_ring[j]));
        }
        h[i] = acc;
    }
    h
}

fn eval_h_and_h_rel(
    structure: &CcsStructure,
    pad: &[Vec<Fp>],
    z_ring: &[RingElem],
    r: &[Fp2],
) -> (RingElemK, Vec<RingElemK>) {
    let h_vec = mat_vec_ring(pad, z_ring);
    let h = mle_eval_ring_vec(&h_vec, r);

    let mut h_rel = Vec::with_capacity(structure.matrices.len());
    for m in &structure.matrices {
        let hj_vec = mat_vec_ring(m, z_ring);
        h_rel.push(mle_eval_ring_vec(&hj_vec, r));
    }

    (h, h_rel)
}

fn mle_eval_ring_vec(v: &[RingElem], r: &[Fp2]) -> RingElemK {
    let mut coeffs = [Fp2::ZERO; D];
    for l in 0..D {
        let mut padded: Vec<Fp2> = v.iter().map(|elem| Fp2::from_base(elem.coeffs[l])).collect();
        let padded_len = padded.len().next_power_of_two();
        padded.resize(padded_len, Fp2::ZERO);
        coeffs[l] = Mle::new(padded).evaluate(r);
    }
    RingElemK { coeffs }
}

fn sumcheck_is_lsb() -> bool {
    let mut inst = SumCheckInstance {
        ell: 2,
        terms: vec![Term {
            coeff: Fp2::ONE,
            factors: vec![Mle::new(vec![Fp2::ZERO, Fp2::ONE, Fp2::ZERO, Fp2::ZERO])],
        }],
    };
    inst.fold_round(Fp2::ONE);
    inst.fold_round(Fp2::ZERO);
    inst.terms[0].factors[0].vals[0] == Fp2::ONE
}

pub fn eq_evals_with_order(r: &[Fp2], is_lsb: bool) -> Vec<Fp2> {
    let mut eq = Vec::with_capacity(1usize << r.len());
    eq.push(Fp2::ONE);

    if is_lsb {
        for &ri in r.iter() {
            let one_minus = Fp2::ONE.sub(ri);
            let prev_len = eq.len();
            eq.resize(prev_len * 2, Fp2::ZERO);
            for i in (0..prev_len).rev() {
                let v = eq[i];
                eq[i] = v.mul(one_minus);
                eq[i + prev_len] = v.mul(ri);
            }
        }
    } else {
        for &ri in r.iter().rev() {
            let one_minus = Fp2::ONE.sub(ri);
            let prev_len = eq.len();
            eq.resize(prev_len * 2, Fp2::ZERO);
            for i in (0..prev_len).rev() {
                let v = eq[i];
                eq[i] = v.mul(one_minus);
                eq[i + prev_len] = v.mul(ri);
            }
        }
    }
    eq
}

pub fn eq_evals(r: &[Fp2]) -> Vec<Fp2> {
    let probe = Mle::new(vec![Fp2::ZERO, Fp2::ONE, Fp2::ZERO, Fp2::ZERO]);
    let is_lsb = probe.evaluate(&[Fp2::ONE, Fp2::ZERO]) == Fp2::ONE;
    eq_evals_with_order(r, is_lsb)
}

pub fn eq_evals_for_sumcheck(r: &[Fp2]) -> Vec<Fp2> {
    eq_evals_with_order(r, sumcheck_is_lsb())
}

pub fn eq_point_eval(a: &[Fp2], b: &[Fp2]) -> Fp2 {
    assert_eq!(a.len(), b.len());
    let mut prod = Fp2::ONE;
    for (&ai, &bi) in a.iter().zip(b.iter()) {
        let term = ai
            .mul(bi)
            .add(Fp2::ONE.sub(ai).mul(Fp2::ONE.sub(bi)));
        prod = prod.mul(term);
    }
    prod
}

fn collapse_weights_to_ring(w: &[Fp2], n_r: usize) -> Vec<(RingElem, RingElem)> {
    let mut out = Vec::with_capacity(n_r);
    let mut buf0 = [Fp::ZERO; D];
    let mut buf1 = [Fp::ZERO; D];
    for b in 0..n_r {
        let base = b * D;
        let mut any0 = false;
        let mut any1 = false;
        for o in 0..D {
            let v = w[base + o];
            buf0[o] = v.c0;
            buf1[o] = v.c1;
            if v.c0 != Fp::ZERO {
                any0 = true;
            }
            if v.c1 != Fp::ZERO {
                any1 = true;
            }
        }
        let r0 = if any0 {
            pack_f(&trans_f(&buf0))[0]
        } else {
            RingElem::ZERO
        };
        let r1 = if any1 {
            pack_f(&trans_f(&buf1))[0]
        } else {
            RingElem::ZERO
        };
        out.push((r0, r1));
    }
    out
}

fn collapse_sparse_matrix(
    mat: &SparseMatrix,
    n_f: usize,
    eq_vals: &[Fp2],
    w: &mut [Fp2],
) -> Vec<(RingElem, RingElem)> {
    w.fill(Fp2::ZERO);
    let rows = mat.rows.min(eq_vals.len());
    for r in 0..rows {
        let er = eq_vals[r];
        if er == Fp2::ZERO {
            continue;
        }
        for idx in mat.row_ptr[r]..mat.row_ptr[r + 1] {
            let c = mat.col_idx[idx];
            let v = mat.vals[idx];
            w[c].c0 = w[c].c0.add(er.c0.mul(v));
            w[c].c1 = w[c].c1.add(er.c1.mul(v));
        }
    }
    collapse_weights_to_ring(w, n_f / D)
}

fn dot_collapsed(v: &[(RingElem, RingElem)], z_ring: &[RingElem]) -> RingElemK {
    let mut lo0 = [0u128; 2 * D - 1];
    let mut hi0 = [0u64; 2 * D - 1];
    let mut lo1 = [0u128; 2 * D - 1];
    let mut hi1 = [0u64; 2 * D - 1];
    for (vb, zb) in v.iter().zip(z_ring.iter()) {
        if *zb == RingElem::ZERO {
            continue;
        }
        if vb.0 != RingElem::ZERO {
            zb.mul_acc_wide(&vb.0, &mut lo0, &mut hi0);
        }
        if vb.1 != RingElem::ZERO {
            zb.mul_acc_wide(&vb.1, &mut lo1, &mut hi1);
        }
    }
    let acc0 = RingElem::reduce_wide(&lo0, &hi0);
    let acc1 = RingElem::reduce_wide(&lo1, &hi1);
    let mut coeffs = [Fp2::ZERO; D];
    for l in 0..D {
        coeffs[l] = Fp2 {
            c0: acc0.coeffs[l],
            c1: acc1.coeffs[l],
        };
    }
    RingElemK { coeffs }
}

pub struct CollapsedSparseCcs {
    pub v_pad: Vec<(RingElem, RingElem)>,
    pub v_mats: Vec<Vec<(RingElem, RingElem)>>,
}

impl CollapsedSparseCcs {
    pub fn build(ccs: &SparseCcs, n_f: usize, eq_vals: &[Fp2]) -> Self {
        let n_r = n_f / D;
        let build_pad = || {
            let mut w = vec![Fp2::ZERO; n_f];
            let limit = n_f.min(eq_vals.len());
            w[..limit].copy_from_slice(&eq_vals[..limit]);
            collapse_weights_to_ring(&w, n_r)
        };
        #[cfg(not(target_arch = "wasm32"))]
        let (v_pad, v_mats) = rayon::join(build_pad, || {
            ccs.matrices
                .par_iter()
                .map(|mat| {
                    let mut w = vec![Fp2::ZERO; n_f];
                    collapse_sparse_matrix(mat, n_f, eq_vals, &mut w)
                })
                .collect()
        });
        #[cfg(target_arch = "wasm32")]
        let (v_pad, v_mats) = (
            build_pad(),
            ccs.matrices
                .iter()
                .map(|mat| {
                    let mut w = vec![Fp2::ZERO; n_f];
                    collapse_sparse_matrix(mat, n_f, eq_vals, &mut w)
                })
                .collect(),
        );
        Self { v_pad, v_mats }
    }

    pub fn eval(&self, z_ring: &[RingElem]) -> (RingElemK, Vec<RingElemK>) {
        #[cfg(not(target_arch = "wasm32"))]
        {
            rayon::join(
                || dot_collapsed(&self.v_pad, z_ring),
                || {
                    self.v_mats
                        .par_iter()
                        .map(|vm| dot_collapsed(vm, z_ring))
                        .collect()
                },
            )
        }
        #[cfg(target_arch = "wasm32")]
        {
            (
                dot_collapsed(&self.v_pad, z_ring),
                self.v_mats.iter().map(|vm| dot_collapsed(vm, z_ring)).collect(),
            )
        }
    }
}

pub fn eval_h_and_h_rel_sparse(
    ccs: &SparseCcs,
    n_f: usize,
    z_ring: &[RingElem],
    eq_vals: &[Fp2],
) -> (RingElemK, Vec<RingElemK>) {
    CollapsedSparseCcs::build(ccs, n_f, eq_vals).eval(z_ring)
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
) -> Result<DecompOutput, &'static str> {
    let z_flat = unpack_f(&input.witness);
    let digit_vecs = split_b(&z_flat, b, k)?;

    let x_flat = &input.public_input;
    let x_digit_vecs = if x_flat.is_empty() {
        vec![vec![]; k]
    } else {
        split_b(x_flat, b, k)?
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
    Ok(DecompOutput { claims })
}

pub fn decomp_reduce_prove_collapsed(
    input: &CcsEvalClaim,
    collapsed: &CollapsedSparseCcs,
    b: u64,
    k: usize,
    ajtai: &AjtaiParams,
) -> Result<DecompOutput, &'static str> {
    let z_flat = unpack_f(&input.witness);
    let digit_vecs = split_b(&z_flat, b, k)?;

    let x_flat = &input.public_input;
    let x_digit_vecs = if x_flat.is_empty() {
        vec![vec![]; k]
    } else {
        split_b(x_flat, b, k)?
    };

    let claims: Vec<CcsEvalClaim> = (0..k)
        .into_par_iter()
        .map(|i| {
            let zi_packed = pack_f(&digit_vecs[i]);
            let ci = ajtai.commit(&zi_packed);
            let (yi, yi_rel) = collapsed.eval(&zi_packed);
            CcsEvalClaim {
                commitment: ci,
                public_input: x_digit_vecs[i].clone(),
                point: input.point.clone(),
                y: yi,
                y_rel: yi_rel,
                witness: zi_packed,
            }
        })
        .collect();
    Ok(DecompOutput { claims })
}

pub fn decomp_reduce_prove_sparse(
    input: &CcsEvalClaim,
    ccs: &SparseCcs,
    n_f: usize,
    b: u64,
    k: usize,
    ajtai: &AjtaiParams,
) -> Result<DecompOutput, &'static str> {
    let eq_vals = eq_evals(&input.point);
    let collapsed = CollapsedSparseCcs::build(ccs, n_f, &eq_vals);
    decomp_reduce_prove_collapsed(input, &collapsed, b, k, ajtai)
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
    let mut recombined_y = RingElemK::ZERO;
    let mut recombined_y_rel = vec![RingElemK::ZERO; t];
    let mut b_pow = RingElem::from_const(Fp::ONE);
    let b_elem = RingElem::from_const(Fp::new(b));

    for part in parts {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_collapsed_sparse_matches_dense_eval() {
        let n_f = D;
        let m = 64;
        let r = vec![
            Fp2 { c0: Fp::new(3), c1: Fp::new(5) },
            Fp2 { c0: Fp::new(7), c1: Fp::new(11) },
            Fp2 { c0: Fp::new(13), c1: Fp::new(17) },
            Fp2 { c0: Fp::new(19), c1: Fp::new(23) },
            Fp2 { c0: Fp::new(29), c1: Fp::new(31) },
            Fp2 { c0: Fp::new(37), c1: Fp::new(41) },
        ];

        let triplets = vec![
            (0, 0, Fp::new(2)),
            (0, 5, Fp::new(9)),
            (3, 17, Fp::new(4)),
            (15, 53, Fp::new(11)),
            (63, 1, Fp::new(7)),
        ];

        let mut dense_m = vec![vec![Fp::ZERO; n_f]; m];
        for &(row, col, val) in &triplets {
            dense_m[row][col] = val;
        }
        let pad: Vec<Vec<Fp>> = (0..m)
            .map(|i| {
                let mut row = vec![Fp::ZERO; n_f];
                if i < n_f {
                    row[i] = Fp::ONE;
                }
                row
            })
            .collect();

        let dense_struct = CcsStructure {
            matrices: vec![dense_m],
        };
        let sparse_ccs = SparseCcs {
            m,
            n: n_f,
            matrices: vec![SparseMatrix::from_triplets(m, n_f, &triplets)],
            coeffs: vec![Fp::ONE],
            multisets: vec![vec![0]],
        };

        let z_flat: Vec<Fp> = (0..n_f).map(|i| Fp::new((i * 13 + 7) as u64)).collect();
        let z_ring = pack_f(&z_flat);

        let (y_dense, y_rel_dense) = eval_h_and_h_rel(&dense_struct, &pad, &z_ring, &r);
        let eq_vals = eq_evals(&r);
        let (y_sparse, y_rel_sparse) =
            eval_h_and_h_rel_sparse(&sparse_ccs, n_f, &z_ring, &eq_vals);

        assert_eq!(y_dense, y_sparse);
        assert_eq!(y_rel_dense, y_rel_sparse);
    }

    #[test]
    fn test_split_b_full_goldilocks_range() {
        let vals = vec![
            Fp::ZERO,
            Fp::ONE,
            Fp::new(crate::field::P - 1),
            Fp::new(crate::field::P / 2),
            Fp::new(crate::field::P / 2 + 1),
            Fp::new(0x1234_5678_9ABC_DEF0),
        ];
        let digits = split_b(&vals, 4, 32).expect("b=4, k=32 must cover all Fp");
        for (idx, &orig) in vals.iter().enumerate() {
            let mut acc = Fp::ZERO;
            let mut b_pow = Fp::ONE;
            for d in &digits {
                acc = acc.add(b_pow.mul(d[idx]));
                b_pow = b_pow.mul(Fp::new(4));
            }
            assert_eq!(acc, orig);
        }
    }
}
