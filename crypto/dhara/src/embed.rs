// embed.rs
// Maps between flat field vectors and ring vectors: the packed embedding
// (Pack), its inverse, and the inner-product transform (Trans) used to
// turn CCS matrix evaluations into ring constant-term checks.
//
// Trans needs T^{-1} where T[i][j] = ct(X^(i+j)) mod Phi(X). T is fixed
// by the ring, so it's built and inverted once and cached.

use crate::field::Fp;
use crate::ring::{RingElem, D};
use std::sync::OnceLock;

fn build_t_matrix() -> [[Fp; D]; D] {
    // ct(X^k) for k = 0..=2D-2, via repeated ring multiplication by X.
    let mut ct_pow = [Fp::ZERO; 2 * D - 1];
    let mut acc = RingElem::from_const(Fp::ONE);
    let x = RingElem::x();
    for k in 0..(2 * D - 1) {
        ct_pow[k] = acc.constant_term();
        acc = acc.mul(&x);
    }
    let mut t = [[Fp::ZERO; D]; D];
    for i in 0..D {
        for j in 0..D {
            t[i][j] = ct_pow[i + j];
        }
    }
    t
}

// Gauss-Jordan inversion over Fp. D is small (54), so this runs once
// and is cheap relative to everything else in the protocol.
fn invert_matrix(mut m: [[Fp; D]; D]) -> [[Fp; D]; D] {
    let mut inv = [[Fp::ZERO; D]; D];
    for i in 0..D {
        inv[i][i] = Fp::ONE;
    }
    for col in 0..D {
        // find a pivot
        let mut pivot_row = col;
        while pivot_row < D && m[pivot_row][col] == Fp::ZERO {
            pivot_row += 1;
        }
        assert!(pivot_row < D, "T matrix is singular — ring/parameter mismatch");
        if pivot_row != col {
            m.swap(col, pivot_row);
            inv.swap(col, pivot_row);
        }
        let pivot_inv = m[col][col].inv().expect("pivot must be invertible");
        for j in 0..D {
            m[col][j] = m[col][j].mul(pivot_inv);
            inv[col][j] = inv[col][j].mul(pivot_inv);
        }
        for row in 0..D {
            if row == col {
                continue;
            }
            let factor = m[row][col];
            if factor == Fp::ZERO {
                continue;
            }
            for j in 0..D {
                let sub_m = m[col][j].mul(factor);
                m[row][j] = m[row][j].sub(sub_m);
                let sub_inv = inv[col][j].mul(factor);
                inv[row][j] = inv[row][j].sub(sub_inv);
            }
        }
    }
    inv
}

static T_INV: OnceLock<[[Fp; D]; D]> = OnceLock::new();

fn t_inv() -> &'static [[Fp; D]; D] {
    T_INV.get_or_init(|| invert_matrix(build_t_matrix()))
}

/// Coefficient embedding: a length-D field slice becomes one ring element.
pub fn emb_f(block: &[Fp]) -> RingElem {
    assert_eq!(block.len(), D);
    RingElem::from_coeffs(block)
}

/// Packed embedding: flat field vector of length D*n -> n ring elements.
pub fn pack_f(z: &[Fp]) -> Vec<RingElem> {
    assert_eq!(z.len() % D, 0, "packed vector length must be a multiple of D");
    z.chunks(D).map(emb_f).collect()
}

/// Inverse of pack_f: n ring elements -> flat field vector of length D*n.
pub fn unpack_f(z: &[RingElem]) -> Vec<Fp> {
    let mut out = Vec::with_capacity(z.len() * D);
    for elem in z {
        out.extend_from_slice(&elem.coeffs);
    }
    out
}

/// Applies T^{-1} to each length-D block of a flat field vector.
pub fn trans_f(a: &[Fp]) -> Vec<Fp> {
    assert_eq!(a.len() % D, 0, "trans_f input length must be a multiple of D");
    let inv = t_inv();
    let mut out = vec![Fp::ZERO; a.len()];
    for (block_idx, block) in a.chunks(D).enumerate() {
        let base = block_idx * D;
        for i in 0..D {
            let mut acc = Fp::ZERO;
            for j in 0..D {
                acc = acc.add(inv[i][j].mul(block[j]));
            }
            out[base + i] = acc;
        }
    }
    out
}
