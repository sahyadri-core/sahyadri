//! Composed STARK: proves matrix-vec, poly-mult, subtraction, norm bounds.

use p3_air::AirBuilder;
use p3_air::WindowAccess;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{prove, verify, Proof};

use super::matrix_vec_stark::{build_matrix_vec_trace, MatrixVecAir};
use super::params::*;
use super::poly_mult_stark::{build_poly_mult_trace, PolyMultAir};
use super::rejection_stark::{build_rejection_trace, RejectionAir};
use super::witness::DilithiumVerifyWitness;
use crate::config::{build_stark_config, DilithiumStarkConfig, F};

// ── Subtraction ─────────────────────────────────────────────────────
pub const SUB_COLS: usize = 6;

pub fn build_sub_trace(az: &[[u32; N]; K], ct1: &[[u32; N]; K]) -> Vec<Vec<F>> {
    let mut rows = Vec::with_capacity(K * N);
    for k in 0..K {
        for i in 0..N {
            let (d, c) = if az[k][i] >= ct1[k][i] { (az[k][i] - ct1[k][i], 0u32) } else { (az[k][i] + Q - ct1[k][i], 1u32) };
            rows.push(vec![
                F::from_u64(k as u64),
                F::from_u64(i as u64),
                F::from_u64(az[k][i] as u64),
                F::from_u64(ct1[k][i] as u64),
                F::from_u64(d as u64),
                F::from_u64(c as u64),
            ]);
        }
    }
    let padded_h = rows.len().next_power_of_two();
    if padded_h > rows.len() {
        let pad = vec![F::from_u64((K - 1) as u64), F::from_u64((N - 1) as u64), F::ZERO, F::ZERO, F::ZERO, F::ZERO];
        rows.resize(padded_h, pad);
    }
    rows
}

pub struct SubAir;
impl<Fld> p3_air::BaseAir<Fld> for SubAir {
    fn width(&self) -> usize {
        SUB_COLS
    }
}
impl<AB> p3_air::Air<AB> for SubAir
where
    AB: p3_air::AirBuilder<F = F>,
{
    fn eval(&self, b: &mut AB) {
        let m = b.main();
        let l = m.current_slice();
        let n = m.next_slice();
        let a = l[2].clone();
        let c = l[3].clone();
        let d = l[4].clone();
        let cr = l[5].clone();
        let qf: AB::Expr = F::from_u64(Q as u64).into();
        let one: AB::Expr = AB::F::ONE.into();
        b.assert_zero(cr.clone() * (cr.clone() - one.clone()));
        b.assert_zero(a - c - d.clone() + cr * qf);
        let ki = l[0].clone();
        let ii = l[1].clone();
        let nki = n[0].clone();
        let nii = n[1].clone();
        let mut wt = b.when_transition();
        let nm1: AB::Expr = F::from_u64((N - 1) as u64).into();
        let nlast = nm1.clone() - ii.clone();
        wt.assert_zero(nlast.clone() * (nki.clone() - ki.clone()));
        wt.assert_zero(nlast * (nii.clone() - ii.clone() - one.clone()));
        {
            let mut f = b.when_first_row();
            f.assert_zero(l[0].clone());
            f.assert_zero(l[1].clone());
        }
        {
            let mut la = b.when_last_row();
            la.assert_zero(l[0].clone() - F::from_u64((K - 1) as u64));
            la.assert_zero(l[1].clone() - F::from_u64((N - 1) as u64));
        }
    }
}

// ── Composed Proof ──────────────────────────────────────────────────
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct DilithiumSigProof {
    pub mv_proof: Vec<u8>,
    pub pm_proofs: Vec<Vec<u8>>,
    pub sub_proof: Vec<u8>,
    pub norm_proofs: Vec<Vec<u8>>,
    pub fiat_shamir_proof: Vec<u8>,
    pub valid: bool,
}

fn to_matrix(rows: Vec<Vec<F>>, w: usize) -> RowMajorMatrix<F> {
    let h = rows.len();
    let mut v = vec![F::ZERO; h * w];
    for (i, r) in rows.iter().enumerate() {
        for (j, &val) in r.iter().enumerate() {
            v[i * w + j] = val;
        }
    }
    RowMajorMatrix::new(v, w)
}

fn ser(p: &Proof<DilithiumStarkConfig>) -> Vec<u8> {
    bincode::serialize(p).unwrap_or_default()
}
fn de(b: &[u8]) -> Result<Proof<DilithiumStarkConfig>, String> {
    bincode::deserialize(b).map_err(|e| e.to_string())
}

pub fn prove_signature(w: &DilithiumVerifyWitness) -> Result<DilithiumSigProof, String> {
    let cfg = build_stark_config();
    // Experimental: public values are empty, so these sub-proofs are not bound to a
    // public key, message or signature. Not sound as a signature proof; keep it out of consensus.
    let pv: Vec<F> = vec![];
    // 1. Matrix-vector: A * z
    let mv_t = build_matrix_vec_trace(&w.a_matrix, &w.z_coeffs);
    let mv_p = prove(&cfg, &MatrixVecAir, to_matrix(mv_t, 9), &pv).unwrap();
    // 2. Poly-mult: cp * t1[k] for each k
    let mut pm = Vec::new();
    for k in 0..K {
        let t = build_poly_mult_trace(&w.cp_coeffs, &w.t1_shifted_coeffs[k]);
        let p = prove(&cfg, &PolyMultAir, to_matrix(t, 6), &pv).unwrap();
        pm.push(ser(&p));
    }
    // 3. Compute Az and c*t1 for subtraction trace
    let mut az: [[u32; N]; K] = [[0u32; N]; K];
    for k in 0..K {
        for i in 0..N {
            let mut s: u64 = 0;
            for l in 0..L {
                s = (s + w.a_matrix[k][l][i] as u64 * w.z_coeffs[l][i] as u64) % Q as u64;
            }
            az[k][i] = s as u32;
        }
    }
    let mut ct1: [[u32; N]; K] = [[0u32; N]; K];
    for k in 0..K {
        for i in 0..N {
            ct1[k][i] = (w.cp_coeffs[i] as u64 * w.t1_shifted_coeffs[k][i] as u64 % Q as u64) as u32;
        }
    }
    // 4. Subtraction: Az - c*t1 mod Q
    let sub_t = build_sub_trace(&az, &ct1);
    let sub_p = prove(&cfg, &SubAir, to_matrix(sub_t, SUB_COLS), &pv).unwrap();
    // 5. Norm bounds on z (L polys) and h (K polys)
    let mut nm = Vec::new();
    for j in 0..L {
        let t = build_rejection_trace(&w.z_coeffs[j]);
        let p = prove(&cfg, &RejectionAir, to_matrix(t, 4), &pv).unwrap();
        nm.push(ser(&p));
    }
    for k in 0..K {
        let t = build_rejection_trace(&w.h_coeffs[k]);
        let p = prove(&cfg, &RejectionAir, to_matrix(t, 4), &pv).unwrap();
        nm.push(ser(&p));
    }
    let fs_t = super::fiat_shamir_stark::build_fiat_shamir_trace(&w.c_tilde_bytes, &w.c2_bytes);
    let fs_p = prove(&cfg, &super::fiat_shamir_stark::FiatShamirAir, to_matrix(fs_t, 2), &pv).unwrap();
    Ok(DilithiumSigProof {
        mv_proof: ser(&mv_p),
        pm_proofs: pm,
        sub_proof: ser(&sub_p),
        norm_proofs: nm,
        fiat_shamir_proof: ser(&fs_p),
        valid: w.valid,
    })
}

/// Matrix-vector sub-proof only; the other sub-proofs are left empty.
/// The node worker aggregates and stores only this part, so proving the rest was wasted work.
/// The result is NOT a complete signature proof: `verify_signature` rejects it.
pub fn prove_signature_mv_only(w: &DilithiumVerifyWitness) -> Result<DilithiumSigProof, String> {
    let cfg = build_stark_config();
    // Experimental: no public values (see prove_signature).
    let pv: Vec<F> = vec![];
    let mv_t = build_matrix_vec_trace(&w.a_matrix, &w.z_coeffs);
    let mv_p = prove(&cfg, &MatrixVecAir, to_matrix(mv_t, 9), &pv).map_err(|e| format!("{:?}", e))?;
    Ok(DilithiumSigProof {
        mv_proof: ser(&mv_p),
        pm_proofs: Vec::new(),
        sub_proof: Vec::new(),
        norm_proofs: Vec::new(),
        fiat_shamir_proof: Vec::new(),
        valid: w.valid,
    })
}

pub fn verify_signature(p: &DilithiumSigProof) -> Result<bool, String> {
    let cfg = build_stark_config();
    // Experimental: each sub-proof is checked independently with empty public values.
    // Nothing ties them together or to a specific public key, message or signature.
    let pv: Vec<F> = vec![];
    if p.pm_proofs.len() != K || p.norm_proofs.len() != L + K {
        return Err("unexpected number of sub-proofs".to_string());
    }
    verify(&cfg, &MatrixVecAir, &de(&p.mv_proof)?, &pv).map_err(|e| format!("{:?}", e))?;
    for (k, b) in p.pm_proofs.iter().enumerate() {
        verify(&cfg, &PolyMultAir, &de(b)?, &pv).map_err(|e| format!("pm{}: {:?}", k, e))?;
    }
    verify(&cfg, &SubAir, &de(&p.sub_proof)?, &pv).map_err(|e| format!("{:?}", e))?;
    for (j, b) in p.norm_proofs.iter().enumerate() {
        verify(&cfg, &RejectionAir, &de(b)?, &pv).map_err(|e| format!("nm{}: {:?}", j, e))?;
    }
    verify(&cfg, &super::fiat_shamir_stark::FiatShamirAir, &de(&p.fiat_shamir_proof)?, &pv)
        .map_err(|e| format!("fiat_shamir: {:?}", e))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_dilithium::{generate_keypair, sign_message};

    // Known gap (Path B, honest-prover): MatrixVecAir has no range checks, so a wrong
    // product is provable. `quotient` is a free field element, hence for any `prod`
    // there is a quotient with a*s - quotient*Q = prod. Un-ignore once range checks land.
    #[test]
    #[ignore = "known gap: MatrixVecAir has no range checks (Path B honest-prover)"]
    fn matrix_vec_rejects_forged_product() {
        use p3_field::Field;
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let a_matrix = [[[0u32; N]; L]; K];
        let s_vec = [[0u32; N]; L];
        let mut rows = build_matrix_vec_trace(&a_matrix, &s_vec);

        // Group (out=0, coeff=0): claim 1 * 1 = 7.
        let q_f = F::from_u64(Q as u64);
        let prod = F::from_u64(7);
        let quotient = (F::ONE - prod) * q_f.inverse();
        rows[0][3] = F::ONE;
        rows[0][4] = F::ONE;
        rows[0][5] = quotient;
        rows[0][6] = prod;
        rows[0][8] = prod;
        for j in 1..L {
            rows[j][7] = prod;
            rows[j][8] = prod;
        }

        let proof = prove(&cfg, &MatrixVecAir, to_matrix(rows, 9), &pv).unwrap();
        assert!(verify(&cfg, &MatrixVecAir, &proof, &pv).is_err(), "forged product must be rejected");
    }

    #[test]
    fn matrix_vec_ranged_accepts_honest_trace() {
        use crate::dilithium_stark::matrix_vec_stark::{build_matrix_vec_ranged_trace, MatrixVecRangedAir, RANGED_WIDTH};
        use std::time::Instant;
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let mut a_matrix = [[[0u32; N]; L]; K];
        let mut s_vec = [[0u32; N]; L];
        for i in 0..K {
            for j in 0..L {
                for k in 0..N {
                    a_matrix[i][j][k] = ((i * L + j) * 1_000_003 + k * 7919) as u32 % Q;
                }
            }
        }
        for j in 0..L {
            for k in 0..N {
                s_vec[j][k] = ((j + 1) * 999_983 + k * 104_729) as u32 % Q;
            }
        }
        let t0 = Instant::now();
        let legacy = prove(&cfg, &MatrixVecAir, to_matrix(build_matrix_vec_trace(&a_matrix, &s_vec), 9), &pv).unwrap();
        let legacy_ms = t0.elapsed().as_millis();
        let legacy_bytes = ser(&legacy).len();

        let t1 = Instant::now();
        let rows = build_matrix_vec_ranged_trace(&a_matrix, &s_vec);
        let ranged = prove(&cfg, &MatrixVecRangedAir, to_matrix(rows, RANGED_WIDTH), &pv).unwrap();
        let ranged_ms = t1.elapsed().as_millis();
        verify(&cfg, &MatrixVecRangedAir, &ranged, &pv).expect("honest ranged trace must verify");
        println!(
            "MV proof  legacy(width 9): {} bytes, {} ms | ranged(width {}): {} bytes, {} ms",
            legacy_bytes,
            legacy_ms,
            RANGED_WIDTH,
            ser(&ranged).len(),
            ranged_ms
        );
    }

    #[test]
    fn matrix_vec_ranged_rejects_forged_product() {
        use crate::dilithium_stark::matrix_vec_stark::{build_matrix_vec_ranged_trace, MatrixVecRangedAir, RANGED_WIDTH};
        use p3_field::Field;
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let a_matrix = [[[0u32; N]; L]; K];
        let s_vec = [[0u32; N]; L];
        let mut rows = build_matrix_vec_ranged_trace(&a_matrix, &s_vec);

        // Same attack as the legacy test: claim 1 * 1 = 7 with a free field quotient.
        let q_f = F::from_u64(Q as u64);
        let prod = F::from_u64(7);
        let quotient = (F::ONE - prod) * q_f.inverse();
        rows[0][3] = F::ONE;
        rows[0][4] = F::ONE;
        rows[0][5] = quotient;
        rows[0][6] = prod;
        rows[0][8] = prod;
        for j in 1..L {
            rows[j][7] = prod;
            rows[j][8] = prod;
        }
        // Debug builds panic inside prove (constraint check); release builds must fail verify.
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&cfg, &MatrixVecRangedAir, to_matrix(rows, RANGED_WIDTH), &pv)
        }));
        match attempt {
            Err(_) => {}
            Ok(Err(_)) => {}
            Ok(Ok(proof)) => {
                assert!(verify(&cfg, &MatrixVecRangedAir, &proof, &pv).is_err(), "forged product must be rejected")
            }
        }
    }

    /// Group (out 0, coeff 0): (Q-1)*1 gives prod = Q-1, then 1*1 makes the accumulator wrap to 0.
    fn ranged_edge_inputs() -> ([[[u32; N]; L]; K], [[u32; N]; L]) {
        let mut a_matrix = [[[0u32; N]; L]; K];
        let mut s_vec = [[0u32; N]; L];
        a_matrix[0][0][0] = Q - 1;
        s_vec[0][0] = 1;
        a_matrix[0][1][0] = 1;
        s_vec[1][0] = 1;
        (a_matrix, s_vec)
    }

    #[test]
    fn matrix_vec_ranged_accepts_modulus_boundary() {
        use crate::dilithium_stark::matrix_vec_stark::{build_matrix_vec_ranged_trace, MatrixVecRangedAir, RANGED_WIDTH};
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let (a_matrix, s_vec) = ranged_edge_inputs();
        let rows = build_matrix_vec_ranged_trace(&a_matrix, &s_vec);
        let proof = prove(&cfg, &MatrixVecRangedAir, to_matrix(rows, RANGED_WIDTH), &pv).unwrap();
        verify(&cfg, &MatrixVecRangedAir, &proof, &pv).expect("Q-1 and the wrap to 0 must verify");
    }

    #[test]
    fn matrix_vec_ranged_rejects_accumulator_equal_to_modulus() {
        use crate::dilithium_stark::matrix_vec_stark::{build_matrix_vec_ranged_trace, ranged_row, MatrixVecRangedAir, RANGED_WIDTH};
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let (a_matrix, s_vec) = ranged_edge_inputs();
        let mut rows = build_matrix_vec_ranged_trace(&a_matrix, &s_vec);
        // The carry check alone accepts acc = Q (sum - acc = 0). Only the strict range check blocks it.
        rows[1] = ranged_row(&[0, 0, 1, 1, 1, 0, 1, Q - 1, Q]);
        for j in 2..L {
            rows[j] = ranged_row(&[0, 0, j as u32, 0, 0, 0, 0, Q, Q]);
        }
        let attempt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            prove(&cfg, &MatrixVecRangedAir, to_matrix(rows, RANGED_WIDTH), &pv)
        }));
        match attempt {
            Err(_) => {}
            Ok(Err(_)) => {}
            Ok(Ok(proof)) => {
                assert!(verify(&cfg, &MatrixVecRangedAir, &proof, &pv).is_err(), "acc == Q must be rejected")
            }
        }
    }

    #[test]
    fn matrix_vec_ranged_aggregates_pair() {
        use crate::aggregate::{aggregate_pair, verify_root_proof};
        use crate::dilithium_stark::matrix_vec_stark::{build_matrix_vec_ranged_trace, MatrixVecRangedAir, RANGED_WIDTH};
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let (a_matrix, s_vec) = ranged_edge_inputs();
        let mk = || {
            let rows = build_matrix_vec_ranged_trace(&a_matrix, &s_vec);
            prove(&cfg, &MatrixVecRangedAir, to_matrix(rows, RANGED_WIDTH), &pv).unwrap()
        };
        let (p1, p2) = (mk(), mk());
        let root = aggregate_pair(&p1, &[], &p2, &[], &MatrixVecRangedAir).expect("ranged pair must aggregate");
        verify_root_proof(&root).expect("ranged root proof must verify");
    }

    // ── Known-gap pin tests (honest-prover mode) ───────────────────────
    // Each test builds a trace that satisfies today's constraints but is mathematically wrong,
    // and asserts that the verifier rejects it. They FAIL today; un-ignore when the AIR is fixed.

    #[test]
    #[ignore = "known gap: PolyMultAir has no range checks"]
    fn poly_mult_rejects_forged_product() {
        use p3_field::Field;
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let mut rows = build_poly_mult_trace(&[0u32; N], &[0u32; N]);
        // Claim 1 * 1 = 7: the quotient is a free field element.
        let q_f = F::from_u64(Q as u64);
        let c = F::from_u64(7);
        rows[0][1] = F::ONE;
        rows[0][2] = F::ONE;
        rows[0][3] = (F::ONE - c) * q_f.inverse();
        rows[0][4] = c;
        let proof = prove(&cfg, &PolyMultAir, to_matrix(rows, 6), &pv).unwrap();
        assert!(verify(&cfg, &PolyMultAir, &proof, &pv).is_err(), "forged poly-mult product must be rejected");
    }

    #[test]
    #[ignore = "known gap: SubAir has no range checks on a, c, d"]
    fn sub_rejects_unreduced_difference() {
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let zero = [[0u32; N]; K];
        let mut rows = build_sub_trace(&zero, &zero);
        // 0 - 1 with carry 0 and d = -1 (a field element, not reduced mod Q).
        rows[0][2] = F::ZERO;
        rows[0][3] = F::ONE;
        rows[0][4] = F::ZERO - F::ONE;
        rows[0][5] = F::ZERO;
        let proof = prove(&cfg, &SubAir, to_matrix(rows, SUB_COLS), &pv).unwrap();
        assert!(verify(&cfg, &SubAir, &proof, &pv).is_err(), "unreduced difference must be rejected");
    }

    #[test]
    #[ignore = "known gap: RejectionAir has no norm bound (ML-DSA-65: |z| < gamma1 - beta = 524_092)"]
    fn rejection_enforces_norm_bound() {
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        // Every coefficient has absolute value 1_000_000, far above the bound.
        let rows = build_rejection_trace(&[1_000_000u32; N]);
        let proof = prove(&cfg, &RejectionAir, to_matrix(rows, 4), &pv).unwrap();
        assert!(verify(&cfg, &RejectionAir, &proof, &pv).is_err(), "out-of-bound coefficients must be rejected");
    }

    fn chain_test_mv_proof(seed: u32) -> Proof<DilithiumStarkConfig> {
        let cfg = build_stark_config();
        let pv: Vec<F> = vec![];
        let mut a_matrix = [[[0u32; N]; L]; K];
        let mut s_vec = [[0u32; N]; L];
        for i in 0..K {
            for j in 0..L {
                for k in 0..N {
                    a_matrix[i][j][k] = (((i * L + j) as u32 + seed) * 1_000_003 + (k as u32) * 7919) % Q;
                }
            }
        }
        for j in 0..L {
            for k in 0..N {
                s_vec[j][k] = ((j as u32 + 1 + seed) * 999_983 + (k as u32) * 104_729) % Q;
            }
        }
        prove(&cfg, &MatrixVecAir, to_matrix(build_matrix_vec_trace(&a_matrix, &s_vec), 9), &pv).unwrap()
    }

    // Known gap: depth and commitment are plain struct fields; verify() checks only the STARK.
    #[test]
    #[ignore = "known gap: chain_depth / chain_commitment are not bound to the proof"]
    fn chain_blob_metadata_must_be_bound_to_proof() {
        use crate::aggregate::aggregate_pair;
        use crate::smt_stark::chain_blob::ChainProofBlob;
        let root = aggregate_pair(&chain_test_mv_proof(1), &[], &chain_test_mv_proof(2), &[], &MatrixVecAir).unwrap();
        let forged = ChainProofBlob { proof: root.0, chain_depth: 1_000_000, chain_commitment: [0xAB; 32] };
        assert!(forged.verify().is_err(), "forged depth/commitment must be rejected");
    }

    // Known gap: aggregation takes no link information, so unrelated proofs chain together.
    #[test]
    #[ignore = "known gap: aggregate_two_chain_blobs does not check parent/child linkage"]
    fn chain_aggregation_must_reject_unlinked_proofs() {
        use crate::aggregate::aggregate_pair;
        use crate::aggregate_cross::aggregate_two_chain_blobs;
        use crate::smt_stark::chain_blob::ChainProofBlob;
        let ra = aggregate_pair(&chain_test_mv_proof(3), &[], &chain_test_mv_proof(4), &[], &MatrixVecAir).unwrap();
        let rb = aggregate_pair(&chain_test_mv_proof(5), &[], &chain_test_mv_proof(6), &[], &MatrixVecAir).unwrap();
        let a = ChainProofBlob { proof: ra.0, chain_depth: 1, chain_commitment: [1u8; 32] };
        let b = ChainProofBlob { proof: rb.0, chain_depth: 1, chain_commitment: [2u8; 32] };
        let res = aggregate_two_chain_blobs(&a, &b);
        assert!(res.is_err(), "unlinked proofs must not aggregate into a chain proof");
    }

    #[test]
    fn test_prove_verify_single_sig() {
        let kp = generate_keypair().unwrap();
        let sig = sign_message("zk-prove-test", &kp).unwrap();
        let w = crate::dilithium_stark::witness::verify_with_witness(sig.as_bytes(), kp.public_key(), b"zk-prove-test").unwrap();
        let proof = prove_signature(&w).unwrap();
        assert!(verify_signature(&proof).unwrap());
    }
}
