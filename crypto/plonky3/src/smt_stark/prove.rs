// Prove and verify authenticated SMT paths.
//
// IMPORTANT: SmtAir is a structural path AIR. It does not itself constrain
// leaf/branch hashes to Poseidon2. Therefore SmtStateProof is a COMPOSITE
// proof: the SMT structural proof plus a Poseidon2 sponge proof for every
// non-empty leaf and every branch. verify_smt_state is the trust boundary;
// verifying only `proof.proof` is NOT sufficient.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_uni_stark::{prove, verify, Proof};

use sahyadri_smt::{hash_branch, hash_leaf, H256};

use crate::config::{SahyadriStarkConfig, F};
use crate::smt_stark::air::{
    SmtAir, ALPHA_U64, COL_FOLD, HASH_LIMBS, NUM_PUBLIC_VALUES, NUM_TRACE_COLS, SMT_DEPTH,
};
use crate::smt_stark::sponge_bound::{
    branch_chunks, leaf_chunks, prove_sponge_hash, verify_sponge_hash, SpongeHashProof,
};
use crate::smt_stark::trace::{
    generate_smt_trace, h256_to_limbs, limbs_to_h256, SmtTraceInput,
};

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SmtPublicInputs {
    pub root: [F; HASH_LIMBS],
    pub key: [F; HASH_LIMBS],
    pub value: [F; HASH_LIMBS],
    pub is_absent: bool,
    pub hash_fold: [F; HASH_LIMBS],
}

impl SmtPublicInputs {
    pub fn to_vec(&self) -> Vec<F> {
        let mut out = Vec::with_capacity(NUM_PUBLIC_VALUES);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.key);
        out.extend_from_slice(&self.value);
        out.push(if self.is_absent { F::ONE } else { F::ZERO });
        out.extend_from_slice(&self.hash_fold);
        out
    }
}

/// Composite authenticated SMT proof.
///
/// `witness` supplies the key path and siblings. `sponge_proofs` are in hash
/// evaluation order: (present leaf, if any), then branches from the terminal
/// level back toward the root. Each sponge proof contains three bound W8
/// Poseidon2 permutation proofs. The verifier checks the exact chunks for
/// every operation and checks that the final result equals `public.root`.
///
/// This is deliberately not described as a single recursive STARK: the
/// sub-proofs are independently verified and composed by this verifier.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SmtStateProof {
    pub proof: Proof<SahyadriStarkConfig>,
    pub public: SmtPublicInputs,
    pub witness: SmtTraceInput,
    pub sponge_proofs: Vec<SpongeHashProof>,
}

fn compute_fold_from_trace(trace: &RowMajorMatrix<F>) -> [F; HASH_LIMBS] {
    let num_rows = trace.height();
    let last_off = (num_rows - 1) * NUM_TRACE_COLS;
    let mut out = [F::ZERO; HASH_LIMBS];
    for k in 0..HASH_LIMBS {
        out[k] = trace.values[last_off + COL_FOLD + k];
    }
    out
}

#[inline]
fn key_bit(key: &H256, i: usize) -> bool {
    (key[i / 8] >> (7 - (i % 8))) & 1 == 1
}

fn fold_hash(fold: &mut [F; HASH_LIMBS], hash: &[F; HASH_LIMBS], first: bool) {
    if first {
        *fold = *hash;
    } else {
        let alpha = F::from_u64(ALPHA_U64);
        for k in 0..HASH_LIMBS {
            fold[k] = fold[k] * alpha + hash[k];
        }
    }
}

/// Construct all Poseidon2 proofs that authenticate the native SMT path.
fn prove_path_hashes(
    config: &SahyadriStarkConfig,
    input: &SmtTraceInput,
) -> (Vec<SpongeHashProof>, H256) {
    assert!(input.siblings.len() <= SMT_DEPTH, "SMT path exceeds maximum depth");
    assert!(
        !input.is_absent || input.value == [0u8; 32],
        "an absent SMT terminal must carry the zero value"
    );

    let mut proofs = Vec::with_capacity(input.siblings.len() + (if input.is_absent { 0 } else { 1 }));
    let mut current: H256;

    if input.is_absent {
        // The canonical empty terminal is the all-zero hash, not a leaf hash.
        current = [0u8; 32];
    } else {
        let leaf_proof = prove_sponge_hash(config, leaf_chunks(&input.key, &input.value));
        current = limbs_to_h256(&leaf_proof.output);
        let native = hash_leaf(&input.key, &input.value);
        assert_eq!(current, native, "Poseidon2 leaf proof disagrees with native SMT hash");
        proofs.push(leaf_proof);
    }

    // SMT siblings are consumed from the terminal level toward the root.
    for sibling_index in (0..input.siblings.len()).rev() {
        let sibling = input.siblings[sibling_index];
        let (left, right) = if key_bit(&input.key, sibling_index) {
            (sibling, current)
        } else {
            (current, sibling)
        };
        let branch_proof = prove_sponge_hash(config, branch_chunks(&left, &right));
        let next = limbs_to_h256(&branch_proof.output);
        let native = hash_branch(&left, &right);
        assert_eq!(next, native, "Poseidon2 branch proof disagrees with native SMT hash");
        proofs.push(branch_proof);
        current = next;
    }

    (proofs, current)
}

pub fn prove_smt_state(config: &SahyadriStarkConfig, input: &SmtTraceInput) -> SmtStateProof {
    let (trace, public) = prepare_smt_input(input);
    let (sponge_proofs, authenticated_root) = prove_path_hashes(config, input);
    assert_eq!(
        h256_to_limbs(&authenticated_root),
        public.root,
        "authenticated Poseidon2 path does not match native SMT root"
    );

    let pv = public.to_vec();
    let air = SmtAir;
    let proof = prove(config, &air, trace, &pv).expect("SMT STARK proving failed");

    SmtStateProof {
        proof,
        public,
        witness: input.clone(),
        sponge_proofs,
    }
}

/// Verify an authenticated SMT proof against a caller-trusted root.
/// Prefer this entrypoint when the expected root comes from a validated
/// parent/header commitment rather than from the proof itself.
pub fn verify_smt_state_against_root(
    config: &SahyadriStarkConfig,
    proof: &SmtStateProof,
    expected_root: &H256,
) -> Result<(), String> {
    if proof.public.root != h256_to_limbs(expected_root) {
        return Err("SMT proof root does not match caller-trusted root".to_string());
    }
    verify_smt_state(config, proof)
}

/// Verify the complete composite authenticated SMT proof.
///
/// Callers must use this function, not `p3_uni_stark::verify` directly on the
/// embedded structural proof. This function authenticates every Poseidon2
/// hash, enforces key-bit branch ordering, and checks the final public root.
pub fn verify_smt_state(config: &SahyadriStarkConfig, proof: &SmtStateProof) -> Result<(), String> {
    let input = &proof.witness;

    if input.siblings.len() > SMT_DEPTH {
        return Err(format!("SMT path depth {} exceeds {}", input.siblings.len(), SMT_DEPTH));
    }
    if input.is_absent && input.value != [0u8; 32] {
        return Err("absent SMT terminal has a non-zero value".to_string());
    }
    if proof.public.key != h256_to_limbs(&input.key) {
        return Err("SMT witness key does not match public key".to_string());
    }
    if proof.public.value != h256_to_limbs(&input.value) {
        return Err("SMT witness value does not match public value".to_string());
    }
    if proof.public.is_absent != input.is_absent {
        return Err("SMT witness absence flag does not match public input".to_string());
    }

    // Verify the structural STARK first. Its root/fold public values are then
    // independently checked against the Poseidon2-authenticated witness below.
    let air = SmtAir;
    let pv = proof.public.to_vec();
    verify(config, &air, &proof.proof, &pv)
        .map_err(|e| format!("SMT structural STARK verification failed: {:?}", e))?;

    let expected_count = input.siblings.len() + (if input.is_absent { 0 } else { 1 });
    if proof.sponge_proofs.len() != expected_count {
        return Err(format!(
            "expected {} path sponge proofs, got {}",
            expected_count,
            proof.sponge_proofs.len()
        ));
    }

    let mut proof_index = 0usize;
    let mut current: H256;
    let mut computed_fold = [F::ZERO; HASH_LIMBS];
    let mut fold_first = true;

    if input.is_absent {
        current = [0u8; 32];
        let empty_limbs = h256_to_limbs(&current);
        fold_hash(&mut computed_fold, &empty_limbs, fold_first);
        fold_first = false;
    } else {
        let leaf_proof = &proof.sponge_proofs[proof_index];
        proof_index += 1;
        let expected_chunks = leaf_chunks(&input.key, &input.value);
        if leaf_proof.chunks != expected_chunks {
            return Err("leaf sponge chunks do not match SMT key/value".to_string());
        }
        verify_sponge_hash(config, leaf_proof)
            .map_err(|e| format!("leaf Poseidon2 sponge proof failed: {}", e))?;
        current = limbs_to_h256(&leaf_proof.output);
        fold_hash(&mut computed_fold, &leaf_proof.output, fold_first);
        fold_first = false;
    }

    for sibling_index in (0..input.siblings.len()).rev() {
        let sibling = input.siblings[sibling_index];
        let (left, right) = if key_bit(&input.key, sibling_index) {
            (sibling, current)
        } else {
            (current, sibling)
        };
        let branch_proof = &proof.sponge_proofs[proof_index];
        proof_index += 1;
        let expected_chunks = branch_chunks(&left, &right);
        if branch_proof.chunks != expected_chunks {
            return Err(format!(
                "branch sponge chunks do not match authenticated path at sibling index {}",
                sibling_index
            ));
        }
        verify_sponge_hash(config, branch_proof)
            .map_err(|e| format!("branch Poseidon2 sponge proof at sibling {} failed: {}", sibling_index, e))?;
        current = limbs_to_h256(&branch_proof.output);
        fold_hash(&mut computed_fold, &branch_proof.output, fold_first);
        fold_first = false;
    }

    if h256_to_limbs(&current) != proof.public.root {
        return Err("Poseidon2-authenticated SMT path does not reach public root".to_string());
    }
    if computed_fold != proof.public.hash_fold {
        return Err("Poseidon2-authenticated path fold does not match SMT public fold".to_string());
    }

    Ok(())
}

/// Prepare trace + public inputs without proving.
/// Used by both single-proof and batch-proof paths.
pub fn prepare_smt_input(input: &SmtTraceInput) -> (RowMajorMatrix<F>, SmtPublicInputs) {
    let trace = generate_smt_trace(input);
    let root = compute_root_from_input(input);
    let hash_fold = compute_fold_from_trace(&trace);

    let public = SmtPublicInputs {
        root,
        key: h256_to_limbs(&input.key),
        value: h256_to_limbs(&input.value),
        is_absent: input.is_absent,
        hash_fold,
    };
    (trace, public)
}

fn compute_root_from_input(input: &SmtTraceInput) -> [F; HASH_LIMBS] {
    use sahyadri_smt::{hash_branch, hash_leaf};

    let mut current: [u8; 32] = if input.is_absent { [0u8; 32] } else { hash_leaf(&input.key, &input.value) };

    for sib_idx in (0..input.siblings.len()).rev() {
        let sib = input.siblings[sib_idx];
        let key_bit = (input.key[sib_idx / 8] >> (7 - (sib_idx % 8))) & 1 == 1;
        let (left, right) = if key_bit { (sib, current) } else { (current, sib) };
        current = hash_branch(&left, &right);
    }

    h256_to_limbs(&current)
}
