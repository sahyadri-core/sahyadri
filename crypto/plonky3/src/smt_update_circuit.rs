//! In-circuit Poseidon2 SMT state-update prover (`old_root -> new_root`) + O(1) recursive folding.
//!
//! Constrains canonical `sahyadri_smt` transitions (insert, update, compressed-leaf split,
//! delete, and delete-collapse) inside `p3_circuit` (`Poseidon2Config::GOLDILOCKS_D2_W8`)
//! with full 256-bit key-to-direction binding, and folds N updates into a single O(1) proof
//! via `TrustedPreparedAggregation::new_state_transition`.

use p3_circuit::ops::{GoldilocksD2Width8, Poseidon2Config, Poseidon2PermCall, generate_poseidon2_trace, generate_recompose_trace};
use p3_circuit::{Circuit, CircuitBuilder, ExprId, StateTransitionLayout, StatementExport};
use p3_circuit_prover::batch_stark_prover::{poseidon2_air_builders_for_configs, recompose_air_builders};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor, PreparedCircuitProver,
    RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking,
};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8;
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
};
use p3_symmetric::Permutation;
use sahyadri_smt::{EMPTY, H256, NodeStore, Proof, Terminal};
use serde::{Deserialize, Serialize};

use crate::chain_recursion::build_chain_recursion_config;
use crate::config::{EF, F};
use crate::smt_stark::chain_blob::RecursionConfig;

/// State width for SMT update recursion: 4 Goldilocks elements for the 32-byte root.
pub const SMT_STATE_WIDTH: usize = 4;
/// Step-count bit width (matches `CHAIN_COUNT_BITS` for uniform folding).
pub const SMT_COUNT_BITS: u8 = 32;
/// Public statement length: `old_root[4] || new_root[4] || step_count[1]`.
pub const SMT_STATEMENT_LEN: usize = SMT_STATE_WIDTH * 2 + 1;
/// Full 256-bit SMT depth.
pub const FULL_SMT_DEPTH: usize = 256;

/// Public statement for a single or folded SMT state-update proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmtUpdateStatement {
    pub old_root: [u8; 32],
    pub new_root: [u8; 32],
    pub step_count: u32,
}

impl SmtUpdateStatement {
    pub fn to_base_fields(&self) -> [F; SMT_STATEMENT_LEN] {
        let old_f = bytes32_to_four_fields(&self.old_root);
        let new_f = bytes32_to_four_fields(&self.new_root);
        [
            old_f[0],
            old_f[1],
            old_f[2],
            old_f[3],
            new_f[0],
            new_f[1],
            new_f[2],
            new_f[3],
            F::from_u64(self.step_count as u64),
        ]
    }
}

/// Witness for a canonical `sahyadri_smt` leaf update (simple, split, or collapse).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmtUpdateWitness {
    pub key: H256,
    pub old_value: H256,
    pub new_value: H256,
    pub old_is_absent: bool,
    pub new_is_absent: bool,
    pub is_split: bool,
    pub is_collapse: bool,
    pub other_key: H256,
    pub other_value: H256,
    pub old_depth: usize,
    pub new_depth: usize,
    /// Siblings ordered top-down from root level `0` to `max(old_depth, new_depth) - 1`
    /// (matches `sahyadri_smt::Proof::siblings` ordering).
    pub siblings: Vec<H256>,
}

impl SmtUpdateWitness {
    /// Build a witness from pre-update and post-update `sahyadri_smt::Proof`s for `key`.
    pub fn from_proofs(key: H256, old_proof: &Proof, new_proof: &Proof) -> Result<Self, String> {
        let old_depth = old_proof.siblings.len();
        let new_depth = new_proof.siblings.len();

        match (&old_proof.terminal, &new_proof.terminal) {
            // Compressed-leaf split: slot held another leaf, now holds `key -> new_val` deeper down
            (Terminal::Leaf { key: ok, value: ov }, Terminal::Leaf { key: nk, value: nv }) if *ok != key && *nk == key => {
                if new_depth <= old_depth {
                    return Err("split proof must have new_depth > old_depth".into());
                }
                Ok(Self {
                    key,
                    old_value: EMPTY,
                    new_value: *nv,
                    old_is_absent: true,
                    new_is_absent: false,
                    is_split: true,
                    is_collapse: false,
                    other_key: *ok,
                    other_value: *ov,
                    old_depth,
                    new_depth,
                    siblings: new_proof.siblings.clone(),
                })
            }
            // Compressed-leaf collapse: `key` deleted, sibling leaf promoted upward
            (Terminal::Leaf { key: ok, value: ov }, Terminal::Leaf { key: nk, value: nv }) if *ok == key && *nk != key => {
                if old_depth <= new_depth {
                    return Err("collapse proof must have old_depth > new_depth".into());
                }
                Ok(Self {
                    key,
                    old_value: *ov,
                    new_value: EMPTY,
                    old_is_absent: false,
                    new_is_absent: true,
                    is_split: false,
                    is_collapse: true,
                    other_key: *nk,
                    other_value: *nv,
                    old_depth,
                    new_depth,
                    siblings: old_proof.siblings.clone(),
                })
            }
            // Simple transitions (empty insert, in-place update, simple delete, no-op)
            (old_term, new_term) => {
                if old_depth != new_depth {
                    return Err(format!("simple SMT update depth mismatch: old={old_depth} new={new_depth}"));
                }
                let (old_is_absent, old_value) = match old_term {
                    Terminal::Empty => (true, EMPTY),
                    Terminal::Leaf { key: ok, value: ov } if *ok == key => (false, *ov),
                    Terminal::Leaf { .. } => return Err("unexpected foreign leaf in simple old proof".into()),
                };
                let (new_is_absent, new_value) = match new_term {
                    Terminal::Empty => (true, EMPTY),
                    Terminal::Leaf { key: nk, value: nv } if *nk == key => (false, *nv),
                    Terminal::Leaf { .. } => return Err("unexpected foreign leaf in simple new proof".into()),
                };
                Ok(Self {
                    key,
                    old_value,
                    new_value,
                    old_is_absent,
                    new_is_absent,
                    is_split: false,
                    is_collapse: false,
                    other_key: EMPTY,
                    other_value: EMPTY,
                    old_depth,
                    new_depth,
                    siblings: old_proof.siblings.clone(),
                })
            }
        }
    }

    /// Apply a real `sahyadri_smt::update` on `store` and capture the exact circuit witness.
    pub fn apply_and_capture<S: NodeStore>(
        store: &mut S,
        old_root: H256,
        key: H256,
        new_value: Option<H256>,
    ) -> Result<(H256, Self), String> {
        let old_proof = sahyadri_smt::prove(store, old_root, &key).map_err(|e| format!("smt old prove: {e:?}"))?;
        let new_root = sahyadri_smt::update(store, old_root, &key, new_value).map_err(|e| format!("smt update: {e:?}"))?;
        let new_proof = sahyadri_smt::prove(store, new_root, &key).map_err(|e| format!("smt new prove: {e:?}"))?;
        let witness = Self::from_proofs(key, &old_proof, &new_proof)?;
        Ok((new_root, witness))
    }
}

/// Verified single or folded SMT update proof node.
pub struct SmtUpdateProofNode {
    pub proof: BatchStarkProof<RecursionConfig>,
    pub statement: SmtUpdateStatement,
    pub verifier: CircuitVerifier<RecursionConfig>,
}

pub fn smt_transition_layout() -> Result<StateTransitionLayout, String> {
    StateTransitionLayout::base(SMT_STATE_WIDTH, SMT_COUNT_BITS).map_err(|e| format!("smt transition layout: {e:?}"))
}

pub fn bytes32_to_four_fields(bytes: &[u8; 32]) -> [F; 4] {
    core::array::from_fn(|i| {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        F::from_u64(u64::from_le_bytes(buf))
    })
}

pub fn four_fields_to_bytes32(fields: &[F; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, f) in fields.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&f.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Extract bit `i` (0..256) using `sahyadri_smt`'s exact MSB-first byte ordering.
#[inline]
pub fn smt_key_bit(key: &H256, i: usize) -> bool {
    ((key[i / 8] >> (7 - (i % 8))) & 1) == 1
}

pub(crate) fn domain_fields(tag: &[u8]) -> [F; 4] {
    let mut padded = [0u8; 32];
    let n = tag.len().min(32);
    padded[..n].copy_from_slice(&tag[..n]);
    bytes32_to_four_fields(&padded)
}

/// Native Poseidon2 sponge using `fixed_goldilocks_poseidon2_8` (exact circuit match).
pub fn circuit_poseidon2_hash_12(domain: &[F; 4], a: &[F; 4], b: &[F; 4]) -> [F; 4] {
    let perm = fixed_goldilocks_poseidon2_8();
    let mut state = [F::ZERO; 8];
    state[0..4].copy_from_slice(domain);
    perm.permute_mut(&mut state);
    state[0..4].copy_from_slice(a);
    perm.permute_mut(&mut state);
    state[0..4].copy_from_slice(b);
    perm.permute_mut(&mut state);
    [state[0], state[1], state[2], state[3]]
}

pub fn circuit_hash_leaf(key: &[u8; 32], value: &[u8; 32]) -> [u8; 32] {
    let d = domain_fields(b"SAHYADRI_SMT_LEAF_V1");
    let k = bytes32_to_four_fields(key);
    let v = bytes32_to_four_fields(value);
    four_fields_to_bytes32(&circuit_poseidon2_hash_12(&d, &k, &v))
}

pub fn circuit_hash_branch(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let d = domain_fields(b"SAHYADRI_SMT_BRANCH_V1");
    let l = bytes32_to_four_fields(left);
    let r = bytes32_to_four_fields(right);
    four_fields_to_bytes32(&circuit_poseidon2_hash_12(&d, &l, &r))
}

pub(crate) fn pack_pair(builder: &mut CircuitBuilder<EF>, lo: ExprId, hi: ExprId, via_alu: bool) -> Result<ExprId, String> {
    if via_alu {
        builder.recompose_base_coeffs_to_ext_via_alu::<F>(&[lo, hi]).map_err(|e| format!("recompose alu: {e:?}"))
    } else {
        builder.recompose_base_coeffs_to_ext::<F>(&[lo, hi]).map_err(|e| format!("recompose npo: {e:?}"))
    }
}

pub(crate) fn absorb_two_ef(builder: &mut CircuitBuilder<EF>, r0: ExprId, r1: ExprId, new_start: bool) -> Result<(ExprId, ExprId), String> {
    let (op_id, outputs) = builder
        .add_poseidon2_perm(&Poseidon2PermCall {
            config: Poseidon2Config::GOLDILOCKS_D2_W8,
            new_start,
            merkle_path: false,
            mmcs_bit: None,
            mmcs_bit2: None,
            inputs: vec![Some(r0), Some(r1), None, None],
            out_ctl: vec![true, true],
            return_all_outputs: false,
            mmcs_index_sum: None,
            absorb_len: 0,
        })
        .map_err(|e| format!("poseidon2 perm: {e:?}"))?;

    let o0 = outputs[0].ok_or_else(|| format!("missing poseidon2 out0 for {op_id:?}"))?;
    let o1 = outputs[1].ok_or_else(|| format!("missing poseidon2 out1 for {op_id:?}"))?;
    Ok((o0, o1))
}

pub(crate) fn hash_12_ef(
    builder: &mut CircuitBuilder<EF>,
    domain: (ExprId, ExprId),
    a: (ExprId, ExprId),
    b: (ExprId, ExprId),
) -> Result<(ExprId, ExprId), String> {
    let _ = absorb_two_ef(builder, domain.0, domain.1, true)?;
    let _ = absorb_two_ef(builder, a.0, a.1, false)?;
    absorb_two_ef(builder, b.0, b.1, false)
}

pub(crate) fn select_ef(builder: &mut CircuitBuilder<EF>, bit: ExprId, when_zero: ExprId, when_one: ExprId) -> ExprId {
    let diff = builder.sub(when_one, when_zero);
    let scaled = builder.mul(bit, diff);
    builder.add(when_zero, scaled)
}

pub(crate) fn assert_eq_ef(builder: &mut CircuitBuilder<EF>, a: ExprId, b: ExprId) {
    let diff = builder.sub(a, b);
    builder.assert_zero(diff);
}

/// Allocate 256 boolean key bits (MSB-first per byte) and recompose them into 4 LE u64 Goldilocks limbs.
pub(crate) fn alloc_key_bits_and_limbs(builder: &mut CircuitBuilder<EF>, label: &'static str) -> (Vec<ExprId>, [ExprId; 4]) {
    let mut bits = Vec::with_capacity(FULL_SMT_DEPTH);
    for _ in 0..FULL_SMT_DEPTH {
        let b = builder.alloc_private_input(label);
        builder.assert_bool(b);
        bits.push(b);
    }

    let limbs: [ExprId; 4] = core::array::from_fn(|limb| {
        let mut acc = builder.define_const(EF::ZERO);
        for byte_in_limb in 0..8 {
            for bit_in_byte in 0..8 {
                let bit_idx = limb * 64 + byte_in_limb * 8 + bit_in_byte;
                let shift = byte_in_limb * 8 + (7 - bit_in_byte);
                let weight = builder.define_const(EF::from(F::from_u64(1u64 << shift)));
                acc = builder.mul_add(bits[bit_idx], weight, acc);
            }
        }
        acc
    });

    (bits, limbs)
}

/// Prepared prover for canonical `sahyadri_smt` updates up to `max_depth` (<= 256).
pub struct SmtUpdateProver {
    max_depth: usize,
    circuit: Circuit<EF>,
    prepared: PreparedCircuitProver<RecursionConfig>,
}

impl SmtUpdateProver {
    pub fn build(max_depth: usize) -> Result<Self, String> {
        if max_depth == 0 || max_depth > FULL_SMT_DEPTH {
            return Err(format!("max_depth must be in 1..={FULL_SMT_DEPTH}, got {max_depth}"));
        }

        let mut builder = CircuitBuilder::<EF>::new();
        builder.enable_poseidon2_perm_width_8::<GoldilocksD2Width8, _>(
            generate_poseidon2_trace::<EF, GoldilocksD2Width8>,
            fixed_goldilocks_poseidon2_8(),
        );
        builder.enable_recompose::<F>(generate_recompose_trace::<F, EF>);

        let zero_ef = builder.define_const(EF::ZERO);
        let one_ef = builder.define_const(EF::ONE);

        // Public inputs: old_root[4], new_root[4], step_count[1]
        let pub_old: [ExprId; 4] = core::array::from_fn(|_| builder.public_input());
        let pub_new: [ExprId; 4] = core::array::from_fn(|_| builder.public_input());
        let pub_step = builder.public_input();
        assert_eq_ef(&mut builder, pub_step, one_ef);

        let mut pis = Vec::with_capacity(SMT_STATEMENT_LEN);
        pis.extend_from_slice(&pub_old);
        pis.extend_from_slice(&pub_new);
        pis.push(pub_step);

        let pub_old_ef = (
            pack_pair(&mut builder, pub_old[0], pub_old[1], false)?,
            pack_pair(&mut builder, pub_old[2], pub_old[3], false)?,
        );
        let pub_new_ef = (
            pack_pair(&mut builder, pub_new[0], pub_new[1], false)?,
            pack_pair(&mut builder, pub_new[2], pub_new[3], false)?,
        );

        // Private inputs: 256-bit key & other_key (recomposing directly into 4 field limbs each)
        let (key_bits, key_f) = alloc_key_bits_and_limbs(&mut builder, "smt_key_bit");
        let (other_key_bits, other_key_f) = alloc_key_bits_and_limbs(&mut builder, "smt_other_key_bit");

        let old_val_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_old_val"));
        let new_val_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_new_val"));
        let other_val_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_other_val"));

        let old_is_absent = builder.alloc_private_input("smt_old_is_absent");
        let new_is_absent = builder.alloc_private_input("smt_new_is_absent");
        let is_split = builder.alloc_private_input("smt_is_split");
        let is_collapse = builder.alloc_private_input("smt_is_collapse");

        builder.assert_bool(old_is_absent);
        builder.assert_bool(new_is_absent);
        builder.assert_bool(is_split);
        builder.assert_bool(is_collapse);

        // Mutually exclusive split vs collapse
        let split_and_collapse = builder.mul(is_split, is_collapse);
        builder.assert_zero(split_and_collapse);
        let is_split_or_collapse = builder.add(is_split, is_collapse);

        // Mode consistency:
        // is_split => old_is_absent == 1 && new_is_absent == 0
        // is_collapse => old_is_absent == 0 && new_is_absent == 1
        let not_old_absent = builder.sub(one_ef, old_is_absent);
        let not_new_absent = builder.sub(one_ef, new_is_absent);
        let c1 = builder.mul(is_split, not_old_absent);
        let c2 = builder.mul(is_split, new_is_absent);
        let c3 = builder.mul(is_collapse, old_is_absent);
        let c4 = builder.mul(is_collapse, not_new_absent);
        builder.assert_zero(c1);
        builder.assert_zero(c2);
        builder.assert_zero(c3);
        builder.assert_zero(c4);

        let key_ef = (pack_pair(&mut builder, key_f[0], key_f[1], true)?, pack_pair(&mut builder, key_f[2], key_f[3], true)?);
        let other_key_ef = (
            pack_pair(&mut builder, other_key_f[0], other_key_f[1], true)?,
            pack_pair(&mut builder, other_key_f[2], other_key_f[3], true)?,
        );
        let old_val_ef = (
            pack_pair(&mut builder, old_val_f[0], old_val_f[1], true)?,
            pack_pair(&mut builder, old_val_f[2], old_val_f[3], true)?,
        );
        let new_val_ef = (
            pack_pair(&mut builder, new_val_f[0], new_val_f[1], true)?,
            pack_pair(&mut builder, new_val_f[2], new_val_f[3], true)?,
        );
        let other_val_ef = (
            pack_pair(&mut builder, other_val_f[0], other_val_f[1], true)?,
            pack_pair(&mut builder, other_val_f[2], other_val_f[3], true)?,
        );

        let leaf_dom_f = domain_fields(b"SAHYADRI_SMT_LEAF_V1");
        let leaf_dom_c: [ExprId; 4] = core::array::from_fn(|i| builder.define_const(EF::from(leaf_dom_f[i])));
        let leaf_dom_ef = (
            pack_pair(&mut builder, leaf_dom_c[0], leaf_dom_c[1], false)?,
            pack_pair(&mut builder, leaf_dom_c[2], leaf_dom_c[3], false)?,
        );

        let branch_dom_f = domain_fields(b"SAHYADRI_SMT_BRANCH_V1");
        let branch_dom_c: [ExprId; 4] = core::array::from_fn(|i| builder.define_const(EF::from(branch_dom_f[i])));
        let branch_dom_ef = (
            pack_pair(&mut builder, branch_dom_c[0], branch_dom_c[1], false)?,
            pack_pair(&mut builder, branch_dom_c[2], branch_dom_c[3], false)?,
        );

        // Leaf digests
        let old_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, key_ef, old_val_ef)?;
        let new_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, key_ef, new_val_ef)?;
        let other_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, other_key_ef, other_val_ef)?;

        // Starting terminal hashes before walking bottom-up:
        // - Simple: old = old_is_absent ? 0 : old_leaf_hash; new = new_is_absent ? 0 : new_leaf_hash
        // - Split:  old = other_leaf_hash;                   new = new_leaf_hash
        // - Collapse: old = old_leaf_hash;                   new = other_leaf_hash
        let simple_old = (
            select_ef(&mut builder, old_is_absent, old_leaf_hash.0, zero_ef),
            select_ef(&mut builder, old_is_absent, old_leaf_hash.1, zero_ef),
        );
        let simple_new = (
            select_ef(&mut builder, new_is_absent, new_leaf_hash.0, zero_ef),
            select_ef(&mut builder, new_is_absent, new_leaf_hash.1, zero_ef),
        );

        let mut cur_old = (
            select_ef(&mut builder, is_split, simple_old.0, other_leaf_hash.0),
            select_ef(&mut builder, is_split, simple_old.1, other_leaf_hash.1),
        );
        let mut cur_new = (
            select_ef(&mut builder, is_collapse, simple_new.0, other_leaf_hash.0),
            select_ef(&mut builder, is_collapse, simple_new.1, other_leaf_hash.1),
        );

        // Allocate level masks & siblings for levels 0..max_depth (top-down indexing)
        let mut old_active = Vec::with_capacity(max_depth);
        let mut new_active = Vec::with_capacity(max_depth);
        let mut sibs_ef = Vec::with_capacity(max_depth);

        for d in 0..max_depth {
            let oa = builder.alloc_private_input("smt_old_active");
            let na = builder.alloc_private_input("smt_new_active");
            builder.assert_bool(oa);
            builder.assert_bool(na);
            old_active.push(oa);
            new_active.push(na);

            // Monotonicity: active[d] == 1 => active[d - 1] == 1
            if d > 0 {
                let not_prev_o = builder.sub(one_ef, old_active[d - 1]);
                let mono_o = builder.mul(oa, not_prev_o);
                builder.assert_zero(mono_o);

                let not_prev_n = builder.sub(one_ef, new_active[d - 1]);
                let mono_n = builder.mul(na, not_prev_n);
                builder.assert_zero(mono_n);
            }

            let sib_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_sib"));
            let sib_ef = (
                pack_pair(&mut builder, sib_f[0], sib_f[1], true)?,
                pack_pair(&mut builder, sib_f[2], sib_f[3], true)?,
            );
            sibs_ef.push(sib_ef);
        }

        // Deeper/shallower active masks for split/collapse constraints
        let mut deeper_active = Vec::with_capacity(max_depth);
        let mut only_deeper = Vec::with_capacity(max_depth);
        let not_split_or_collapse = builder.sub(one_ef, is_split_or_collapse);

        for d in 0..max_depth {
            let deeper = select_ef(&mut builder, is_split, old_active[d], new_active[d]);
            let shallower = select_ef(&mut builder, is_split, new_active[d], old_active[d]);
            let diff = builder.sub(deeper, shallower);
            // Must be boolean (so shallower <= deeper everywhere)
            builder.assert_bool(diff);
            // In simple mode, old_active == new_active
            let simple_eq = builder.mul(not_split_or_collapse, diff);
            builder.assert_zero(simple_eq);

            deeper_active.push(deeper);
            only_deeper.push(diff);
        }

        // Split/collapse must have at least 1 deeper active level (level 0)
        let not_d0 = builder.sub(one_ef, deeper_active[0]);
        let sc_nonempty = builder.mul(is_split_or_collapse, not_d0);
        builder.assert_zero(sc_nonempty);

        // Enforce split/collapse prefix-match, divergence bit, and sibling constraints
        for d in 0..max_depth {
            let is_deepest = if d + 1 < max_depth {
                let not_next = builder.sub(one_ef, deeper_active[d + 1]);
                builder.mul(deeper_active[d], not_next)
            } else {
                deeper_active[d]
            };

            let bit_diff = builder.sub(key_bits[d], other_key_bits[d]);
            let bit_diff_sq = builder.mul(bit_diff, bit_diff);

            // At split_depth: key_bits[d] != other_key_bits[d] (so bit_diff_sq == 1)
            let not_diff = builder.sub(one_ef, bit_diff_sq);
            let must_diverge = builder.mul(is_split_or_collapse, is_deepest);
            let diverge_check = builder.mul(must_diverge, not_diff);
            builder.assert_zero(diverge_check);

            // Above split_depth (deeper_active && !is_deepest): key_bits[d] == other_key_bits[d]
            let above_split = builder.sub(deeper_active[d], is_deepest);
            let must_match = builder.mul(is_split_or_collapse, above_split);
            let match_check = builder.mul(must_match, bit_diff);
            builder.assert_zero(match_check);

            // At split_depth: sibling MUST be other_leaf_hash
            let sib_other_0 = builder.sub(sibs_ef[d].0, other_leaf_hash.0);
            let sib_other_1 = builder.sub(sibs_ef[d].1, other_leaf_hash.1);
            let chk_so0 = builder.mul(must_diverge, sib_other_0);
            let chk_so1 = builder.mul(must_diverge, sib_other_1);
            builder.assert_zero(chk_so0);
            builder.assert_zero(chk_so1);

            // Strictly between shallower_depth and split_depth (only_deeper && !is_deepest): sibling MUST be ZERO
            let not_deepest = builder.sub(one_ef, is_deepest);
            let mid_empty = builder.mul(only_deeper[d], not_deepest);
            let mid_gate = builder.mul(is_split_or_collapse, mid_empty);
            let chk_z0 = builder.mul(mid_gate, sibs_ef[d].0);
            let chk_z1 = builder.mul(mid_gate, sibs_ef[d].1);
            builder.assert_zero(chk_z0);
            builder.assert_zero(chk_z1);
        }

        // Walk bottom-up from max_depth - 1 down to 0, using key_bits[d] as direction
        for d in (0..max_depth).rev() {
            let dir = key_bits[d];
            let sib_ef = sibs_ef[d];

            // Old path step
            let old_left = (select_ef(&mut builder, dir, cur_old.0, sib_ef.0), select_ef(&mut builder, dir, cur_old.1, sib_ef.1));
            let old_right = (select_ef(&mut builder, dir, sib_ef.0, cur_old.0), select_ef(&mut builder, dir, sib_ef.1, cur_old.1));
            let next_old = hash_12_ef(&mut builder, branch_dom_ef, old_left, old_right)?;
            cur_old = (
                select_ef(&mut builder, old_active[d], cur_old.0, next_old.0),
                select_ef(&mut builder, old_active[d], cur_old.1, next_old.1),
            );

            // New path step
            let new_left = (select_ef(&mut builder, dir, cur_new.0, sib_ef.0), select_ef(&mut builder, dir, cur_new.1, sib_ef.1));
            let new_right = (select_ef(&mut builder, dir, sib_ef.0, cur_new.0), select_ef(&mut builder, dir, sib_ef.1, cur_new.1));
            let next_new = hash_12_ef(&mut builder, branch_dom_ef, new_left, new_right)?;
            cur_new = (
                select_ef(&mut builder, new_active[d], cur_new.0, next_new.0),
                select_ef(&mut builder, new_active[d], cur_new.1, next_new.1),
            );
        }

        // Bind computed roots to public statement
        assert_eq_ef(&mut builder, cur_old.0, pub_old_ef.0);
        assert_eq_ef(&mut builder, cur_old.1, pub_old_ef.1);
        assert_eq_ef(&mut builder, cur_new.0, pub_new_ef.0);
        assert_eq_ef(&mut builder, cur_new.1, pub_new_ef.1);

        let exports: Vec<StatementExport> = pis.into_iter().map(StatementExport::Base).collect();
        let schema = builder.set_statement_exports::<F>(&exports).map_err(|e| format!("smt statement exports: {e:?}"))?;

        let circuit = builder.build().map_err(|e| format!("smt circuit build: {e:?}"))?;

        let config = build_chain_recursion_config()?;
        let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            Box::new(Poseidon2Preprocessor),
            Box::new(RecomposePreprocessor::new(true)),
            Box::new(StatementPreprocessor::new(schema.clone())),
        ];
        let mut air_builders: Vec<Box<dyn NpoAirBuilder<RecursionConfig, 2>>> =
            poseidon2_air_builders_for_configs::<RecursionConfig, 2>(vec![Poseidon2Config::GOLDILOCKS_D2_W8]);
        air_builders.extend(recompose_air_builders::<RecursionConfig, 2>(1, true));
        air_builders.push(Box::new(StatementAirBuilder::<2>::new(schema.clone())));

        let mut prover = BatchStarkProver::new(config).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
        prover.register_poseidon2_table::<2>(Poseidon2Config::GOLDILOCKS_D2_W8);
        prover.register_recompose_table::<2>(true);
        prover.register_table_prover(Box::new(StatementProver::<2>::new(schema)));

        let prepared = prover
            .prepare_circuit::<EF, 2>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)
            .map_err(|e| format!("prepare smt prover: {e:?}"))?;

        Ok(Self { max_depth, circuit, prepared })
    }

    pub fn verifier(&self) -> CircuitVerifier<RecursionConfig> {
        self.prepared.verifier()
    }

    pub fn prove(&self, w: &SmtUpdateWitness) -> Result<SmtUpdateProofNode, String> {
        let needed_depth = w.old_depth.max(w.new_depth);
        if needed_depth > self.max_depth {
            return Err(format!("witness depth {needed_depth} exceeds prover max_depth {}", self.max_depth));
        }
        if w.siblings.len() < needed_depth {
            return Err(format!("witness has {} siblings but needs {needed_depth}", w.siblings.len()));
        }

        // Compute old_root and new_root natively with the exact same logic
        let other_leaf = circuit_hash_leaf(&w.other_key, &w.other_value);
        let mut old_cur = if w.is_split {
            other_leaf
        } else if w.old_is_absent {
            EMPTY
        } else {
            circuit_hash_leaf(&w.key, &w.old_value)
        };
        let mut new_cur = if w.is_collapse {
            other_leaf
        } else if w.new_is_absent {
            EMPTY
        } else {
            circuit_hash_leaf(&w.key, &w.new_value)
        };

        for d in (0..self.max_depth).rev() {
            let dir = smt_key_bit(&w.key, d);
            let sib = if d < w.siblings.len() { w.siblings[d] } else { EMPTY };
            if d < w.old_depth {
                old_cur = if dir { circuit_hash_branch(&sib, &old_cur) } else { circuit_hash_branch(&old_cur, &sib) };
            }
            if d < w.new_depth {
                new_cur = if dir { circuit_hash_branch(&sib, &new_cur) } else { circuit_hash_branch(&new_cur, &sib) };
            }
        }

        let statement = SmtUpdateStatement { old_root: old_cur, new_root: new_cur, step_count: 1 };
        let pub_fields: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();

        let mut priv_fields: Vec<EF> = Vec::new();
        for i in 0..FULL_SMT_DEPTH {
            priv_fields.push(if smt_key_bit(&w.key, i) { EF::ONE } else { EF::ZERO });
        }
        for i in 0..FULL_SMT_DEPTH {
            priv_fields.push(if smt_key_bit(&w.other_key, i) { EF::ONE } else { EF::ZERO });
        }
        for f in bytes32_to_four_fields(&w.old_value) {
            priv_fields.push(EF::from(f));
        }
        for f in bytes32_to_four_fields(&w.new_value) {
            priv_fields.push(EF::from(f));
        }
        for f in bytes32_to_four_fields(&w.other_value) {
            priv_fields.push(EF::from(f));
        }
        priv_fields.push(if w.old_is_absent { EF::ONE } else { EF::ZERO });
        priv_fields.push(if w.new_is_absent { EF::ONE } else { EF::ZERO });
        priv_fields.push(if w.is_split { EF::ONE } else { EF::ZERO });
        priv_fields.push(if w.is_collapse { EF::ONE } else { EF::ZERO });

        for d in 0..self.max_depth {
            priv_fields.push(if d < w.old_depth { EF::ONE } else { EF::ZERO });
            priv_fields.push(if d < w.new_depth { EF::ONE } else { EF::ZERO });
            let sib = if d < w.siblings.len() { w.siblings[d] } else { EMPTY };
            for f in bytes32_to_four_fields(&sib) {
                priv_fields.push(EF::from(f));
            }
        }

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_fields).map_err(|e| format!("set public inputs: {e:?}"))?;
        runner.set_private_inputs(&priv_fields).map_err(|e| format!("set private inputs: {e:?}"))?;
        let traces = runner.run_with_diagnostics().map_err(|e| format!("smt circuit run:\n{e}"))?;

        let proof = self.prepared.prove(&traces).map_err(|e| format!("smt prove: {e:?}"))?;

        Ok(SmtUpdateProofNode { proof, statement, verifier: self.verifier() })
    }
}

pub fn verify_smt_update_node(node: &SmtUpdateProofNode) -> Result<(), String> {
    let expected = node.statement.to_base_fields();
    node.verifier.verify(&node.proof, &expected).map_err(|e| format!("smt verify: {e:?}"))
}

/// Recursively compose two contiguous `SmtUpdateProofNode`s (`left.new_root == right.old_root`)
/// into a single O(1) `SmtUpdateProofNode`.
pub fn compose_two_smt_nodes(left: &SmtUpdateProofNode, right: &SmtUpdateProofNode) -> Result<SmtUpdateProofNode, String> {
    if left.statement.new_root != right.statement.old_root {
        return Err("discontinuity between left.new_root and right.old_root".into());
    }
    let step_count = left
        .statement
        .step_count
        .checked_add(right.statement.step_count)
        .ok_or_else(|| "smt step_count overflow".to_string())?;

    let layout = smt_transition_layout()?;
    let output_config = build_chain_recursion_config()?;
    let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();

    let left_stmt = left.statement.to_base_fields();
    let right_stmt = right.statement.to_base_fields();

    let owner = TrustedPreparedAggregation::<RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>::new_state_transition(
        TrustedPreparedSource::BatchStark { verifier: left.verifier.clone(), proof: &left.proof, statement: &left_stmt },
        TrustedPreparedSource::BatchStark { verifier: right.verifier.clone(), proof: &right.proof, statement: &right_stmt },
        output_config,
        backend,
        ProveNextLayerParams::default(),
        layout,
    )
    .map_err(|e| format!("prepare smt composition: {e:?}"))?;

    let output = owner
        .prove(
            TrustedPreparedInput::BatchStark { proof: &left.proof, statement: &left_stmt },
            TrustedPreparedInput::BatchStark { proof: &right.proof, statement: &right_stmt },
        )
        .map_err(|e| format!("prove smt composition: {e:?}"))?;

    let combined_stmt = SmtUpdateStatement {
        old_root: left.statement.old_root,
        new_root: right.statement.new_root,
        step_count,
    };

    Ok(SmtUpdateProofNode { proof: output.0, statement: combined_stmt, verifier: owner.verifier() })
}

/// Fold a non-empty contiguous sequence of `SmtUpdateProofNode`s into a single O(1) proof.
pub fn fold_smt_update_nodes(mut nodes: Vec<SmtUpdateProofNode>) -> Result<SmtUpdateProofNode, String> {
    if nodes.is_empty() {
        return Err("cannot fold empty smt nodes".into());
    }
    while nodes.len() > 1 {
        let mut next_layer = Vec::with_capacity((nodes.len() + 1) / 2);
        let mut iter = nodes.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                next_layer.push(compose_two_smt_nodes(&left, &right)?);
            } else {
                next_layer.push(left);
            }
        }
        nodes = next_layer;
    }
    Ok(nodes.remove(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_smt::MemStore;

    #[test]
    fn test_native_and_circuit_poseidon2_exact_match() {
        let k = sahyadri_smt::hash_key(b"account-alpha");
        let v = sahyadri_smt::hash_key(b"state-alpha");
        let r = sahyadri_smt::hash_key(b"sibling-beta");

        assert_eq!(sahyadri_smt::hash_leaf(&k, &v), circuit_hash_leaf(&k, &v));
        assert_eq!(sahyadri_smt::hash_branch(&k, &r), circuit_hash_branch(&k, &r));
    }

    #[test]
    fn test_real_smt_multi_write_and_o1_recursive_fold() {
        let prover = SmtUpdateProver::build(16).expect("build smt prover");
        let mut store = MemStore::default();
        let mut root = EMPTY;

        let k1 = sahyadri_smt::hash_key(b"alice");
        let k2 = sahyadri_smt::hash_key(b"bob");
        let v1 = [0x11; 32];
        let v2 = [0x22; 32];
        let v1_new = [0x33; 32];

        // 1. Insert into empty tree
        let (r1, w1) = SmtUpdateWitness::apply_and_capture(&mut store, root, k1, Some(v1)).expect("step 1");
        let n1 = prover.prove(&w1).expect("prove step 1");
        assert_eq!(n1.statement.old_root, root);
        assert_eq!(n1.statement.new_root, r1);
        verify_smt_update_node(&n1).expect("verify step 1");
        root = r1;

        // 2. Insert 2nd key (triggers canonical compressed-leaf split)
        let (r2, w2) = SmtUpdateWitness::apply_and_capture(&mut store, root, k2, Some(v2)).expect("step 2");
        assert!(w2.is_split, "inserting 2nd key must exercise compressed-leaf split");
        let n2 = prover.prove(&w2).expect("prove step 2");
        assert_eq!(n2.statement.old_root, root);
        assert_eq!(n2.statement.new_root, r2);
        verify_smt_update_node(&n2).expect("verify step 2");
        root = r2;

        // 3. In-place update of k1
        let (r3, w3) = SmtUpdateWitness::apply_and_capture(&mut store, root, k1, Some(v1_new)).expect("step 3");
        let n3 = prover.prove(&w3).expect("prove step 3");
        assert_eq!(n3.statement.old_root, root);
        assert_eq!(n3.statement.new_root, r3);
        verify_smt_update_node(&n3).expect("verify step 3");
        root = r3;

        // 4. Delete k2 (triggers canonical compressed-leaf collapse)
        let (r4, w4) = SmtUpdateWitness::apply_and_capture(&mut store, root, k2, None).expect("step 4");
        assert!(w4.is_collapse, "deleting k2 must exercise compressed-leaf collapse");
        let n4 = prover.prove(&w4).expect("prove step 4");
        assert_eq!(n4.statement.old_root, root);
        assert_eq!(n4.statement.new_root, r4);
        verify_smt_update_node(&n4).expect("verify step 4");

        // Fold all 4 real SMT writes into a single O(1) recursive proof
        let folded = fold_smt_update_nodes(vec![n1, n2, n3, n4]).expect("fold 4 smt updates");
        assert_eq!(folded.statement.old_root, EMPTY);
        assert_eq!(folded.statement.new_root, r4);
        assert_eq!(folded.statement.step_count, 4);
        verify_smt_update_node(&folded).expect("verify folded o1 smt proof");
    }
}
