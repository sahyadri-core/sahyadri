//! Fixed-height V32 O(1) verification for recursive chain and DAG-ancestry commitments.
//!
//! SECURITY SCOPE: the current leaf circuit proves canonical header-hash binding,
//! direct-parent hash/link binding, and authenticated append-only DAG membership.
//! It does NOT prove that `header.account_commitment` is the result of executing
//! Sahyadri Account/Crest transactions from the previous state. The account root
//! bytes are included in the hashed header preimage, but no state-transition AIR
//! constrains the transition. Do not describe this module alone as complete block
//! or state validity.
//!
//! Uses `TrustedPreparedAggregation::new_state_transition` with a 14-element endpoint state:
//!   `[order_tag, block_hash[0..8], link[0..4], depth]`
//! The public statement is 29 Goldilocks base elements (start state, end state, step_count).

use p3_circuit::ops::{GoldilocksD2Width8, Poseidon2Config, Poseidon2PermCall, generate_poseidon2_trace, generate_recompose_trace};
use p3_circuit::{Circuit, CircuitBuilder, ExprId, StateTransitionLayout, StatementExport};
use p3_circuit_prover::batch_stark_prover::{
    poseidon2_air_builders_for_configs, recompose_air_builders,
    KeccakF1600AirBuilder, KeccakF1600Preprocessor, KeccakF1600Prover,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor, PreparedCircuitProver,
    RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking,
};
use p3_field::Field;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField64};
use p3_symmetric::Permutation;
use p3_recursion::artifact::{
    ArtifactLimits, CanonicalStatement, ExpectedVerifierArtifact, PortableArtifactExport, PortableArtifactImport, PortableVerifier,
    TypedArtifactVerifier,
};
use p3_recursion::builtin_config::{FriConfigV1, SuiteIdV1, fixed_goldilocks_poseidon2_8, goldilocks_d2_poseidon2_binary};
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
    VerifierLimits,
};

use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::config::{EF, F};
use crate::smt_stark::chain_blob::RecursionConfig;

/// Maximum direct parents per block inside the fixed-capacity leaf circuit.
pub const MAX_CHAIN_PARENTS: usize = 16;

/// Endpoint state width: `[order_tag(1), block_hash(8x u32), link(4), depth(1), state_root(4)]`.
pub const CHAIN_STATE_WIDTH: usize = 18;

/// Full transition statement length: `initial_state(18) || final_state(18) || step_count(1)`.
pub const CHAIN_STATEMENT_LEN: usize = 37;

/// Public inputs for `ChainHeaderStepProver`: 37-field `RecursiveChainStatement` + 2-limb `header.daa_score`.
pub const HEADER_STEP_STATEMENT_LEN: usize = CHAIN_STATEMENT_LEN + 2;

/// Max 8-byte words covered by `parents_by_level` inside `MAX_HEADER_PREIMAGE_BYTES`.
pub const MAX_PARENTS_BY_LEVEL_WORDS: usize = 1275;

/// Integer bit-width bound for `step_count` in `StateTransitionLayout`.
pub const CHAIN_COUNT_BITS: u8 = 32;

/// Maximum canonical serialized header preimage under the current compact-parent
/// encoding: at most 255 levels, at most 255 parent hashes in total, fixed roots
/// and scalar fields, a u64 length prefix, and at most 32 bytes of BlueWork.
/// The consensus header serializer and this bound must be changed together if
/// any of those consensus limits change.
pub const MAX_HEADER_PREIMAGE_BYTES: usize = 10_414;

/// Statement tag for the independently authenticated append-only DAG accumulator.
/// The statement's link_start/link_end fields carry the old/new accumulator roots.
pub const DAG_ACCUMULATOR_ORDER_TAG: u8 = 2;
pub const DAG_ACCUMULATOR_DEPTH: usize = 32;

const DAG_HASH_DOMAIN: [u64; 4] = [
    0x5341_4859_4144_5249, // "SAHYADRI"
    0x4441_475f_4143_4355, // "DAG_ACCU"
    0x4d55_4c41_544f_5231, // "MULATOR1"
    0x0000_0000_0000_0001,
];
const DAG_EMPTY_LEAF_TAG: u64 = 0x454d_5054_595f_4c46; // EMPTY_LF
const DAG_BLOCK_LEAF_TAG: u64 = 0x424c_4f43_4b5f_4c46; // BLOCK_LF
const DAG_NODE_TAG: u64 = 0x4441_475f_4e4f_4445; // DAG_NODE

/// One authenticated membership path for a direct DAG parent. The leaf commits
/// to (append index, block hash, block-link commitment).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagParentMerklePath {
    pub block_hash: [u8; 32],
    pub index: u32,
    pub siblings: Vec<[u8; 32]>,
}

/// Authentication material for one append-only DAG accumulator transition.
/// Parent paths are matched by block_hash, so caller order cannot relabel a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DagAccumulatorWitness {
    /// Native link commitment computed from the current block hash and all direct parent links.
    pub block_link: [u8; 32],
    pub parent_paths: Vec<DagParentMerklePath>,
    /// Merkle siblings for appending the current block at index depth_prev.
    pub insert_siblings: Vec<[u8; 32]>,
}

/// `BlockHash::new()` absorbs SHA3-256("BlockHash") before the canonical header.
pub const BLOCK_HASH_DOMAIN_PREFIX: [u8; 32] = [
    0x40, 0xe2, 0xc9, 0xf7, 0xb9, 0xfe, 0x2e, 0x1c,
    0xd9, 0x50, 0x1e, 0x57, 0xcc, 0x64, 0xb7, 0xaa,
    0xd8, 0xf7, 0xc3, 0xe2, 0x41, 0x36, 0x01, 0x4c,
    0xfc, 0x33, 0x19, 0xb4, 0x7e, 0x44, 0xb4, 0xdf,
];

/// Compute the exact native BlockHash over a canonical serialized header preimage.
pub fn block_hash_from_header_preimage(preimage: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    hasher.update(BLOCK_HASH_DOMAIN_PREFIX);
    hasher.update(preimage);
    hasher.finalize().into()
}

/// Witness for a single selected-chain block step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStepWitness {
    pub order_tag: u8,
    pub block_hash: [u8; 32],
    /// Selected-parent block hash. Must be `None` exactly for the seed step.
    pub block_hash_prev: Option<[u8; 32]>,
    /// `None` for a seed/genesis block (`depth_prev == 0`), `Some(prev_link)` otherwise.
    pub link_prev: Option<[u8; 32]>,
    pub link_new: [u8; 32],
    pub depth_prev: u32,
    pub depth_new: u32,
    /// Links of non-selected (merged) parents in the block's mergeset.
    /// `other_parent_hashes[i]` is the block hash that produced this link.
    pub other_parent_links: Vec<[u8; 32]>,
    pub other_parent_hashes: Vec<[u8; 32]>,
    /// Direct parent hashes in the exact order serialized in header.parents_by_level[0].
    pub direct_parent_hashes: Vec<[u8; 32]>,
    /// Exact canonical byte preimage consumed by BlockHash (domain prefix is added in-circuit).
    pub header_preimage: Vec<u8>,
    /// Prior combined Account+DID SMT root (`EMPTY` on genesis `depth_prev == 0`).
    pub state_root_prev: [u8; 32],
    /// New combined Account+DID SMT root (`EMPTY` on genesis `depth_prev == 0`, else `header.account_commitment`).
    pub state_root_new: [u8; 32],
    /// Required when order_tag == DAG_ACCUMULATOR_ORDER_TAG. This changes the statement
    /// link fields from a selected-chain link to the old/new authenticated DAG roots.
    pub dag_auth: Option<DagAccumulatorWitness>,
}

/// Parse `parents_by_level` in a canonical header preimage and return `(end_word_index, account_commitment, daa_score)`.
pub fn parse_header_preimage_state_fields(preimage: &[u8]) -> Result<(usize, [u8; 32], u64), String> {
    if preimage.len() < 10 {
        return Err(format!("header preimage too short ({} < 10)", preimage.len()));
    }
    let level_count = u64::from_le_bytes(preimage[2..10].try_into().unwrap());
    if level_count > 255 {
        return Err(format!("header parent_level_count {level_count} exceeds u8 range"));
    }
    let mut offset = 10usize;
    for _ in 0..level_count {
        if offset + 8 > preimage.len() {
            return Err("header preimage truncated inside parents_by_level length".into());
        }
        let n = u64::from_le_bytes(preimage[offset..offset + 8].try_into().unwrap()) as usize;
        offset = offset
            .checked_add(8)
            .and_then(|o| o.checked_add(n.checked_mul(32)?))
            .ok_or_else(|| "header parents_by_level offset overflow".to_string())?;
        if offset > preimage.len() {
            return Err("header preimage truncated inside parents_by_level hashes".into());
        }
    }
    let word_end = (offset - 10) / 8;
    if word_end > MAX_PARENTS_BY_LEVEL_WORDS {
        return Err(format!("header parents_by_level words {word_end} exceed {MAX_PARENTS_BY_LEVEL_WORDS}"));
    }
    if offset + 124 > preimage.len() {
        return Err(format!("header preimage too short after parents_by_level (need {}, got {})", offset + 124, preimage.len()));
    }
    let mut account_commitment = [0u8; 32];
    account_commitment.copy_from_slice(&preimage[offset + 64..offset + 96]);
    let daa_score = u64::from_le_bytes(preimage[offset + 116..offset + 124].try_into().unwrap());
    Ok((word_end, account_commitment, daa_score))
}

/// Native Poseidon2 sponge used by the DAG accumulator. Each round replaces the
/// four rate limbs and carries the four capacity limbs forward, matching the
/// circuit's Goldilocks D2 / width-8 absorb helper.
fn dag_poseidon2_sponge(chunks: &[[F; 4]]) -> [F; 4] {
    let permutation = fixed_goldilocks_poseidon2_8();
    let mut state = [F::ZERO; 8];
    for chunk in chunks {
        state[..4].copy_from_slice(chunk);
        permutation.permute_mut(&mut state);
    }
    [state[0], state[1], state[2], state[3]]
}

fn dag_digest_to_bytes(digest: [F; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, field) in digest.into_iter().enumerate() {
        out[index * 8..(index + 1) * 8].copy_from_slice(&field.as_canonical_u64().to_le_bytes());
    }
    out
}

/// Domain-separated leaf commitment to (append index, block hash, block link).
pub fn dag_accumulator_leaf_hash(index: u32, block_hash: &[u8; 32], block_link: &[u8; 32]) -> [u8; 32] {
    let bh = bytes32_to_eight_u32_fields(block_hash);
    let link = bytes32_to_four_fields(block_link);
    let chunks = [
        DAG_HASH_DOMAIN.map(F::from_u64),
        [F::from_u64(DAG_BLOCK_LEAF_TAG), F::from_u64(index as u64), F::ZERO, F::ZERO],
        [bh[0], bh[1], bh[2], bh[3]],
        [bh[4], bh[5], bh[6], bh[7]],
        link,
    ];
    dag_digest_to_bytes(dag_poseidon2_sponge(&chunks))
}

/// Canonical empty leaf used for every unoccupied accumulator position.
pub fn dag_accumulator_empty_leaf() -> [u8; 32] {
    let chunks = [
        DAG_HASH_DOMAIN.map(F::from_u64),
        [F::from_u64(DAG_EMPTY_LEAF_TAG), F::ZERO, F::ZERO, F::ZERO],
        [F::ZERO; 4],
        [F::ZERO; 4],
        [F::ZERO; 4],
    ];
    dag_digest_to_bytes(dag_poseidon2_sponge(&chunks))
}

/// Domain-separated binary node commitment. `level` is bound to prevent
/// cross-level node substitution.
pub fn dag_accumulator_node_hash(level: usize, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let l = bytes32_to_four_fields(left);
    let r = bytes32_to_four_fields(right);
    let chunks = [
        DAG_HASH_DOMAIN.map(F::from_u64),
        [F::from_u64(DAG_NODE_TAG), F::from_u64(level as u64), F::ZERO, F::ZERO],
        l,
        r,
    ];
    dag_digest_to_bytes(dag_poseidon2_sponge(&chunks))
}

/// Empty subtree roots indexed by height: roots[0] is an empty leaf and
/// roots[h+1] = H(h, roots[h], roots[h]).
pub fn dag_accumulator_empty_roots() -> [[u8; 32]; DAG_ACCUMULATOR_DEPTH + 1] {
    static ROOTS: std::sync::OnceLock<[[u8; 32]; DAG_ACCUMULATOR_DEPTH + 1]> = std::sync::OnceLock::new();
    *ROOTS.get_or_init(|| {
        let mut roots = [[0u8; 32]; DAG_ACCUMULATOR_DEPTH + 1];
        roots[0] = dag_accumulator_empty_leaf();
        for level in 0..DAG_ACCUMULATOR_DEPTH {
            roots[level + 1] = dag_accumulator_node_hash(level, &roots[level], &roots[level]);
        }
        roots
    })
}

/// Fixed genesis root for an empty DAG accumulator.
pub fn dag_accumulator_empty_root() -> [u8; 32] {
    dag_accumulator_empty_roots()[DAG_ACCUMULATOR_DEPTH]
}

/// Compute a 32-level sparse Merkle root for a leaf at `index`.
pub fn dag_accumulator_root_from_path(
    mut leaf: [u8; 32],
    index: u32,
    siblings: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if siblings.len() != DAG_ACCUMULATOR_DEPTH {
        return Err(format!(
            "DAG accumulator path must have {} siblings, got {}",
            DAG_ACCUMULATOR_DEPTH, siblings.len()
        ));
    }
    for (level, sibling) in siblings.iter().enumerate() {
        leaf = if ((index >> level) & 1) == 0 {
            dag_accumulator_node_hash(level, &leaf, sibling)
        } else {
            dag_accumulator_node_hash(level, sibling, &leaf)
        };
    }
    Ok(leaf)
}

/// Verify an independently supplied parent membership path.
pub fn dag_accumulator_verify_parent(
    root: &[u8; 32],
    block_hash: &[u8; 32],
    block_link: &[u8; 32],
    index: u32,
    siblings: &[[u8; 32]],
) -> Result<(), String> {
    let leaf = dag_accumulator_leaf_hash(index, block_hash, block_link);
    let computed = dag_accumulator_root_from_path(leaf, index, siblings)?;
    if &computed != root {
        return Err("DAG parent membership proof does not reach the prior accumulator root".into());
    }
    Ok(())
}

/// Circuit counterpart of `dag_accumulator_leaf_hash`. The five absorbs are
/// fixed and domain separated; the returned pair is a 4-base-field digest.
fn dag_accumulator_leaf_hash_circuit(
    builder: &mut CircuitBuilder<EF>,
    index: ExprId,
    block_hash_limbs: &[ExprId],
    link_fields: &[ExprId],
) -> Result<(ExprId, ExprId), String> {
    if block_hash_limbs.len() != 8 || link_fields.len() != 4 {
        return Err("DAG leaf hash requires eight block-hash limbs and four link fields".into());
    }
    let domain0 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[0]), F::from_u64(DAG_HASH_DOMAIN[1]),
    ]).expect("Goldilocks quadratic extension"));
    let domain1 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[2]), F::from_u64(DAG_HASH_DOMAIN[3]),
    ]).expect("Goldilocks quadratic extension"));
    let _ = poseidon2_absorb_two_ef(builder, domain0, domain1, true)?;

    let tag = builder.define_const(EF::from(F::from_u64(DAG_BLOCK_LEAF_TAG)));
    let meta = pack_pair(builder, tag, index, true)?;
    let zero = builder.define_const(EF::ZERO);
    let _ = poseidon2_absorb_two_ef(builder, meta, zero, false)?;

    let bh0 = pack_pair(builder, block_hash_limbs[0], block_hash_limbs[1], true)?;
    let bh1 = pack_pair(builder, block_hash_limbs[2], block_hash_limbs[3], true)?;
    let _ = poseidon2_absorb_two_ef(builder, bh0, bh1, false)?;
    let bh2 = pack_pair(builder, block_hash_limbs[4], block_hash_limbs[5], true)?;
    let bh3 = pack_pair(builder, block_hash_limbs[6], block_hash_limbs[7], true)?;
    let _ = poseidon2_absorb_two_ef(builder, bh2, bh3, false)?;

    let link0 = builder.recompose_base_coeffs_to_ext_via_alu::<F>(&[link_fields[0], link_fields[1]])
        .map_err(|e| format!("DAG leaf link recompose 0: {e:?}"))?;
    let link1 = builder.recompose_base_coeffs_to_ext_via_alu::<F>(&[link_fields[2], link_fields[3]])
        .map_err(|e| format!("DAG leaf link recompose 1: {e:?}"))?;
    poseidon2_absorb_two_ef(builder, link0, link1, false)
}

fn dag_accumulator_node_hash_circuit(
    builder: &mut CircuitBuilder<EF>,
    level: usize,
    left0: ExprId,
    left1: ExprId,
    right0: ExprId,
    right1: ExprId,
) -> Result<(ExprId, ExprId), String> {
    let domain0 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[0]), F::from_u64(DAG_HASH_DOMAIN[1]),
    ]).expect("Goldilocks quadratic extension"));
    let domain1 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[2]), F::from_u64(DAG_HASH_DOMAIN[3]),
    ]).expect("Goldilocks quadratic extension"));
    let _ = poseidon2_absorb_two_ef(builder, domain0, domain1, true)?;

    let tag = builder.define_const(EF::from(F::from_u64(DAG_NODE_TAG)));
    let level = builder.define_const(EF::from(F::from_u64(level as u64)));
    // Native node metadata is one four-field chunk [tag, level, 0, 0].
    // Passing `tag` and `level` as two scalar extension elements would encode
    // [tag, 0, level, 0], which gives the circuit a different node hash.
    // Pack the two base-field coefficients into the first extension element.
    let metadata = pack_pair(builder, tag, level, true)?;
    let zero = builder.define_const(EF::ZERO);
    let _ = poseidon2_absorb_two_ef(builder, metadata, zero, false)?;
    let _ = poseidon2_absorb_two_ef(builder, left0, left1, false)?;
    poseidon2_absorb_two_ef(builder, right0, right1, false)
}

fn dag_accumulator_empty_leaf_circuit(builder: &mut CircuitBuilder<EF>) -> Result<(ExprId, ExprId), String> {
    let domain0 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[0]), F::from_u64(DAG_HASH_DOMAIN[1]),
    ]).expect("Goldilocks quadratic extension"));
    let domain1 = builder.define_const(EF::from_basis_coefficients_slice(&[
        F::from_u64(DAG_HASH_DOMAIN[2]), F::from_u64(DAG_HASH_DOMAIN[3]),
    ]).expect("Goldilocks quadratic extension"));
    let _ = poseidon2_absorb_two_ef(builder, domain0, domain1, true)?;
    let tag = builder.define_const(EF::from(F::from_u64(DAG_EMPTY_LEAF_TAG)));
    let zero = builder.define_const(EF::ZERO);
    let _ = poseidon2_absorb_two_ef(builder, tag, zero, false)?;
    let _ = poseidon2_absorb_two_ef(builder, zero, zero, false)?;
    let _ = poseidon2_absorb_two_ef(builder, zero, zero, false)?;
    poseidon2_absorb_two_ef(builder, zero, zero, false)
}

/// Public statement exposed by any leaf or folded fixed-height O(1) chain/DAG-ancestry proof.
///
/// This statement commits to the block-hash and DAG-accumulator endpoints. It
/// contains no Account/Crest state-root transition relation; that validity must
/// be supplied by a separately proven transition circuit before claiming full
/// block-state validity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecursiveChainStatement {
    pub order_tag: u8,
    pub block_hash_start: Option<[u8; 32]>,
    pub link_start: Option<[u8; 32]>,
    pub depth_start: u32,
    pub state_root_start: [u8; 32],
    pub block_hash_end: [u8; 32],
    pub link_end: [u8; 32],
    pub depth_end: u32,
    pub state_root_end: [u8; 32],
    pub step_count: u32,
}

impl RecursiveChainStatement {
    pub fn from_witness(w: &ChainStepWitness) -> Self {
        Self {
            order_tag: w.order_tag,
            block_hash_start: w.block_hash_prev,
            link_start: w.link_prev,
            depth_start: w.depth_prev,
            state_root_start: w.state_root_prev,
            block_hash_end: w.block_hash,
            link_end: w.link_new,
            depth_end: w.depth_new,
            state_root_end: w.state_root_new,
            step_count: 1,
        }
    }

    pub fn to_base_fields(&self) -> [F; CHAIN_STATEMENT_LEN] {
        let start_hash = self.block_hash_start.as_ref().map(bytes32_to_eight_u32_fields).unwrap_or([F::ZERO; 8]);
        let start_link = self.link_start.as_ref().map(bytes32_to_four_fields).unwrap_or([F::ZERO; 4]);
        let start_state = bytes32_to_four_fields(&self.state_root_start);
        let end_hash = bytes32_to_eight_u32_fields(&self.block_hash_end);
        let end_link = bytes32_to_four_fields(&self.link_end);
        let end_state = bytes32_to_four_fields(&self.state_root_end);
        let tag = F::from_u64(self.order_tag as u64);

        [
            tag,
            start_hash[0], start_hash[1], start_hash[2], start_hash[3],
            start_hash[4], start_hash[5], start_hash[6], start_hash[7],
            start_link[0], start_link[1], start_link[2], start_link[3],
            F::from_u64(self.depth_start as u64),
            start_state[0], start_state[1], start_state[2], start_state[3],
            tag,
            end_hash[0], end_hash[1], end_hash[2], end_hash[3],
            end_hash[4], end_hash[5], end_hash[6], end_hash[7],
            end_link[0], end_link[1], end_link[2], end_link[3],
            F::from_u64(self.depth_end as u64),
            end_state[0], end_state[1], end_state[2], end_state[3],
            F::from_u64(self.step_count as u64),
        ]
    }

    /// Reject any link containing a 64-bit limb >= Goldilocks prime p.
    pub fn validate_canonical(&self) -> Result<(), String> {
        let check_canonical = |bytes: &[u8; 32], name: &str| -> Result<(), String> {
            const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;
            for i in 0..4 {
                let limb = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
                if limb >= GOLDILOCKS_P {
                    return Err(format!("non-canonical {name} limb {i}: {limb:#x} >= p"));
                }
            }
            Ok(())
        };
        if self.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
            if self.step_count == 0 {
                if self.depth_end != self.depth_start
                    || self.block_hash_start != Some(self.block_hash_end)
                    || self.link_start != Some(self.link_end)
                    || self.state_root_start != self.state_root_end
                {
                    return Err("DAG accumulator identity statement changed its endpoint".into());
                }
            } else {
                let expected_depth = self.depth_start.checked_add(self.step_count)
                    .ok_or_else(|| "DAG accumulator count overflow".to_string())?;
                if self.depth_end != expected_depth {
                    return Err("DAG accumulator depth/step_count mismatch".into());
                }
                if self.depth_start == 0 {
                    if self.block_hash_start.is_some() || self.link_start != Some(dag_accumulator_empty_root()) {
                        return Err("DAG accumulator genesis must start at the canonical empty root".into());
                    }
                } else if self.block_hash_start.is_none() || self.link_start.is_none() {
                    return Err("non-genesis DAG accumulator statement must include prior tip and root".into());
                }
            }
        } else if self.step_count == 0 {
            // A zero-step statement is valid only as an identity transition
            // at an already-established, non-genesis endpoint.
            if self.depth_start == 0
                || self.depth_end != self.depth_start
                || self.block_hash_start != Some(self.block_hash_end)
                || self.link_start != Some(self.link_end)
                || self.state_root_start != self.state_root_end
            {
                return Err("zero-step statement is not a canonical identity transition".into());
            }
        } else {
            let expected_depth =
                self.depth_start.checked_add(self.step_count).ok_or_else(|| "chain statement depth overflow".to_string())?;

            if self.depth_end != expected_depth {
                return Err("chain statement depth/step_count mismatch".into());
            }

            match (self.depth_start, self.block_hash_start, self.link_start) {
                (0, None, None) => {}
                (0, _, _) => {
                    return Err("genesis statement must have zero/absent start hash and link".into());
                }
                (_, Some(_), Some(_)) => {}
                _ => {
                    return Err("non-genesis statement must include start block hash and link".into());
                }
            }
        }
        if let Some(ref start) = self.block_hash_start {
            let _ = bytes32_to_eight_u32_fields(start);
        }
        if let Some(ref start) = self.link_start {
            check_canonical(start, "link_start")?;
        }
        check_canonical(&self.link_end, "link_end")?;
        check_canonical(&self.state_root_start, "state_root_start")?;
        check_canonical(&self.state_root_end, "state_root_end")?;
        if self.step_count > 0 && self.depth_start == 0 && self.state_root_start != [0u8; 32] {
            return Err("genesis chain statement must start at EMPTY state_root".into());
        }
        Ok(())
    }

    /// Canonical little-endian u64 encoding (29 * 8 = 232 bytes) for `PortableVerifier`.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate_canonical()?;
        Ok(self.to_base_fields().into_iter().flat_map(|f| f.as_canonical_u64().to_le_bytes()).collect())
    }
}

/// A verified recursive chain proof paired with its statement and circuit verifier.
pub struct ChainProofNode {
    pub proof: BatchStarkProof<RecursionConfig>,
    pub statement: RecursiveChainStatement,
    pub verifier: CircuitVerifier<RecursionConfig>,
}

/// Portable wire payload for an O(1) chain proof.
///
/// Intentionally omits the verifier artifact: peers MUST verify against a locally
/// pinned trusted verifier identity (`ExpectedVerifierArtifact`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProofWire {
    pub statement: RecursiveChainStatement,
    pub proof_artifact: Vec<u8>,
}

impl ChainProofWire {
    pub fn to_bytes(&self) -> Vec<u8> {
        bincode::serialize(self).expect("chain proof wire serialize")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        bincode::deserialize(bytes).map_err(|e| format!("chain proof wire deser: {e}"))
    }

    /// Verify this wire proof against a locally pinned trusted verifier artifact.
    pub fn verify_against_pinned(&self, trusted_verifier_artifact: &[u8]) -> Result<(), String> {
        self.verify_with_candidate_verifier(trusted_verifier_artifact, trusted_verifier_artifact)
    }

    /// Verify a peer-supplied candidate verifier artifact strictly against a local pin,
    /// then verify the proof artifact and canonical statement.
    pub fn verify_with_candidate_verifier(
        &self,
        candidate_verifier_artifact: &[u8],
        expected_verifier_pin: &[u8],
    ) -> Result<(), String> {
        let limits = ArtifactLimits::default();
        let portable = PortableVerifier::decode(
            candidate_verifier_artifact,
            ExpectedVerifierArtifact::from_trusted_bytes(expected_verifier_pin),
            limits,
        )
        .map_err(|e| format!("pinned verifier decode failed: {e}"))?;

        let stmt_bytes = self.statement.to_canonical_bytes()?;
        portable
            .verify_encoded(&self.proof_artifact, CanonicalStatement::new(&stmt_bytes, CHAIN_STATEMENT_LEN))
            .map_err(|e| format!("pinned proof verify failed: {e}"))
    }
}

impl ChainProofNode {
    /// O(1) verification of this single proof against its claimed statement.
    pub fn verify(&self) -> Result<(), String> {
        self.statement.validate_canonical()?;
        let expected = self.statement.to_base_fields();
        self.verifier.verify(&self.proof, &expected).map_err(|e| format!("chain proof verify failed: {e:?}"))
    }

    /// Export the canonical verifier artifact bytes to pin on verifiers / light clients.
    pub fn export_verifier_artifact(&self) -> Result<Vec<u8>, String> {
        self.verifier.encode_verifier_artifact(ArtifactLimits::default()).map_err(|e| format!("encode verifier artifact: {e}"))
    }

    /// Encode this node's statement and proof into the portable wire format.
    pub fn to_wire(&self) -> Result<ChainProofWire, String> {
        self.statement.validate_canonical()?;
        let proof_artifact = self
            .verifier
            .encode_proof_artifact(&self.proof, ArtifactLimits::default())
            .map_err(|e| format!("encode proof artifact: {e}"))?;
        Ok(ChainProofWire { statement: self.statement.clone(), proof_artifact })
    }
}

// ── Restart-safe incremental root archive (V4) ───────────────────────────────
// This stores the current root proof together with the exact verifier artifact
// needed to import it after restart. It does NOT claim that the verifier pin is
// invariant across chain lengths; that requires a separate recursive fixed-point.

const CHAIN_PROOF_ARCHIVE_MAGIC: &[u8; 8] = b"SAHYRCP1";
const CHAIN_PROOF_ARCHIVE_VERSION: u16 = 1;

/// Quick discriminator for coexistence with legacy `ChainProofBlob` bytes.
pub fn is_chain_proof_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(CHAIN_PROOF_ARCHIVE_MAGIC)
}

/// Restart-safe internal representation of the current recursive chain root.
///
/// Unlike `ChainProofWire`, this archive includes the verifier artifact. Keep it
/// local to node storage; peers/light clients should receive `wire` and verify it
/// against their independently pinned verifier identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProofArchive {
    pub format_version: u16,
    pub wire: ChainProofWire,
    pub verifier_artifact: Vec<u8>,
}

impl ChainProofArchive {
    pub fn from_node(node: &ChainProofNode) -> Result<Self, String> {
        let archive = Self {
            format_version: CHAIN_PROOF_ARCHIVE_VERSION,
            wire: node.to_wire()?,
            verifier_artifact: node.export_verifier_artifact()?,
        };
        archive.validate_envelope()?;
        Ok(archive)
    }

    pub fn validate_envelope(&self) -> Result<(), String> {
        if self.format_version != CHAIN_PROOF_ARCHIVE_VERSION {
            return Err(format!("unsupported chain proof archive version: {}", self.format_version));
        }
        if self.verifier_artifact.is_empty() || self.wire.proof_artifact.is_empty() {
            return Err("chain proof archive is missing verifier or proof bytes".into());
        }
        self.wire.statement.validate_canonical()?;
        Ok(())
    }

    /// Verify using an independently provisioned verifier pin.
    pub fn verify_with_trusted_pin(&self, trusted_verifier_pin: &[u8]) -> Result<(), String> {
        self.validate_envelope()?;
        if self.verifier_artifact.as_slice() != trusted_verifier_pin {
            return Err("archive verifier artifact does not match the independently trusted pin".into());
        }
        self.wire.verify_against_pinned(trusted_verifier_pin)
    }

    /// Check self-consistency using the pin stored beside the proof. This is useful
    /// immediately after local proving, but is NOT an independent trust check.
    pub fn verify_self_consistency(&self) -> Result<(), String> {
        self.verify_with_trusted_pin(&self.verifier_artifact)
    }

    /// Binary-safe, versioned storage envelope. The magic prevents legacy
    /// `ChainProofBlob` bincode data from being mistaken for this format.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate_envelope()?;
        let body = bincode::serialize(self).map_err(|e| format!("serialize chain proof archive: {e}"))?;
        let mut bytes = Vec::with_capacity(CHAIN_PROOF_ARCHIVE_MAGIC.len() + body.len());
        bytes.extend_from_slice(CHAIN_PROOF_ARCHIVE_MAGIC);
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if !bytes.starts_with(CHAIN_PROOF_ARCHIVE_MAGIC) {
            return Err("chain proof archive magic mismatch (legacy or unknown format)".into());
        }
        let archive: Self = bincode::deserialize(&bytes[CHAIN_PROOF_ARCHIVE_MAGIC.len()..])
            .map_err(|e| format!("deserialize chain proof archive: {e}"))?;
        archive.validate_envelope()?;
        Ok(archive)
    }

    /// Append one already-proven leaf/segment to this root. The prior root is
    /// imported under its stored verifier authority, so this works after restart.
    pub fn append_segment(
        &self,
        segment: &ChainProofNode,
        expected_previous_verifier_pin: &[u8],
        expected_leaf_verifier_pin: &[u8],
    ) -> Result<Self, String> {
        append_chain_proof_archive(self, segment, expected_previous_verifier_pin, expected_leaf_verifier_pin)
    }
}

/// Independently verify a complete DAG-accumulator proof against a verifier
/// pin provisioned outside the archive. Returns the authenticated final root
/// and leaf count after checking the canonical empty-root starting statement.
pub fn verify_dag_accumulator_archive_and_extract_with_pin(
    archive_bytes: &[u8],
    trusted_verifier_pin: &[u8],
    expected_block_hash: [u8; 32],
) -> Result<([u8; 32], u32), String> {
    let archive = ChainProofArchive::from_bytes(archive_bytes)?;
    archive.verify_with_trusted_pin(trusted_verifier_pin)?;
    let statement = &archive.wire.statement;
    if statement.order_tag != DAG_ACCUMULATOR_ORDER_TAG
        || statement.depth_start != 0
        || statement.block_hash_start.is_some()
        || statement.link_start != Some(dag_accumulator_empty_root())
        || statement.block_hash_end != expected_block_hash
        || statement.depth_end != statement.step_count
        || statement.depth_end == 0
    {
        return Err("DAG accumulator proof does not start at the canonical empty root or end at the expected block".into());
    }
    Ok((statement.link_end, statement.depth_end))
}

/// Independently verify a complete DAG-accumulator proof against a verifier
/// pin provisioned outside the archive and caller-expected final metadata.
pub fn verify_dag_accumulator_archive_with_pin(
    archive_bytes: &[u8],
    trusted_verifier_pin: &[u8],
    expected_block_hash: [u8; 32],
    expected_accumulator_root: [u8; 32],
    expected_count: u32,
) -> Result<(), String> {
    let (root, count) = verify_dag_accumulator_archive_and_extract_with_pin(
        archive_bytes,
        trusted_verifier_pin,
        expected_block_hash,
    )?;
    if root != expected_accumulator_root || count != expected_count {
        return Err("DAG accumulator root/count differs from caller-expected metadata".into());
    }
    Ok(())
}

// ── Restart-safe binary frontier archive (V2) ────────────────────────────────
//
// SAHYRCP1 stores one rolling root. SAHYRCP2 stores the bounded binary frontier:
// slot i contains one authenticated segment of exactly 2^i real chain steps.
//
// Every slot remains independently importable after restart through its own
// verifier artifact. The frontier archive is node-local; peer wire payloads
// continue to use ChainProofWire and an independently pinned verifier.

const CHAIN_PROOF_FRONTIER_ARCHIVE_MAGIC: &[u8; 8] = b"SAHYRCP2";
const CHAIN_PROOF_FRONTIER_ARCHIVE_VERSION: u16 = 2;

pub fn is_chain_proof_frontier_archive(bytes: &[u8]) -> bool {
    bytes.starts_with(CHAIN_PROOF_FRONTIER_ARCHIVE_MAGIC)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProofFrontierArchive {
    format_version: u16,
    step_count: u32,
    slots: Vec<Option<ChainProofArchive>>,
}

impl ChainProofFrontierArchive {
    pub fn new() -> Self {
        Self {
            format_version: CHAIN_PROOF_FRONTIER_ARCHIVE_VERSION,
            step_count: 0,
            slots: (0..CHAIN_FRONTIER_LEVELS).map(|_| None).collect(),
        }
    }

    pub fn step_count(&self) -> u32 {
        self.step_count
    }

    pub fn occupied_slots(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    /// Read-only view for node-side manifest persistence.
    pub fn slot_archives(&self) -> &[Option<ChainProofArchive>] {
        &self.slots
    }

    /// Rebuild the frontier from restored immutable segment archives.
    pub fn from_slot_archives(step_count: u32, slots: Vec<Option<ChainProofArchive>>) -> Result<Self, String> {
        let archive = Self { format_version: CHAIN_PROOF_FRONTIER_ARCHIVE_VERSION, step_count, slots };
        archive.validate_envelope()?;
        Ok(archive)
    }

    /// The lowest occupied slot is the most recent segment and therefore
    /// contains the current frontier tip.
    pub fn tip_statement(&self) -> Option<&RecursiveChainStatement> {
        self.slots.iter().find_map(|slot| slot.as_ref().map(|archive| &archive.wire.statement))
    }

    /// Structural validation only. Cryptographic proof checks are performed
    /// by verify_self_consistency() or while importing a slot for composition.
    pub fn validate_envelope(&self) -> Result<(), String> {
        if self.format_version != CHAIN_PROOF_FRONTIER_ARCHIVE_VERSION {
            return Err(format!("unsupported chain proof frontier archive version: {}", self.format_version));
        }

        if self.slots.len() != CHAIN_FRONTIER_LEVELS {
            return Err(format!("frontier archive must contain exactly {} slots, got {}", CHAIN_FRONTIER_LEVELS, self.slots.len()));
        }

        let occupied = self.occupied_slots();

        if self.step_count == 0 {
            if occupied != 0 {
                return Err("empty frontier has occupied slots".into());
            }
            return Ok(());
        }

        if occupied == 0 {
            return Err("non-empty frontier has no occupied slots".into());
        }

        let mut cursor = 0u64;
        let mut previous: Option<&RecursiveChainStatement> = None;

        // Higher slots are older segments. Validate them first so the
        // accumulated cursor follows the selected-chain order.
        for (level, slot) in self.slots.iter().enumerate().rev() {
            let Some(archive) = slot else {
                continue;
            };

            archive.validate_envelope()?;

            let statement = &archive.wire.statement;
            statement.validate_canonical()?;

            let expected_steps = 1u64 << level;
            let expected_end = cursor.checked_add(expected_steps).ok_or_else(|| "frontier archive position overflow".to_string())?;

            if u64::from(statement.step_count) != expected_steps {
                return Err(format!("frontier slot {} contains {} steps; expected {}", level, statement.step_count, expected_steps));
            }

            if u64::from(statement.depth_start) != cursor || u64::from(statement.depth_end) != expected_end {
                return Err(format!(
                    "frontier slot {} has depth range [{}, {}], expected [{}, {}]",
                    level, statement.depth_start, statement.depth_end, cursor, expected_end
                ));
            }

            if let Some(left) = previous {
                check_statement_contiguous(left, statement)?;
            } else if cursor == 0 {
                let valid_start = if statement.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
                    statement.depth_start == 0
                        && statement.block_hash_start.is_none()
                        && statement.link_start == Some(dag_accumulator_empty_root())
                } else {
                    statement.depth_start == 0
                        && statement.block_hash_start.is_none()
                        && statement.link_start.is_none()
                };
                if !valid_start {
                    return Err("oldest frontier segment does not start at its canonical genesis boundary".into());
                }
            }

            previous = Some(statement);
            cursor = expected_end;
        }

        if cursor != u64::from(self.step_count) {
            return Err(format!("frontier slots cover {} steps; archive declares {}", cursor, self.step_count));
        }

        Ok(())
    }

    /// Verify every occupied slot using the verifier artifact stored with it.
    ///
    /// This checks local proof self-consistency, not an independently provisioned
    /// network trust anchor. Consensus/light-client verification must still use
    /// a verifier pin provisioned independently of this local archive.
    pub fn verify_self_consistency(&self) -> Result<(), String> {
        self.validate_envelope()?;

        for (level, slot) in self.slots.iter().enumerate() {
            if let Some(archive) = slot {
                archive.verify_self_consistency().map_err(|e| format!("frontier slot {} proof verification failed: {}", level, e))?;
            }
        }

        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate_envelope()?;

        let body = bincode::serialize(self).map_err(|e| format!("serialize chain proof frontier archive: {e}"))?;

        let mut bytes = Vec::with_capacity(CHAIN_PROOF_FRONTIER_ARCHIVE_MAGIC.len() + body.len());
        bytes.extend_from_slice(CHAIN_PROOF_FRONTIER_ARCHIVE_MAGIC);
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if !is_chain_proof_frontier_archive(bytes) {
            return Err("chain proof frontier archive magic mismatch".into());
        }

        let archive: Self = bincode::deserialize(&bytes[CHAIN_PROOF_FRONTIER_ARCHIVE_MAGIC.len()..])
            .map_err(|e| format!("deserialize chain proof frontier archive: {e}"))?;

        archive.validate_envelope()?;
        Ok(archive)
    }

    /// Append one newly-proven leaf. The operation is transactional:
    /// the original frontier is unchanged if a carry or proof import fails.
    pub fn append_node(&mut self, node: &ChainProofNode) -> Result<(), String> {
        let mut candidate = self.clone();
        candidate.append_node_inner(node)?;
        candidate.validate_envelope()?;
        *self = candidate;
        Ok(())
    }

    fn append_node_inner(&mut self, node: &ChainProofNode) -> Result<(), String> {
        self.validate_envelope()?;
        node.statement.validate_canonical()?;

        if node.statement.step_count != 1 {
            return Err("frontier archive append requires exactly one leaf step".into());
        }

        if node.statement.depth_start != self.step_count {
            return Err(format!(
                "frontier archive depth discontinuity: expected {}, got {}",
                self.step_count, node.statement.depth_start
            ));
        }

        if let Some(previous) = self.tip_statement() {
            check_statement_contiguous(previous, &node.statement)?;
        } else {
            let valid_start = if node.statement.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
                node.statement.depth_start == 0
                    && node.statement.block_hash_start.is_none()
                    && node.statement.link_start == Some(dag_accumulator_empty_root())
            } else {
                node.statement.depth_start == 0
                    && node.statement.block_hash_start.is_none()
                    && node.statement.link_start.is_none()
            };
            if !valid_start {
                return Err("first frontier archive leaf must start at its canonical genesis boundary".into());
            }
        }

        let next_count = self.step_count.checked_add(1).ok_or_else(|| "frontier archive step count overflow".to_string())?;

        node.verify().map_err(|e| format!("frontier archive leaf verification failed: {e}"))?;

        let mut carry = ChainProofArchive::from_node(node)?;

        for level in 0..CHAIN_FRONTIER_LEVELS {
            if let Some(left) = self.slots[level].take() {
                let expected_steps = 1u64 << level;

                if u64::from(left.wire.statement.step_count) != expected_steps
                    || u64::from(carry.wire.statement.step_count) != expected_steps
                {
                    return Err(format!("frontier archive carry at level {} has non-canonical segment sizes", level));
                }

                carry = compose_chain_proof_archives(&left, &carry)
                    .map_err(|e| format!("frontier archive carry failed at level {}: {}", level, e))?;
            } else {
                self.slots[level] = Some(carry);
                self.step_count = next_count;
                return Ok(());
            }
        }

        Err("frontier archive capacity exhausted at the u32 step-count boundary".into())
    }
    /// Build a canonical 32-level root from the persisted frontier.
    ///
    /// The resulting archive uses the same SAHYRCP1 wire envelope as the
    /// existing peer-facing chain proof, but its verifier is the fixed V32
    /// verifier. Identity padding contributes zero real chain steps.
    pub fn finalize_fixed_height(&self, prover: &ChainStepProver) -> Result<ChainProofArchive, String> {
        self.finalize_fixed_height_with_identity(|tip| {
            prover.prove_identity_with_state(tip.order_tag, tip.block_hash_end, tip.link_end, tip.depth_end, tip.state_root_end)
        })
    }

    pub fn finalize_fixed_height_with_identity<FId>(&self, make_identity: FId) -> Result<ChainProofArchive, String>
    where
        FId: Fn(&RecursiveChainStatement) -> Result<ChainProofNode, String>,
    {
        const HEIGHT: usize = CHAIN_FRONTIER_LEVELS;

        self.validate_envelope()?;
        self.verify_self_consistency()?;

        let expected_steps = self.step_count;
        if expected_steps == 0 {
            return Err("cannot finalize an empty V32 frontier".into());
        }

        let tip = self.tip_statement().cloned().ok_or_else(|| "non-empty V32 frontier has no tip".to_string())?;
        tip.validate_canonical()?;

        if tip.depth_end != expected_steps {
            return Err(format!("V32 frontier tip depth/count mismatch: depth={}, count={}", tip.depth_end, expected_steps));
        }

        let capacity = 1u64 << HEIGHT;
        if u64::from(expected_steps) > capacity {
            return Err(format!("chain length {} exceeds V32 capacity {}", expected_steps, capacity));
        }

        let padding_levels = fixed_height_padding_levels(expected_steps, HEIGHT)?;

        // Extract real segments oldest-to-newest, preserving their tree levels.
        let mut real_segments: Vec<(u64, usize, ChainProofArchive)> = Vec::new();
        let mut real_cursor = 0u64;

        for (level, slot) in self.slots.iter().enumerate().rev() {
            let Some(archive) = slot.as_ref() else {
                continue;
            };

            if level >= HEIGHT {
                return Err(format!("frontier slot {} exceeds V32 height", level));
            }

            let segment_size = 1u64 << level;
            if real_cursor % segment_size != 0 {
                return Err(format!("frontier segment at level {} is unaligned", level));
            }

            archive.validate_envelope()?;
            if u64::from(archive.wire.statement.step_count) != segment_size {
                return Err(format!(
                    "frontier slot {} contains {} steps; expected {}",
                    level, archive.wire.statement.step_count, segment_size
                ));
            }

            real_segments.push((real_cursor, level, archive.clone()));
            real_cursor = real_cursor.checked_add(segment_size).ok_or_else(|| "V32 real-segment cursor overflow".to_string())?;
        }

        if real_cursor != u64::from(expected_steps) {
            return Err(format!("V32 real frontier covers {} steps; expected {}", real_cursor, expected_steps));
        }

        // Build identity proof levels 0..=32. Level 32 supplies an independently
        // derived expected verifier artifact for the final root itself.
        // All identity statements remain at the current tip endpoint and have
        // step_count == 0.
        let max_real_level = real_segments.iter().map(|(_, level, _)| *level).max().unwrap_or(0);
        let max_padding_level = padding_levels.iter().copied().max().unwrap_or(0);
        let max_identity_level = max_real_level.max(max_padding_level).max(HEIGHT);

        // Release prepared composers retained by real-block proving before
        // constructing the expensive unified identity proof.
        clear_unified_binder_cache();
        crate::account_state_circuit::clear_state_compose_cache();
        clear_archive_compose_cache();

        let identity_leaf = make_identity(&tip)
            .map_err(|e| format!("prove V32 identity leaf: {e}"))?;

        // The identity leaf is now self-contained; release its preparation
        // caches before building the fixed-height identity ladder.
        clear_unified_binder_cache();
        crate::account_state_circuit::clear_state_compose_cache();

        let mut identity_nodes = Vec::<ChainProofArchive>::with_capacity(max_identity_level + 1);
        identity_nodes.push(ChainProofArchive::from_node(&identity_leaf)?);

        for level in 0..max_identity_level {
            let previous = &identity_nodes[level];
            let next = compose_chain_proof_archives(previous, previous)
                .map_err(|e| format!("compose V32 identity level {}: {e}", level + 1))?;

            let statement = &next.wire.statement;
            if statement.step_count != 0
                || statement.depth_start != tip.depth_end
                || statement.depth_end != tip.depth_end
                || statement.block_hash_start != Some(tip.block_hash_end)
                || statement.block_hash_end != tip.block_hash_end
                || statement.link_start != Some(tip.link_end)
                || statement.link_end != tip.link_end
            {
                return Err(format!("V32 identity segment level {} changed its endpoint", level + 1));
            }

            identity_nodes.push(next);
        }

        let identity_pins: Vec<Vec<u8>> = identity_nodes.iter().map(|archive| archive.verifier_artifact.clone()).collect();
        for (l, pin) in identity_pins.iter().enumerate().take(4) {
            eprintln!("[pin-diag] identity_pin[{}]={}", l, pin_tag(pin));
        }
        for (st, lv, a) in real_segments.iter() {
            eprintln!("[pin-diag] real_segment start={} level={} verifier={}", st, lv, pin_tag(&a.verifier_artifact));
        }
        let mut reusable_identity_nodes: Vec<Option<ChainProofArchive>> = identity_nodes.into_iter().map(Some).collect();

        let mut stack: Vec<(u64, usize, ChainProofArchive)> = Vec::new();

        for (start, level, segment) in real_segments {
            push_fixed_height_archive_segment(&mut stack, start, level, segment, &identity_pins, HEIGHT)?;
        }

        let mut padding_cursor = u64::from(expected_steps);
        for level in padding_levels {
            let identity = reusable_identity_nodes
                .get_mut(level)
                .and_then(Option::take)
                .ok_or_else(|| format!("V32 identity padding segment {} missing/reused", level))?;

            push_fixed_height_archive_segment(&mut stack, padding_cursor, level, identity, &identity_pins, HEIGHT)?;

            padding_cursor = padding_cursor.checked_add(1u64 << level).ok_or_else(|| "V32 padding cursor overflow".to_string())?;
        }

        if padding_cursor != capacity {
            return Err(format!("V32 padding ended at {}, expected {}", padding_cursor, capacity));
        }

        if stack.len() != 1 {
            return Err(format!("V32 tree has {} residual segments", stack.len()));
        }

        let (root_start, root_level, root) = stack.pop().ok_or_else(|| "V32 root stack unexpectedly empty".to_string())?;

        if root_start != 0 || root_level != HEIGHT {
            return Err(format!("V32 root position/level is ({}, {}), expected (0, {})", root_start, root_level, HEIGHT));
        }

        let statement = &root.wire.statement;
        let expected_root_link_start = if statement.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
            Some(dag_accumulator_empty_root())
        } else {
            None
        };
        if statement.step_count != expected_steps
            || statement.depth_start != 0
            || statement.block_hash_start.is_some()
            || statement.link_start != expected_root_link_start
            || statement.block_hash_end != tip.block_hash_end
            || statement.link_end != tip.link_end
            || statement.depth_end != tip.depth_end
        {
            return Err("V32 fixed-height root changed the real-chain statement".into());
        }

        // This comparison pins the output to the verifier obtained by composing
        // two canonical level-31 identity verifiers. It detects an unexpected
        // verifier-shape change before the root is persisted or served.
        let canonical_v32_pin =
            identity_pins.get(HEIGHT).ok_or_else(|| "canonical V32 verifier pin was not constructed".to_string())?;
        if &root.verifier_artifact != canonical_v32_pin {
            return Err("fixed-height output does not match canonical V32 verifier identity".into());
        }

        root.validate_envelope()?;
        root.verify_self_consistency()?;
        Ok(root)
    }
}

impl Default for ChainProofFrontierArchive {
    fn default() -> Self {
        Self::new()
    }
}

/// Import two archived proofs under their stored verifier identities and
/// compose them into one native recursive proof. The returned archive is
/// independently importable after another restart.
type ArchivePairProver = Box<
    dyn Fn(
        TrustedPreparedInput<'_, RecursionConfig>,
        TrustedPreparedInput<'_, RecursionConfig>,
    ) -> Result<BatchStarkProof<RecursionConfig>, String>,
>;

thread_local! {
    static ARCHIVE_COMPOSE_CACHE: std::cell::RefCell<
        Option<(Vec<u8>, Vec<u8>, CircuitVerifier<RecursionConfig>, ArchivePairProver)>,
    > = std::cell::RefCell::new(None);
}

pub fn clear_archive_compose_cache() {
    ARCHIVE_COMPOSE_CACHE.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

fn compose_chain_proof_archives(left: &ChainProofArchive, right: &ChainProofArchive) -> Result<ChainProofArchive, String> {
    left.validate_envelope()?;
    right.validate_envelope()?;

    check_statement_contiguous(&left.wire.statement, &right.wire.statement)?;

    let left_statement_bytes = left.wire.statement.to_canonical_bytes()?;
    let right_statement_bytes = right.wire.statement.to_canonical_bytes()?;

    let left_typed_verifier = <TypedArtifactVerifier<RecursionConfig> as PortableArtifactImport>::decode_with_config(
        build_chain_recursion_config()?,
        &left.verifier_artifact,
        ExpectedVerifierArtifact::from_trusted_bytes(&left.verifier_artifact),
        ArtifactLimits::default(),
    )
    .map_err(|e| format!("import left frontier verifier: {e}"))?;

    let left_imported = left_typed_verifier
        .import_proof(&left.wire.proof_artifact, CanonicalStatement::new(&left_statement_bytes, CHAIN_STATEMENT_LEN))
        .map_err(|e| format!("import left frontier proof: {e}"))?;

    let right_typed_verifier = <TypedArtifactVerifier<RecursionConfig> as PortableArtifactImport>::decode_with_config(
        build_chain_recursion_config()?,
        &right.verifier_artifact,
        ExpectedVerifierArtifact::from_trusted_bytes(&right.verifier_artifact),
        ArtifactLimits::default(),
    )
    .map_err(|e| format!("import right frontier verifier: {e}"))?;

    let right_imported = right_typed_verifier
        .import_proof(&right.wire.proof_artifact, CanonicalStatement::new(&right_statement_bytes, CHAIN_STATEMENT_LEN))
        .map_err(|e| format!("import right frontier proof: {e}"))?;

    let layout = chain_transition_layout()?;
    let output_config = build_chain_recursion_config()?;
    let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();



    let (proof, verifier) = ARCHIVE_COMPOSE_CACHE.with(|cell| -> Result<(BatchStarkProof<RecursionConfig>, CircuitVerifier<RecursionConfig>), String> {
        let mut cache = cell.borrow_mut();
        let hit = cache
            .as_ref()
            .map(|(lk, rk, _, _)| *lk == left.verifier_artifact && *rk == right.verifier_artifact)
            .unwrap_or(false);
        if !hit {
            *cache = None;
            let owner = TrustedPreparedAggregation::<RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>::new_state_transition(
                left_imported.as_source(),
                right_imported.as_source(),
                output_config,
                backend,
                ProveNextLayerParams::default(),
                layout,
            )
            .map_err(|e| format!("prepare archived frontier composition: {e:?}"))?;
            let verifier = owner.verifier();
            let prove_fn: ArchivePairProver = Box::new(move |li, ri| {
                owner
                    .prove(li, ri)
                    .map(|out| out.0)
                    .map_err(|e| format!("prove archived frontier composition: {e:?}"))
            });
            *cache = Some((left.verifier_artifact.clone(), right.verifier_artifact.clone(), verifier, prove_fn));
        }
        let (_, _, verifier, prove_fn) = cache.as_ref().expect("cached archive composer");
        let proof = prove_fn(left_imported.as_input(), right_imported.as_input())?;
        Ok((proof, verifier.clone()))
    })?;

    let combined_statement = RecursiveChainStatement {
        order_tag: left.wire.statement.order_tag,
        block_hash_start: left.wire.statement.block_hash_start,
        link_start: left.wire.statement.link_start,
        depth_start: left.wire.statement.depth_start,
        state_root_start: left.wire.statement.state_root_start,
        block_hash_end: right.wire.statement.block_hash_end,
        link_end: right.wire.statement.link_end,
        depth_end: right.wire.statement.depth_end,
        state_root_end: right.wire.statement.state_root_end,
        step_count: checked_chain_step_count(left.wire.statement.step_count, right.wire.statement.step_count)?,
    };

    let node = ChainProofNode { proof, statement: combined_statement, verifier };

    node.verify().map_err(|e| format!("verify composed frontier node: {e}"))?;

    let archive = ChainProofArchive::from_node(&node)?;
    archive.verify_self_consistency()?;
    Ok(archive)
}

/// Push a persisted archive segment into the canonical fixed-height V32 tree.
/// Every input and every intermediate output, including the root, must match
/// the corresponding identity-derived verifier artifact.
fn push_fixed_height_archive_segment(
    stack: &mut Vec<(u64, usize, ChainProofArchive)>,
    mut start: u64,
    mut level: usize,
    mut carry: ChainProofArchive,
    expected_pins: &[Vec<u8>],
    height: usize,
) -> Result<(), String> {
    if level > height {
        return Err(format!("archive segment level {} exceeds V32 height {}", level, height));
    }

    let segment_size = 1u64 << level;
    if start % segment_size != 0 {
        return Err(format!("archive segment start {} is unaligned at level {}", start, level));
    }

    let expected = expected_pins.get(level).ok_or_else(|| format!("missing canonical verifier pin for V32 level {}", level))?;
    if &carry.verifier_artifact != expected {
        return Err(format!("archive segment verifier mismatch at V32 level {} (carry={} expected={})", level, pin_tag(&carry.verifier_artifact), pin_tag(expected)));
    }

    loop {
        let Some((left_start, left_level)) = stack.last().map(|(s, l, _)| (*s, *l)) else {
            break;
        };

        if left_level != level || left_start.checked_add(1u64 << level) != Some(start) {
            break;
        }

        if level >= height {
            return Err("V32 archive merge would exceed root height".into());
        }

        if left_start % (1u64 << (level + 1)) != 0 {
            return Err(format!("non-sibling V32 archive segments at level {}", level));
        }

        let (_, _, left) = stack.pop().ok_or_else(|| "V32 archive stack changed during merge".to_string())?;

        let merged = compose_chain_proof_archives(&left, &carry).map_err(|e| format!("compose V32 archive level {}: {e}", level))?;

        level += 1;
        start = left_start;
        carry = merged;

        let expected = expected_pins.get(level).ok_or_else(|| format!("missing canonical verifier pin at V32 level {}", level))?;
        if &carry.verifier_artifact != expected {
            return Err(format!("V32 recursive verifier identity mismatch at level {}", level));
        }
    }

    if let Some((previous_start, previous_level, _)) = stack.last() {
        let previous_end =
            previous_start.checked_add(1u64 << previous_level).ok_or_else(|| "V32 archive stack position overflow".to_string())?;
        if previous_end != start {
            return Err(format!("V32 archive segments are not contiguous: previous_end={}, next_start={}", previous_end, start));
        }
    }

    stack.push((start, level, carry));
    Ok(())
}

pub(crate) fn pin_tag(bytes: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    format!("len={} h={:016x}", bytes.len(), h.finish())
}

fn check_statement_contiguous(left: &RecursiveChainStatement, right: &RecursiveChainStatement) -> Result<(), String> {
    if left.order_tag != right.order_tag {
        return Err("order_tag mismatch between chain proof segments".into());
    }
    if right.block_hash_start.is_none()
        || right.link_start.is_none()
        || left.block_hash_end != right.block_hash_start.unwrap_or([0u8; 32])
        || left.link_end != right.link_start.unwrap_or([0u8; 32])
        || left.depth_end != right.depth_start
    {
        return Err("discontinuity between persisted root and appended segment".into());
    }
    Ok(())
}

/// Extend an existing persisted root with one new recursive segment.
///
/// Complexity per append is one recursive aggregation, independent of the number
/// of historical blocks. Total work to build N blocks is still O(N), as expected.
/// The returned archive carries its current verifier artifact for restart safety.
/// Verifier identity invariance across N is deliberately NOT asserted here.
pub fn append_chain_proof_archive(
    previous: &ChainProofArchive,
    segment: &ChainProofNode,
    expected_previous_verifier_pin: &[u8],
    expected_leaf_verifier_pin: &[u8],
) -> Result<ChainProofArchive, String> {
    previous.validate_envelope()?;
    if previous.verifier_artifact.as_slice() != expected_previous_verifier_pin {
        return Err("persisted root verifier artifact does not match the caller's trusted pin".into());
    }
    previous.wire.statement.validate_canonical()?;
    if segment.statement.step_count != 1 {
        return Err("incremental append requires exactly one newly-proven leaf step".into());
    }
    if segment.export_verifier_artifact()?.as_slice() != expected_leaf_verifier_pin {
        return Err("appended leaf verifier does not match the caller's trusted leaf pin".into());
    }
    segment.statement.validate_canonical()?;
    check_statement_contiguous(&previous.wire.statement, &segment.statement)?;
    segment.verify()?;

    // Rehydrate a native trusted authority from the persisted verifier artifact,
    // then import and verify the persisted root proof against its exact statement.
    let previous_statement_bytes = previous.wire.statement.to_canonical_bytes()?;
    let typed_verifier = <TypedArtifactVerifier<RecursionConfig> as PortableArtifactImport>::decode_with_config(
        build_chain_recursion_config()?,
        &previous.verifier_artifact,
        ExpectedVerifierArtifact::from_trusted_bytes(expected_previous_verifier_pin),
        ArtifactLimits::default(),
    )
    .map_err(|e| format!("import persisted chain verifier: {e}"))?;
    let imported_root = typed_verifier
        .import_proof(&previous.wire.proof_artifact, CanonicalStatement::new(&previous_statement_bytes, CHAIN_STATEMENT_LEN))
        .map_err(|e| format!("import persisted chain root proof: {e}"))?;

    let segment_statement = segment.statement.to_base_fields();
    let layout = chain_transition_layout()?;
    let output_config = build_chain_recursion_config()?;
    let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();

    let owner = TrustedPreparedAggregation::<RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>::new_state_transition(
        imported_root.as_source(),
        TrustedPreparedSource::BatchStark { verifier: segment.verifier.clone(), proof: &segment.proof, statement: &segment_statement },
        output_config,
        backend,
        ProveNextLayerParams::default(),
        layout,
    )
    .map_err(|e| format!("prepare incremental chain append: {e:?}"))?;

    let output = owner
        .prove(imported_root.as_input(), TrustedPreparedInput::BatchStark { proof: &segment.proof, statement: &segment_statement })
        .map_err(|e| format!("prove incremental chain append: {e:?}"))?;

    let combined_statement = RecursiveChainStatement {
        order_tag: previous.wire.statement.order_tag,
        block_hash_start: previous.wire.statement.block_hash_start,
        link_start: previous.wire.statement.link_start,
        depth_start: previous.wire.statement.depth_start,
        state_root_start: previous.wire.statement.state_root_start,
        block_hash_end: segment.statement.block_hash_end,
        link_end: segment.statement.link_end,
        depth_end: segment.statement.depth_end,
        state_root_end: segment.statement.state_root_end,
        step_count: checked_chain_step_count(previous.wire.statement.step_count, segment.statement.step_count)?,
    };

    let node = ChainProofNode { proof: output.0, statement: combined_statement, verifier: owner.verifier() };
    let archive = ChainProofArchive::from_node(&node)?;
    archive.verify_self_consistency()?;
    Ok(archive)
}

pub fn build_chain_recursion_config() -> Result<RecursionConfig, String> {
    let limits = VerifierLimits::default();
    let descriptor = FriConfigV1::new(
        SuiteIdV1::GoldilocksD2Poseidon2BinaryFri,
        3,  // log_blowup
        0,  // log_final_poly_len
        1,  // max_log_arity
        60, // num_queries
        0,  // commit_pow_bits
        20, // query_pow_bits
        0,  // input_cap_height
        0,  // commit_cap_height
        0,  // num_random_codewords
        0,  // salt_elements
    );
    goldilocks_d2_poseidon2_binary(&descriptor, &limits).map_err(|e| format!("chain recursion config: {e:?}"))
}

pub fn chain_transition_layout() -> Result<StateTransitionLayout, String> {
    StateTransitionLayout::base(CHAIN_STATE_WIDTH, CHAIN_COUNT_BITS).map_err(|e| format!("state transition layout: {e:?}"))
}

fn bytes32_to_four_fields(bytes: &[u8; 32]) -> [F; 4] {
    core::array::from_fn(|i| {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        F::from_u64(u64::from_le_bytes(buf))
    })
}

fn bytes32_to_eight_u32_fields(bytes: &[u8; 32]) -> [F; 8] {
    core::array::from_fn(|i| {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&bytes[i * 4..(i + 1) * 4]);
        F::from_u64(u32::from_le_bytes(buf) as u64)
    })
}

fn pack_pair(builder: &mut CircuitBuilder<EF>, lo: ExprId, hi: ExprId, via_alu: bool) -> Result<ExprId, String> {
    if via_alu {
        builder.recompose_base_coeffs_to_ext_via_alu::<F>(&[lo, hi]).map_err(|e| format!("recompose alu: {e:?}"))
    } else {
        builder.recompose_base_coeffs_to_ext::<F>(&[lo, hi]).map_err(|e| format!("recompose npo: {e:?}"))
    }
}

fn poseidon2_absorb_two_ef(
    builder: &mut CircuitBuilder<EF>,
    r0: ExprId,
    r1: ExprId,
    new_start: bool,
) -> Result<(ExprId, ExprId), String> {
    let p2_cfg = Poseidon2Config::GOLDILOCKS_D2_W8;
    let (op_id, outputs) = builder
        .add_poseidon2_perm(&Poseidon2PermCall {
            config: p2_cfg,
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

/// Prepared leaf prover for single selected-chain block transitions.
pub struct ChainStepProver {
    circuit: Circuit<EF>,
    prepared: PreparedCircuitProver<RecursionConfig>,
}

fn build_chain_step_circuit(export_daa: bool) -> Result<(Circuit<EF>, PreparedCircuitProver<RecursionConfig>), String> {
        let config = build_chain_recursion_config()?;
        let mut builder = CircuitBuilder::<EF>::new();
        builder.enable_keccak_f1600::<F>();
        builder.enable_poseidon2_perm_width_8::<GoldilocksD2Width8, _>(
            generate_poseidon2_trace::<EF, GoldilocksD2Width8>,
            fixed_goldilocks_poseidon2_8(),
        );
        builder.enable_recompose::<F>(generate_recompose_trace::<F, EF>);

        // 37 public inputs: start=[tag(0), block_hash(1..9), link(9..13), depth(13), state_root(14..18)],
        // end=[tag(18), block_hash(19..27), link(27..31), depth(31), state_root(32..36)], step_count(36).
        // When export_daa == true, pis[37..39] export authenticated header.daa_score (lo32, hi32).
        let stmt_len = if export_daa { HEADER_STEP_STATEMENT_LEN } else { CHAIN_STATEMENT_LEN };
        let pis: Vec<ExprId> = (0..stmt_len).map(|_| builder.public_input()).collect();

        let zero = builder.define_const(EF::ZERO);
        let one = builder.define_const(EF::ONE);
        let two_pow_32 = builder.define_const(EF::from(F::from_u64(1u64 << 32)));

        // Derive DAG mode from the public tag itself (not a prover-controlled flag).
        let tag_bits = builder.decompose_to_bits::<F>(pis[0], 8).map_err(|e| format!("order_tag bits: {e:?}"))?;
        let mut dag_mode = tag_bits[1]; // tag 2 has bit 1 set
        for bit in 0..8 {
            if bit != 1 {
                let not_bit = builder.sub(one, tag_bits[bit]);
                dag_mode = builder.mul(dag_mode, not_bit);
            }
        }
        builder.assert_bool(dag_mode);
        let legacy_mode = builder.sub(one, dag_mode);

        // The same leaf verifier accepts both:
        // active=1: one authenticated chain transition;
        // active=0: a zero-step identity transition.
        let active = builder.alloc_private_input("active");
        builder.assert_bool(active);
        let inactive = builder.sub(one, active);

        // 1. Endpoint invariants and step_count == active.
        let tag_diff = builder.sub(pis[18], pis[0]);
        builder.assert_zero(tag_diff);
        builder.decompose_to_bits::<F>(pis[0], 8).map_err(|e| format!("order_tag bits: {e:?}"))?;
        let count_diff = builder.sub(pis[36], active);
        builder.assert_zero(count_diff);

        builder.decompose_to_bits::<F>(pis[13], 32).map_err(|e| format!("depth_prev bits: {e:?}"))?;
        builder.decompose_to_bits::<F>(pis[31], 32).map_err(|e| format!("depth_new bits: {e:?}"))?;

        // depth_new = depth_prev + active.
        // Thus identity transitions preserve depth exactly.
        let expected_depth_new = builder.add(pis[13], active);
        let depth_diff = builder.sub(pis[31], expected_depth_new);
        builder.assert_zero(depth_diff);

        // 2. Private witnesses
        let has_prev = builder.alloc_private_input("has_prev");
        let n_parents = builder.alloc_private_input("n_parents");
        let depth_prev_minus_1 = builder.alloc_private_input("depth_prev_minus_1");
        let prev_block_hash_limbs = builder.alloc_private_inputs(8, "prev_block_hash_limb");
        let block_hash_limbs = builder.alloc_private_inputs(8, "block_hash_limb");
        let parent_limbs = builder.alloc_private_inputs(MAX_CHAIN_PARENTS * 8, "parent_limb");
        // Parent block hashes stay paired with their link commitments. The one-hot
        // matrix maps link-sorted slots onto the serialized header parent order.
        let parent_hash_limbs = builder.alloc_private_inputs(MAX_CHAIN_PARENTS * 8, "parent_block_hash_limb");
        let parent_header_map = builder.alloc_private_inputs(MAX_CHAIN_PARENTS * MAX_CHAIN_PARENTS, "parent_header_map");
        let parent_active = builder.alloc_private_inputs(MAX_CHAIN_PARENTS, "parent_active");
        let parent_selected = builder.alloc_private_inputs(MAX_CHAIN_PARENTS, "parent_selected");
        let parent_diff_sel = builder.alloc_private_inputs((MAX_CHAIN_PARENTS - 1) * 8, "parent_diff_sel");
        let parent_diff_minus_1 = builder.alloc_private_inputs(MAX_CHAIN_PARENTS - 1, "parent_diff_minus_1");

        // Fixed-capacity canonical header bytes. Prefix-domain bytes are constants below;
        // only the serialized header payload and its active-prefix mask are private.
        let header_preimage_limbs = builder.alloc_private_inputs(MAX_HEADER_PREIMAGE_BYTES / 2, "header_preimage_limb");
        let header_preimage_active = builder.alloc_private_inputs(MAX_HEADER_PREIMAGE_BYTES, "header_preimage_active");
        let header_preimage_len = builder.alloc_private_input("header_preimage_len");

        // Independent DAG authentication: up to 16 parent membership paths and
        // one append path. Every path is exactly 32 levels, independent of DAG size.
        let dag_parent_indices = builder.alloc_private_inputs(MAX_CHAIN_PARENTS, "dag_parent_index");
        let dag_parent_siblings = builder.alloc_private_inputs(
            MAX_CHAIN_PARENTS * DAG_ACCUMULATOR_DEPTH * 4,
            "dag_parent_sibling_limb",
        );
        let dag_insert_siblings = builder.alloc_private_inputs(
            DAG_ACCUMULATOR_DEPTH * 4,
            "dag_insert_sibling_limb",
        );

        // 3. Seed vs non-seed constraints.
        // These constraints apply only to real transitions.
        builder.assert_bool(has_prev);

        let inactive_has_prev = builder.mul(inactive, has_prev);
        builder.assert_zero(inactive_has_prev);

        let active_has_prev = builder.mul(active, has_prev);
        let is_seed = builder.sub(one, has_prev);
        let active_seed = builder.mul(active, is_seed);

        let seed_depth_check = builder.mul(active_seed, pis[13]);
        builder.assert_zero(seed_depth_check);

        let inactive_depth_witness = builder.mul(inactive, depth_prev_minus_1);
        builder.assert_zero(inactive_depth_witness);
        // The prior block hash is part of the public start state. For non-seed
        // leaves it is bound to a 32-bit private witness; for the seed it is zero.
        for k in 0..8 {
            builder.decompose_to_bits::<F>(pis[1 + k], 32).map_err(|e| format!("start block hash bits: {e:?}"))?;
            builder
                .decompose_to_bits::<F>(prev_block_hash_limbs[k], 32)
                .map_err(|e| format!("previous block hash limb bits: {e:?}"))?;
            let seed_hash_check = builder.mul(active_seed, legacy_mode);
            let seed_hash_check = builder.mul(seed_hash_check, pis[1 + k]);
            builder.assert_zero(seed_hash_check);

            let prev_hash_diff = builder.sub(prev_block_hash_limbs[k], pis[1 + k]);
            let prev_hash_check = builder.mul(active_has_prev, prev_hash_diff);
            builder.assert_zero(prev_hash_check);

            // Bind the current public tip hash to the same private limbs used by
            // the Poseidon2 chain-link computation below.
            builder.decompose_to_bits::<F>(pis[19 + k], 32).map_err(|e| format!("end block hash bits: {e:?}"))?;
            let end_hash_diff = builder.sub(block_hash_limbs[k], pis[19 + k]);
            builder.assert_zero(end_hash_diff);

            // Inactive leaves must preserve every hash limb.
            let identity_hash_diff = builder.sub(pis[19 + k], pis[1 + k]);
            let identity_hash_check = builder.mul(inactive, identity_hash_diff);
            builder.assert_zero(identity_hash_check);
        }
        for k in 0..4 {
            let seed_link_check = builder.mul(active_seed, legacy_mode);
            let seed_link_check = builder.mul(seed_link_check, pis[9 + k]);
            builder.assert_zero(seed_link_check);

            // Identity leaves must preserve every link limb.
            let identity_link_diff = builder.sub(pis[27 + k], pis[9 + k]);
            let identity_link_check = builder.mul(inactive, identity_link_diff);
            builder.assert_zero(identity_link_check);
        }

        // When has_prev == 1, enforce depth_prev >= 1
        builder.decompose_to_bits::<F>(depth_prev_minus_1, 32).map_err(|e| format!("depth_prev_minus_1 bits: {e:?}"))?;
        let d_prev_expected = builder.add(depth_prev_minus_1, one);
        let d_prev_diff = builder.sub(pis[13], d_prev_expected);
        let non_seed_depth_check = builder.mul(active_has_prev, d_prev_diff);
        builder.assert_zero(non_seed_depth_check);

        // 4. Parent active prefix, selected parent binding, and strict lexicographical sort order
        let mut active_sum = zero;
        let mut selected_sum = zero;
        let mut parent_be: Vec<[ExprId; 8]> = Vec::with_capacity(MAX_CHAIN_PARENTS);
        for p in 0..MAX_CHAIN_PARENTS {
            builder.assert_bool(parent_active[p]);
            builder.assert_bool(parent_selected[p]);

            // selected => active
            let inactive = builder.sub(one, parent_active[p]);
            let sel_inactive = builder.mul(parent_selected[p], inactive);
            builder.assert_zero(sel_inactive);

            // active[p] => active[p - 1]
            if p > 0 {
                let prev_inactive = builder.sub(one, parent_active[p - 1]);
                let gap = builder.mul(parent_active[p], prev_inactive);
                builder.assert_zero(gap);
            }

            active_sum = builder.add(active_sum, parent_active[p]);
            selected_sum = builder.add(selected_sum, parent_selected[p]);

            // Range-check 8 32-bit limbs, build BE u32 limbs for lexicographical ordering,
            // and reconstruct 4 Goldilocks elements of parent[p]
            let base = p * 8;
            let mut be_limbs = [zero; 8];
            for l in 0..8 {
                let bits =
                    builder.decompose_to_bits::<F>(parent_limbs[base + l], 32).map_err(|e| format!("parent limb bits: {e:?}"))?;
                let mut be = zero;
                for byte_idx in 0..4 {
                    let shift = (3 - byte_idx) * 8;
                    for bit_in_byte in 0..8 {
                        let pow2 = builder.define_const(EF::from(F::from_u64(1u64 << (shift + bit_in_byte))));
                        be = builder.mul_add(bits[byte_idx * 8 + bit_in_byte], pow2, be);
                    }
                }
                be_limbs[l] = be;
            }
            parent_be.push(be_limbs);

            // Selected parent limb binding is accumulated below so canonicality (< Goldilocks p)
            // is enforced once on the unique selected parent without mod-p wraparound aliasing.
            let _ = base;
        }
        let active_diff = builder.sub(active_sum, n_parents);
        builder.assert_zero(active_diff);

        // Each active link slot carries exactly one parent block hash. The 16x16
        // Boolean matrix is a permutation between link-sorted slots and the exact
        // parent order serialized in the header. It prevents swapping a valid link
        // commitment onto a different parent hash.
        for p in 0..MAX_CHAIN_PARENTS {
            let mut row_sum = zero;
            for j in 0..MAX_CHAIN_PARENTS {
                let map = parent_header_map[p * MAX_CHAIN_PARENTS + j];
                builder.assert_bool(map);
                row_sum = builder.add(row_sum, map);
            }
            let row_diff = builder.sub(row_sum, parent_active[p]);
            builder.assert_zero(row_diff);

            let base = p * 8;
            for l in 0..8 {
                builder.decompose_to_bits::<F>(parent_hash_limbs[base + l], 32)
                    .map_err(|e| format!("parent block hash limb bits: {e:?}"))?;
                let inactive_hash = builder.sub(one, parent_active[p]);
                let inactive_hash_value = builder.mul(inactive_hash, parent_hash_limbs[base + l]);
                builder.assert_zero(inactive_hash_value);
            }
        }
        for j in 0..MAX_CHAIN_PARENTS {
            let mut column_sum = zero;
            for p in 0..MAX_CHAIN_PARENTS {
                column_sum = builder.add(column_sum, parent_header_map[p * MAX_CHAIN_PARENTS + j]);
            }
            let column_diff = builder.sub(column_sum, parent_active[j]);
            builder.assert_zero(column_diff);
        }

        let expected_selected = builder.mul(active, has_prev);
        let selected_diff = builder.sub(selected_sum, expected_selected);
        builder.assert_zero(selected_diff);

        // Reconstruct the unique selected parent's (lo, hi) 32-bit limbs, enforce canonical
        // Goldilocks range (hi == 0xffff_ffff => lo == 0), and bind to start-link pis[9..13].
        for k in 0..4 {
            let mut sel_lo = zero;
            let mut sel_hi = zero;
            for p in 0..MAX_CHAIN_PARENTS {
                let base = p * 8;
                sel_lo = builder.mul_add(parent_selected[p], parent_limbs[base + 2 * k], sel_lo);
                sel_hi = builder.mul_add(parent_selected[p], parent_limbs[base + 2 * k + 1], sel_hi);
            }
            let hi_bits = builder.decompose_to_bits::<F>(sel_hi, 32).map_err(|e| format!("selected parent hi bits: {e:?}"))?;
            let mut hi_is_max = one;
            for &b in &hi_bits {
                hi_is_max = builder.mul(hi_is_max, b);
            }
            let non_canonical_wrap = builder.mul(hi_is_max, sel_lo);
            builder.assert_zero(non_canonical_wrap);

            let elem = builder.mul_add(sel_hi, two_pow_32, sel_lo);
            let diff = builder.sub(elem, pis[9 + k]);
            let active_diff = builder.mul(active, legacy_mode);
            let active_diff = builder.mul(active_diff, diff);
            builder.assert_zero(active_diff);

            let mut selected_hash = zero;
            for p in 0..MAX_CHAIN_PARENTS {
                selected_hash = builder.mul_add(
                    parent_selected[p],
                    parent_hash_limbs[p * 8 + 2 * k],
                    selected_hash,
                );
            }
            let selected_hash_diff = builder.sub(selected_hash, prev_block_hash_limbs[2 * k]);
            let selected_hash_check = builder.mul(active_has_prev, selected_hash_diff);
            builder.assert_zero(selected_hash_check);

            let mut selected_hash_hi = zero;
            for p in 0..MAX_CHAIN_PARENTS {
                selected_hash_hi = builder.mul_add(
                    parent_selected[p],
                    parent_hash_limbs[p * 8 + 2 * k + 1],
                    selected_hash_hi,
                );
            }
            let selected_hash_hi_diff = builder.sub(selected_hash_hi, prev_block_hash_limbs[2 * k + 1]);
            let selected_hash_hi_check = builder.mul(active_has_prev, selected_hash_hi_diff);
            builder.assert_zero(selected_hash_hi_check);
        }

        // Enforce strict lexicographical ordering parent[p - 1] < parent[p] for all active pairs
        // (blocks both parent reordering and duplicate parents in-circuit)
        for p in 1..MAX_CHAIN_PARENTS {
            let pair_idx = p - 1;
            let mut sel_sum = zero;
            let mut prefix_not_yet = parent_active[p];
            let mut selected_diff = zero;
            for l in 0..8 {
                let sel = parent_diff_sel[pair_idx * 8 + l];
                builder.assert_bool(sel);
                sel_sum = builder.add(sel_sum, sel);

                let eq_req = builder.sub(prefix_not_yet, sel);
                let limb_diff = builder.sub(parent_be[p][l], parent_be[p - 1][l]);
                let eq_check = builder.mul(eq_req, limb_diff);
                builder.assert_zero(eq_check);

                selected_diff = builder.mul_add(sel, limb_diff, selected_diff);
                prefix_not_yet = eq_req;
            }
            let sel_sum_diff = builder.sub(sel_sum, parent_active[p]);
            builder.assert_zero(sel_sum_diff);

            let diff_m1 = parent_diff_minus_1[pair_idx];
            builder.decompose_to_bits::<F>(diff_m1, 32).map_err(|e| format!("parent diff_minus_1 bits: {e:?}"))?;
            let diff_plus_1 = builder.add(diff_m1, one);
            let expected_diff = builder.mul(parent_active[p], diff_plus_1);
            let diff_check = builder.sub(selected_diff, expected_diff);
            builder.assert_zero(diff_check);
        }

        // 5. In-circuit Poseidon2 sponge matching sahyadri_smt::hash_chain_link
        for l in 0..8 {
            builder.decompose_to_bits::<F>(block_hash_limbs[l], 32).map_err(|e| format!("block_hash limb bits: {e:?}"))?;
        }

        let dom = sahyadri_smt::chain_link_domain();
        let dom0 = builder.define_const(EF::from_basis_coefficients_slice(&[dom[0], dom[1]]).expect("EF degree 2"));
        let dom1 = builder.define_const(EF::from_basis_coefficients_slice(&[dom[2], dom[3]]).expect("EF degree 2"));
        let _ = poseidon2_absorb_two_ef(&mut builder, dom0, dom1, true)?;

        let dag_link_order = builder.define_const(EF::from(F::ONE));
        let link_order_tag = builder.select(dag_mode, dag_link_order, pis[0]);
        let meta0 = pack_pair(&mut builder, link_order_tag, n_parents, true)?;
        let meta1 = zero;
        let _ = poseidon2_absorb_two_ef(&mut builder, meta0, meta1, false)?;

        let bh0 = pack_pair(&mut builder, block_hash_limbs[0], block_hash_limbs[1], true)?;
        let bh1 = pack_pair(&mut builder, block_hash_limbs[2], block_hash_limbs[3], true)?;
        let _ = poseidon2_absorb_two_ef(&mut builder, bh0, bh1, false)?;

        let bh2 = pack_pair(&mut builder, block_hash_limbs[4], block_hash_limbs[5], true)?;
        let bh3 = pack_pair(&mut builder, block_hash_limbs[6], block_hash_limbs[7], true)?;
        let (mut cur_out0, mut cur_out1) = poseidon2_absorb_two_ef(&mut builder, bh2, bh3, false)?;

        for p in 0..MAX_CHAIN_PARENTS {
            let base = p * 8;
            let p0 = pack_pair(&mut builder, parent_limbs[base], parent_limbs[base + 1], true)?;
            let p1 = pack_pair(&mut builder, parent_limbs[base + 2], parent_limbs[base + 3], true)?;
            let _ = poseidon2_absorb_two_ef(&mut builder, p0, p1, false)?;

            let p2 = pack_pair(&mut builder, parent_limbs[base + 4], parent_limbs[base + 5], true)?;
            let p3 = pack_pair(&mut builder, parent_limbs[base + 6], parent_limbs[base + 7], true)?;
            let (step_out0, step_out1) = poseidon2_absorb_two_ef(&mut builder, p2, p3, false)?;

            // Latch digest only while parent_active[p] == 1
            let d0 = builder.sub(step_out0, cur_out0);
            cur_out0 = builder.mul_add(parent_active[p], d0, cur_out0);

            let d1 = builder.sub(step_out1, cur_out1);
            cur_out1 = builder.mul_add(parent_active[p], d1, cur_out1);
        }

        let expected_link0 = pack_pair(&mut builder, pis[27], pis[28], true)?;
        let expected_link1 = pack_pair(&mut builder, pis[29], pis[30], true)?;
        let link0_diff = builder.sub(cur_out0, expected_link0);
        let active_link0_diff = builder.mul(active, legacy_mode);
        let active_link0_diff = builder.mul(active_link0_diff, link0_diff);
        builder.assert_zero(active_link0_diff);

        let link1_diff = builder.sub(cur_out1, expected_link1);
        let active_link1_diff = builder.mul(active, legacy_mode);
        let active_link1_diff = builder.mul(active_link1_diff, link1_diff);
        builder.assert_zero(active_link1_diff);

        // 6. Independently authenticate every direct parent against the prior
        // append-only DAG root. The parent link is not trusted from the database:
        // it is a leaf value whose (index, hash, link) commitment must reach pis[9..13].
        let dag_active = builder.mul(active, dag_mode);
        let dag_start_root0 = pack_pair(&mut builder, pis[9], pis[10], true)?;
        let dag_start_root1 = pack_pair(&mut builder, pis[11], pis[12], true)?;
        let count_bits = builder.decompose_to_bits::<F>(pis[13], 32)
            .map_err(|e| format!("DAG accumulator count bits: {e:?}"))?;

        for p in 0..MAX_CHAIN_PARENTS {
            let index = dag_parent_indices[p];
            let index_bits = builder.decompose_to_bits::<F>(index, 32)
                .map_err(|e| format!("DAG parent index bits: {e:?}"))?;

            // index < count_start; this excludes a parent introduced by the
            // current transition and prevents references to the future.
            let mut prefix_equal = one;
            let mut index_less = zero;
            for bit in (0..32).rev() {
                let not_index_bit = builder.sub(one, index_bits[bit]);
                let less_here = builder.mul(not_index_bit, count_bits[bit]);
                let less_here = builder.mul(prefix_equal, less_here);
                index_less = builder.add(index_less, less_here);

                let product = builder.mul(index_bits[bit], count_bits[bit]);
                let twice_product = builder.add(product, product);
                let xor_sum = builder.add(index_bits[bit], count_bits[bit]);
                let xor = builder.sub(xor_sum, twice_product);
                let equal_bit = builder.sub(one, xor);
                prefix_equal = builder.mul(prefix_equal, equal_bit);
            }
            let less_diff = builder.sub(index_less, one);
            let less_gate = builder.mul(dag_active, parent_active[p]);
            let less_gate = builder.mul(less_gate, less_diff);
            builder.assert_zero(less_gate);

            // Reconstruct the parent's four canonical Goldilocks link limbs
            // from the eight u32 values already paired with its block hash.
            let parent_base = p * 8;
            let mut parent_link_fields = Vec::with_capacity(4);
            for k in 0..4 {
                let lo = parent_limbs[parent_base + 2 * k];
                let hi = parent_limbs[parent_base + 2 * k + 1];
                let hi_bits = builder.decompose_to_bits::<F>(hi, 32)
                    .map_err(|e| format!("DAG parent link high limb bits: {e:?}"))?;
                let mut hi_is_max = one;
                for bit in hi_bits { hi_is_max = builder.mul(hi_is_max, bit); }
                let non_canonical = builder.mul(hi_is_max, lo);
                let gated = builder.mul(dag_active, parent_active[p]);
                let gated = builder.mul(gated, non_canonical);
                builder.assert_zero(gated);
                parent_link_fields.push(builder.mul_add(hi, two_pow_32, lo));
            }

            let parent_scope = format!("O1 DAG parent membership: leaf hash for parent slot {p}");
            builder.push_scope(&parent_scope);
            let parent_leaf = dag_accumulator_leaf_hash_circuit(
                &mut builder,
                index,
                &parent_hash_limbs[parent_base..parent_base + 8],
                &parent_link_fields,
            )?;
            builder.pop_scope();
            let mut parent_root = parent_leaf;
            for level in 0..DAG_ACCUMULATOR_DEPTH {
                let sibling_base = (p * DAG_ACCUMULATOR_DEPTH + level) * 4;
                let sibling0 = pack_pair(
                    &mut builder,
                    dag_parent_siblings[sibling_base],
                    dag_parent_siblings[sibling_base + 1],
                    true,
                )?;
                let sibling1 = pack_pair(
                    &mut builder,
                    dag_parent_siblings[sibling_base + 2],
                    dag_parent_siblings[sibling_base + 3],
                    true,
                )?;
                let bit = index_bits[level];
                let left0 = builder.select(bit, sibling0, parent_root.0);
                let left1 = builder.select(bit, sibling1, parent_root.1);
                let right0 = builder.select(bit, parent_root.0, sibling0);
                let right1 = builder.select(bit, parent_root.1, sibling1);
                let parent_node_scope = format!("O1 DAG parent membership: parent slot {p}, path level {level}");
                builder.push_scope(&parent_node_scope);
                parent_root = dag_accumulator_node_hash_circuit(
                    &mut builder, level, left0, left1, right0, right1,
                )?;
                builder.pop_scope();
            }
            let root0_diff = builder.sub(parent_root.0, dag_start_root0);
            let root1_diff = builder.sub(parent_root.1, dag_start_root1);
            let root0_gate = builder.mul(dag_active, parent_active[p]);
            let root0_gate = builder.mul(root0_gate, root0_diff);
            let root1_gate = builder.mul(dag_active, parent_active[p]);
            let root1_gate = builder.mul(root1_gate, root1_diff);
            builder.assert_zero(root0_gate);
            builder.assert_zero(root1_gate);
        }

        // The insertion path must prove that the next sequential position is
        // still empty under the old root, then prove the same path with the new
        // (block hash, computed block link) leaf under the new root.
        builder.push_scope("O1 DAG append: derive current authenticated block-link digest");
        let current_link0 = builder.decompose_ext_to_base_coeffs_with_coeff_lookups::<F>(cur_out0)
            .map_err(|e| format!("DAG current link coefficients 0: {e:?}"))?;
        let current_link1 = builder.decompose_ext_to_base_coeffs_with_coeff_lookups::<F>(cur_out1)
            .map_err(|e| format!("DAG current link coefficients 1: {e:?}"))?;
        let current_link_fields = [current_link0[0], current_link0[1], current_link1[0], current_link1[1]];
        let new_leaf = dag_accumulator_leaf_hash_circuit(
            &mut builder,
            pis[13],
            &block_hash_limbs,
            &current_link_fields,
        )?;
        builder.pop_scope();

        builder.push_scope("O1 DAG append: derive old accumulator root from canonical empty leaf");
        let mut old_root = dag_accumulator_empty_leaf_circuit(&mut builder)?;
        builder.pop_scope();
        let mut new_root = new_leaf;
        let empty_roots = dag_accumulator_empty_roots();
        for level in 0..DAG_ACCUMULATOR_DEPTH {
            let sibling_base = level * 4;
            let sibling0 = pack_pair(
                &mut builder,
                dag_insert_siblings[sibling_base],
                dag_insert_siblings[sibling_base + 1],
                true,
            )?;
            let sibling1 = pack_pair(
                &mut builder,
                dag_insert_siblings[sibling_base + 2],
                dag_insert_siblings[sibling_base + 3],
                true,
            )?;
            let bit = count_bits[level];

            // For a canonical append position, any right-hand subtree at or
            // beyond count_start is empty. When this index bit is zero, the
            // sibling is on the right and must equal the canonical empty root.
            let empty = bytes32_to_four_fields(&empty_roots[level]);
            let empty0 = builder.define_const(EF::from(empty[0]));
            let empty1 = builder.define_const(EF::from(empty[1]));
            let empty2 = builder.define_const(EF::from(empty[2]));
            let empty3 = builder.define_const(EF::from(empty[3]));
            let not_bit = builder.sub(one, bit);
            let sibling_diffs = [
                builder.sub(dag_insert_siblings[sibling_base], empty0),
                builder.sub(dag_insert_siblings[sibling_base + 1], empty1),
                builder.sub(dag_insert_siblings[sibling_base + 2], empty2),
                builder.sub(dag_insert_siblings[sibling_base + 3], empty3),
            ];
            for diff in sibling_diffs {
                let gate = builder.mul(dag_active, not_bit);
                let gate = builder.mul(gate, diff);
                builder.assert_zero(gate);
            }

            let old_left0 = builder.select(bit, sibling0, old_root.0);
            let old_left1 = builder.select(bit, sibling1, old_root.1);
            let old_right0 = builder.select(bit, old_root.0, sibling0);
            let old_right1 = builder.select(bit, old_root.1, sibling1);
            let old_scope = format!("O1 DAG append: old-root Poseidon2 node level {level}");
            builder.push_scope(&old_scope);
            old_root = dag_accumulator_node_hash_circuit(
                &mut builder, level, old_left0, old_left1, old_right0, old_right1,
            )?;
            builder.pop_scope();

            let new_left0 = builder.select(bit, sibling0, new_root.0);
            let new_left1 = builder.select(bit, sibling1, new_root.1);
            let new_right0 = builder.select(bit, new_root.0, sibling0);
            let new_right1 = builder.select(bit, new_root.1, sibling1);
            let new_scope = format!("O1 DAG append: new-root Poseidon2 node level {level}");
            builder.push_scope(&new_scope);
            new_root = dag_accumulator_node_hash_circuit(
                &mut builder, level, new_left0, new_left1, new_right0, new_right1,
            )?;
            builder.pop_scope();
        }

        let dag_end_root0 = pack_pair(&mut builder, pis[27], pis[28], true)?;
        let dag_end_root1 = pack_pair(&mut builder, pis[29], pis[30], true)?;

        builder.push_scope("O1 DAG append: old-root lane 0 equals public prior root");
        let old_root0_diff = builder.sub(old_root.0, dag_start_root0);
        let old_root0_gate = builder.mul(dag_active, old_root0_diff);
        builder.assert_zero(old_root0_gate);
        builder.pop_scope();

        builder.push_scope("O1 DAG append: old-root lane 1 equals public prior root");
        let old_root1_diff = builder.sub(old_root.1, dag_start_root1);
        let old_root1_gate = builder.mul(dag_active, old_root1_diff);
        builder.assert_zero(old_root1_gate);
        builder.pop_scope();

        builder.push_scope("O1 DAG append: new-root lane 0 equals public appended root");
        let new_root0_diff = builder.sub(new_root.0, dag_end_root0);
        let new_root0_gate = builder.mul(dag_active, new_root0_diff);
        builder.assert_zero(new_root0_gate);
        builder.pop_scope();

        builder.push_scope("O1 DAG append: new-root lane 1 equals public appended root");
        let new_root1_diff = builder.sub(new_root.1, dag_end_root1);
        let new_root1_gate = builder.mul(dag_active, new_root1_diff);
        builder.assert_zero(new_root1_gate);
        builder.pop_scope();

        // 7. Authenticate the public block hash from the exact canonical header preimage.
        // The 32-byte BlockHash domain prefix is fixed circuit data, not a witness value.
        let mut sha3_message: Vec<ExprId> = BLOCK_HASH_DOMAIN_PREFIX
            .as_slice()
            .chunks_exact(2)
            .map(|pair| builder.define_const(EF::from(F::from_u64(u16::from_le_bytes([pair[0], pair[1]]) as u64))))
            .collect();
        sha3_message.extend_from_slice(&header_preimage_limbs);

        let mut sha3_active: Vec<ExprId> = vec![one; BLOCK_HASH_DOMAIN_PREFIX.len()];
        sha3_active.extend_from_slice(&header_preimage_active);
        let domain_len = builder.define_const(EF::from(F::from_u64(BLOCK_HASH_DOMAIN_PREFIX.len() as u64)));
        let sha3_message_len = builder.add(header_preimage_len, domain_len);
        let sha3_digest = builder
            .sha3_256_variable_packed_bytes::<F>(
                &sha3_message,
                BLOCK_HASH_DOMAIN_PREFIX.len() + MAX_HEADER_PREIMAGE_BYTES,
                &sha3_active,
                sha3_message_len,
            )
            .map_err(|e| format!("constrain canonical BlockHash SHA3-256: {e:?}"))?;

        let two_pow_16 = builder.define_const(EF::from(F::from_u64(1u64 << 16)));

        // Canonical header layout: version[2], expanded-level-count[8], then
        // (level-parent-count[8] || hashes[32 each]) for each expanded level.
        // The first direct-parent level therefore starts at byte offset 10 and
        // its hashes start at byte offset 18. For a seed with no parents the
        // level count is zero and those subsequent bytes belong to header roots.
        let parent_level_low = header_preimage_limbs[1];
        // The expanded level count is a canonical u8 serialized in a u64 slot.
        for byte in 0..10 {
            let missing = builder.sub(one, header_preimage_active[byte]);
            let gated = builder.mul(active, missing);
            builder.assert_zero(gated);
        }
        for limb in 2..5 {
            let gated = builder.mul(active, header_preimage_limbs[limb]);
            builder.assert_zero(gated);
        }
        let level_bits = builder.decompose_to_bits::<F>(parent_level_low, 16)
            .map_err(|e| format!("header parent-level count bits: {e:?}"))?;
        for bit in &level_bits[8..] {
            let gated = builder.mul(active, *bit);
            builder.assert_zero(gated);
        }
        let mut level_is_zero = one;
        for bit in &level_bits[..8] {
            let not_bit = builder.sub(one, *bit);
            level_is_zero = builder.mul(level_is_zero, not_bit);
        }
        let level_is_nonzero = builder.sub(one, level_is_zero);
        // A nonempty direct-parent set must have a serialized parent level. An
        // empty direct-parent list may have zero levels or an explicitly empty level.
        let no_level = builder.sub(one, level_is_nonzero);
        let missing_level = builder.mul(parent_active[0], no_level);
        let missing_level = builder.mul(active, missing_level);
        builder.assert_zero(missing_level);

        // A serialized first level has an eight-byte direct-parent count immediately
        // before its hashes. This count must equal the number of link slots, including
        // the valid zero-parent case.
        let direct_count_diff = builder.sub(header_preimage_limbs[5], n_parents);
        let direct_count_check = builder.mul(active, level_is_nonzero);
        let direct_count_check = builder.mul(direct_count_check, direct_count_diff);
        builder.assert_zero(direct_count_check);
        for limb in 6..9 {
            let gated = builder.mul(active, level_is_nonzero);
            let gated = builder.mul(gated, header_preimage_limbs[limb]);
            builder.assert_zero(gated);
        }
        for byte in 10..18 {
            let missing_flag = builder.sub(one, header_preimage_active[byte]);
            let gated = builder.mul(active, level_is_nonzero);
            let gated = builder.mul(gated, missing_flag);
            builder.assert_zero(gated);
        }

        // Verify that every link-sorted parent hash is exactly one of the raw
        // direct-parent hashes in the canonical header preimage. Column sums
        // above enforce a one-to-one permutation (no omission or duplication).
        for j in 0..MAX_CHAIN_PARENTS {
            let mut header_position_active = zero;
            for p in 0..MAX_CHAIN_PARENTS {
                header_position_active = builder.add(
                    header_position_active,
                    parent_header_map[p * MAX_CHAIN_PARENTS + j],
                );
            }
            for byte in 0..32 {
                let header_byte_active = header_preimage_active[18 + j * 32 + byte];
                let missing = builder.sub(one, header_byte_active);
                let gated = builder.mul(active, level_is_nonzero);
                let gated = builder.mul(gated, header_position_active);
                let gated = builder.mul(gated, missing);
                builder.assert_zero(gated);
            }
            for limb in 0..8 {
                let packed_index = 9 + j * 16 + limb * 2;
                let header_u32 = builder.mul_add(
                    header_preimage_limbs[packed_index + 1],
                    two_pow_16,
                    header_preimage_limbs[packed_index],
                );
                for p in 0..MAX_CHAIN_PARENTS {
                    let map = parent_header_map[p * MAX_CHAIN_PARENTS + j];
                    let diff = builder.sub(parent_hash_limbs[p * 8 + limb], header_u32);
                    let gated = builder.mul(active, level_is_nonzero);
                    let gated = builder.mul(gated, map);
                    let gated = builder.mul(gated, diff);
                    builder.assert_zero(gated);
                }
            }
        }

        for limb in 0..8 {
            let digest_u32 = builder.mul_add(sha3_digest[limb * 2 + 1], two_pow_16, sha3_digest[limb * 2]);
            let hash_diff = builder.sub(digest_u32, block_hash_limbs[limb]);
            let active_hash_diff = builder.mul(active, hash_diff);
            builder.assert_zero(active_hash_diff);
        }

        // 8. Authenticated linear parents_by_level parser -> extract account_commitment & daa_score.
        let four_c = builder.define_const(EF::from(F::from_u64(4)));
        let u32_max_c = builder.define_const(EF::from(F::from_u64(0xffff_ffffu64)));
        let mut rem_levels = header_preimage_limbs[1];
        let mut rem_hash_words = zero;
        let mut prev_done = zero;
        let mut ext_acct_u16 = [zero; 16];
        let mut ext_daa_u16 = [zero; 4];

        for w in 0..MAX_PARENTS_BY_LEVEL_WORDS {
            let (is_hash_nz, not_hash_nz) = if w == 0 {
                (zero, one)
            } else {
                let is_hash_nz = builder.alloc_private_input("pbl_is_hash_nz");
                let hash_inv = builder.alloc_private_input("pbl_hash_inv");
                builder.assert_bool(is_hash_nz);
                let not_hash_nz = builder.sub(one, is_hash_nz);
                let h_zero = builder.mul(rem_hash_words, not_hash_nz);
                let h_zero_a = builder.mul(active, h_zero);
                builder.assert_zero(h_zero_a);
                let h_inv_p = builder.mul(rem_hash_words, hash_inv);
                let h_inv_d = builder.sub(h_inv_p, is_hash_nz);
                let h_inv_a = builder.mul(active, h_inv_d);
                builder.assert_zero(h_inv_a);
                (is_hash_nz, not_hash_nz)
            };
            let is_lvl_nz = builder.alloc_private_input("pbl_is_lvl_nz");
            let lvl_inv = builder.alloc_private_input("pbl_lvl_inv");
            builder.assert_bool(is_lvl_nz);

            let not_lvl_nz = builder.sub(one, is_lvl_nz);
            let l_zero = builder.mul(rem_levels, not_lvl_nz);
            let l_zero_a = builder.mul(active, l_zero);
            builder.assert_zero(l_zero_a);
            let l_inv_p = builder.mul(rem_levels, lvl_inv);
            let l_inv_d = builder.sub(l_inv_p, is_lvl_nz);
            let l_inv_a = builder.mul(active, l_inv_d);
            builder.assert_zero(l_inv_a);

            let take_hash = is_hash_nz;
            let take_len = builder.mul(not_hash_nz, is_lvl_nz);
            let is_done = builder.mul(not_hash_nz, not_lvl_nz);
            let not_prev_done = builder.sub(one, prev_done);
            let is_end = builder.mul(is_done, not_prev_done);

            let limb_base = 5 + 4 * w;
            let byte_base = 10 + 8 * w;

            let consuming = builder.add(take_hash, take_len);
            let miss_word = builder.sub(one, header_preimage_active[byte_base + 7]);
            let active_cons = builder.mul(active, consuming);
            let cons_chk = builder.mul(active_cons, miss_word);
            builder.assert_zero(cons_chk);

            let active_take_len = builder.mul(active, take_len);
            for hi in 1..4 {
                let hi_chk = builder.mul(active_take_len, header_preimage_limbs[limb_base + hi]);
                builder.assert_zero(hi_chk);
            }

            let active_end = builder.mul(active, is_end);
            let miss_tail = builder.sub(one, header_preimage_active[byte_base + 123]);
            let tail_chk = builder.mul(active_end, miss_tail);
            builder.assert_zero(tail_chk);

            for j in 0..16 {
                ext_acct_u16[j] = builder.mul_add(is_end, header_preimage_limbs[limb_base + 32 + j], ext_acct_u16[j]);
            }
            for j in 0..4 {
                ext_daa_u16[j] = builder.mul_add(is_end, header_preimage_limbs[limb_base + 58 + j], ext_daa_u16[j]);
            }

            let level_words = builder.mul(header_preimage_limbs[limb_base], four_c);
            let added_words = builder.mul(take_len, level_words);
            rem_levels = builder.sub(rem_levels, take_len);
            let rem_h_dec = builder.sub(rem_hash_words, take_hash);
            rem_hash_words = builder.add(rem_h_dec, added_words);
            prev_done = is_done;
        }

        let rem_l_chk = builder.mul(active, rem_levels);
        builder.assert_zero(rem_l_chk);
        let rem_h_chk = builder.mul(active, rem_hash_words);
        builder.assert_zero(rem_h_chk);
        let is_end_last = builder.sub(one, prev_done);
        let last_limb_base = 5 + 4 * MAX_PARENTS_BY_LEVEL_WORDS;
        let last_byte_base = 10 + 8 * MAX_PARENTS_BY_LEVEL_WORDS;
        let miss_tail_last = builder.sub(one, header_preimage_active[last_byte_base + 123]);
        let active_end_last = builder.mul(active, is_end_last);
        let tail_last_chk = builder.mul(active_end_last, miss_tail_last);
        builder.assert_zero(tail_last_chk);
        for j in 0..16 {
            ext_acct_u16[j] = builder.mul_add(is_end_last, header_preimage_limbs[last_limb_base + 32 + j], ext_acct_u16[j]);
        }
        for j in 0..4 {
            ext_daa_u16[j] = builder.mul_add(is_end_last, header_preimage_limbs[last_limb_base + 58 + j], ext_daa_u16[j]);
        }

        for k in 0..4 {
            let id_sr_diff = builder.sub(pis[32 + k], pis[14 + k]);
            let id_sr_chk = builder.mul(inactive, id_sr_diff);
            builder.assert_zero(id_sr_chk);
            let seed_sr_s = builder.mul(active_seed, pis[14 + k]);
            builder.assert_zero(seed_sr_s);
            let seed_sr_e = builder.mul(active_seed, pis[32 + k]);
            builder.assert_zero(seed_sr_e);

            let lo32 = builder.mul_add(ext_acct_u16[k * 4 + 1], two_pow_16, ext_acct_u16[k * 4]);
            let hi32 = builder.mul_add(ext_acct_u16[k * 4 + 3], two_pow_16, ext_acct_u16[k * 4 + 2]);

            let hi_is_max = builder.alloc_private_input("acct_hi_is_max");
            let hi_diff_inv = builder.alloc_private_input("acct_hi_diff_inv");
            builder.assert_bool(hi_is_max);
            let hi_diff = builder.sub(hi32, u32_max_c);
            let not_hi_max = builder.sub(one, hi_is_max);
            let hm1 = builder.mul(hi_diff, hi_is_max);
            let hm1_a = builder.mul(active_has_prev, hm1);
            builder.assert_zero(hm1_a);
            let hm2_p = builder.mul(hi_diff, hi_diff_inv);
            let hm2_d = builder.sub(hm2_p, not_hi_max);
            let hm2_a = builder.mul(active_has_prev, hm2_d);
            builder.assert_zero(hm2_a);
            let hm3 = builder.mul(hi_is_max, lo32);
            let hm3_a = builder.mul(active_has_prev, hm3);
            builder.assert_zero(hm3_a);

            let elem = builder.mul_add(hi32, two_pow_32, lo32);
            let sr_d = builder.sub(elem, pis[32 + k]);
            let sr_a = builder.mul(active_has_prev, sr_d);
            builder.assert_zero(sr_a);
        }

        let ext_daa_lo = builder.mul_add(ext_daa_u16[1], two_pow_16, ext_daa_u16[0]);
        let ext_daa_hi = builder.mul_add(ext_daa_u16[3], two_pow_16, ext_daa_u16[2]);
        if export_daa {
            builder.decompose_to_bits::<F>(pis[37], 32).map_err(|e| format!("header daa_lo bits: {e:?}"))?;
            builder.decompose_to_bits::<F>(pis[38], 32).map_err(|e| format!("header daa_hi bits: {e:?}"))?;
            let daa_lo_d = builder.sub(pis[37], ext_daa_lo);
            let daa_lo_a = builder.mul(active, daa_lo_d);
            builder.assert_zero(daa_lo_a);
            let daa_hi_d = builder.sub(pis[38], ext_daa_hi);
            let daa_hi_a = builder.mul(active, daa_hi_d);
            builder.assert_zero(daa_hi_a);
        }

        let exports: Vec<StatementExport> = pis.into_iter().map(StatementExport::Base).collect();
        let schema = builder.set_statement_exports::<F>(&exports).map_err(|e| format!("statement exports: {e:?}"))?;

        let circuit = builder.build().map_err(|e| format!("build chain circuit: {e:?}"))?;

        let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            Box::new(KeccakF1600Preprocessor),
            Box::new(Poseidon2Preprocessor),
            Box::new(RecomposePreprocessor::new(true)),
            Box::new(StatementPreprocessor::new(schema.clone())),
        ];
        let mut air_builders: Vec<Box<dyn NpoAirBuilder<RecursionConfig, 2>>> =
            poseidon2_air_builders_for_configs::<RecursionConfig, 2>(vec![Poseidon2Config::GOLDILOCKS_D2_W8]);
        air_builders.push(Box::new(KeccakF1600AirBuilder::<2>));
        air_builders.extend(recompose_air_builders::<RecursionConfig, 2>(1, true));
        air_builders.push(Box::new(StatementAirBuilder::<2>::new(schema.clone())));
        let mut prover = BatchStarkProver::new(config).with_table_packing(TablePacking::new(4, 4).with_min_trace_height(32));
        prover.register_poseidon2_table::<2>(Poseidon2Config::GOLDILOCKS_D2_W8);
        prover.register_table_prover(Box::new(KeccakF1600Prover::<2>));
        prover.register_recompose_table::<2>(true);
        prover.register_table_prover(Box::new(StatementProver::<2>::new(schema)));

        let prepared = prover
            .prepare_circuit::<EF, 2>(&circuit, &preprocessors, &air_builders, ConstraintProfile::Standard)
            .map_err(|e| format!("prepare chain prover: {e:?}"))?;

        Ok((circuit, prepared))
}

impl ChainStepProver {
    pub fn new() -> Result<Self, String> {
        let (circuit, prepared) = build_chain_step_circuit(false)?;
        Ok(Self { circuit, prepared })
    }

    pub fn verifier(&self) -> CircuitVerifier<RecursionConfig> {
        self.prepared.verifier()
    }

    /// Canonical verifier identity for a fixed-height V32 chain root.
    ///
    /// It is derived from the same leaf verifier and the exact 32 recursive
    /// state-transition layers used by `ChainProofFrontierArchive::finalize_fixed_height`.
    /// The result is cached because it is independent of block contents.
    pub fn fixed_v32_verifier_artifact(&self) -> Result<Vec<u8>, String> {
        static V32_PIN: std::sync::OnceLock<Result<Vec<u8>, String>> = std::sync::OnceLock::new();
        (*V32_PIN
            .get_or_init(|| {
                let mut identity = self.prove_identity(0, [0u8; 32], [0u8; 32], 1)?;
                for level in 0..CHAIN_FRONTIER_LEVELS {
                    identity = compose_two_chain_nodes(&identity, &identity)
                        .map_err(|e| format!("derive canonical V32 verifier at level {}: {e}", level + 1))?;
                }
                identity.statement.validate_canonical()?;
                if identity.statement.step_count != 0 || identity.statement.depth_end != 1 {
                    return Err("canonical V32 identity changed its zero-step endpoint".into());
                }
                identity.export_verifier_artifact()
            }))
            .clone()
    }

    pub fn prove_step(&self, w: &ChainStepWitness) -> Result<ChainProofNode, String> {
        let (stmt, pub_ef, priv_ef, _header_daa) = build_chain_step_witness_inputs(w)?;

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_ef).map_err(|e| format!("set public inputs: {e:?}"))?;
        runner.set_private_inputs(&priv_ef).map_err(|e| format!("set private inputs: {e:?}"))?;
        let traces = runner.run_with_diagnostics().map_err(|e| format!("run chain witness diagnostic:\n{e}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove chain leaf: {e:?}"))?;

        Ok(ChainProofNode { proof, statement: stmt, verifier: self.verifier() })
    }

    /// Prove a zero-step identity transition at an established chain endpoint.
    ///
    /// This uses exactly the same prepared circuit and verifier as `prove_step`.
    /// It is intended for fixed-height recursive padding, not as a block proof.
    pub fn prove_identity(&self, order_tag: u8, block_hash: [u8; 32], link: [u8; 32], depth: u32) -> Result<ChainProofNode, String> {
        self.prove_identity_with_state(order_tag, block_hash, link, depth, [0u8; 32])
    }

    pub fn prove_identity_with_state(
        &self,
        order_tag: u8,
        block_hash: [u8; 32],
        link: [u8; 32],
        depth: u32,
        state_root: [u8; 32],
    ) -> Result<ChainProofNode, String> {
        let statement = RecursiveChainStatement {
            order_tag,
            block_hash_start: Some(block_hash),
            link_start: Some(link),
            depth_start: depth,
            state_root_start: state_root,
            block_hash_end: block_hash,
            link_end: link,
            depth_end: depth,
            state_root_end: state_root,
            step_count: 0,
        };

        statement.validate_canonical()?;

        let pub_ef: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();

        let mut priv_ef: Vec<EF> = Vec::with_capacity(4 + 16 + MAX_CHAIN_PARENTS * 26 + MAX_CHAIN_PARENTS * MAX_CHAIN_PARENTS + (MAX_CHAIN_PARENTS - 1) * 9);

        // active, has_prev, n_parents, depth_prev_minus_1
        for _ in 0..4 {
            priv_ef.push(EF::ZERO);
        }

        // Previous block hash witness: unused by identity leaves.
        for _ in 0..8 {
            priv_ef.push(EF::ZERO);
        }

        // Current block hash witness: bound to the unchanged public endpoint.
        for limb in bytes32_to_eight_u32_fields(&block_hash) {
            priv_ef.push(EF::from(limb));
        }

        // Parent link slots, paired parent block-hash slots, and header permutation map.
        for _ in 0..(MAX_CHAIN_PARENTS * 8) {
            priv_ef.push(EF::ZERO);
        }
        for _ in 0..(MAX_CHAIN_PARENTS * 8) {
            priv_ef.push(EF::ZERO);
        }
        for _ in 0..(MAX_CHAIN_PARENTS * MAX_CHAIN_PARENTS) {
            priv_ef.push(EF::ZERO);
        }

        // Parent-active flags.
        for _ in 0..MAX_CHAIN_PARENTS {
            priv_ef.push(EF::ZERO);
        }

        // Parent-selected flags.
        for _ in 0..MAX_CHAIN_PARENTS {
            priv_ef.push(EF::ZERO);
        }

        // Lexicographic difference selectors.
        for _ in 0..((MAX_CHAIN_PARENTS - 1) * 8) {
            priv_ef.push(EF::ZERO);
        }

        // Lexicographic difference witnesses.
        for _ in 0..(MAX_CHAIN_PARENTS - 1) {
            priv_ef.push(EF::ZERO);
        }

        // Identity rows do not authenticate a block header. The SHA3 relation is
        // gated by `active == 0`; supply the canonical all-zero inactive payload.
        for _ in 0..(MAX_HEADER_PREIMAGE_BYTES / 2) {
            priv_ef.push(EF::ZERO);
        }
        for _ in 0..MAX_HEADER_PREIMAGE_BYTES {
            priv_ef.push(EF::ZERO);
        }
        priv_ef.push(EF::ZERO);

        // DAG mode is derived from public tag (identity tag 0 here), so all
        // reserved parent membership and append-path witnesses are canonical zero.
        for _ in 0..MAX_CHAIN_PARENTS { priv_ef.push(EF::ZERO); }
        for _ in 0..(MAX_CHAIN_PARENTS * DAG_ACCUMULATOR_DEPTH * 4) { priv_ef.push(EF::ZERO); }
        for _ in 0..(DAG_ACCUMULATOR_DEPTH * 4) { priv_ef.push(EF::ZERO); }
        for _ in 0..(MAX_PARENTS_BY_LEVEL_WORDS * 4 + 6) { priv_ef.push(EF::ZERO); }

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_ef).map_err(|e| format!("set identity public inputs: {e:?}"))?;
        runner.set_private_inputs(&priv_ef).map_err(|e| format!("set identity private inputs: {e:?}"))?;

        let traces = runner.run().map_err(|e| format!("run identity chain witness: {e:?}"))?;

        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove identity chain leaf: {e:?}"))?;

        Ok(ChainProofNode { proof, statement, verifier: self.verifier() })
    }

    /// Build an identity segment at a fixed recursive level.
    ///
    /// Level 0 is one identity leaf.
    /// Level 1 is two recursively composed identity leaves.
    /// Level L represents a zero-transition segment with verifier level L.
    ///
    /// The endpoint and real chain step count remain unchanged.
    pub fn prove_identity_segment(
        &self,
        order_tag: u8,
        block_hash: [u8; 32],
        link: [u8; 32],
        depth: u32,
        level: u8,
    ) -> Result<ChainProofNode, String> {
        if level as usize >= CHAIN_FRONTIER_LEVELS {
            return Err(format!("identity segment level {} exceeds maximum supported level {}", level, CHAIN_FRONTIER_LEVELS - 1));
        }

        let mut node = self.prove_identity(order_tag, block_hash, link, depth)?;

        for current_level in 0..level {
            node = compose_two_chain_nodes(&node, &node)
                .map_err(|error| format!("compose identity segment at level {}: {}", current_level + 1, error))?;
        }

        node.statement.validate_canonical()?;
        Ok(node)
    }
}

fn build_chain_step_witness_inputs(
    w: &ChainStepWitness,
) -> Result<(RecursiveChainStatement, Vec<EF>, Vec<EF>, u64), String> {
    let (_end_w, header_acct_comm, header_daa) = parse_header_preimage_state_fields(&w.header_preimage)?;
    if w.depth_prev == 0 {
        if w.state_root_prev != [0u8; 32] || w.state_root_new != [0u8; 32] {
            return Err("genesis step must have EMPTY state_root_prev and state_root_new".into());
        }
    } else if w.state_root_new != header_acct_comm {
        return Err("non-genesis state_root_new does not match header.account_commitment".into());
    }
        let dag_mode = w.order_tag == DAG_ACCUMULATOR_ORDER_TAG;
        if w.other_parent_links.len() != w.other_parent_hashes.len() {
            return Err("other parent link/hash arrays have different lengths".into());
        }
        let expected_parent_count = if dag_mode {
            w.other_parent_links.len()
        } else {
            w.other_parent_links.len() + if w.link_prev.is_some() { 1 } else { 0 }
        };
        if w.direct_parent_hashes.len() != expected_parent_count {
            return Err("direct header parent count differs from witness parent count".into());
        }
        let mut parent_pairs: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(w.direct_parent_hashes.len());
        let has_prev = if dag_mode {
            if w.link_prev.is_none() {
                return Err("DAG accumulator step is missing the prior accumulator root".into());
            }
            false
        } else {
            match (w.link_prev, w.block_hash_prev) {
                (Some(prev_link), Some(prev_hash)) => {
                    parent_pairs.push((prev_link, prev_hash));
                    true
                }
                (None, None) => false,
                _ => return Err("selected parent hash/link presence mismatch".into()),
            }
        };
        parent_pairs.extend(
            w.other_parent_links
                .iter()
                .copied()
                .zip(w.other_parent_hashes.iter().copied()),
        );
        if parent_pairs.len() > MAX_CHAIN_PARENTS {
            return Err(format!("too many parents: {} > MAX_CHAIN_PARENTS ({})", parent_pairs.len(), MAX_CHAIN_PARENTS));
        }
        parent_pairs.sort_by_key(|(link, _hash)| *link);
        if parent_pairs.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err("duplicate parent link in chain step witness".into());
        }
        let parents: Vec<[u8; 32]> = parent_pairs.iter().map(|(link, _hash)| *link).collect();
        let paired_parent_hashes: Vec<[u8; 32]> = parent_pairs.iter().map(|(_link, hash)| *hash).collect();
        let mut sorted_header_hashes = w.direct_parent_hashes.clone();
        sorted_header_hashes.sort_unstable();
        if sorted_header_hashes.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err("duplicate direct parent hash in header witness".into());
        }
        let mut sorted_paired_hashes = paired_parent_hashes.clone();
        sorted_paired_hashes.sort_unstable();
        if sorted_paired_hashes != sorted_header_hashes {
            return Err("parent link/hash pairs do not match the header direct-parent hash set".into());
        }
        if w.header_preimage.len() > MAX_HEADER_PREIMAGE_BYTES {
            return Err(format!(
                "canonical header preimage is {} bytes; maximum is {}",
                w.header_preimage.len(), MAX_HEADER_PREIMAGE_BYTES
            ));
        }
        if block_hash_from_header_preimage(&w.header_preimage) != w.block_hash {
            return Err("block_hash does not match SHA3-256(BlockHash-domain || canonical header preimage)".into());
        }

        let selected_idx = if !dag_mode {
            if let Some(prev) = w.link_prev {
                Some(parents.iter().position(|p| *p == prev).ok_or_else(|| "selected parent missing from sorted parents".to_string())?)
            } else {
                None
            }
        } else {
            None
        };

        let stmt = RecursiveChainStatement::from_witness(w);
        let pub_ef: Vec<EF> = stmt.to_base_fields().into_iter().map(EF::from).collect();

        if !dag_mode && w.block_hash_prev.is_some() != has_prev {
            return Err("selected-parent block hash presence must match selected-parent link presence".into());
        }
        if dag_mode {
            if w.depth_prev == 0 && w.block_hash_prev.is_some() {
                return Err("DAG accumulator genesis must not have a prior tip hash".into());
            }
            if w.depth_prev > 0 && w.block_hash_prev.is_none() {
                return Err("non-empty DAG accumulator must name its prior tip hash".into());
            }
        }
        if w.depth_new != w.depth_prev.checked_add(1).ok_or_else(|| "chain depth overflow".to_string())? {
            return Err("chain step depth must increase by exactly one".into());
        }
        let mut priv_ef: Vec<EF> = Vec::with_capacity(4 + 16 + MAX_CHAIN_PARENTS * 26 + MAX_CHAIN_PARENTS * MAX_CHAIN_PARENTS + (MAX_CHAIN_PARENTS - 1) * 9);
        priv_ef.push(EF::ONE); // active: real block transition
        priv_ef.push(if has_prev { EF::ONE } else { EF::ZERO });
        priv_ef.push(EF::from(F::from_u64(parents.len() as u64)));
        priv_ef.push(EF::from(F::from_u64(w.depth_prev.saturating_sub(1) as u64)));

        for limb in w.block_hash_prev.as_ref().map(bytes32_to_eight_u32_fields).unwrap_or([F::ZERO; 8]) {
            priv_ef.push(EF::from(limb));
        }
        for limb in bytes32_to_eight_u32_fields(&w.block_hash) {
            priv_ef.push(EF::from(limb));
        }
        for p in 0..MAX_CHAIN_PARENTS {
            if p < parents.len() {
                for limb in bytes32_to_eight_u32_fields(&parents[p]) {
                    priv_ef.push(EF::from(limb));
                }
            } else {
                for _ in 0..8 {
                    priv_ef.push(EF::ZERO);
                }
            }
        }
        for p in 0..MAX_CHAIN_PARENTS {
            if p < paired_parent_hashes.len() {
                for limb in bytes32_to_eight_u32_fields(&paired_parent_hashes[p]) {
                    priv_ef.push(EF::from(limb));
                }
            } else {
                for _ in 0..8 {
                    priv_ef.push(EF::ZERO);
                }
            }
        }
        for p in 0..MAX_CHAIN_PARENTS {
            let header_index = if p < paired_parent_hashes.len() {
                Some(
                    w.direct_parent_hashes
                        .iter()
                        .position(|hash| hash == &paired_parent_hashes[p])
                        .ok_or_else(|| "parent hash absent from canonical header parent list".to_string())?,
                )
            } else {
                None
            };
            for j in 0..MAX_CHAIN_PARENTS {
                priv_ef.push(if header_index == Some(j) { EF::ONE } else { EF::ZERO });
            }
        }
        for p in 0..MAX_CHAIN_PARENTS {
            priv_ef.push(if p < parents.len() { EF::ONE } else { EF::ZERO });
        }
        for p in 0..MAX_CHAIN_PARENTS {
            priv_ef.push(if selected_idx == Some(p) { EF::ONE } else { EF::ZERO });
        }
        let mut diff_minus_1_vals: Vec<EF> = Vec::with_capacity(MAX_CHAIN_PARENTS - 1);
        for p in 1..MAX_CHAIN_PARENTS {
            if p < parents.len() {
                let mut found = false;
                for l in 0..8 {
                    let a = u32::from_be_bytes(parents[p - 1][l * 4..(l + 1) * 4].try_into().unwrap());
                    let b = u32::from_be_bytes(parents[p][l * 4..(l + 1) * 4].try_into().unwrap());
                    if !found && a != b {
                        debug_assert!(b > a);
                        priv_ef.push(EF::ONE);
                        diff_minus_1_vals.push(EF::from(F::from_u64((b - a - 1) as u64)));
                        found = true;
                    } else {
                        priv_ef.push(EF::ZERO);
                    }
                }
                if !found {
                    return Err("identical adjacent parents after sort".into());
                }
            } else {
                for _ in 0..8 {
                    priv_ef.push(EF::ZERO);
                }
                diff_minus_1_vals.push(EF::ZERO);
            }
        }
        priv_ef.extend(diff_minus_1_vals);

        // Fixed-capacity little-endian u16 packing of the canonical header bytes.
        let mut padded_header = vec![0u8; MAX_HEADER_PREIMAGE_BYTES];
        padded_header[..w.header_preimage.len()].copy_from_slice(&w.header_preimage);
        for pair in padded_header.chunks_exact(2) {
            let limb = u16::from_le_bytes([pair[0], pair[1]]);
            priv_ef.push(EF::from(F::from_u64(limb as u64)));
        }
        for index in 0..MAX_HEADER_PREIMAGE_BYTES {
            priv_ef.push(if index < w.header_preimage.len() { EF::ONE } else { EF::ZERO });
        }
        priv_ef.push(EF::from(F::from_u64(w.header_preimage.len() as u64)));

        let dag_mode = w.order_tag == DAG_ACCUMULATOR_ORDER_TAG;
        let mut ordered_dag_paths = Vec::<Option<&DagParentMerklePath>>::with_capacity(MAX_CHAIN_PARENTS);
        if dag_mode {
            let dag = w.dag_auth.as_ref().ok_or_else(|| "DAG accumulator leaf is missing parent membership paths".to_string())?;
            if dag.parent_paths.len() != parent_pairs.len() {
                return Err(format!("DAG membership path count {} differs from direct parent count {}", dag.parent_paths.len(), parent_pairs.len()));
            }
            if dag.insert_siblings.len() != DAG_ACCUMULATOR_DEPTH {
                return Err(format!("DAG append path must have {} siblings", DAG_ACCUMULATOR_DEPTH));
            }
            if w.depth_prev == 0 && w.block_hash_prev.is_some() {
                return Err("empty DAG accumulator cannot have a previous tip hash".into());
            }
            if w.depth_prev != 0 && w.block_hash_prev.is_none() {
                return Err("non-empty DAG accumulator must carry the previous tip hash".into());
            }
            let prior_root = w.link_prev.ok_or_else(|| "DAG accumulator statement is missing its prior root".to_string())?;
            if w.depth_prev == 0 && prior_root != dag_accumulator_empty_root() {
                return Err("DAG accumulator genesis root mismatch".into());
            }
            for (parent_link, parent_hash) in &parent_pairs {
                let path = dag.parent_paths.iter().find(|path| path.block_hash == *parent_hash)
                    .ok_or_else(|| format!("missing DAG membership path for direct parent {}", hex::encode(parent_hash)))?;
                if path.siblings.len() != DAG_ACCUMULATOR_DEPTH {
                    return Err(format!("DAG parent {} path must have {} siblings", hex::encode(parent_hash), DAG_ACCUMULATOR_DEPTH));
                }
                if path.index >= w.depth_prev {
                    return Err("DAG direct parent index is not in the already-authenticated prefix".into());
                }
                dag_accumulator_verify_parent(&prior_root, parent_hash, parent_link, path.index, &path.siblings)?;
                ordered_dag_paths.push(Some(path));
            }
            let parent_links_sorted: Vec<[u8; 32]> = parents.clone();
            let expected_block_link = sahyadri_smt::hash_chain_link(1, &w.block_hash, &parent_links_sorted);
            if expected_block_link != dag.block_link {
                return Err("DAG block-link witness does not match the current block and authenticated parent links".into());
            }
            let empty_roots = dag_accumulator_empty_roots();
            let old_root = dag_accumulator_root_from_path(empty_roots[0], w.depth_prev, &dag.insert_siblings)?;
            if old_root != prior_root {
                return Err("DAG append empty-position path does not reach the prior accumulator root".into());
            }
            for (level, sibling) in dag.insert_siblings.iter().enumerate() {
                if ((w.depth_prev >> level) & 1) == 0 && *sibling != empty_roots[level] {
                    return Err(format!("DAG append path has a non-empty right subtree at level {level}"));
                }
            }
            let new_leaf = dag_accumulator_leaf_hash(w.depth_prev, &w.block_hash, &dag.block_link);
            let new_root = dag_accumulator_root_from_path(new_leaf, w.depth_prev, &dag.insert_siblings)?;
            if new_root != w.link_new {
                return Err("DAG append path does not produce the public new accumulator root".into());
            }
        } else if w.dag_auth.is_some() {
            return Err("legacy selected-chain witness must not carry DAG accumulator authentication".into());
        }

        for p in 0..MAX_CHAIN_PARENTS {
            let path = ordered_dag_paths.get(p).and_then(|path| *path);
            priv_ef.push(EF::from(F::from_u64(path.map(|path| path.index as u64).unwrap_or(0))));
        }
        for p in 0..MAX_CHAIN_PARENTS {
            let path = ordered_dag_paths.get(p).and_then(|path| *path);
            for level in 0..DAG_ACCUMULATOR_DEPTH {
                let limbs = path
                    .map(|path| bytes32_to_four_fields(&path.siblings[level]))
                    .unwrap_or([F::ZERO; 4]);
                for limb in limbs { priv_ef.push(EF::from(limb)); }
            }
        }
        let insert_path = if dag_mode {
            w.dag_auth.as_ref().expect("checked DAG auth").insert_siblings.as_slice()
        } else { &[] };
        for level in 0..DAG_ACCUMULATOR_DEPTH {
            let limbs = insert_path.get(level).map(bytes32_to_four_fields).unwrap_or([F::ZERO; 4]);
            for limb in limbs { priv_ef.push(EF::from(limb)); }
        }


    push_header_parser_witness(&mut priv_ef, &padded_header, w.depth_prev != 0, &header_acct_comm);
    Ok((stmt, pub_ef, priv_ef, header_daa))
}

fn push_header_parser_witness(priv_ef: &mut Vec<EF>, padded_header: &[u8], check_acct_canonical: bool, header_acct_comm: &[u8; 32]) {
    let mut rem_levels = u16::from_le_bytes([padded_header[2], padded_header[3]]) as u64;
    let mut rem_hash_words = 0u64;
    for w in 0..MAX_PARENTS_BY_LEVEL_WORDS {
        let is_hash_nz = rem_hash_words != 0;
        let hash_inv = if is_hash_nz { F::from_u64(rem_hash_words).inverse() } else { F::ZERO };
        let is_lvl_nz = rem_levels != 0;
        let lvl_inv = if is_lvl_nz { F::from_u64(rem_levels).inverse() } else { F::ZERO };
        if w > 0 {
            priv_ef.push(if is_hash_nz { EF::ONE } else { EF::ZERO });
            priv_ef.push(EF::from(hash_inv));
        }
        priv_ef.push(if is_lvl_nz { EF::ONE } else { EF::ZERO });
        priv_ef.push(EF::from(lvl_inv));
        if is_hash_nz {
            rem_hash_words -= 1;
        } else if is_lvl_nz {
            let b = 10 + 8 * w;
            let level_len = u16::from_le_bytes([padded_header[b], padded_header[b + 1]]) as u64;
            rem_levels -= 1;
            rem_hash_words += level_len * 4;
        }
    }
    for k in 0..4 {
        if check_acct_canonical {
            let hi32 = u32::from_le_bytes(header_acct_comm[k * 8 + 4..k * 8 + 8].try_into().unwrap()) as u64;
            let hi_is_max = hi32 == 0xffff_ffffu64;
            let hi_diff = F::from_u64(hi32) - F::from_u64(0xffff_ffffu64);
            priv_ef.push(if hi_is_max { EF::ONE } else { EF::ZERO });
            priv_ef.push(EF::from(if hi_is_max { F::ZERO } else { hi_diff.inverse() }));
        } else {
            priv_ef.push(EF::ZERO);
            priv_ef.push(EF::ZERO);
        }
    }
}

fn build_chain_identity_private_witness(block_hash: &[u8; 32]) -> Vec<EF> {
    let mut priv_ef = Vec::new();
    for _ in 0..12 { priv_ef.push(EF::ZERO); }
    for limb in bytes32_to_eight_u32_fields(block_hash) { priv_ef.push(EF::from(limb)); }
    let zeros = MAX_CHAIN_PARENTS * 18 + MAX_CHAIN_PARENTS * MAX_CHAIN_PARENTS + (MAX_CHAIN_PARENTS - 1) * 9
        + MAX_HEADER_PREIMAGE_BYTES / 2 + MAX_HEADER_PREIMAGE_BYTES + 1
        + MAX_CHAIN_PARENTS + MAX_CHAIN_PARENTS * DAG_ACCUMULATOR_DEPTH * 4 + DAG_ACCUMULATOR_DEPTH * 4
        + MAX_PARENTS_BY_LEVEL_WORDS * 4 + 6;
    priv_ef.resize(priv_ef.len() + zeros, EF::ZERO);
    priv_ef
}

pub struct ChainHeaderStepProver {
    circuit: Circuit<EF>,
    prepared: PreparedCircuitProver<RecursionConfig>,
}

pub struct ChainHeaderStepProof {
    pub proof: BatchStarkProof<RecursionConfig>,
    pub statement: RecursiveChainStatement,
    pub daa_score: u64,
    pub verifier: CircuitVerifier<RecursionConfig>,
}

impl ChainHeaderStepProof {
    pub fn to_base_fields(&self) -> [F; HEADER_STEP_STATEMENT_LEN] {
        let base = self.statement.to_base_fields();
        let mut out = [F::ZERO; HEADER_STEP_STATEMENT_LEN];
        out[..CHAIN_STATEMENT_LEN].copy_from_slice(&base);
        out[CHAIN_STATEMENT_LEN] = F::from_u64(self.daa_score & 0xffff_ffff);
        out[CHAIN_STATEMENT_LEN + 1] = F::from_u64(self.daa_score >> 32);
        out
    }
}

impl ChainHeaderStepProver {
    pub fn new() -> Result<Self, String> {
        let (circuit, prepared) = build_chain_step_circuit(true)?;
        Ok(Self { circuit, prepared })
    }

    pub fn verifier(&self) -> CircuitVerifier<RecursionConfig> {
        self.prepared.verifier()
    }

    pub fn prove_step(&self, w: &ChainStepWitness) -> Result<ChainHeaderStepProof, String> {
        let (stmt, mut pub_ef, priv_ef, header_daa) = build_chain_step_witness_inputs(w)?;
        pub_ef.push(EF::from(F::from_u64(header_daa & 0xffff_ffff)));
        pub_ef.push(EF::from(F::from_u64(header_daa >> 32)));
        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_ef).map_err(|e| format!("set header step pub: {e:?}"))?;
        runner.set_private_inputs(&priv_ef).map_err(|e| format!("set header step priv: {e:?}"))?;
        let traces = runner.run_with_diagnostics().map_err(|e| format!("run header step witness:\n{e}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove header step: {e:?}"))?;
        Ok(ChainHeaderStepProof { proof, statement: stmt, daa_score: header_daa, verifier: self.verifier() })
    }

    pub fn prove_identity(&self, order_tag: u8, block_hash: [u8; 32], link: [u8; 32], depth: u32, state_root: [u8; 32], daa_score: u64) -> Result<ChainHeaderStepProof, String> {
        let statement = RecursiveChainStatement {
            order_tag, block_hash_start: Some(block_hash), link_start: Some(link), depth_start: depth,
            state_root_start: state_root, block_hash_end: block_hash, link_end: link, depth_end: depth,
            state_root_end: state_root, step_count: 0,
        };
        statement.validate_canonical()?;
        let mut pub_ef: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();
        pub_ef.push(EF::from(F::from_u64(daa_score & 0xffff_ffff)));
        pub_ef.push(EF::from(F::from_u64(daa_score >> 32)));
        let priv_ef = build_chain_identity_private_witness(&block_hash);
        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_ef).map_err(|e| format!("set header id pub: {e:?}"))?;
        runner.set_private_inputs(&priv_ef).map_err(|e| format!("set header id priv: {e:?}"))?;
        let traces = runner.run().map_err(|e| format!("run header id witness: {e:?}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove header id: {e:?}"))?;
        Ok(ChainHeaderStepProof { proof, statement, daa_score, verifier: self.verifier() })
    }
}

type UnifiedBinderFn = Box<
    dyn Fn(
        &BatchStarkProof<RecursionConfig>,
        &[F; HEADER_STEP_STATEMENT_LEN],
        &BatchStarkProof<RecursionConfig>,
        &[F; crate::account_state_circuit::BLOCK_STATE_STATEMENT_LEN],
    ) -> Result<BatchStarkProof<RecursionConfig>, String>,
>;

thread_local! {
    static UNIFIED_BINDER_CACHE: std::cell::RefCell<
        Option<(Vec<u8>, Vec<u8>, CircuitVerifier<RecursionConfig>, UnifiedBinderFn)>,
    > = std::cell::RefCell::new(None);
}

pub fn clear_unified_binder_cache() {
    UNIFIED_BINDER_CACHE.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

pub struct UnifiedBlockProver {
    pub header_prover: ChainHeaderStepProver,
}

impl UnifiedBlockProver {
    pub fn new() -> Result<Self, String> {
        Ok(Self { header_prover: ChainHeaderStepProver::new()? })
    }

    /// Recursively bind an authenticated `ChainHeaderStepProof` (39 fields) and a constant-shape
    /// `BlockStateProofNode` (21 fields) into one standard 37-field V32 `ChainProofNode`.
    pub fn bind_header_and_state(
        header_proof: &ChainHeaderStepProof,
        state_node: &crate::account_state_circuit::BlockStateProofNode,
    ) -> Result<ChainProofNode, String> {
        header_proof.statement.validate_canonical()?;
        state_node.verify()?;
        if header_proof.statement.state_root_start != state_node.statement.old_root {
            return Err("unified bind: chain state_root_start != block state old_root".into());
        }
        if header_proof.statement.state_root_end != state_node.statement.new_root {
            return Err("unified bind: chain state_root_end != block state new_root".into());
        }
        if state_node.statement.escrow_start != 0 || state_node.statement.escrow_end != 0 {
            return Err("unified bind: non-zero escrow boundary".into());
        }
        if state_node.statement.coinbase_start != 0 {
            return Err("unified bind: non-zero coinbase_start".into());
        }
        if header_proof.daa_score != state_node.statement.daa_score {
            return Err("unified bind: header daa_score != block state daa_score".into());
        }
        if header_proof.statement.step_count == 0 && state_node.statement.step_count != 0 {
            return Err("unified bind: identity chain step cannot carry state steps".into());
        }
        if header_proof.statement.step_count > 0 && header_proof.statement.depth_start == 0 && state_node.statement.step_count != 0 {
            return Err("unified bind: genesis block must have 0 state steps".into());
        }



        let left_vk = header_proof
            .verifier
            .encode_verifier_artifact(ArtifactLimits::default())
            .map_err(|e| format!("encode header verifier artifact: {e}"))?;
        let right_vk = state_node
            .verifier
            .encode_verifier_artifact(ArtifactLimits::default())
            .map_err(|e| format!("encode state verifier artifact: {e}"))?;
        let left_stmt = header_proof.to_base_fields();
        let right_stmt = state_node.statement.to_base_fields();

        let (proof, verifier) = UNIFIED_BINDER_CACHE.with(|cell| -> Result<(BatchStarkProof<RecursionConfig>, CircuitVerifier<RecursionConfig>), String> {
            let mut cache = cell.borrow_mut();
            let hit = cache.as_ref().map(|(lk, rk, _, _)| *lk == left_vk && *rk == right_vk).unwrap_or(false);
            if !hit {
                *cache = None;
                let output_config = build_chain_recursion_config()?;
                let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();
                let owner = TrustedPreparedAggregation::<RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>::new_custom_composition(
                    TrustedPreparedSource::BatchStark { verifier: header_proof.verifier.clone(), proof: &header_proof.proof, statement: &left_stmt },
                    TrustedPreparedSource::BatchStark { verifier: state_node.verifier.clone(), proof: &state_node.proof, statement: &right_stmt },
                    output_config,
                    backend,
                    ProveNextLayerParams::default(),
                    p3_circuit::StatementSchema::try_new(vec![p3_circuit::StatementField::Base; CHAIN_STATEMENT_LEN]).map_err(|e| format!("unified statement schema: {e:?}"))?,
                    |builder: &mut CircuitBuilder<EF>, left_pis: &[ExprId], right_pis: &[ExprId]| {
                        let one = builder.define_const(EF::ONE);
                        for k in 0..4 {
                            let d_start = builder.sub(left_pis[14 + k], right_pis[k]);
                            builder.assert_zero(d_start);
                            let d_end = builder.sub(left_pis[32 + k], right_pis[10 + k]);
                            builder.assert_zero(d_end);
                        }
                        // Escrow balanced (0 -> 0) and coinbase_start == 0.
                        // Route through ALU `x + x = 0` so Public inputs never DSU-merge with Const(0).
                        for &idx in &[4usize, 5, 14, 15, 6, 7] {
                            let twice = builder.add(right_pis[idx], right_pis[idx]);
                            builder.assert_zero(twice);
                        }
                        // Authenticated header.daa_score == state.daa_score (DAA O(1) assert wire)
                        let d_daa_lo = builder.sub(left_pis[37], right_pis[8]);
                        builder.assert_zero(d_daa_lo);
                        let d_daa_hi = builder.sub(left_pis[38], right_pis[9]);
                        builder.assert_zero(d_daa_hi);
                        // Identity chain step (step_count == 0) cannot carry state steps
                        let is_id = builder.sub(one, left_pis[36]);
                        let id_steps = builder.mul(is_id, right_pis[20]);
                        builder.assert_zero(id_steps);
                        Ok(left_pis[..CHAIN_STATEMENT_LEN].to_vec())
                    },
                )
                .map_err(|e| format!("prepare unified block composition: {e:?}"))?;
                let verifier = owner.verifier();
                let prove_fn: UnifiedBinderFn = Box::new(move |lp, ls, rp, rs| {
                    owner
                        .prove(
                            TrustedPreparedInput::BatchStark { proof: lp, statement: ls },
                            TrustedPreparedInput::BatchStark { proof: rp, statement: rs },
                        )
                        .map(|out| out.0)
                        .map_err(|e| format!("prove unified block composition: {e:?}"))
                });
                *cache = Some((left_vk, right_vk, verifier, prove_fn));
            }
            let (_, _, verifier, prove_fn) = cache.as_ref().expect("cached unified binder");
            let proof = prove_fn(&header_proof.proof, &left_stmt, &state_node.proof, &right_stmt)?;
            Ok((proof, verifier.clone()))
        })?;

        let node = ChainProofNode { proof, statement: header_proof.statement.clone(), verifier };
        node.verify()?;
        Ok(node)
    }

    pub fn prove_unified_block(
        &self,
        w: &ChainStepWitness,
        state_node: &crate::account_state_circuit::BlockStateProofNode,
    ) -> Result<ChainProofNode, String> {
        let header_proof = self.header_prover.prove_step(w)?;
        Self::bind_header_and_state(&header_proof, state_node)
    }

    pub fn prove_unified_identity(
        &self,
        order_tag: u8,
        block_hash: [u8; 32],
        link: [u8; 32],
        depth: u32,
        state_root: [u8; 32],
        acct_prover: &crate::account_state_circuit::AccountTransitionProver,
        did_prover: &crate::did_state_circuit::DidTransitionProver,
        acct_height: usize,
        did_height: usize,
    ) -> Result<ChainProofNode, String> {
        let header_id = self.header_prover.prove_identity(order_tag, block_hash, link, depth, state_root, 0)?;
        let state_id = crate::did_state_circuit::compose_block_state_fixed_height(
            acct_prover, did_prover, vec![], vec![], acct_height, did_height, state_root, 0,
        )?;
        Self::bind_header_and_state(&header_id, &state_id)
    }
}

fn checked_chain_step_count(left: u32, right: u32) -> Result<u32, String> {
    left.checked_add(right).ok_or_else(|| "chain step_count overflow".to_string())
}

/// Compose two contiguous `ChainProofNode`s into one O(1) proof via in-circuit state transition.
pub fn compose_two_chain_nodes(left: &ChainProofNode, right: &ChainProofNode) -> Result<ChainProofNode, String> {
    if left.statement.order_tag != right.statement.order_tag {
        return Err("order_tag mismatch between left and right chain nodes".into());
    }
    if left.statement.block_hash_end != right.statement.block_hash_start.unwrap_or([0u8; 32])
        || right.statement.block_hash_start.is_none()
        || left.statement.link_end != right.statement.link_start.unwrap_or([0u8; 32])
        || right.statement.link_start.is_none()
        || left.statement.depth_end != right.statement.depth_start
        || left.statement.state_root_end != right.statement.state_root_start
    {
        return Err("discontinuity between left.final_state and right.initial_state".into());
    }

    let layout = chain_transition_layout()?;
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
    .map_err(|e| format!("prepare state transition: {e:?}"))?;

    let output = owner
        .prove(
            TrustedPreparedInput::BatchStark { proof: &left.proof, statement: &left_stmt },
            TrustedPreparedInput::BatchStark { proof: &right.proof, statement: &right_stmt },
        )
        .map_err(|e| format!("prove state transition: {e:?}"))?;

    let combined_stmt = RecursiveChainStatement {
        order_tag: left.statement.order_tag,
        block_hash_start: left.statement.block_hash_start,
        link_start: left.statement.link_start,
        depth_start: left.statement.depth_start,
        state_root_start: left.statement.state_root_start,
        block_hash_end: right.statement.block_hash_end,
        link_end: right.statement.link_end,
        depth_end: right.statement.depth_end,
        state_root_end: right.statement.state_root_end,
        step_count: checked_chain_step_count(left.statement.step_count, right.statement.step_count)?,
    };

    Ok(ChainProofNode { proof: output.0, statement: combined_stmt, verifier: owner.verifier() })
}

fn check_contiguous(left: &ChainProofNode, right: &ChainProofNode) -> Result<(), String> {
    if left.statement.order_tag != right.statement.order_tag {
        return Err("order_tag mismatch between left and right chain nodes".into());
    }
    if left.statement.block_hash_end != right.statement.block_hash_start.unwrap_or([0u8; 32])
        || right.statement.block_hash_start.is_none()
        || left.statement.link_end != right.statement.link_start.unwrap_or([0u8; 32])
        || right.statement.link_start.is_none()
        || left.statement.depth_end != right.statement.depth_start
        || left.statement.state_root_end != right.statement.state_root_start
    {
        return Err("discontinuity between left.final_state and right.initial_state".into());
    }
    Ok(())
}

/// Number of binary levels needed to represent a u32 chain-step count.
pub const CHAIN_FRONTIER_LEVELS: usize = 32;

/// Bounded binary accumulator for contiguous chain-proof segments.
///
/// Slot `i` contains either no segment or one segment containing exactly
/// `2^i` chain steps. Older segments occupy higher slots; newer segments
/// occupy lower slots.
///
/// This bounds frontier slot count independently of chain length. It does
/// not, by itself, establish fixed root-verifier identity.
pub struct ChainProofFrontier {
    slots: [Option<ChainProofNode>; CHAIN_FRONTIER_LEVELS],
    step_count: u32,
}

impl ChainProofFrontier {
    pub fn new() -> Self {
        Self { slots: core::array::from_fn(|_| None), step_count: 0 }
    }

    pub fn step_count(&self) -> u32 {
        self.step_count
    }

    pub fn occupied_slots(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_some()).count()
    }

    /// The lowest occupied slot is the most recently accumulated segment.
    pub fn tip_statement(&self) -> Option<&RecursiveChainStatement> {
        self.slots.iter().find_map(|slot| slot.as_ref().map(|node| &node.statement))
    }

    /// Append exactly one newly-proven leaf.
    ///
    /// Binary carries combine an older segment on the left with the new
    /// segment on the right. Failed merges restore all previously occupied
    /// slots, so an unsuccessful append does not partially mutate the
    /// frontier.
    pub fn append(&mut self, node: ChainProofNode) -> Result<(), String> {
        node.statement.validate_canonical()?;

        if node.statement.step_count != 1 {
            return Err("frontier append requires exactly one newly-proven leaf".into());
        }

        if node.statement.depth_start != self.step_count {
            return Err(format!("frontier depth discontinuity: expected {}, got {}", self.step_count, node.statement.depth_start));
        }

        if let Some(previous) = self.tip_statement() {
            if node.statement.order_tag != previous.order_tag
                || node.statement.block_hash_start != Some(previous.block_hash_end)
                || node.statement.link_start != Some(previous.link_end)
                || node.statement.depth_start != previous.depth_end
            {
                return Err("frontier append is not contiguous with its current tip".into());
            }
        } else {
            let valid_start = if node.statement.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
                node.statement.depth_start == 0
                    && node.statement.block_hash_start.is_none()
                    && node.statement.link_start == Some(dag_accumulator_empty_root())
            } else {
                node.statement.depth_start == 0
                    && node.statement.block_hash_start.is_none()
                    && node.statement.link_start.is_none()
            };
            if !valid_start {
                return Err("first frontier leaf must start at its canonical genesis boundary".into());
            }
        }

        let next_count = self.step_count.checked_add(1).ok_or_else(|| "frontier step count overflow".to_string())?;

        // The appended leaf must carry a valid proof before it enters a slot.
        node.verify().map_err(|e| format!("frontier leaf verification failed: {e}"))?;

        let mut carry = node;
        let mut removed: Vec<(usize, ChainProofNode)> = Vec::new();

        for level in 0..CHAIN_FRONTIER_LEVELS {
            let segment_steps = 1u32 << level;

            if let Some(left) = self.slots[level].as_ref() {
                if left.statement.step_count != segment_steps || carry.statement.step_count != segment_steps {
                    for (index, old) in removed {
                        self.slots[index] = Some(old);
                    }
                    return Err(format!("frontier slot {level} has a non-canonical segment size"));
                }

                let merged = match compose_two_chain_nodes(left, &carry) {
                    Ok(merged) => merged,
                    Err(error) => {
                        for (index, old) in removed {
                            self.slots[index] = Some(old);
                        }
                        return Err(format!("frontier carry failed at level {level}: {error}"));
                    }
                };

                let old = self.slots[level].take().ok_or_else(|| "frontier slot changed during carry".to_string())?;

                removed.push((level, old));
                carry = merged;
            } else {
                if carry.statement.step_count != segment_steps {
                    for (index, old) in removed {
                        self.slots[index] = Some(old);
                    }
                    return Err(format!(
                        "frontier carry reached level {level} with {} steps, expected {}",
                        carry.statement.step_count, segment_steps
                    ));
                }

                self.slots[level] = Some(carry);
                self.step_count = next_count;
                return Ok(());
            }
        }

        // A u32 count cannot represent 2^32 steps. Restore the old frontier.
        for (index, old) in removed {
            self.slots[index] = Some(old);
        }

        Err("frontier capacity exhausted at the u32 step-count boundary".into())
    }

    /// Merge occupied segments from oldest to newest into one root node.
    pub fn finalize(self) -> Result<ChainProofNode, String> {
        let expected_steps = self.step_count;

        if expected_steps == 0 {
            return Err("cannot finalize an empty chain frontier".into());
        }

        let mut root: Option<ChainProofNode> = None;

        for segment in self.slots.into_iter().rev().flatten() {
            root = Some(match root {
                None => segment,
                Some(left) => compose_two_chain_nodes(&left, &segment)?,
            });
        }

        let root = root.ok_or_else(|| "non-empty frontier produced no root".to_string())?;

        if root.statement.step_count != expected_steps {
            return Err(format!("frontier root count mismatch: expected {expected_steps}, got {}", root.statement.step_count));
        }

        root.statement.validate_canonical()?;
        Ok(root)
    }

    /// Finalize into the canonical 32-level root verifier.
    ///
    /// Missing positions are filled with recursively-proven identity
    /// segments. These do not increase the real chain step count.
    pub fn finalize_fixed_height(self, prover: &ChainStepProver) -> Result<ChainProofNode, String> {
        self.finalize_fixed_height_at_height(prover, CHAIN_FRONTIER_LEVELS)
    }

    /// Internal/testable form of fixed-height finalization.
    ///
    /// Production always calls this with height = 32.
    fn finalize_fixed_height_at_height(self, prover: &ChainStepProver, height: usize) -> Result<ChainProofNode, String> {
        if height == 0 || height > CHAIN_FRONTIER_LEVELS {
            return Err(format!("fixed root height must be in 1..={}, got {}", CHAIN_FRONTIER_LEVELS, height));
        }

        let expected_steps = self.step_count;

        if expected_steps == 0 {
            return Err("cannot finalize an empty fixed-height chain".into());
        }

        let tip = self.tip_statement().cloned().ok_or_else(|| "non-empty fixed-height frontier has no tip".to_string())?;

        tip.validate_canonical()?;

        if tip.depth_end != expected_steps {
            return Err(format!("frontier tip depth/count mismatch: depth={}, count={}", tip.depth_end, expected_steps));
        }

        let capacity = 1u64 << height;

        if u64::from(expected_steps) > capacity {
            return Err(format!("chain length {} exceeds fixed-height capacity {}", expected_steps, capacity));
        }

        let padding_levels = fixed_height_padding_levels(expected_steps, height)?;

        // Extract real frontier segments from oldest to newest.
        let ChainProofFrontier { slots, step_count: _ } = self;

        let mut real_segments: Vec<(u64, usize, ChainProofNode)> = Vec::new();
        let mut real_cursor = 0u64;

        for (level, slot) in slots.into_iter().enumerate().rev() {
            let Some(node) = slot else {
                continue;
            };

            if level > height {
                return Err(format!("frontier segment level {} exceeds root height {}", level, height));
            }

            let segment_size = 1u64 << level;

            if real_cursor % segment_size != 0 {
                return Err(format!("real frontier segment at level {} is not canonically aligned", level));
            }

            node.statement.validate_canonical()?;

            if u64::from(node.statement.step_count) != segment_size {
                return Err(format!(
                    "frontier slot {} contains {} steps; expected {}",
                    level, node.statement.step_count, segment_size
                ));
            }

            real_segments.push((real_cursor, level, node));
            real_cursor = real_cursor.checked_add(segment_size).ok_or_else(|| "real frontier position overflow".to_string())?;
        }

        if real_cursor != u64::from(expected_steps) {
            return Err(format!("frontier segments cover {} steps; expected {}", real_cursor, expected_steps));
        }

        // All non-root levels must have a canonical identity verifier pin.
        // At least height-1 is needed for the final V(height-1) -> V(height)
        // composition.
        let max_real_level = real_segments.iter().map(|(_, level, _)| *level).max().unwrap_or(0);

        let max_padding_level = padding_levels.iter().copied().max().unwrap_or(0);

        let max_identity_level = max_real_level.max(max_padding_level).max(height.saturating_sub(1));

        // Build one canonical identity proof at every required level:
        //
        // I0 = identity leaf
        // I1 = compose(I0, I0)
        // I2 = compose(I1, I1)
        // ...
        //
        // This also gives the canonical verifier artifact for each level.
        let mut identity_nodes: Vec<ChainProofNode> = Vec::with_capacity(max_identity_level + 1);

        identity_nodes.push(
            prover
                .prove_identity_with_state(tip.order_tag, tip.block_hash_end, tip.link_end, tip.depth_end, tip.state_root_end)
                .map_err(|e| format!("prove fixed-root identity leaf: {e}"))?,
        );

        for level in 0..max_identity_level {
            let previous = &identity_nodes[level];

            let next = compose_two_chain_nodes(previous, previous)
                .map_err(|e| format!("build canonical identity verifier level {}: {}", level + 1, e))?;

            if next.statement.step_count != 0
                || next.statement.depth_start != tip.depth_end
                || next.statement.depth_end != tip.depth_end
                || next.statement.block_hash_start != Some(tip.block_hash_end)
                || next.statement.block_hash_end != tip.block_hash_end
                || next.statement.link_start != Some(tip.link_end)
                || next.statement.link_end != tip.link_end
            {
                return Err(format!("identity segment level {} changed its endpoint", level + 1));
            }

            identity_nodes.push(next);
        }

        let identity_pins: Vec<Vec<u8>> = identity_nodes
            .iter()
            .enumerate()
            .map(|(level, node)| {
                node.export_verifier_artifact().map_err(|e| format!("export identity verifier level {}: {}", level, e))
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut reusable_identity_nodes: Vec<Option<ChainProofNode>> = identity_nodes.into_iter().map(Some).collect();

        // The stack contains contiguous, aligned tree segments:
        // (start_position, tree_level, proof_node).
        let mut stack: Vec<(u64, usize, ChainProofNode)> = Vec::new();

        // First place the real selected-chain prefix.
        for (start, level, node) in real_segments {
            push_fixed_height_segment(&mut stack, start, level, node, &identity_pins, height)?;
        }

        // Then fill the suffix with canonical identity subtrees.
        // The greedy aligned decomposition ensures every merge combines
        // actual siblings in the fixed binary tree.
        let mut padding_cursor = u64::from(expected_steps);

        for level in padding_levels {
            let identity = reusable_identity_nodes
                .get_mut(level)
                .and_then(Option::take)
                .ok_or_else(|| format!("identity subtree at level {} is missing or reused", level))?;

            let segment_size = 1u64 << level;

            push_fixed_height_segment(&mut stack, padding_cursor, level, identity, &identity_pins, height)?;

            padding_cursor =
                padding_cursor.checked_add(segment_size).ok_or_else(|| "identity padding position overflow".to_string())?;
        }

        if padding_cursor != capacity {
            return Err(format!("fixed-height padding ended at {}, expected {}", padding_cursor, capacity));
        }

        if stack.len() != 1 {
            return Err(format!("fixed-height tree produced {} remaining segments instead of one", stack.len()));
        }

        let (root_start, root_level, root) = stack.pop().ok_or_else(|| "fixed-height root stack is empty".to_string())?;

        if root_start != 0 || root_level != height {
            return Err(format!("fixed-height root has position/level ({}, {}), expected (0, {})", root_start, root_level, height));
        }

        // The proof statement contains only real blocks. Identity padding
        // must not affect the public block count or endpoint.
        let expected_root_link_start = if root.statement.order_tag == DAG_ACCUMULATOR_ORDER_TAG {
            Some(dag_accumulator_empty_root())
        } else {
            None
        };
        if root.statement.step_count != expected_steps
            || root.statement.depth_start != 0
            || root.statement.block_hash_start.is_some()
            || root.statement.link_start != expected_root_link_start
            || root.statement.block_hash_end != tip.block_hash_end
            || root.statement.link_end != tip.link_end
            || root.statement.depth_end != tip.depth_end
        {
            return Err("fixed-height root changed the real chain statement".into());
        }

        root.statement.validate_canonical()?;
        root.verify().map_err(|e| format!("verify fixed-height root: {e}"))?;

        Ok(root)
    }
}

impl Default for ChainProofFrontier {
    fn default() -> Self {
        Self::new()
    }
}

/// Greedy, aligned decomposition of the identity suffix.
///
/// Every returned level is strictly increasing. For each entry:
/// - the segment starts at an aligned position;
/// - its size is exactly 2^level;
/// - all segments together cover [step_count, 2^height).
fn fixed_height_padding_levels(step_count: u32, height: usize) -> Result<Vec<usize>, String> {
    if height == 0 || height > CHAIN_FRONTIER_LEVELS {
        return Err(format!("invalid fixed-height padding height: {}", height));
    }

    if step_count == 0 {
        return Err("fixed-height padding requires a non-empty real chain".into());
    }

    let capacity = 1u64 << height;
    let mut cursor = u64::from(step_count);

    if cursor > capacity {
        return Err(format!("step count {} exceeds capacity {}", step_count, capacity));
    }

    let mut levels = Vec::new();

    while cursor < capacity {
        let remaining = capacity - cursor;

        // Largest power of two that fits in the remaining suffix.
        let max_fit = (u64::BITS - 1 - remaining.leading_zeros()) as usize;

        // Largest power of two aligned at the current position.
        let alignment = cursor.trailing_zeros() as usize;

        let level = alignment.min(max_fit).min(height - 1);
        let size = 1u64 << level;

        if cursor % size != 0 || size > remaining {
            return Err("internal fixed-height padding alignment failure".into());
        }

        if levels.last().map(|previous| *previous >= level).unwrap_or(false) {
            return Err("fixed-height padding levels are not strictly increasing".into());
        }

        levels.push(level);
        cursor += size;
    }

    if cursor != capacity {
        return Err("fixed-height padding failed to cover the suffix".into());
    }

    Ok(levels)
}

/// Push a canonically-positioned segment and merge all available siblings.
///
/// Every input segment's verifier must equal the canonical identity verifier
/// for its level. Every intermediate output below the final root is checked
/// against the corresponding canonical verifier pin.
fn push_fixed_height_segment(
    stack: &mut Vec<(u64, usize, ChainProofNode)>,
    mut start: u64,
    mut level: usize,
    mut carry: ChainProofNode,
    expected_pins: &[Vec<u8>],
    height: usize,
) -> Result<(), String> {
    if level > height {
        return Err(format!("segment level {} exceeds fixed root height {}", level, height));
    }

    let segment_size = 1u64 << level;

    if start % segment_size != 0 {
        return Err(format!("segment start {} is not aligned to level {}", start, level));
    }

    let actual_pin = carry.export_verifier_artifact()?;
    let expected_pin = expected_pins.get(level).ok_or_else(|| format!("missing canonical verifier pin for level {}", level))?;

    if &actual_pin != expected_pin {
        return Err(format!("segment verifier identity mismatch at level {}", level));
    }

    loop {
        let Some((left_start, left_level)) = stack.last().map(|(s, l, _)| (*s, *l)) else {
            break;
        };

        if left_level != level {
            break;
        }

        let left_size = 1u64 << level;

        if left_start.checked_add(left_size) != Some(start) {
            break;
        }

        if level >= height {
            return Err("fixed-height merge would exceed root height".into());
        }

        let parent_size = 1u64 << (level + 1);

        if left_start % parent_size != 0 {
            return Err(format!("non-sibling segments attempted to merge at level {}", level));
        }

        let (_, _, left) = stack.pop().ok_or_else(|| "fixed-height stack changed during merge".to_string())?;

        let merged = compose_two_chain_nodes(&left, &carry).map_err(|e| format!("fixed-height merge at level {}: {}", level, e))?;

        level += 1;
        start = left_start;
        carry = merged;

        // The final root is V(height). Its identity is determined by the
        // canonical pair of V(height-1) child verifiers and is checked by
        // the cross-length regression below.
        match expected_pins.get(level) {
            Some(expected) => {
                let actual = carry.export_verifier_artifact()?;
                if &actual != expected {
                    return Err(format!("recursive verifier identity mismatch at level {}", level));
                }
            }
            None if level == height => {}
            None => {
                return Err(format!("missing verifier identity checkpoint at intermediate level {}", level));
            }
        }
    }

    // The unmerged stack must still be a contiguous prefix.
    if let Some((previous_start, previous_level, _)) = stack.last() {
        let previous_end =
            previous_start.checked_add(1u64 << previous_level).ok_or_else(|| "fixed-height stack position overflow".to_string())?;

        if previous_end != start {
            return Err(format!("fixed-height segments are not contiguous: previous_end={}, next_start={}", previous_end, start));
        }
    }

    stack.push((start, level, carry));
    Ok(())
}

/// Fold a non-empty contiguous sequence of `ChainProofNode`s into a single O(1) root proof.
///
/// Reuses the compiled `TrustedPreparedAggregation` across pairs within each layer that share
/// the same `(left_verifier, right_verifier)` shape, reducing setup work from O(N) to O(log N).
pub fn fold_chain_nodes(mut nodes: Vec<ChainProofNode>) -> Result<ChainProofNode, String> {
    if nodes.is_empty() {
        return Err("cannot fold empty chain nodes".into());
    }
    let layout = chain_transition_layout()?;

    while nodes.len() > 1 {
        let mut next_layer = Vec::with_capacity((nodes.len() + 1) / 2);
        let mut cached_key: Option<(Vec<u8>, Vec<u8>)> = None;
        let mut cached_owner: Option<
            TrustedPreparedAggregation<'static, 'static, RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>,
        > = None;

        let mut iter = nodes.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                check_contiguous(&left, &right)?;
                let left_vk = left.export_verifier_artifact()?;
                let right_vk = right.export_verifier_artifact()?;
                let left_stmt = left.statement.to_base_fields();
                let right_stmt = right.statement.to_base_fields();

                let same_shape = cached_key.as_ref().map(|(lk, rk)| *lk == left_vk && *rk == right_vk).unwrap_or(false);

                if !same_shape {
                    let output_config = build_chain_recursion_config()?;
                    let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();
                    let owner = TrustedPreparedAggregation::<
                        RecursionConfig,
                        RecursionConfig,
                        BatchOnly,
                        BatchOnly,
                        _,
                        2,
                    >::new_state_transition(
                        TrustedPreparedSource::BatchStark {
                            verifier: left.verifier.clone(),
                            proof: &left.proof,
                            statement: &left_stmt,
                        },
                        TrustedPreparedSource::BatchStark {
                            verifier: right.verifier.clone(),
                            proof: &right.proof,
                            statement: &right_stmt,
                        },
                        output_config,
                        backend,
                        ProveNextLayerParams::default(),
                        layout.clone(),
                    )
                    .map_err(|e| format!("prepare state transition: {e:?}"))?;
                    cached_key = Some((left_vk, right_vk));
                    cached_owner = Some(owner);
                }

                let owner = cached_owner.as_ref().expect("cached aggregator");
                let output = owner
                    .prove(
                        TrustedPreparedInput::BatchStark { proof: &left.proof, statement: &left_stmt },
                        TrustedPreparedInput::BatchStark { proof: &right.proof, statement: &right_stmt },
                    )
                    .map_err(|e| format!("prove state transition: {e:?}"))?;

                let combined_stmt = RecursiveChainStatement {
                    order_tag: left.statement.order_tag,
                    block_hash_start: left.statement.block_hash_start,
                    link_start: left.statement.link_start,
                    depth_start: left.statement.depth_start,
                    state_root_start: left.statement.state_root_start,
                    block_hash_end: right.statement.block_hash_end,
                    link_end: right.statement.link_end,
                    depth_end: right.statement.depth_end,
                    state_root_end: right.statement.state_root_end,
                    step_count: checked_chain_step_count(left.statement.step_count, right.statement.step_count)?,
                };

                next_layer.push(ChainProofNode { proof: output.0, statement: combined_stmt, verifier: owner.verifier() });
            } else {
                // Odd trailing node carries directly to next round without duplicate padding
                next_layer.push(left);
            }
        }
        nodes = next_layer;
    }
    Ok(nodes.pop().expect("non-empty"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_hash_domain_and_empty_preimage_match_sha3_256() {
        let prefix: [u8; 32] = Sha3_256::digest(b"BlockHash").into();
        assert_eq!(prefix, BLOCK_HASH_DOMAIN_PREFIX);
        assert_eq!(
            block_hash_from_header_preimage(&[]),
            [
                0x2c, 0x29, 0x86, 0xe1, 0x94, 0xae, 0xba, 0xf5,
                0x84, 0xd8, 0xa5, 0xe2, 0x0e, 0x98, 0x66, 0x90,
                0x39, 0x44, 0x3c, 0x88, 0xa1, 0x38, 0x20, 0xf6,
                0x69, 0x8a, 0x0f, 0xfc, 0x67, 0xfd, 0x34, 0x33,
            ]
        );
    }

    #[test]
    fn chain_proof_archive_rejects_legacy_or_unknown_bytes() {
        assert!(ChainProofArchive::from_bytes(b"legacy-chain-proof-blob").is_err());
        assert!(ChainProofArchive::from_bytes(b"SAHYRCP1broken").is_err());
        assert!(!is_chain_proof_archive(b"legacy-chain-proof-blob"));
    }

    #[test]
    fn bounded_frontier_appends_and_finalizes_five_steps() {
        let prover = ChainStepProver::new().expect("initialize chain step prover");
        let mut frontier = ChainProofFrontier::new();
        let mut previous = None;

        for index in 1u8..=5 {
            let witness = make_step(7, [index; 32], previous, &[]);
            let node = prover.prove_step(&witness).expect("prove frontier leaf");

            previous = Some((witness.block_hash, witness.link_new, witness.depth_new));

            frontier.append(node).expect("append contiguous frontier leaf");
        }

        assert_eq!(frontier.step_count(), 5);
        assert_eq!(frontier.occupied_slots(), 2);
        assert_eq!(frontier.tip_statement().map(|statement| statement.depth_end), Some(5));

        let root = frontier.finalize().expect("finalize bounded frontier");
        root.verify().expect("verify bounded frontier root");

        assert_eq!(root.statement.step_count, 5);
        assert_eq!(root.statement.depth_start, 0);
        assert_eq!(root.statement.depth_end, 5);
    }

    #[test]
    fn identity_leaf_proves_zero_step_and_preserves_endpoint() {
        let prover = ChainStepProver::new().expect("initialize chain step prover");

        let block_hash = [0x31u8; 32];
        let link = sahyadri_smt::hash_chain_link(7, &block_hash, &[]);
        let node = prover.prove_identity(7, block_hash, link, 4).expect("prove identity leaf");

        node.verify().expect("verify identity leaf");

        assert_eq!(node.statement.step_count, 0);
        assert_eq!(node.statement.depth_start, 4);
        assert_eq!(node.statement.depth_end, 4);
        assert_eq!(node.statement.block_hash_start, Some(block_hash));
        assert_eq!(node.statement.block_hash_end, block_hash);
        assert_eq!(node.statement.link_start, Some(link));
        assert_eq!(node.statement.link_end, link);

        let mut tampered = node;
        tampered.statement.link_end[0] ^= 1;
        assert!(tampered.verify().is_err(), "a changed identity endpoint must not verify");
    }

    #[test]
    fn identity_segment_recurses_without_advancing_chain() {
        let prover = ChainStepProver::new().expect("initialize chain step prover");

        let block_hash = [0x41u8; 32];
        let link = sahyadri_smt::hash_chain_link(7, &block_hash, &[]);

        let segment = prover.prove_identity_segment(7, block_hash, link, 9, 1).expect("build level-one identity segment");

        segment.verify().expect("verify recursive identity segment");

        assert_eq!(segment.statement.step_count, 0);
        assert_eq!(segment.statement.depth_start, 9);
        assert_eq!(segment.statement.depth_end, 9);
        assert_eq!(segment.statement.block_hash_start, Some(block_hash));
        assert_eq!(segment.statement.block_hash_end, block_hash);
        assert_eq!(segment.statement.link_start, Some(link));
        assert_eq!(segment.statement.link_end, link);

        let mut tampered = segment;
        tampered.statement.depth_end = 10;
        assert!(tampered.verify().is_err(), "identity recursion must reject a changed depth");
    }

    #[test]
    fn fixed_height_padding_plan_is_canonical() {
        assert_eq!(fixed_height_padding_levels(1, 3).unwrap(), vec![0, 1, 2]);
        assert_eq!(fixed_height_padding_levels(3, 3).unwrap(), vec![0, 2]);
        assert_eq!(fixed_height_padding_levels(5, 3).unwrap(), vec![0, 1]);
        assert_eq!(fixed_height_padding_levels(7, 3).unwrap(), vec![0]);
        assert_eq!(fixed_height_padding_levels(8, 3).unwrap(), Vec::<usize>::new());

        assert_eq!(fixed_height_padding_levels(u32::MAX, 32).unwrap(), vec![0]);

        for (count, height) in [(1u32, 3usize), (3, 3), (5, 3), (7, 3), (8, 3), (1, 32), (5, 32), (12345, 32), (u32::MAX, 32)] {
            let levels = fixed_height_padding_levels(count, height).unwrap();
            let capacity = 1u64 << height;
            let mut cursor = u64::from(count);

            for level in levels {
                let size = 1u64 << level;
                assert_eq!(cursor % size, 0, "unaligned padding segment");
                cursor += size;
            }

            assert_eq!(cursor, capacity, "padding did not cover the fixed tree");
        }

        assert!(fixed_height_padding_levels(0, 32).is_err());
        assert!(fixed_height_padding_levels(9, 3).is_err());
        assert!(fixed_height_padding_levels(1, 0).is_err());
        assert!(fixed_height_padding_levels(1, 33).is_err());
    }

    /// Expensive recursive regression. Run manually:
    /// cargo test -p sahyadri-plonky3 fixed_height_roots_have_same_verifier -- --ignored --nocapture
    #[test]
    #[ignore = "CPU-heavy recursive verifier-equivalence test"]
    fn fixed_height_roots_have_same_verifier_for_different_chain_lengths() {
        let prover = ChainStepProver::new().expect("initialize fixed-height prover");

        let mut first_pin: Option<Vec<u8>> = None;
        let mut proof_sizes: Vec<usize> = Vec::new();

        for length in [1usize, 3, 5] {
            let mut frontier = ChainProofFrontier::new();
            let mut previous: Option<([u8; 32], [u8; 32], u32)> = None;

            for index in 1..=length {
                let block_hash = [index as u8; 32];
                let witness = make_step(7, block_hash, previous, &[]);

                previous = Some((witness.block_hash, witness.link_new, witness.depth_new));

                let leaf = prover.prove_step(&witness).expect("prove real chain leaf");

                frontier.append(leaf).expect("append leaf to frontier");
            }

            let root = frontier.finalize_fixed_height_at_height(&prover, 3).expect("build fixed-height V3 root");

            root.verify().expect("verify fixed-height root");

            assert_eq!(root.statement.step_count, length as u32);
            assert_eq!(root.statement.depth_start, 0);
            assert_eq!(root.statement.depth_end, length as u32);

            let pin = root.export_verifier_artifact().expect("export fixed-height root verifier");

            let proof_size = bincode::serialize(&root.proof).expect("serialize fixed-height proof").len();

            if let Some(first) = first_pin.as_ref() {
                assert_eq!(first, &pin, "fixed-height root verifier changed at chain length {}", length);
            } else {
                first_pin = Some(pin);
            }

            proof_sizes.push(proof_size);

            assert!(proof_size <= 1_048_576, "fixed-height proof exceeded 1 MiB at chain length {}: {} bytes", length, proof_size);

            println!(
                "FIXED_HEIGHT_ROOT: height=3 chain_steps={} verifier_bytes={} proof_bytes={}",
                length,
                first_pin.as_ref().map(|p| p.len()).unwrap_or(0),
                proof_size
            );
        }

        let min_proof_size = *proof_sizes.iter().min().expect("at least one proof size");
        let max_proof_size = *proof_sizes.iter().max().expect("at least one proof size");
        let proof_size_spread = max_proof_size - min_proof_size;

        assert!(
            proof_size_spread <= 16 * 1024,
            "fixed-height proof-size spread exceeded 16 KiB: min={} max={} spread={}",
            min_proof_size,
            max_proof_size,
            proof_size_spread
        );

        println!(
            "FIXED_HEIGHT_SIZE_BOUND: height=3 samples={} min={} max={} spread={} max_bound=1048576",
            proof_sizes.len(),
            min_proof_size,
            max_proof_size,
            proof_size_spread
        );
    }

    #[test]
    fn step_count_addition_rejects_overflow() {
        assert_eq!(checked_chain_step_count(7, 9).unwrap(), 16);
        assert!(checked_chain_step_count(u32::MAX, 1).is_err());
    }

    fn test_header_preimage(seed: [u8; 32], direct_parents: &[[u8; 32]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&(u64::from(!direct_parents.is_empty())).to_le_bytes());
        if !direct_parents.is_empty() {
            bytes.extend_from_slice(&(direct_parents.len() as u64).to_le_bytes());
            for parent in direct_parents {
                bytes.extend_from_slice(parent);
            }
        }
        bytes.extend_from_slice(&seed);
        bytes.extend_from_slice(&seed);
        bytes.extend_from_slice(&[0u8; 32]);
        bytes.extend_from_slice(&7u64.to_le_bytes());
        bytes.extend_from_slice(&0x1d00ffffu32.to_le_bytes());
        bytes.extend_from_slice(&9u64.to_le_bytes());
        bytes.extend_from_slice(&11u64.to_le_bytes());
        bytes.extend_from_slice(&13u64.to_le_bytes());
        bytes.extend_from_slice(&0u64.to_le_bytes());
        bytes.extend_from_slice(&seed);
        bytes
    }

    fn make_step(tag: u8, header_seed: [u8; 32], prev: Option<([u8; 32], [u8; 32], u32)>, others: &[[u8; 32]]) -> ChainStepWitness {
        let (block_hash_prev, link_prev, depth_prev) = match prev {
            Some((h, l, d)) => (Some(h), Some(l), d),
            None => (None, None, 0),
        };
        let other_parent_hashes: Vec<[u8; 32]> = others
            .iter()
            .enumerate()
            .map(|(index, _)| [0xa0u8.wrapping_add(index as u8); 32])
            .collect();
        let mut direct_parent_hashes = Vec::with_capacity(other_parent_hashes.len() + if block_hash_prev.is_some() { 1 } else { 0 });
        if let Some(hash) = block_hash_prev {
            direct_parent_hashes.push(hash);
        }
        direct_parent_hashes.extend_from_slice(&other_parent_hashes);
        let header_preimage = test_header_preimage(header_seed, &direct_parent_hashes);
        let blk = block_hash_from_header_preimage(&header_preimage);
        let mut all_parents = Vec::with_capacity(1 + others.len());
        if let Some(l) = link_prev {
            all_parents.push(l);
        }
        all_parents.extend_from_slice(others);
        let link_new = sahyadri_smt::hash_chain_link(tag, &blk, &all_parents);
        ChainStepWitness {
            order_tag: tag,
            block_hash: blk,
            block_hash_prev,
            link_prev,
            link_new,
            depth_prev,
            depth_new: depth_prev + 1,
            other_parent_links: others.to_vec(),
            other_parent_hashes,
            direct_parent_hashes,
            header_preimage,
            state_root_prev: [0u8; 32],
            state_root_new: [0u8; 32],
            dag_auth: None,
        }
    }

    #[test]
    fn recursive_chain_fold_matches_oracle_and_stays_o1() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let side_branch = sahyadri_smt::hash_chain_link(1, &[99u8; 32], &[]);

        // Build 4 selected-chain blocks (including a merged parallel parent on block 2)
        let w1 = make_step(1, [1u8; 32], None, &[]);
        let w2 = make_step(1, [2u8; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[side_branch]);
        let w3 = make_step(1, [3u8; 32], Some((w2.block_hash, w2.link_new, w2.depth_new)), &[]);
        let w4 = make_step(1, [4u8; 32], Some((w3.block_hash, w3.link_new, w3.depth_new)), &[]);

        let n1 = prover.prove_step(&w1).expect("prove w1");
        let n2 = prover.prove_step(&w2).expect("prove w2");
        let n3 = prover.prove_step(&w3).expect("prove w3");
        let n4 = prover.prove_step(&w4).expect("prove w4");

        let leaf_size = bincode::serialize(&n1.proof).unwrap().len();
        n1.verify().expect("verify leaf n1");

        // Fold 2 blocks -> O(1) intermediate root
        let root_2 = compose_two_chain_nodes(&n1, &n2).expect("fold 2");
        let verify_start_2 = std::time::Instant::now();
        root_2.verify().expect("verify root_2");
        let verify_2 = verify_start_2.elapsed();
        let size_2 = bincode::serialize(&root_2.proof).unwrap().len();

        // Fold 4 blocks -> O(1) final root
        let root_4 = fold_chain_nodes(vec![n1, n2, n3, n4]).expect("fold 4");
        let verify_start_4 = std::time::Instant::now();
        root_4.verify().expect("verify root_4");
        let verify_4 = verify_start_4.elapsed();
        let size_4 = bincode::serialize(&root_4.proof).unwrap().len();

        assert_eq!(root_4.statement.link_start, None);
        assert_eq!(root_4.statement.depth_start, 0);
        assert_eq!(root_4.statement.link_end, w4.link_new);
        assert_eq!(root_4.statement.block_hash_end, w4.block_hash);
        assert_eq!(root_4.statement.depth_end, 4);
        assert_eq!(root_4.statement.step_count, 4);

        // O(1) constant proof size: 4-block root stays within constant band (not 2x growth)
        // Proof size varies between runs (query-path deduplication), so O(1) means
        // "bounded independently of the folded block count", not byte-identical.
        let (size_lo, size_hi) = (size_2.min(size_4), size_2.max(size_4));
        assert!(
            size_hi <= 1024 * 1024 && size_hi * 4 <= size_lo * 5,
            "folded root proof size must stay O(1): size_2={size_2}, size_4={size_4}"
        );
        println!(
            "O(1) chain recursion OK: leaf={} B, 2-block root={} B ({:?} verify), 4-block root={} B ({:?} verify)",
            leaf_size, size_2, verify_2, size_4, verify_4
        );

        // Tampering with link_end must fail verification
        let mut tampered = root_4;
        tampered.statement.link_end[0] ^= 1;
        assert!(tampered.verify().is_err());
    }

    #[test]
    fn parent_link_hash_pair_must_match_header_direct_parent_hash() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let parent = make_step(1, [0x31u8; 32], None, &[]);
        let side_link = sahyadri_smt::hash_chain_link(1, &[0x77u8; 32], &[]);
        let mut witness = make_step(
            1,
            [0x32u8; 32],
            Some((parent.block_hash, parent.link_new, parent.depth_new)),
            &[side_link],
        );

        // Keep the host-side pair set internally consistent while changing the
        // claimed side-parent block hash. The canonical header bytes remain
        // unchanged, so only the in-circuit hash-to-header binding can reject it.
        witness.other_parent_hashes[0][0] ^= 1;
        witness.direct_parent_hashes[1] = witness.other_parent_hashes[0];

        let error = match prover.prove_step(&witness) {
            Err(error) => error,
            Ok(_) => panic!("tampered parent hash unexpectedly passed the leaf circuit"),
        };
        assert!(
            error.contains("run chain witness") || error.contains("prove chain leaf"),
            "expected circuit-level parent/header mismatch, got: {error}"
        );
    }

    #[test]
    fn noncanonical_selected_parent_limb_is_rejected() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");

        // Goldilocks modulus itself: hi=0xffff_ffff, lo=1.
        // Reconstructing this pair in the field aliases to zero.
        const GOLDILOCKS_P: u64 = 0xffff_ffff_0000_0001;

        let mut bad_parent = [0u8; 32];
        bad_parent[..8].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());

        let selected_parent_hash = [0x24u8; 32];
        let direct_parent_hashes = vec![selected_parent_hash];
        let header_preimage = test_header_preimage([0x42u8; 32], &direct_parent_hashes);
        let block_hash = block_hash_from_header_preimage(&header_preimage);
        let link_new = sahyadri_smt::hash_chain_link(1, &block_hash, &[bad_parent]);

        let witness = ChainStepWitness {
            order_tag: 1,
            block_hash,
            block_hash_prev: Some(selected_parent_hash),
            link_prev: Some(bad_parent),
            link_new,
            depth_prev: 1,
            depth_new: 2,
            other_parent_links: Vec::new(),
            other_parent_hashes: Vec::new(),
            direct_parent_hashes,
            header_preimage,
            state_root_prev: [0u8; 32],
            state_root_new: [0u8; 32],
            dag_auth: None,
        };

        assert!(prover.prove_step(&witness).is_err(), "non-canonical selected-parent Goldilocks limb must be rejected");
    }

    fn build_header_with_state_fields(
        seed: u8,
        parents: &[[u8; 32]],
        account_commitment: [u8; 32],
        daa_score: u64,
    ) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&0u16.to_le_bytes()); // version
        let level_count: u64 = if parents.is_empty() { 0 } else { 1 };
        bytes.extend_from_slice(&level_count.to_le_bytes());
        if !parents.is_empty() {
            bytes.extend_from_slice(&(parents.len() as u64).to_le_bytes());
            for p in parents {
                bytes.extend_from_slice(p);
            }
        }
        // 64 bytes of earlier roots/fields
        for _ in 0..2 {
            bytes.extend_from_slice(&[seed; 32]);
        }
        // offset + 64..offset + 96: account_commitment
        bytes.extend_from_slice(&account_commitment);
        // offset + 96..offset + 116: 20 bytes (timestamp + bits/etc.)
        bytes.extend_from_slice(&[seed; 20]);
        // offset + 116..offset + 124: daa_score (u64 LE)
        bytes.extend_from_slice(&daa_score.to_le_bytes());
        bytes
    }

    #[test]
    fn patch3c_unified_multiblock_v32_and_adversarial_checks() {
        const GOLDILOCKS_MODULUS: u64 = 0xffff_ffff_0000_0001;
        let unified = UnifiedBlockProver::new().expect("UnifiedBlockProver::new");
        let acct_prover = crate::account_state_circuit::AccountTransitionProver::build(4, 2)
            .expect("AccountTransitionProver::build");
        let did_prover = crate::did_state_circuit::DidTransitionProver::build(4, 20, 64)
            .expect("DidTransitionProver::build");

        // Block 0 (genesis, depth 0 -> 1): MuHash -> EMPTY ([0u8; 32]), daa_score = 0
        let h0 = build_header_with_state_fields(0x10, &[], [0u8; 32], 0);
        let bh0 = block_hash_from_header_preimage(&h0);
        let link0 = sahyadri_smt::hash_chain_link(1, &bh0, &[]);
        let w0 = ChainStepWitness {
            order_tag: 1,
            block_hash: bh0,
            block_hash_prev: None,
            link_prev: None,
            link_new: link0,
            depth_prev: 0,
            depth_new: 1,
            other_parent_links: Vec::new(),
            other_parent_hashes: Vec::new(),
            direct_parent_hashes: Vec::new(),
            header_preimage: h0,
            state_root_prev: [0u8; 32],
            state_root_new: [0u8; 32],
            dag_auth: None,
        };
        let state0 = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            [0u8; 32],
            0,
        )
        .expect("genesis state proof");
        eprintln!("[patch3c] proving u0...");
        let u0 = unified.prove_unified_block(&w0, &state0).expect("prove genesis unified block");
        eprintln!("[patch3c] u0 OK");

        // Block 1 (depth 1 -> 2): empty-tx block preserving EMPTY state_root, daa_score = 10
        let sr1 = [0u8; 32];
        let h1 = build_header_with_state_fields(0x20, &[bh0], sr1, 10);
        let bh1 = block_hash_from_header_preimage(&h1);
        let link1 = sahyadri_smt::hash_chain_link(1, &bh1, &[link0]);
        let w1 = ChainStepWitness {
            order_tag: 1,
            block_hash: bh1,
            block_hash_prev: Some(bh0),
            link_prev: Some(link0),
            link_new: link1,
            depth_prev: 1,
            depth_new: 2,
            other_parent_links: Vec::new(),
            other_parent_hashes: Vec::new(),
            direct_parent_hashes: vec![bh0],
            header_preimage: h1,
            state_root_prev: [0u8; 32],
            state_root_new: sr1,
            dag_auth: None,
        };
        let state1 = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            sr1,
            10,
        )
        .expect("block 1 state proof");
        eprintln!("[patch3c] proving u1...");
        let u1 = unified.prove_unified_block(&w1, &state1).expect("prove block 1 unified block");
        eprintln!("[patch3c] u1 OK");
        eprintln!("[pin-diag] u0_leaf_verifier={:?}", u0.export_verifier_artifact().map(|v| super::pin_tag(&v)));
        eprintln!("[pin-diag] u1_leaf_verifier={:?}", u1.export_verifier_artifact().map(|v| super::pin_tag(&v)));
        {
            let probe = unified
                .prove_unified_identity(
                    u1.statement.order_tag,
                    u1.statement.block_hash_end,
                    u1.statement.link_end,
                    u1.statement.depth_end,
                    u1.statement.state_root_end,
                    &acct_prover,
                    &did_prover,
                    0,
                    0,
                )
                .expect("identity leaf probe");
            let probe_v = probe.export_verifier_artifact().expect("probe verifier");
            let block_v = u0.export_verifier_artifact().expect("u0 verifier");
            assert!(probe_v == block_v, "identity leaf verifier must equal block leaf verifier (shape mismatch: check acct/did heights and header identity vs step)");
            eprintln!("[pin-diag] identity leaf probe == block leaf verifier: OK");
        }

        // Finalize multi-block unified chain via existing V32 ChainProofFrontierArchive
        let mut frontier = ChainProofFrontierArchive::new();
        frontier.append_node(&u0).expect("append u0");
        frontier.append_node(&u1).expect("append u1");
        eprintln!("[patch3c] finalizing 2-block V32 archive...");
        let archive = frontier
            .finalize_fixed_height_with_identity(|tip| {
                unified.prove_unified_identity(
                    tip.order_tag,
                    tip.block_hash_end,
                    tip.link_end,
                    tip.depth_end,
                    tip.state_root_end,
                    &acct_prover,
                    &did_prover,
                    0,
                    0,
                )
            })
            .expect("finalize unified V32 archive");
        archive.verify_self_consistency().expect("archive self consistency");
        let pin_after_2 = archive.verifier_artifact.clone();
        archive.verify_with_trusted_pin(&pin_after_2).expect("verify 2-block archive with pin");

        // Restore frontier from persisted slot archives, append Block 2, and verify O(1) pin invariance
        let exported_slots = frontier.slot_archives().to_vec();
        let mut restored = ChainProofFrontierArchive::from_slot_archives(frontier.step_count(), exported_slots)
            .expect("restore frontier from slot archives");
        let h2 = build_header_with_state_fields(0x25, &[bh1], sr1, 20);
        let bh2 = block_hash_from_header_preimage(&h2);
        let link2 = sahyadri_smt::hash_chain_link(1, &bh2, &[link1]);
        let w2 = ChainStepWitness {
            order_tag: 1,
            block_hash: bh2,
            block_hash_prev: Some(bh1),
            link_prev: Some(link1),
            link_new: link2,
            depth_prev: 2,
            depth_new: 3,
            other_parent_links: Vec::new(),
            other_parent_hashes: Vec::new(),
            direct_parent_hashes: vec![bh1],
            header_preimage: h2,
            state_root_prev: sr1,
            state_root_new: sr1,
            dag_auth: None,
        };
        let state2 = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            sr1,
            20,
        )
        .expect("block 2 state proof");
        let u2 = unified.prove_unified_block(&w2, &state2).expect("prove block 2 unified block");
        restored.append_node(&u2).expect("append u2 to restored frontier");
        eprintln!("[patch3c] finalizing 3-block V32 archive...");
        let archive3 = restored
            .finalize_fixed_height_with_identity(|tip| {
                unified.prove_unified_identity(
                    tip.order_tag,
                    tip.block_hash_end,
                    tip.link_end,
                    tip.depth_end,
                    tip.state_root_end,
                    &acct_prover,
                    &did_prover,
                    0,
                    0,
                )
            })
            .expect("finalize 3-block unified V32 archive");
        assert_eq!(
            archive3.verifier_artifact, pin_after_2,
            "O(1) unified V32 verifier pin must stay byte-identical across chain lengths"
        );
        archive3.verify_with_trusted_pin(&pin_after_2).expect("verify 3-block archive with 2-block pin");
        println!(
            "PATCH3C_OK verifier_pin_bytes={} blocks_2_proof_bytes={} blocks_3_proof_bytes={}",
            pin_after_2.len(),
            archive.wire.proof_artifact.len(),
            archive3.wire.proof_artifact.len()
        );

        // Adversarial 1: state_root_new != header.account_commitment must be rejected
        let mut bad_sr_w = w1.clone();
        bad_sr_w.state_root_new[0] ^= 0x01;
        assert!(unified.prove_unified_block(&bad_sr_w, &state1).is_err(), "mismatched state_root_new must fail");

        // Adversarial 2: daa_score mismatch between header and state proof must fail
        let hdr1 = unified.header_prover.prove_step(&w1).expect("header proof 1");
        let state_wrong_daa = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            sr1,
            999,
        )
        .expect("state proof wrong daa");
        assert!(
            UnifiedBlockProver::bind_header_and_state(&hdr1, &state_wrong_daa).is_err(),
            "daa_score mismatch must fail"
        );

        // Adversarial 3: non-zero escrow_end must fail
        let state_bad_escrow = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            sr1,
            10,
        )
        .map(|mut s| {
            s.statement.escrow_end = 1;
            s
        })
        .expect("state proof bad escrow");
        assert!(
            UnifiedBlockProver::bind_header_and_state(&hdr1, &state_bad_escrow).is_err(),
            "non-zero escrow_end must fail"
        );

        // Adversarial 4: non-canonical Goldilocks limb (>= p) in header.account_commitment must fail
        let mut bad_comm = [0u8; 32];
        bad_comm[..8].copy_from_slice(&GOLDILOCKS_MODULUS.to_le_bytes());
        let h_noncanon = build_header_with_state_fields(0x30, &[bh1], bad_comm, 20);
        let bh_nc = block_hash_from_header_preimage(&h_noncanon);
        let link_nc = sahyadri_smt::hash_chain_link(1, &bh_nc, &[link1]);
        let w_nc = ChainStepWitness {
            order_tag: 1,
            block_hash: bh_nc,
            block_hash_prev: Some(bh1),
            link_prev: Some(link1),
            link_new: link_nc,
            depth_prev: 2,
            depth_new: 3,
            other_parent_links: Vec::new(),
            other_parent_hashes: Vec::new(),
            direct_parent_hashes: vec![bh1],
            header_preimage: h_noncanon,
            state_root_prev: sr1,
            state_root_new: bad_comm,
            dag_auth: None,
        };
        let state_nc = crate::did_state_circuit::compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            0,
            0,
            bad_comm,
            20,
        )
        .expect("state proof noncanon");
        assert!(
            unified.prove_unified_block(&w_nc, &state_nc).is_err(),
            "non-canonical account_commitment >= p must fail"
        );
    }

    #[test]
    fn duplicate_and_unsorted_parents_rejected() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let w1 = make_step(1, [1u8; 32], None, &[]);
        // Duplicate parent (same as link_prev) must be rejected
        let dup = make_step(1, [2u8; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[w1.link_new]);
        assert!(prover.prove_step(&dup).is_err());

        // 3 distinct parents (tests multi-pair strict ordering in-circuit)
        let s1 = sahyadri_smt::hash_chain_link(1, &[0xAAu8; 32], &[]);
        let s2 = sahyadri_smt::hash_chain_link(1, &[0x55u8; 32], &[]);
        let multi = make_step(1, [3u8; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[s1, s2]);
        let node = prover.prove_step(&multi).expect("3-parent step proves");
        node.verify().expect("3-parent step verifies");
    }

    #[test]
    fn reports_root_verifier_pin_across_chain_lengths() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");

        let mut first_pin: Option<Vec<u8>> = None;

        // Odd/even lengths and an additional recursion layer.
        for len in [3usize, 4, 5] {
            let mut nodes = Vec::with_capacity(len);
            let mut previous: Option<([u8; 32], [u8; 32], u32)> = None;

            for index in 0..len {
                let block_hash = [(index + 1) as u8; 32];
                let witness = make_step(1, block_hash, previous, &[]);

                previous = Some((witness.block_hash, witness.link_new, witness.depth_new));

                nodes.push(prover.prove_step(&witness).expect("prove selected-chain step"));
            }

            let root = fold_chain_nodes(nodes).expect("fold selected-chain nodes");
            root.verify().expect("verify folded root");

            let pin = root.export_verifier_artifact().expect("export root verifier");

            let same_as_first = first_pin.as_ref().map(|first| first == &pin).unwrap_or(true);

            println!("O1_PIN_CHECK: chain_steps={} verifier_bytes={} same_as_first={}", len, pin.len(), same_as_first);

            if first_pin.is_none() {
                first_pin = Some(pin);
            }
        }
    }

    #[test]
    fn wire_roundtrip_pinned_verifier_and_odd_fold() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let w1 = make_step(1, [11u8; 32], None, &[]);
        let w2 = make_step(1, [22u8; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[]);
        let w3 = make_step(1, [33u8; 32], Some((w2.block_hash, w2.link_new, w2.depth_new)), &[]);

        let n1 = prover.prove_step(&w1).expect("prove w1");
        let n2 = prover.prove_step(&w2).expect("prove w2");
        let n3 = prover.prove_step(&w3).expect("prove w3");

        let leaf_pin = n1.export_verifier_artifact().expect("leaf verifier pin");

        // Odd 3-block fold: (n1+n2) then ((n1+n2)+n3)
        let root_3 = fold_chain_nodes(vec![n1, n2, n3]).expect("fold 3");
        assert_eq!(root_3.statement.step_count, 3);
        assert_eq!(root_3.statement.depth_end, 3);
        assert_eq!(root_3.statement.link_end, w3.link_new);
        assert_eq!(root_3.statement.block_hash_end, w3.block_hash);

        let root_pin = root_3.export_verifier_artifact().expect("root verifier pin");
        let wire = root_3.to_wire().expect("to_wire");
        let wire_bytes = wire.to_bytes();
        let decoded = ChainProofWire::from_bytes(&wire_bytes).expect("from_bytes");

        // Valid verification against pinned root verifier
        decoded.verify_against_pinned(&root_pin).expect("pinned root verify");

        // Wrong pin (e.g., leaf verifier pin instead of root pin) must be rejected
        assert!(decoded.verify_against_pinned(&leaf_pin).is_err());

        // Candidate verifier mismatch against pin must be rejected before dispatch
        assert!(decoded.verify_with_candidate_verifier(&leaf_pin, &root_pin).is_err());

        // Tampered statement must fail pinned verification
        let mut tampered = decoded.clone();
        tampered.statement.step_count = 4;
        assert!(tampered.verify_against_pinned(&root_pin).is_err());

        let mut wrong_tip = decoded.clone();
        wrong_tip.statement.block_hash_end[0] ^= 1;
        assert!(wrong_tip.verify_against_pinned(&root_pin).is_err());

        println!("Pinned wire O(1) proof OK: wire={} B, verifier_pin={} B", wire_bytes.len(), root_pin.len());
    }
    #[test]
    fn archive_restart_append_checks_pins_and_continuity() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let first_witness = make_step(1, [0x51; 32], None, &[]);
        let second_witness =
            make_step(1, [0x52; 32], Some((first_witness.block_hash, first_witness.link_new, first_witness.depth_new)), &[]);

        let first_leaf = prover.prove_step(&first_witness).expect("prove first leaf");
        let second_leaf = prover.prove_step(&second_witness).expect("prove second leaf");

        // Reload the persisted root before appending, as a restarted node would.
        let first_archive = ChainProofArchive::from_node(&first_leaf).expect("archive first leaf");
        let persisted = first_archive.to_bytes().expect("serialize first archive");
        let restored = ChainProofArchive::from_bytes(&persisted).expect("restore first archive");
        restored.verify_self_consistency().expect("restored root is self-consistent");

        let previous_pin = restored.verifier_artifact.clone();
        let leaf_pin = second_leaf.export_verifier_artifact().expect("export leaf verifier");

        // A mismatched previous-root pin must be rejected before recursive proving.
        let mut wrong_previous_pin = previous_pin.clone();
        wrong_previous_pin[0] ^= 0x01;
        assert!(restored.append_segment(&second_leaf, &wrong_previous_pin, &leaf_pin).is_err());

        // A mismatched leaf pin must also be rejected before recursive proving.
        let mut wrong_leaf_pin = leaf_pin.clone();
        wrong_leaf_pin[0] ^= 0x01;
        assert!(restored.append_segment(&second_leaf, &previous_pin, &wrong_leaf_pin).is_err());

        let appended = restored.append_segment(&second_leaf, &previous_pin, &leaf_pin).expect("append after archive reload");
        appended.verify_self_consistency().expect("verify appended root");
        assert_eq!(appended.wire.statement.step_count, 2);
        assert_eq!(appended.wire.statement.block_hash_start, first_leaf.statement.block_hash_start);
        assert_eq!(appended.wire.statement.block_hash_end, second_witness.block_hash);
        assert_eq!(appended.wire.statement.link_end, second_witness.link_new);
        assert_eq!(appended.wire.statement.depth_end, 2);

        // A statement from another selected-parent path must be rejected by
        // the continuity preflight before the recursive aggregation is built.
        let mut discontinuous_statement = second_leaf.statement.clone();
        discontinuous_statement.block_hash_start = Some([0x77; 32]);
        assert!(check_statement_contiguous(&restored.wire.statement, &discontinuous_statement,).is_err());
    }
    #[test]
    fn archive_incremental_three_steps_survive_two_restarts() {
        let prover = ChainStepProver::new().expect("ChainStepProver::new");
        let w1 = make_step(1, [0x61; 32], None, &[]);
        let w2 = make_step(1, [0x62; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[]);
        let w3 = make_step(1, [0x63; 32], Some((w2.block_hash, w2.link_new, w2.depth_new)), &[]);

        let n1 = prover.prove_step(&w1).expect("prove first leaf");
        let n2 = prover.prove_step(&w2).expect("prove second leaf");
        let n3 = prover.prove_step(&w3).expect("prove third leaf");

        let mut archive = ChainProofArchive::from_node(&n1).expect("archive genesis leaf");
        let n2_pin = n2.export_verifier_artifact().expect("second leaf pin");
        let persisted_1 = archive.to_bytes().expect("persist first root");
        let restored_1 = ChainProofArchive::from_bytes(&persisted_1).expect("reload first root");
        archive = restored_1.append_segment(&n2, &restored_1.verifier_artifact, &n2_pin).expect("append second step after restart");
        archive.verify_self_consistency().expect("verify two-step root");

        let persisted_2 = archive.to_bytes().expect("persist two-step root");
        let restored_2 = ChainProofArchive::from_bytes(&persisted_2).expect("reload two-step root");
        let n3_pin = n3.export_verifier_artifact().expect("third leaf pin");
        let final_archive =
            restored_2.append_segment(&n3, &restored_2.verifier_artifact, &n3_pin).expect("append third step after second restart");
        final_archive.verify_self_consistency().expect("verify three-step root");
        assert_eq!(final_archive.wire.statement.step_count, 3);
        assert_eq!(final_archive.wire.statement.block_hash_start, None);
        assert_eq!(final_archive.wire.statement.block_hash_end, w3.block_hash);
        assert_eq!(final_archive.wire.statement.link_end, w3.link_new);
        assert_eq!(final_archive.wire.statement.depth_end, 3);
    }

    /// Full production-height V32 proof-generation and independent-verification test.
    /// Run manually after reviewing CPU/runtime cost.
    #[test]
    #[ignore = "CPU-heavy full V32 recursive proof-generation test"]
    fn frontier_archive_v2_produces_fixed_height_v32_root() {
        let prover = ChainStepProver::new().expect("initialize V32 chain prover");

        // Derive the production verifier pin from canonical zero-step identity
        // recursion, independently of any real chain leaf, block hash, archive,
        // or persisted history. This still performs identity proof work.
        let pin_started = std::time::Instant::now();
        let independent_v32_pin = prover
            .fixed_v32_verifier_artifact()
            .expect("derive independent canonical V32 verifier pin");
        let pin_derivation = pin_started.elapsed();
        assert!(!independent_v32_pin.is_empty());

        // Build a real four-step selected chain and fold it into one V32 root.
        let mut frontier = ChainProofFrontierArchive::new();
        let mut previous: Option<([u8; 32], [u8; 32], u32)> = None;
        let mut leaf_pin: Option<Vec<u8>> = None;
        let mut last_witness: Option<ChainStepWitness> = None;

        for index in 0..4u8 {
            let witness = make_step(1, [0xB7u8.wrapping_add(index); 32], previous, &[]);
            let leaf = prover.prove_step(&witness).expect("prove selected-chain leaf");
            if index == 0 {
                leaf_pin = Some(leaf.export_verifier_artifact().expect("export leaf verifier pin"));
            }
            previous = Some((witness.block_hash, witness.link_new, witness.depth_new));
            last_witness = Some(witness);
            frontier.append_node(&leaf).expect("append selected-chain leaf");
        }

        let tip = last_witness.expect("four-step chain tip");
        let leaf_pin = leaf_pin.expect("leaf verifier pin");
        let root = frontier.finalize_fixed_height(&prover).expect("construct fixed-height V32 root");
        root.verify_self_consistency().expect("verify fixed-height V32 root self-consistency");

        assert_eq!(root.verifier_artifact, independent_v32_pin, "V32 root verifier must match the independently-derived pin");
        assert_eq!(root.wire.statement.step_count, 4);
        assert_eq!(root.wire.statement.depth_start, 0);
        assert_eq!(root.wire.statement.depth_end, 4);
        assert_eq!(root.wire.statement.block_hash_end, tip.block_hash);
        assert_eq!(root.wire.statement.link_end, tip.link_new);
        assert!(root.wire.proof_artifact.len() <= 1024 * 1024, "V32 proof artifact should remain below 1 MiB");

        // Simulate persistence + restart. The proof is checked against the pin
        // derived above, not against verifier bytes read from this archive.
        let archive_bytes = root.to_bytes().expect("serialize V32 root archive");
        let restored_archive = ChainProofArchive::from_bytes(&archive_bytes).expect("restore V32 root archive");
        let archive_verify_started = std::time::Instant::now();
        restored_archive
            .verify_with_trusted_pin(&independent_v32_pin)
            .expect("restored V32 archive verifies against independent pin");
        let archive_verify = archive_verify_started.elapsed();

        // This is the history-free verifier interface: a peer/light client
        // needs only the final proof wire and its independently provisioned pin.
        let wire_bytes = restored_archive.wire.to_bytes();
        let restored_wire = ChainProofWire::from_bytes(&wire_bytes).expect("restore proof-only wire");
        let wire_verify_started = std::time::Instant::now();
        restored_wire
            .verify_against_pinned(&independent_v32_pin)
            .expect("proof-only V32 wire verifies without chain history");
        let wire_verify = wire_verify_started.elapsed();

        // A leaf verifier, modified pin, altered endpoint/count, or modified
        // proof must not be accepted as a valid V32 root.
        assert!(restored_archive.verify_with_trusted_pin(&leaf_pin).is_err(), "leaf pin must not verify a V32 root");
        let mut wrong_pin = independent_v32_pin.clone();
        wrong_pin[0] ^= 1;
        assert!(restored_archive.verify_with_trusted_pin(&wrong_pin).is_err(), "modified V32 pin must be rejected");

        let mut wrong_count = restored_wire.clone();
        wrong_count.statement.step_count = 5;
        assert!(wrong_count.verify_against_pinned(&independent_v32_pin).is_err(), "tampered step count must be rejected");

        let mut wrong_tip = restored_wire.clone();
        wrong_tip.statement.block_hash_end[0] ^= 1;
        assert!(wrong_tip.verify_against_pinned(&independent_v32_pin).is_err(), "tampered final block hash must be rejected");

        let mut tampered_proof = restored_wire.clone();
        tampered_proof.proof_artifact[0] ^= 1;
        assert!(tampered_proof.verify_against_pinned(&independent_v32_pin).is_err(), "tampered proof bytes must be rejected");

        println!(
            "V32_ROOT: steps={} proof_artifact_bytes={} wire_bytes={} archive_bytes={} independent_pin_bytes={} pin_derive_us={} archive_verify_us={} wire_verify_us={}",
            restored_archive.wire.statement.step_count,
            restored_archive.wire.proof_artifact.len(),
            wire_bytes.len(),
            archive_bytes.len(),
            independent_v32_pin.len(),
            pin_derivation.as_micros(),
            archive_verify.as_micros(),
            wire_verify.as_micros(),
        );
    }

    #[test]
    fn frontier_archive_v2_empty_roundtrip_and_shape_validation() {
        let archive = ChainProofFrontierArchive::new();
        let bytes = archive.to_bytes().expect("serialize empty frontier archive");

        assert!(is_chain_proof_frontier_archive(&bytes));

        let restored = ChainProofFrontierArchive::from_bytes(&bytes).expect("restore empty frontier archive");

        assert_eq!(restored.step_count(), 0);
        assert_eq!(restored.occupied_slots(), 0);
        restored.validate_envelope().expect("validate empty frontier");

        let mut malformed = restored;
        malformed.slots.pop();
        assert!(malformed.validate_envelope().is_err());
    }

    #[test]
    fn frontier_archive_v2_rejects_wrong_slot_segment_size() {
        let witness = make_step(1, [0xA1; 32], None, &[]);
        let statement = RecursiveChainStatement::from_witness(&witness);

        // Structural-only fixture: proof bytes are intentionally not valid.
        let fake_archive = ChainProofArchive {
            format_version: CHAIN_PROOF_ARCHIVE_VERSION,
            wire: ChainProofWire { statement, proof_artifact: vec![1] },
            verifier_artifact: vec![1],
        };

        let mut archive = ChainProofFrontierArchive::new();
        archive.step_count = 1;
        archive.slots[1] = Some(fake_archive);

        assert!(archive.validate_envelope().is_err());
    }

    #[test]
    fn dag_accumulator_sparse_paths_authenticate_parent_and_append() {
        let empty_roots = dag_accumulator_empty_roots();
        let empty_root = empty_roots[DAG_ACCUMULATOR_DEPTH];

        let append_zero = (0..DAG_ACCUMULATOR_DEPTH).map(|level| empty_roots[level]).collect::<Vec<_>>();
        assert_eq!(
            dag_accumulator_root_from_path(empty_roots[0], 0, &append_zero).unwrap(),
            empty_root
        );

        let block0 = [0x10u8; 32];
        let link0 = sahyadri_smt::hash_chain_link(1, &block0, &[]);
        let leaf0 = dag_accumulator_leaf_hash(0, &block0, &link0);
        let root1 = dag_accumulator_root_from_path(leaf0, 0, &append_zero).unwrap();

        // Append index 1: its left sibling is the authenticated index-0 leaf.
        let mut append_one = vec![leaf0];
        append_one.extend_from_slice(&empty_roots[1..DAG_ACCUMULATOR_DEPTH]);
        assert_eq!(dag_accumulator_root_from_path(empty_roots[0], 1, &append_one).unwrap(), root1);

        let block1 = [0x20u8; 32];
        let link1 = sahyadri_smt::hash_chain_link(1, &block1, &[link0]);
        let leaf1 = dag_accumulator_leaf_hash(1, &block1, &link1);
        let root2 = dag_accumulator_root_from_path(leaf1, 1, &append_one).unwrap();

        // Index 0's sibling at level 0 is leaf 1; all higher siblings are empty.
        let mut parent_path = vec![leaf1];
        parent_path.extend_from_slice(&empty_roots[1..DAG_ACCUMULATOR_DEPTH]);
        dag_accumulator_verify_parent(&root2, &block0, &link0, 0, &parent_path)
            .expect("parent membership must verify against the new accumulator root");

        let mut bad_link = link0;
        bad_link[0] ^= 1;
        assert!(dag_accumulator_verify_parent(&root2, &block0, &bad_link, 0, &parent_path).is_err());
        assert!(dag_accumulator_verify_parent(&root1, &block0, &link0, 0, &parent_path).is_err());
    }

    /// Construct a sparse Merkle path against the small in-memory leaf set used by
    /// the DAG diamond integration fixture. Missing subtrees use the canonical
    /// precomputed empty roots, exactly as the production accumulator does.
    fn dag_test_path_for_records(records: &[([u8; 32], [u8; 32])], index: u32) -> Vec<[u8; 32]> {
        use std::collections::{HashMap, HashSet};

        let empty_roots = dag_accumulator_empty_roots();
        let mut level_nodes = HashMap::<u32, [u8; 32]>::new();
        for (leaf_index, (block_hash, block_link)) in records.iter().enumerate() {
            level_nodes.insert(
                leaf_index as u32,
                dag_accumulator_leaf_hash(leaf_index as u32, block_hash, block_link),
            );
        }

        let mut position = index;
        let mut siblings = Vec::with_capacity(DAG_ACCUMULATOR_DEPTH);
        for level in 0..DAG_ACCUMULATOR_DEPTH {
            siblings.push(
                level_nodes
                    .get(&(position ^ 1))
                    .copied()
                    .unwrap_or(empty_roots[level]),
            );

            let parent_indices: HashSet<u32> = level_nodes.keys().map(|child| *child >> 1).collect();
            let mut next_level = HashMap::<u32, [u8; 32]>::with_capacity(parent_indices.len());
            for parent_index in parent_indices {
                let left = level_nodes
                    .get(&(parent_index << 1))
                    .copied()
                    .unwrap_or(empty_roots[level]);
                let right = level_nodes
                    .get(&((parent_index << 1) | 1))
                    .copied()
                    .unwrap_or(empty_roots[level]);
                next_level.insert(parent_index, dag_accumulator_node_hash(level, &left, &right));
            }
            level_nodes = next_level;
            position >>= 1;
        }
        siblings
    }

    /// Full recursive-proof fixture for a fork/merge DAG:
    ///
    ///       A
    ///      / \\
    ///     B   C
    ///      \/
    ///       D
    ///
    /// The accumulator order is A, B, C, D. D must authenticate BOTH B and C;
    /// both B and C must independently authenticate A. All four leaf proofs are
    /// then folded through the production frontier into one independently pinned
    /// fixed-height V32 archive.
    ///
    /// This test is intentionally ignored because fixed-height V32 proving is
    /// CPU-heavy. It tests DAG ancestry aggregation only, not Account/Crest state
    /// transition validity or capacity beyond the current 2^32 accumulator bound.
    #[test]
    #[ignore = "CPU-heavy full recursive DAG diamond/V32 integration test"]
    fn dag_diamond_all_transitive_ancestor_leaves_fold_into_one_v32_root() {
        use sahyadri_smt::hash_chain_link;

        let prover = ChainStepProver::new().expect("initialize DAG diamond prover");
        let mut frontier = ChainProofFrontierArchive::new();
        let mut records = Vec::<([u8; 32], [u8; 32])>::new(); // (block_hash, Ashwa block_link)
        let mut accumulator_root = dag_accumulator_empty_root();
        let mut previous_tip: Option<[u8; 32]> = None;
        let mut block_hashes = Vec::<[u8; 32]>::with_capacity(4);

        let specs: [([u8; 32], &[usize]); 4] = [
            ([0xA1; 32], &[]),
            ([0xB2; 32], &[0]),
            ([0xC3; 32], &[0]),
            ([0xD4; 32], &[1, 2]),
        ];

        for (append_index, (seed, parent_indices)) in specs.into_iter().enumerate() {
            let direct_parent_hashes: Vec<[u8; 32]> = parent_indices
                .iter()
                .map(|parent_index| block_hashes[*parent_index])
                .collect();
            let header_preimage = test_header_preimage(seed, &direct_parent_hashes);
            let block_hash = block_hash_from_header_preimage(&header_preimage);

            let mut parent_links = Vec::<[u8; 32]>::with_capacity(direct_parent_hashes.len());
            let mut parent_paths = Vec::<DagParentMerklePath>::with_capacity(direct_parent_hashes.len());
            for parent_hash in &direct_parent_hashes {
                let parent_index = records
                    .iter()
                    .position(|(known_hash, _)| known_hash == parent_hash)
                    .expect("DAG parent must already be in topological prefix") as u32;
                let parent_link = records[parent_index as usize].1;
                let siblings = dag_test_path_for_records(&records, parent_index);
                dag_accumulator_verify_parent(
                    &accumulator_root,
                    parent_hash,
                    &parent_link,
                    parent_index,
                    &siblings,
                )
                .expect("direct parent membership path must reach prior DAG root");
                parent_links.push(parent_link);
                parent_paths.push(DagParentMerklePath {
                    block_hash: *parent_hash,
                    index: parent_index,
                    siblings,
                });
            }

            let mut sorted_parent_links = parent_links.clone();
            sorted_parent_links.sort_unstable();
            let block_link = hash_chain_link(1, &block_hash, &sorted_parent_links);

            let insert_siblings = dag_test_path_for_records(&records, append_index as u32);
            let old_root = dag_accumulator_root_from_path(
                dag_accumulator_empty_roots()[0],
                append_index as u32,
                &insert_siblings,
            )
            .expect("construct append-position old root");
            assert_eq!(old_root, accumulator_root, "append path must authenticate current root");

            let new_leaf = dag_accumulator_leaf_hash(append_index as u32, &block_hash, &block_link);
            let new_root = dag_accumulator_root_from_path(
                new_leaf,
                append_index as u32,
                &insert_siblings,
            )
            .expect("construct append-position new root");

            let witness = ChainStepWitness {
                order_tag: DAG_ACCUMULATOR_ORDER_TAG,
                block_hash,
                // This is the previous append tip, not the selected DAG parent.
                block_hash_prev: previous_tip,
                link_prev: Some(accumulator_root),
                link_new: new_root,
                depth_prev: append_index as u32,
                depth_new: append_index as u32 + 1,
                other_parent_links: parent_links,
                other_parent_hashes: direct_parent_hashes.clone(),
                direct_parent_hashes,
                header_preimage,
                state_root_prev: [0u8; 32],
                state_root_new: [0u8; 32],
                dag_auth: Some(DagAccumulatorWitness {
                    block_link,
                    parent_paths,
                    insert_siblings,
                }),
            };

            // Explicitly prove the merge is not accepted if either direct-parent
            // membership path is corrupted or omitted.
            if append_index == 3 {
                let mut corrupted = witness.clone();
                corrupted
                    .dag_auth
                    .as_mut()
                    .expect("DAG witness")
                    .parent_paths[0]
                    .siblings[0][0] ^= 1;
                assert!(prover.prove_step(&corrupted).is_err(), "tampered parent membership must fail");

                let mut omitted = witness.clone();
                omitted.dag_auth.as_mut().expect("DAG witness").parent_paths.pop();
                assert!(prover.prove_step(&omitted).is_err(), "omitted direct-parent path must fail");
            }

            let node = prover.prove_step(&witness).unwrap_or_else(|error| {
                panic!(
                    "DAG diamond append_index={} block_hash={:?}: prove authenticated DAG leaf failed:\n{}",
                    append_index,
                    block_hash,
                    error,
                )
            });
            frontier.append_node(&node).expect("recursively append DAG leaf");

            records.push((block_hash, block_link));
            block_hashes.push(block_hash);
            previous_tip = Some(block_hash);
            accumulator_root = new_root;
        }

        assert_eq!(frontier.step_count(), 4);
        assert_eq!(frontier.tip_statement().map(|statement| statement.block_hash_end), block_hashes.last().copied());

        let archive = frontier
            .finalize_fixed_height(&prover)
            .expect("finalize complete diamond ancestry at V32");
        let trusted_pin = prover
            .fixed_v32_verifier_artifact()
            .expect("derive independent V32 verifier pin");
        archive
            .verify_with_trusted_pin(&trusted_pin)
            .expect("verify DAG diamond root under independent V32 pin");

        assert_eq!(archive.wire.statement.order_tag, DAG_ACCUMULATOR_ORDER_TAG);
        assert_eq!(archive.wire.statement.step_count, 4);
        assert_eq!(archive.wire.statement.depth_start, 0);
        assert_eq!(archive.wire.statement.depth_end, 4);
        assert_eq!(archive.wire.statement.block_hash_start, None);
        assert_eq!(archive.wire.statement.block_hash_end, block_hashes[3]);
        assert_eq!(archive.wire.statement.link_start, Some(dag_accumulator_empty_root()));
        assert_eq!(archive.wire.statement.link_end, accumulator_root);
    }

    /// Recursive restart test; run manually when validating native proof import.
    #[test]
    #[ignore = "CPU-heavy recursive frontier archive restart test"]
    fn frontier_archive_v2_restores_and_appends_after_restart() {
        let prover = ChainStepProver::new().expect("initialize chain prover");

        let w1 = make_step(1, [0x71; 32], None, &[]);
        let w2 = make_step(1, [0x72; 32], Some((w1.block_hash, w1.link_new, w1.depth_new)), &[]);

        let n1 = prover.prove_step(&w1).expect("prove first leaf");
        let n2 = prover.prove_step(&w2).expect("prove second leaf");

        let mut frontier = ChainProofFrontierArchive::new();
        frontier.append_node(&n1).expect("append first leaf");

        let persisted = frontier.to_bytes().expect("serialize first frontier");
        let mut restored = ChainProofFrontierArchive::from_bytes(&persisted).expect("restore first frontier");

        restored.verify_self_consistency().expect("verify restored frontier slots");

        restored.append_node(&n2).expect("append second leaf after restart");
        restored.verify_self_consistency().expect("verify merged frontier after restart");

        assert_eq!(restored.step_count(), 2);
        assert_eq!(restored.occupied_slots(), 1);

        let tip = restored.tip_statement().expect("frontier tip");
        assert_eq!(tip.block_hash_end, w2.block_hash);
        assert_eq!(tip.link_end, w2.link_new);
        assert_eq!(tip.depth_end, 2);
    }
}
