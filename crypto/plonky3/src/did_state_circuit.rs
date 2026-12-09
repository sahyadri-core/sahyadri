//! In-circuit DID state-transition prover (`Create` / `Update` / `Deactivate`)
//! tied directly to canonical SMT roots and emitting `BlockStateProofNode` so
//! Account and DID transitions fold into a single O(1) block state proof.

use p3_circuit::ops::{GoldilocksD2Width8, Poseidon2Config, generate_poseidon2_trace, generate_recompose_trace};
use p3_circuit::{Circuit, CircuitBuilder, ExprId, StatementExport};
use p3_circuit_prover::batch_stark_prover::{
    KeccakF1600AirBuilder, KeccakF1600Preprocessor, KeccakF1600Prover, poseidon2_air_builders_for_configs, recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor, PreparedCircuitProver, RecomposePreprocessor,
    StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking,
};
use p3_field::PrimeCharacteristicRing;
use p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8;
use p3_symmetric::Permutation;
use sahyadri_smt::{EMPTY, H256};
use sha3::{Digest, Sha3_256};

use crate::account_state_circuit::{
    AccountTransitionProver, BLOCK_STATE_STATEMENT_LEN, BlockStateProofNode, BlockStateStatement, alloc_u8_checked,
    bytes8_to_u16_limbs, compose_two_block_state_nodes, constrain_u64_add, fold_state_subtree_fixed_height,
    u16_limbs_to_u32_pair, u64_to_u16_limbs,
};
use crate::chain_recursion::build_chain_recursion_config;
use crate::config::{EF, F};
use crate::smt_stark::chain_blob::RecursionConfig;
use crate::smt_update_circuit::{
    FULL_SMT_DEPTH, SmtUpdateWitness, absorb_two_ef, alloc_key_bits_and_limbs, assert_eq_ef, bytes32_to_four_fields,
    circuit_hash_branch, circuit_hash_leaf, domain_fields, four_fields_to_bytes32, hash_12_ef, pack_pair, select_ef,
    smt_key_bit,
};

pub const DID_STATE_DOMAIN: &[u8] = b"SAHYADRI_DID_STATE_V1";
pub const DID_PREFIX_BYTES: &[u8] = b"did:sahyadri:";
pub const DID_KEY_TAG_BYTES: &[u8] = b"DID1";

/// Canonical SMT key hash for a signatureless DID address (`DID1 || did:sahyadri:<addr>`).
pub fn did_key_hash(csm_address: &str) -> H256 {
    let mut bytes = DID_KEY_TAG_BYTES.to_vec();
    bytes.extend_from_slice(DID_PREFIX_BYTES);
    bytes.extend_from_slice(csm_address.as_bytes());
    sahyadri_smt::hash_key(&bytes)
}

/// Fixed canonical tail for signatureless DIDs:
/// `purposes = ["authentication", "zkPreimageAuth"]`, `services = []` (44 bytes).
fn canonical_purposes_services_bytes() -> Vec<u8> {
    let mut out = Vec::with_capacity(44);
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&14u32.to_le_bytes());
    out.extend_from_slice(b"authentication");
    out.extend_from_slice(&14u32.to_le_bytes());
    out.extend_from_slice(b"zkPreimageAuth");
    out.extend_from_slice(&0u32.to_le_bytes());
    debug_assert_eq!(out.len(), 44);
    out
}

const FIXED_SUFFIX_LEN: usize = 1 + 8 + 8 + 8 + 44; // 69 bytes

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DidOpKind {
    Create,
    Update,
    Deactivate,
}

/// Canonical signatureless DID snapshot matching `consensus::DidDocument`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DidSnapshot {
    pub csm_address: String,
    pub document: String,
    pub active: bool,
    pub version: u64,
    pub created_at: u64,
    pub updated_at: u64,
}

impl DidSnapshot {
    pub fn did_string(&self) -> String {
        format!("did:sahyadri:{}", self.csm_address)
    }

    /// Exact byte-for-byte match with `consensus::did_changes::did_key_hash`.
    pub fn smt_key(&self) -> H256 {
        let mut bytes = DID_KEY_TAG_BYTES.to_vec();
        bytes.extend_from_slice(self.did_string().as_bytes());
        sahyadri_smt::hash_key(&bytes)
    }

    /// Exact byte-for-byte match with `consensus::did_changes::did_content_hash`.
    pub fn content_hash(&self) -> H256 {
        let did = self.did_string();
        let mut out = Vec::with_capacity(256 + self.document.len());
        let put_str = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        put_str(&mut out, &did);
        put_str(&mut out, &self.csm_address);
        put_str(&mut out, ""); // zero public_key on-chain
        put_str(&mut out, &self.document);
        out.push(self.active as u8);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.created_at.to_le_bytes());
        out.extend_from_slice(&self.updated_at.to_le_bytes());
        out.extend_from_slice(&canonical_purposes_services_bytes());

        let mut h = Sha3_256::new();
        h.update(DID_STATE_DOMAIN);
        h.update(&out);
        h.finalize().into()
    }
}

/// Native Poseidon2 key hash matching `sahyadri_smt::hash_key` for verification/tests.
pub fn circuit_hash_key(data: &[u8]) -> H256 {
    let perm = fixed_goldilocks_poseidon2_8();
    let mut state = [F::ZERO; 8];
    let domain = domain_fields(b"SAHYADRI_SMT_KEY_V1");
    state[0..4].copy_from_slice(&domain);
    perm.permute_mut(&mut state);

    let mut len_bytes = [0u8; 32];
    len_bytes[..8].copy_from_slice(&(data.len() as u64).to_le_bytes());
    state[0..4].copy_from_slice(&bytes32_to_four_fields(&len_bytes));
    perm.permute_mut(&mut state);

    for chunk in data.chunks(32) {
        let mut padded = [0u8; 32];
        padded[..chunk.len()].copy_from_slice(chunk);
        state[0..4].copy_from_slice(&bytes32_to_four_fields(&padded));
        perm.permute_mut(&mut state);
    }
    four_fields_to_bytes32(&[state[0], state[1], state[2], state[3]])
}

/// Witness for one signatureless DID transition + its canonical SMT update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DidTransitionWitness {
    pub op: DidOpKind,
    pub old_doc: Option<DidSnapshot>,
    pub new_doc: DidSnapshot,
    pub daa_score: u64,
    pub escrow: u64,
    pub coinbase: u64,
    pub smt: SmtUpdateWitness,
}

/// Pack 32 byte ExprIds into 4 LE u64 Goldilocks field limbs.
fn pack_32_bytes_to_4_fields(builder: &mut CircuitBuilder<EF>, bytes: &[ExprId; 32]) -> [ExprId; 4] {
    core::array::from_fn(|limb| {
        let mut acc = builder.define_const(EF::ZERO);
        for j in 0..8 {
            let w = builder.define_const(EF::from(F::from_u64(1u64 << (8 * j))));
            acc = builder.mul_add(bytes[limb * 8 + j], w, acc);
        }
        acc
    })
}

/// Compute `sahyadri_smt::hash_key(b"DID1" || b"did:sahyadri:" || addr_bytes)` in-circuit.
fn hash_did_key_in_circuit(builder: &mut CircuitBuilder<EF>, addr_bytes: &[ExprId]) -> Result<(ExprId, ExprId), String> {
    let zero = builder.define_const(EF::ZERO);
    let mut preimage: Vec<ExprId> = Vec::with_capacity(DID_KEY_TAG_BYTES.len() + DID_PREFIX_BYTES.len() + addr_bytes.len());
    for &b in DID_KEY_TAG_BYTES.iter().chain(DID_PREFIX_BYTES.iter()) {
        preimage.push(builder.define_const(EF::from(F::from_u64(b as u64))));
    }
    preimage.extend_from_slice(addr_bytes);

    let key_dom = domain_fields(b"SAHYADRI_SMT_KEY_V1");
    let dom_c: [ExprId; 4] = core::array::from_fn(|i| builder.define_const(EF::from(key_dom[i])));
    let dom_ef = (
        pack_pair(builder, dom_c[0], dom_c[1], false)?,
        pack_pair(builder, dom_c[2], dom_c[3], false)?,
    );
    let _ = absorb_two_ef(builder, dom_ef.0, dom_ef.1, true)?;

    let mut len_bytes = [0u8; 32];
    len_bytes[..8].copy_from_slice(&(preimage.len() as u64).to_le_bytes());
    let len_f = bytes32_to_four_fields(&len_bytes);
    let len_c: [ExprId; 4] = core::array::from_fn(|i| builder.define_const(EF::from(len_f[i])));
    let len_ef = (
        pack_pair(builder, len_c[0], len_c[1], false)?,
        pack_pair(builder, len_c[2], len_c[3], false)?,
    );
    let mut out = absorb_two_ef(builder, len_ef.0, len_ef.1, false)?;

    for chunk in preimage.chunks(32) {
        let mut arr = [zero; 32];
        for (i, &b) in chunk.iter().enumerate() {
            arr[i] = b;
        }
        let limbs = pack_32_bytes_to_4_fields(builder, &arr);
        let chunk_ef = (
            pack_pair(builder, limbs[0], limbs[1], true)?,
            pack_pair(builder, limbs[2], limbs[3], true)?,
        );
        out = absorb_two_ef(builder, chunk_ef.0, chunk_ef.1, false)?;
    }
    Ok(out)
}

/// Constrain & compute `SHA3-256("SAHYADRI_DID_STATE_V1" || canonical_did_bytes)` in-circuit.
/// Returns `(digest_4_fields, doc_len_expr, is_doc_end_onehot, tail_bytes)`.
#[allow(clippy::too_many_arguments)]
fn hash_did_state_in_circuit(
    builder: &mut CircuitBuilder<EF>,
    addr_bytes: &[ExprId],
    max_doc_bytes: usize,
    active_flag: ExprId,
    version_bytes: &[ExprId; 8],
    created_at_bytes: &[ExprId; 8],
    updated_at_bytes: &[ExprId; 8],
    purposes_services: &[ExprId],
) -> Result<([ExprId; 4], ExprId, Vec<ExprId>, Vec<ExprId>), String> {
    let zero = builder.define_const(EF::ZERO);
    let one = builder.define_const(EF::ONE);
    let c256 = builder.define_const(EF::from(F::from_u64(256)));
    let addr_len = addr_bytes.len();
    let did_len = DID_PREFIX_BYTES.len() + addr_len;

    // One-hot selector for doc_len in 0..=max_doc_bytes
    let mut is_doc_end = Vec::with_capacity(max_doc_bytes + 1);
    let mut oh_sum = zero;
    let mut doc_len = zero;
    for i in 0..=max_doc_bytes {
        let b = builder.alloc_private_input("did_doc_end");
        builder.assert_bool(b);
        oh_sum = builder.add(oh_sum, b);
        let ci = builder.define_const(EF::from(F::from_u64(i as u64)));
        doc_len = builder.mul_add(b, ci, doc_len);
        is_doc_end.push(b);
    }
    assert_eq_ef(builder, oh_sum, one);

    // Decompose doc_len into 2 LE bytes (supports max_doc_bytes < 65536)
    let doc_len_lo = alloc_u8_checked(builder, "did_doc_len_lo")?;
    let doc_len_hi = alloc_u8_checked(builder, "did_doc_len_hi")?;
    let doc_len_recomp = builder.mul_add(doc_len_hi, c256, doc_len_lo);
    assert_eq_ef(builder, doc_len_recomp, doc_len);

    // Fixed 69-byte suffix: active(1) || version(8) || created_at(8) || updated_at(8) || purposes_services(44)
    let mut suffix = Vec::with_capacity(FIXED_SUFFIX_LEN);
    suffix.push(active_flag);
    suffix.extend_from_slice(version_bytes);
    suffix.extend_from_slice(created_at_bytes);
    suffix.extend_from_slice(updated_at_bytes);
    suffix.extend_from_slice(purposes_services);
    debug_assert_eq!(suffix.len(), FIXED_SUFFIX_LEN);

    // Allocate tail bytes: document[0..doc_len] || suffix[0..69] || zero padding
    let tail_cap = max_doc_bytes + FIXED_SUFFIX_LEN;
    let mut tail_bytes = Vec::with_capacity(tail_cap);
    for _ in 0..tail_cap {
        tail_bytes.push(alloc_u8_checked(builder, "did_tail_b")?);
    }

    // Bind suffix at exact offset doc_len
    for i in 0..=max_doc_bytes {
        let sel = is_doc_end[i];
        for k in 0..FIXED_SUFFIX_LEN {
            let diff = builder.sub(tail_bytes[i + k], suffix[k]);
            let chk = builder.mul(sel, diff);
            builder.assert_zero(chk);
        }
    }

    // Active mask for tail positions: tail_active[p] == 1 iff p < doc_len + FIXED_SUFFIX_LEN
    let mut tail_active = Vec::with_capacity(tail_cap);
    let mut ended_prefix = zero;
    for p in 0..tail_cap {
        let act = if p < FIXED_SUFFIX_LEN {
            one
        } else {
            ended_prefix = builder.add(ended_prefix, is_doc_end[p - FIXED_SUFFIX_LEN]);
            builder.sub(one, ended_prefix)
        };
        // Inactive tail bytes must be 0
        let not_act = builder.sub(one, act);
        let zchk = builder.mul(not_act, tail_bytes[p]);
        builder.assert_zero(zchk);
        tail_active.push(act);
    }

    // Build full canonical message bytes
    let header_len = DID_STATE_DOMAIN.len() + 4 + did_len + 4 + addr_len + 4 + 4;
    let max_msg_bytes = header_len + tail_cap;
    let max_msg_even = if max_msg_bytes % 2 == 0 { max_msg_bytes } else { max_msg_bytes + 1 };

    let mut msg = Vec::with_capacity(max_msg_even);
    let mut msg_active = Vec::with_capacity(max_msg_even);
    let push_const_slice = |m: &mut Vec<ExprId>, a: &mut Vec<ExprId>, b: &mut CircuitBuilder<EF>, s: &[u8]| {
        for &byte in s {
            m.push(b.define_const(EF::from(F::from_u64(byte as u64))));
            a.push(one);
        }
    };

    push_const_slice(&mut msg, &mut msg_active, builder, DID_STATE_DOMAIN);
    push_const_slice(&mut msg, &mut msg_active, builder, &(did_len as u32).to_le_bytes());
    push_const_slice(&mut msg, &mut msg_active, builder, DID_PREFIX_BYTES);
    for &b in addr_bytes {
        msg.push(b);
        msg_active.push(one);
    }
    push_const_slice(&mut msg, &mut msg_active, builder, &(addr_len as u32).to_le_bytes());
    for &b in addr_bytes {
        msg.push(b);
        msg_active.push(one);
    }
    push_const_slice(&mut msg, &mut msg_active, builder, &0u32.to_le_bytes()); // empty public_key
    msg.push(doc_len_lo);
    msg.push(doc_len_hi);
    msg.push(zero);
    msg.push(zero);
    for _ in 0..4 {
        msg_active.push(one);
    }
    for p in 0..tail_cap {
        msg.push(tail_bytes[p]);
        msg_active.push(tail_active[p]);
    }
    while msg.len() < max_msg_even {
        msg.push(zero);
        msg_active.push(zero);
    }

    let packed_limbs: Vec<ExprId> = (0..max_msg_even / 2)
        .map(|k| builder.mul_add(msg[2 * k + 1], c256, msg[2 * k]))
        .collect();

    let fixed_len = builder.define_const(EF::from(F::from_u64((header_len + FIXED_SUFFIX_LEN) as u64)));
    let msg_len = builder.add(fixed_len, doc_len);

    let digest_u16 = builder
        .sha3_256_variable_packed_bytes::<F>(&packed_limbs, max_msg_even, &msg_active, msg_len)
        .map_err(|e| format!("did state sha3-256: {e:?}"))?;

    let c2_16 = builder.define_const(EF::from(F::from_u64(1u64 << 16)));
    let c2_32 = builder.define_const(EF::from(F::from_u64(1u64 << 32)));
    let c2_48 = builder.define_const(EF::from(F::from_u64(1u64 << 48)));

    let digest_4: [ExprId; 4] = core::array::from_fn(|i| {
        let t1 = builder.mul_add(digest_u16[4 * i + 1], c2_16, digest_u16[4 * i]);
        let t2 = builder.mul_add(digest_u16[4 * i + 2], c2_32, t1);
        builder.mul_add(digest_u16[4 * i + 3], c2_48, t2)
    });

    Ok((digest_4, doc_len, is_doc_end, tail_bytes))
}

/// Prepared prover for signatureless DID transitions bound to canonical SMT updates.
pub struct DidTransitionProver {
    max_depth: usize,
    addr_len: usize,
    max_doc_bytes: usize,
    circuit: Circuit<EF>,
    prepared: PreparedCircuitProver<RecursionConfig>,
}

impl DidTransitionProver {
    pub fn build(max_depth: usize, addr_len: usize, max_doc_bytes: usize) -> Result<Self, String> {
        if max_depth == 0 || max_depth > FULL_SMT_DEPTH {
            return Err(format!("max_depth must be in 1..={FULL_SMT_DEPTH}"));
        }
        if addr_len == 0 || max_doc_bytes >= 65536 {
            return Err("invalid addr_len or max_doc_bytes".into());
        }

        let mut builder = CircuitBuilder::<EF>::new();
        builder.enable_keccak_f1600::<F>();
        builder.enable_poseidon2_perm_width_8::<GoldilocksD2Width8, _>(
            generate_poseidon2_trace::<EF, GoldilocksD2Width8>,
            fixed_goldilocks_poseidon2_8(),
        );
        builder.enable_recompose::<F>(generate_recompose_trace::<F, EF>);

        let zero = builder.define_const(EF::ZERO);
        let one = builder.define_const(EF::ONE);

        // Public inputs: identical BlockStateStatement (21 elements)
        let pis: Vec<ExprId> = (0..BLOCK_STATE_STATEMENT_LEN).map(|_| builder.public_input()).collect();
        let pub_old = [pis[0], pis[1], pis[2], pis[3]];
        let pub_new = [pis[10], pis[11], pis[12], pis[13]];

        let step_active = builder.alloc_private_input("did_step_active");
        builder.assert_bool(step_active);
        let step_inactive = builder.sub(one, step_active);

        // Escrow, coinbase, and daa_score are unchanged by DID transitions; step_count == step_active
        for k in 4..10 {
            assert_eq_ef(&mut builder, pis[k], pis[k + 10]);
        }
        assert_eq_ef(&mut builder, pis[20], step_active);

        let pub_old_ef = (
            pack_pair(&mut builder, pub_old[0], pub_old[1], false)?,
            pack_pair(&mut builder, pub_old[2], pub_old[3], false)?,
        );
        let pub_new_ef = (
            pack_pair(&mut builder, pub_new[0], pub_new[1], false)?,
            pack_pair(&mut builder, pub_new[2], pub_new[3], false)?,
        );

        // ── 1. DID op kind & state rules ──
        let is_create = builder.alloc_private_input("did_is_create");
        let is_update = builder.alloc_private_input("did_is_update");
        let is_deactivate = builder.alloc_private_input("did_is_deactivate");
        builder.assert_bool(is_create);
        builder.assert_bool(is_update);
        builder.assert_bool(is_deactivate);

        let op_sum = builder.add(is_create, is_update);
        let op_sum = builder.add(op_sum, is_deactivate);
        assert_eq_ef(&mut builder, op_sum, step_active);

        let not_create = builder.sub(one, is_create);
        let is_upd_or_deact = builder.add(is_update, is_deactivate);

        let old_active = builder.alloc_private_input("did_old_active");
        let new_active = builder.alloc_private_input("did_new_active");
        builder.assert_bool(old_active);
        builder.assert_bool(new_active);

        // Update/Deactivate require old.active == 1 (disabled on identity step)
        let not_old_active = builder.sub(one, old_active);
        let must_be_active = builder.mul(is_upd_or_deact, not_old_active);
        builder.assert_zero(must_be_active);

        // new.active == 1 on Create/Update, 0 on Deactivate
        let expected_new_active = builder.add(is_create, is_update);
        assert_eq_ef(&mut builder, new_active, expected_new_active);

        // Address bytes (shared by old & new => immutable did and csm_address)
        let mut addr_bytes = Vec::with_capacity(addr_len);
        for _ in 0..addr_len {
            addr_bytes.push(alloc_u8_checked(&mut builder, "did_addr_b")?);
        }

        // Versions & timestamps (8 bytes each)
        let mut old_ver_b = [zero; 8];
        let mut new_ver_b = [zero; 8];
        let mut old_crt_b = [zero; 8];
        let mut new_crt_b = [zero; 8];
        let mut old_upd_b = [zero; 8];
        let mut new_upd_b = [zero; 8];
        let mut daa_b = [zero; 8];
        for i in 0..8 {
            old_ver_b[i] = alloc_u8_checked(&mut builder, "did_old_ver")?;
            new_ver_b[i] = alloc_u8_checked(&mut builder, "did_new_ver")?;
            old_crt_b[i] = alloc_u8_checked(&mut builder, "did_old_crt")?;
            new_crt_b[i] = alloc_u8_checked(&mut builder, "did_new_crt")?;
            old_upd_b[i] = alloc_u8_checked(&mut builder, "did_old_upd")?;
            new_upd_b[i] = alloc_u8_checked(&mut builder, "did_new_upd")?;
            daa_b[i] = alloc_u8_checked(&mut builder, "did_daa")?;
        }

        let daa_u16 = bytes8_to_u16_limbs(&mut builder, &daa_b);
        let (daa_lo, daa_hi) = u16_limbs_to_u32_pair(&mut builder, &daa_u16);
        assert_eq_ef(&mut builder, daa_lo, pis[8]);
        assert_eq_ef(&mut builder, daa_hi, pis[9]);

        let old_ver_u16 = bytes8_to_u16_limbs(&mut builder, &old_ver_b);
        let new_ver_u16 = bytes8_to_u16_limbs(&mut builder, &new_ver_b);

        // On Create: new_version == 1
        let v0_diff = builder.sub(new_ver_u16[0], one);
        let v0_chk = builder.mul(is_create, v0_diff);
        builder.assert_zero(v0_chk);
        for k in 1..4 {
            let vk_chk = builder.mul(is_create, new_ver_u16[k]);
            builder.assert_zero(vk_chk);
        }

        // On Update / Deactivate: old_version + 1 == new_version (no u64 overflow)
        let zeros4 = [zero; 4];
        constrain_u64_add(&mut builder, &old_ver_u16, &zeros4, &new_ver_u16, one, is_upd_or_deact, "did_ver_c");

        // Timestamps:
        // - Always: new_updated_at == daa_score
        // - On Create: new_created_at == daa_score
        // - On Update/Deactivate: new_created_at == old_created_at
        for i in 0..8 {
            assert_eq_ef(&mut builder, new_upd_b[i], daa_b[i]);
            let expected_crt = select_ef(&mut builder, is_create, old_crt_b[i], daa_b[i]);
            assert_eq_ef(&mut builder, new_crt_b[i], expected_crt);
        }

        // Fixed purposes/services constants
        let ps_const: Vec<ExprId> = canonical_purposes_services_bytes()
            .into_iter()
            .map(|b| builder.define_const(EF::from(F::from_u64(b as u64))))
            .collect();

        // ── 2. In-circuit SHA3-256 did_content_hash() for old & new ──
        let (old_val_f, old_doc_len, old_is_doc_end, old_tail) = hash_did_state_in_circuit(
            &mut builder,
            &addr_bytes,
            max_doc_bytes,
            old_active,
            &old_ver_b,
            &old_crt_b,
            &old_upd_b,
            &ps_const,
        )?;
        let (new_val_f, new_doc_len, _new_is_doc_end, new_tail) = hash_did_state_in_circuit(
            &mut builder,
            &addr_bytes,
            max_doc_bytes,
            new_active,
            &new_ver_b,
            &new_crt_b,
            &new_upd_b,
            &ps_const,
        )?;

        // On Deactivate: document length and bytes MUST remain identical to old_doc
        let doc_len_diff = builder.sub(new_doc_len, old_doc_len);
        let dec_len_chk = builder.mul(is_deactivate, doc_len_diff);
        builder.assert_zero(dec_len_chk);

        let mut doc_ended = zero;
        for i in 0..max_doc_bytes {
            doc_ended = builder.add(doc_ended, old_is_doc_end[i]);
            let doc_act = builder.sub(one, doc_ended);
            let b_diff = builder.sub(new_tail[i], old_tail[i]);
            let g1 = builder.mul(is_deactivate, doc_act);
            let g2 = builder.mul(g1, b_diff);
            builder.assert_zero(g2);
        }

        // ── 3. In-circuit did_key_hash + Canonical Poseidon2 SMT update ──
        let (key_bits, key_f) = alloc_key_bits_and_limbs(&mut builder, "did_smt_key_bit");
        let (other_key_bits, other_key_f) = alloc_key_bits_and_limbs(&mut builder, "did_smt_other_key_bit");
        let other_val_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("did_smt_other_val"));

        let key_ef = (pack_pair(&mut builder, key_f[0], key_f[1], true)?, pack_pair(&mut builder, key_f[2], key_f[3], true)?);
        let computed_key_ef = hash_did_key_in_circuit(&mut builder, &addr_bytes)?;
        assert_eq_ef(&mut builder, key_ef.0, computed_key_ef.0);
        assert_eq_ef(&mut builder, key_ef.1, computed_key_ef.1);

        // old_is_absent == is_create; new_is_absent == 0 (DIDs are never deleted)
        let old_is_absent = is_create;
        let is_split = builder.alloc_private_input("did_smt_is_split");
        builder.assert_bool(is_split);
        // Split only allowed when old_is_absent == 1 (i.e. Create)
        let split_not_create = builder.mul(is_split, not_create);
        builder.assert_zero(split_not_create);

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

        let old_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, key_ef, old_val_ef)?;
        let new_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, key_ef, new_val_ef)?;
        let other_leaf_hash = hash_12_ef(&mut builder, leaf_dom_ef, other_key_ef, other_val_ef)?;

        let simple_old = (
            select_ef(&mut builder, old_is_absent, old_leaf_hash.0, zero),
            select_ef(&mut builder, old_is_absent, old_leaf_hash.1, zero),
        );
        let mut cur_old = (
            select_ef(&mut builder, is_split, simple_old.0, other_leaf_hash.0),
            select_ef(&mut builder, is_split, simple_old.1, other_leaf_hash.1),
        );
        let mut cur_new = new_leaf_hash;

        let mut old_active_lvl = Vec::with_capacity(max_depth);
        let mut new_active_lvl = Vec::with_capacity(max_depth);
        let mut sibs_ef = Vec::with_capacity(max_depth);
        for d in 0..max_depth {
            let oa = builder.alloc_private_input("did_smt_oa");
            let na = builder.alloc_private_input("did_smt_na");
            builder.assert_bool(oa);
            builder.assert_bool(na);
            old_active_lvl.push(oa);
            new_active_lvl.push(na);
            if d > 0 {
                let not_po = builder.sub(one, old_active_lvl[d - 1]);
                let mo = builder.mul(oa, not_po);
                builder.assert_zero(mo);
                let not_pn = builder.sub(one, new_active_lvl[d - 1]);
                let mn = builder.mul(na, not_pn);
                builder.assert_zero(mn);
            }
            let sib_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("did_smt_sib"));
            sibs_ef.push((
                pack_pair(&mut builder, sib_f[0], sib_f[1], true)?,
                pack_pair(&mut builder, sib_f[2], sib_f[3], true)?,
            ));
        }

        let not_split = builder.sub(one, is_split);
        let mut only_deeper = Vec::with_capacity(max_depth);
        for d in 0..max_depth {
            let diff = builder.sub(new_active_lvl[d], old_active_lvl[d]);
            builder.assert_bool(diff);
            let seq = builder.mul(not_split, diff);
            builder.assert_zero(seq);
            only_deeper.push(diff);
        }
        let not_n0 = builder.sub(one, new_active_lvl[0]);
        let sp_ne = builder.mul(is_split, not_n0);
        builder.assert_zero(sp_ne);

        for d in 0..max_depth {
            let is_deepest = if d + 1 < max_depth {
                let not_next = builder.sub(one, new_active_lvl[d + 1]);
                builder.mul(new_active_lvl[d], not_next)
            } else {
                new_active_lvl[d]
            };
            let bit_diff = builder.sub(key_bits[d], other_key_bits[d]);
            let bit_diff_sq = builder.mul(bit_diff, bit_diff);
            let not_diff = builder.sub(one, bit_diff_sq);
            let must_div = builder.mul(is_split, is_deepest);
            let div_chk = builder.mul(must_div, not_diff);
            builder.assert_zero(div_chk);

            let above = builder.sub(new_active_lvl[d], is_deepest);
            let must_m = builder.mul(is_split, above);
            let m_chk = builder.mul(must_m, bit_diff);
            builder.assert_zero(m_chk);

            let so0 = builder.sub(sibs_ef[d].0, other_leaf_hash.0);
            let so1 = builder.sub(sibs_ef[d].1, other_leaf_hash.1);
            let cso0 = builder.mul(must_div, so0);
            let cso1 = builder.mul(must_div, so1);
            builder.assert_zero(cso0);
            builder.assert_zero(cso1);

            let not_deep = builder.sub(one, is_deepest);
            let mid_e = builder.mul(only_deeper[d], not_deep);
            let mid_g = builder.mul(is_split, mid_e);
            let cz0 = builder.mul(mid_g, sibs_ef[d].0);
            let cz1 = builder.mul(mid_g, sibs_ef[d].1);
            builder.assert_zero(cz0);
            builder.assert_zero(cz1);
        }

        for d in (0..max_depth).rev() {
            let dir = key_bits[d];
            let sib_ef = sibs_ef[d];
            let ol = (select_ef(&mut builder, dir, cur_old.0, sib_ef.0), select_ef(&mut builder, dir, cur_old.1, sib_ef.1));
            let or = (select_ef(&mut builder, dir, sib_ef.0, cur_old.0), select_ef(&mut builder, dir, sib_ef.1, cur_old.1));
            let no = hash_12_ef(&mut builder, branch_dom_ef, ol, or)?;
            cur_old = (
                select_ef(&mut builder, old_active_lvl[d], cur_old.0, no.0),
                select_ef(&mut builder, old_active_lvl[d], cur_old.1, no.1),
            );
            let nl = (select_ef(&mut builder, dir, cur_new.0, sib_ef.0), select_ef(&mut builder, dir, cur_new.1, sib_ef.1));
            let nr = (select_ef(&mut builder, dir, sib_ef.0, cur_new.0), select_ef(&mut builder, dir, sib_ef.1, cur_new.1));
            let nn = hash_12_ef(&mut builder, branch_dom_ef, nl, nr)?;
            cur_new = (
                select_ef(&mut builder, new_active_lvl[d], cur_new.0, nn.0),
                select_ef(&mut builder, new_active_lvl[d], cur_new.1, nn.1),
            );
        }

        for (a, b) in [
            (cur_old.0, pub_old_ef.0),
            (cur_old.1, pub_old_ef.1),
            (cur_new.0, pub_new_ef.0),
            (cur_new.1, pub_new_ef.1),
        ] {
            let diff = builder.sub(a, b);
            let gated = builder.mul(step_active, diff);
            builder.assert_zero(gated);
        }
        for k in 0..4 {
            let rdiff = builder.sub(pub_new[k], pub_old[k]);
            let rgated = builder.mul(step_inactive, rdiff);
            builder.assert_zero(rgated);
        }

        let exports: Vec<StatementExport> = pis.into_iter().map(StatementExport::Base).collect();
        let schema = builder.set_statement_exports::<F>(&exports).map_err(|e| format!("did statement exports: {e:?}"))?;
        let circuit = builder.build().map_err(|e| format!("did circuit build: {e:?}"))?;

        let config = build_chain_recursion_config()?;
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
            .map_err(|e| format!("prepare did prover: {e:?}"))?;

        Ok(Self { max_depth, addr_len, max_doc_bytes, circuit, prepared })
    }

    pub fn verifier(&self) -> CircuitVerifier<RecursionConfig> {
        self.prepared.verifier()
    }

    pub fn prove(&self, w: &DidTransitionWitness) -> Result<BlockStateProofNode, String> {
        if w.new_doc.csm_address.len() != self.addr_len {
            return Err(format!("addr_len {} != circuit addr_len {}", w.new_doc.csm_address.len(), self.addr_len));
        }
        if w.new_doc.document.len() > self.max_doc_bytes {
            return Err(format!("new_doc len {} > max_doc_bytes {}", w.new_doc.document.len(), self.max_doc_bytes));
        }
        if let Some(ref od) = w.old_doc {
            if od.document.len() > self.max_doc_bytes {
                return Err(format!("old_doc len {} > max_doc_bytes {}", od.document.len(), self.max_doc_bytes));
            }
        }
        let needed_depth = w.smt.old_depth.max(w.smt.new_depth);
        if needed_depth > self.max_depth {
            return Err(format!("smt depth {needed_depth} exceeds prover max_depth {}", self.max_depth));
        }
        if w.smt.siblings.len() < needed_depth {
            return Err(format!("smt siblings {} < needed_depth {needed_depth}", w.smt.siblings.len()));
        }

        let old_snap = w.old_doc.clone().unwrap_or_else(|| DidSnapshot {
            csm_address: w.new_doc.csm_address.clone(),
            ..Default::default()
        });

        // Compute old/new SMT roots natively
        let other_leaf = circuit_hash_leaf(&w.smt.other_key, &w.smt.other_value);
        let mut old_cur = if w.smt.is_split {
            other_leaf
        } else if w.smt.old_is_absent {
            EMPTY
        } else {
            circuit_hash_leaf(&w.smt.key, &old_snap.content_hash())
        };
        let mut new_cur = circuit_hash_leaf(&w.smt.key, &w.new_doc.content_hash());
        for d in (0..self.max_depth).rev() {
            let dir = smt_key_bit(&w.smt.key, d);
            let sib = if d < w.smt.siblings.len() { w.smt.siblings[d] } else { EMPTY };
            if d < w.smt.old_depth {
                old_cur = if dir { circuit_hash_branch(&sib, &old_cur) } else { circuit_hash_branch(&old_cur, &sib) };
            }
            if d < w.smt.new_depth {
                new_cur = if dir { circuit_hash_branch(&sib, &new_cur) } else { circuit_hash_branch(&new_cur, &sib) };
            }
        }

        let statement = BlockStateStatement {
            old_root: old_cur,
            new_root: new_cur,
            escrow_start: w.escrow,
            escrow_end: w.escrow,
            coinbase_start: w.coinbase,
            coinbase_end: w.coinbase,
            daa_score: w.daa_score,
            step_count: 1,
        };
        let pub_fields: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();

        let mut priv_f: Vec<EF> = Vec::new();
        let push_b = |v: &mut Vec<EF>, b: bool| v.push(if b { EF::ONE } else { EF::ZERO });
        let is_create = w.op == DidOpKind::Create;
        let is_update = w.op == DidOpKind::Update;
        let is_deactivate = w.op == DidOpKind::Deactivate;

        push_b(&mut priv_f, true); // did_step_active = 1
        push_b(&mut priv_f, is_create);
        push_b(&mut priv_f, is_update);
        push_b(&mut priv_f, is_deactivate);
        push_b(&mut priv_f, old_snap.active);
        push_b(&mut priv_f, w.new_doc.active);

        for b in w.new_doc.csm_address.as_bytes() {
            priv_f.push(EF::from(F::from_u64(*b as u64)));
        }

        let ov = old_snap.version.to_le_bytes();
        let nv = w.new_doc.version.to_le_bytes();
        let oc = old_snap.created_at.to_le_bytes();
        let nc = w.new_doc.created_at.to_le_bytes();
        let ou = old_snap.updated_at.to_le_bytes();
        let nu = w.new_doc.updated_at.to_le_bytes();
        let daa = w.daa_score.to_le_bytes();
        for i in 0..8 {
            priv_f.push(EF::from(F::from_u64(ov[i] as u64)));
            priv_f.push(EF::from(F::from_u64(nv[i] as u64)));
            priv_f.push(EF::from(F::from_u64(oc[i] as u64)));
            priv_f.push(EF::from(F::from_u64(nc[i] as u64)));
            priv_f.push(EF::from(F::from_u64(ou[i] as u64)));
            priv_f.push(EF::from(F::from_u64(nu[i] as u64)));
            priv_f.push(EF::from(F::from_u64(daa[i] as u64)));
        }

        // Carries for old_version + 1 == new_version
        let al = u64_to_u16_limbs(old_snap.version);
        let mut cy = if !is_create { 1u64 } else { 0u64 };
        for k in 0..3 {
            let sum = if !is_create { al[k] as u64 + cy } else { 0 };
            cy = sum >> 16;
            push_b(&mut priv_f, cy != 0);
        }

        // Tail witness helper for old & new DID docs
        let ps_bytes = canonical_purposes_services_bytes();
        let push_did_tail = |v: &mut Vec<EF>, snap: &DidSnapshot| {
            let dlen = snap.document.len();
            for i in 0..=self.max_doc_bytes {
                push_b(v, i == dlen);
            }
            v.push(EF::from(F::from_u64((dlen & 0xff) as u64)));
            v.push(EF::from(F::from_u64(((dlen >> 8) & 0xff) as u64)));

            let mut tail = vec![0u8; self.max_doc_bytes + FIXED_SUFFIX_LEN];
            tail[..dlen].copy_from_slice(snap.document.as_bytes());
            tail[dlen] = snap.active as u8;
            tail[dlen + 1..dlen + 9].copy_from_slice(&snap.version.to_le_bytes());
            tail[dlen + 9..dlen + 17].copy_from_slice(&snap.created_at.to_le_bytes());
            tail[dlen + 17..dlen + 25].copy_from_slice(&snap.updated_at.to_le_bytes());
            tail[dlen + 25..dlen + 69].copy_from_slice(&ps_bytes);
            for b in tail {
                v.push(EF::from(F::from_u64(b as u64)));
            }
        };
        push_did_tail(&mut priv_f, &old_snap);
        push_did_tail(&mut priv_f, &w.new_doc);

        // SMT witness
        for i in 0..FULL_SMT_DEPTH {
            push_b(&mut priv_f, smt_key_bit(&w.smt.key, i));
        }
        for i in 0..FULL_SMT_DEPTH {
            push_b(&mut priv_f, smt_key_bit(&w.smt.other_key, i));
        }
        for f in bytes32_to_four_fields(&w.smt.other_value) {
            priv_f.push(EF::from(f));
        }
        push_b(&mut priv_f, w.smt.is_split);
        for d in 0..self.max_depth {
            push_b(&mut priv_f, d < w.smt.old_depth);
            push_b(&mut priv_f, d < w.smt.new_depth);
            let sib = if d < w.smt.siblings.len() { w.smt.siblings[d] } else { EMPTY };
            for f in bytes32_to_four_fields(&sib) {
                priv_f.push(EF::from(f));
            }
        }

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_fields).map_err(|e| format!("set public inputs: {e:?}"))?;
        runner.set_private_inputs(&priv_f).map_err(|e| format!("set private inputs: {e:?}"))?;
        let traces = runner.run_with_diagnostics().map_err(|e| format!("did circuit run:\n{e}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("did prove: {e:?}"))?;

        Ok(BlockStateProofNode { proof, statement, verifier: self.verifier() })
    }

    /// Prove a strict zero-step identity DID transition preserving `(root, escrow, coinbase, daa_score)`
    /// under the exact same verifier artifact as `prove()`.
    pub fn prove_identity(
        &self,
        root: H256,
        escrow: u64,
        coinbase: u64,
        daa_score: u64,
    ) -> Result<BlockStateProofNode, String> {
        let statement = BlockStateStatement {
            old_root: root,
            new_root: root,
            escrow_start: escrow,
            escrow_end: escrow,
            coinbase_start: coinbase,
            coinbase_end: coinbase,
            daa_score,
            step_count: 0,
        };
        let pub_fields: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();

        let mut priv_f: Vec<EF> = Vec::new();
        let push_b = |v: &mut Vec<EF>, b: bool| v.push(if b { EF::ONE } else { EF::ZERO });

        // did_step_active=0, is_create=0, is_update=0, is_deactivate=0, old_active=0, new_active=0
        for _ in 0..6 {
            push_b(&mut priv_f, false);
        }

        let dummy_addr = "0".repeat(self.addr_len);
        for b in dummy_addr.as_bytes() {
            priv_f.push(EF::from(F::from_u64(*b as u64)));
        }

        let z8 = [0u8; 8];
        let daa = daa_score.to_le_bytes();
        for i in 0..8 {
            priv_f.push(EF::from(F::from_u64(z8[i] as u64))); // old_ver
            priv_f.push(EF::from(F::from_u64(z8[i] as u64))); // new_ver
            priv_f.push(EF::from(F::from_u64(z8[i] as u64))); // old_crt
            priv_f.push(EF::from(F::from_u64(z8[i] as u64))); // new_crt
            priv_f.push(EF::from(F::from_u64(z8[i] as u64))); // old_upd
            priv_f.push(EF::from(F::from_u64(daa[i] as u64))); // new_upd == daa_b
            priv_f.push(EF::from(F::from_u64(daa[i] as u64))); // daa_b
        }

        // Carries for version add (gated off since is_upd_or_deact == 0)
        for _ in 0..3 {
            priv_f.push(EF::ZERO);
        }

        let ps_bytes = canonical_purposes_services_bytes();
        let push_did_tail = |v: &mut Vec<EF>, upd_at: u64| {
            for i in 0..=self.max_doc_bytes {
                push_b(v, i == 0);
            }
            v.push(EF::ZERO);
            v.push(EF::ZERO);
            let mut tail = vec![0u8; self.max_doc_bytes + FIXED_SUFFIX_LEN];
            tail[17..25].copy_from_slice(&upd_at.to_le_bytes());
            tail[25..69].copy_from_slice(&ps_bytes);
            for b in tail {
                v.push(EF::from(F::from_u64(b as u64)));
            }
        };
        push_did_tail(&mut priv_f, 0);
        push_did_tail(&mut priv_f, daa_score);

        // key_bits must match did_key_hash(&dummy_addr)
        let dummy_key = did_key_hash(&dummy_addr);
        for i in 0..FULL_SMT_DEPTH {
            push_b(&mut priv_f, smt_key_bit(&dummy_key, i));
        }
        // other_key_bits(256) + other_val(4) + is_split(1) + max_depth * (old_act + new_act + sib(4))
        for _ in 0..(FULL_SMT_DEPTH + 4 + 1 + self.max_depth * 6) {
            priv_f.push(EF::ZERO);
        }

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_fields).map_err(|e| format!("set did identity pub: {e:?}"))?;
        runner.set_private_inputs(&priv_f).map_err(|e| format!("set did identity priv: {e:?}"))?;
        let traces = runner.run().map_err(|e| format!("run did identity witness: {e:?}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove did identity: {e:?}"))?;

        Ok(BlockStateProofNode { proof, statement, verifier: self.verifier() })
    }
}

/// Build a constant-verifier-shape `BlockStateProofNode` for a single block by folding
/// Account/FLASH/Coinbase transitions (exact height `acct_height`) followed by DID transitions
/// (exact height `did_height`), matching consensus execution order.
pub fn compose_block_state_fixed_height(
    acct_prover: &AccountTransitionProver,
    did_prover: &DidTransitionProver,
    acct_nodes: Vec<BlockStateProofNode>,
    did_nodes: Vec<BlockStateProofNode>,
    acct_height: usize,
    did_height: usize,
    parent_root: H256,
    daa_score: u64,
) -> Result<BlockStateProofNode, String> {
    let acct_tree = fold_state_subtree_fixed_height(
        acct_nodes,
        acct_height,
        parent_root,
        0,
        0,
        daa_score,
        |r, e, c, d| acct_prover.prove_identity(r, e, c, d),
    )?;
    let did_tree = fold_state_subtree_fixed_height(
        did_nodes,
        did_height,
        acct_tree.statement.new_root,
        acct_tree.statement.escrow_end,
        acct_tree.statement.coinbase_end,
        daa_score,
        |r, e, c, d| did_prover.prove_identity(r, e, c, d),
    )?;
    compose_two_block_state_nodes(&acct_tree, &did_tree)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_state_circuit::{
        AccountOpKind, AccountSnapshot, AccountTransitionProver, AccountTransitionWitness, fold_block_state_nodes,
        verify_block_state_node,
    };
    use sahyadri_smt::MemStore;

    const TEST_ADDR: &str = "csmtest1s0123456789abcdef0123456789abcdef0123456789abcdef"; // 57 bytes

    #[test]
    fn test_did_key_hash_exact_match() {
        let snap = DidSnapshot { csm_address: TEST_ADDR.to_string(), ..Default::default() };
        let mut pre = DID_KEY_TAG_BYTES.to_vec();
        pre.extend_from_slice(snap.did_string().as_bytes());
        assert_eq!(snap.smt_key(), circuit_hash_key(&pre));
    }

    #[test]
    fn test_did_create_update_deactivate_and_cross_fold_with_account() {
        let acct_prover = AccountTransitionProver::build(16, 4).expect("build account prover");
        let did_prover = DidTransitionProver::build(16, TEST_ADDR.len(), 64).expect("build did prover");

        let mut store = MemStore::default();
        let mut root = EMPTY;
        let block_daa = 100u64;

        // 1. Account coinbase reward: 0 -> 500 CSM
        let alice_key = sahyadri_smt::hash_key(b"alice-cross-fold");
        let alice_1 = AccountSnapshot { balance: 500, recent_flashes: vec![] };
        let (r1, smt1) = SmtUpdateWitness::apply_and_capture(&mut store, root, alice_key, Some(alice_1.content_hash())).unwrap();
        let n1 = acct_prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 500,
                new_flash: None,
                old_account: AccountSnapshot::default(),
                new_account: alice_1,
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: block_daa,
                smt: smt1,
            })
            .expect("prove account coinbase");
        verify_block_state_node(&n1).expect("verify n1");
        root = r1;

        // 2. DID Create (triggers compressed-leaf split with alice_key in same SMT!)
        let d1 = DidSnapshot {
            csm_address: TEST_ADDR.to_string(),
            document: r#"{"auth":"zk-stark"}"#.to_string(),
            active: true,
            version: 1,
            created_at: 100,
            updated_at: 100,
        };
        let did_key = d1.smt_key();
        let (r2, smt2) = SmtUpdateWitness::apply_and_capture(&mut store, root, did_key, Some(d1.content_hash())).unwrap();
        let n2 = did_prover
            .prove(&DidTransitionWitness {
                op: DidOpKind::Create,
                old_doc: None,
                new_doc: d1.clone(),
                daa_score: 100,
                escrow: 0,
                coinbase: 500,
                smt: smt2,
            })
            .expect("prove did create");
        assert_eq!(n2.statement.new_root, r2);
        verify_block_state_node(&n2).expect("verify did create");
        root = r2;

        // 3. DID Update (v1 -> v2)
        let d2 = DidSnapshot {
            csm_address: TEST_ADDR.to_string(),
            document: r#"{"service":"dwn"}"#.to_string(),
            active: true,
            version: 2,
            created_at: 100,
            updated_at: 100,
        };
        let (r3, smt3) = SmtUpdateWitness::apply_and_capture(&mut store, root, did_key, Some(d2.content_hash())).unwrap();
        let n3 = did_prover
            .prove(&DidTransitionWitness {
                op: DidOpKind::Update,
                old_doc: Some(d1),
                new_doc: d2.clone(),
                daa_score: 100,
                escrow: 0,
                coinbase: 500,
                smt: smt3,
            })
            .expect("prove did update");
        verify_block_state_node(&n3).expect("verify did update");
        root = r3;

        // 4. DID Deactivate (v2 -> v3, active -> false, document preserved)
        let d3 = DidSnapshot {
            csm_address: TEST_ADDR.to_string(),
            document: d2.document.clone(),
            active: false,
            version: 3,
            created_at: 100,
            updated_at: 100,
        };
        let (r4, smt4) = SmtUpdateWitness::apply_and_capture(&mut store, root, did_key, Some(d3.content_hash())).unwrap();
        let n4 = did_prover
            .prove(&DidTransitionWitness {
                op: DidOpKind::Deactivate,
                old_doc: Some(d2),
                new_doc: d3,
                daa_score: 100,
                escrow: 0,
                coinbase: 500,
                smt: smt4,
            })
            .expect("prove did deactivate");
        verify_block_state_node(&n4).expect("verify did deactivate");

        // Cross-fold Account + DID transitions into ONE O(1) BlockStateProofNode!
        let folded = fold_block_state_nodes(vec![n1, n2, n3, n4]).expect("cross-fold account + did");
        assert_eq!(folded.statement.old_root, EMPTY);
        assert_eq!(folded.statement.new_root, r4);
        assert_eq!(folded.statement.coinbase_end, 500);
        assert_eq!(folded.statement.step_count, 4);
        verify_block_state_node(&folded).expect("verify unified account+did o1 proof");
    }

    #[test]
    fn test_did_invalid_transitions_rejected() {
        let did_prover = DidTransitionProver::build(8, TEST_ADDR.len(), 64).expect("build did prover");
        let mut store = MemStore::default();

        let d_inactive = DidSnapshot {
            csm_address: TEST_ADDR.to_string(),
            document: "{}".to_string(),
            active: false,
            version: 2,
            created_at: 10,
            updated_at: 20,
        };
        let key = d_inactive.smt_key();
        let (r0, _) = SmtUpdateWitness::apply_and_capture(&mut store, EMPTY, key, Some(d_inactive.content_hash())).unwrap();

        // 1. Update on deactivated DID must fail
        let d_bad_upd = DidSnapshot { active: true, version: 3, updated_at: 30, ..d_inactive.clone() };
        let mut s1 = store.clone();
        let (_, smt1) = SmtUpdateWitness::apply_and_capture(&mut s1, r0, key, Some(d_bad_upd.content_hash())).unwrap();
        assert!(
            did_prover
                .prove(&DidTransitionWitness {
                    op: DidOpKind::Update,
                    old_doc: Some(d_inactive),
                    new_doc: d_bad_upd,
                    daa_score: 30,
                    escrow: 0,
                    coinbase: 0,
                    smt: smt1,
                })
                .is_err(),
            "updating deactivated DID must be rejected"
        );

        // 2. Version jump (v1 -> v3) on active DID must fail
        let d_active = DidSnapshot {
            csm_address: TEST_ADDR.to_string(),
            document: "{}".to_string(),
            active: true,
            version: 1,
            created_at: 10,
            updated_at: 10,
        };
        let mut s2 = MemStore::default();
        let (r_act, _) = SmtUpdateWitness::apply_and_capture(&mut s2, EMPTY, key, Some(d_active.content_hash())).unwrap();
        let d_jump = DidSnapshot { version: 3, updated_at: 20, ..d_active.clone() };
        let (_, smt2) = SmtUpdateWitness::apply_and_capture(&mut s2, r_act, key, Some(d_jump.content_hash())).unwrap();
        assert!(
            did_prover
                .prove(&DidTransitionWitness {
                    op: DidOpKind::Update,
                    old_doc: Some(d_active),
                    new_doc: d_jump,
                    daa_score: 20,
                    escrow: 0,
                    coinbase: 0,
                    smt: smt2,
                })
                .is_err(),
            "skipping DID version must be rejected"
        );
    }

    #[test]
    fn test_constant_shape_block_state_verifier_and_identity_noop() {
        let acct_prover = AccountTransitionProver::build(8, 2).expect("build acct prover");
        let did_prover = DidTransitionProver::build(8, 24, 64).expect("build did prover");

        // 1. Empty block (0 account ops, 0 DID ops)
        let empty_block = compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![],
            vec![],
            1,
            1,
            EMPTY,
            100,
        )
        .expect("prove empty constant-shape block");
        assert_eq!(empty_block.statement.old_root, EMPTY);
        assert_eq!(empty_block.statement.new_root, EMPTY);
        assert_eq!(empty_block.statement.step_count, 0);
        assert_eq!(empty_block.statement.daa_score, 100);
        empty_block.verify().expect("verify empty block");

        // 2. Active block with 1 coinbase account op + 1 DID create op
        let acct_key = [0x22u8; 32];
        let old_acct = AccountSnapshot::default();
        let new_acct = AccountSnapshot { balance: 1_000, recent_flashes: vec![] };
        let smt_acct = SmtUpdateWitness {
            key: acct_key,
            old_value: EMPTY,
            new_value: new_acct.content_hash(),
            old_is_absent: true,
            new_is_absent: false,
            is_split: false,
            is_collapse: false,
            other_key: EMPTY,
            other_value: EMPTY,
            old_depth: 0,
            new_depth: 0,
            siblings: vec![],
        };
        let n_acct = acct_prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 1_000,
                old_account: old_acct,
                new_account: new_acct.clone(),
                new_flash: None,
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: 250,
                smt: smt_acct,
            })
            .expect("prove acct op");

        let addr = "sahyadri:qp0123456789abc";
        let did_key = did_key_hash(addr);
        let did_doc = DidSnapshot {
            csm_address: addr.to_string(),
            document: r#"{"v":1}"#.to_string(),
            active: true,
            version: 1,
            created_at: 250,
            updated_at: 250,
        };
        let mut div = 0usize;
        while smt_key_bit(&did_key, div) == smt_key_bit(&acct_key, div) {
            div += 1;
        }
        let mut sibs = vec![EMPTY; div + 1];
        sibs[div] = circuit_hash_leaf(&acct_key, &new_acct.content_hash());
        let smt_did = SmtUpdateWitness {
            key: did_key,
            old_value: EMPTY,
            new_value: did_doc.content_hash(),
            old_is_absent: true,
            new_is_absent: false,
            is_split: true,
            is_collapse: false,
            other_key: acct_key,
            other_value: new_acct.content_hash(),
            old_depth: 0,
            new_depth: div + 1,
            siblings: sibs,
        };
        let n_did = did_prover
            .prove(&DidTransitionWitness {
                op: DidOpKind::Create,
                old_doc: None,
                new_doc: did_doc,
                daa_score: 250,
                escrow: 0,
                coinbase: 1_000,
                smt: smt_did,
            })
            .expect("prove did op");

        let active_block = compose_block_state_fixed_height(
            &acct_prover,
            &did_prover,
            vec![n_acct],
            vec![n_did],
            1,
            1,
            EMPTY,
            250,
        )
        .expect("prove active constant-shape block");
        assert_eq!(active_block.statement.old_root, EMPTY);
        assert_ne!(active_block.statement.new_root, EMPTY);
        assert_eq!(active_block.statement.step_count, 2);
        assert_eq!(active_block.statement.daa_score, 250);
        active_block.verify().expect("verify active block");

        // Constant verifier identity check: 0-op block and mixed Account+DID block have IDENTICAL verifier bytes!
        let vk_empty = empty_block.export_verifier_artifact().expect("vk empty");
        let vk_active = active_block.export_verifier_artifact().expect("vk active");
        assert_eq!(vk_empty, vk_active, "constant-shape BlockStateProofNode verifier must be identical across 0-op and active blocks");

        // Tampered statement on identity block MUST be rejected
        let mut tampered = empty_block;
        tampered.statement.new_root[0] ^= 1;
        assert!(tampered.verify().is_err(), "tampered identity block root must fail verification");
    }
}
