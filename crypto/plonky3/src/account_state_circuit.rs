//! In-circuit Account/FLASH/Coinbase state-transition prover tied directly to canonical SMT roots.
//!
//! Enforces inside a single `p3_circuit` STARK:
//! 1. Exact `AccountState::content_hash()` = `SHA3-256("SAHYADRI_ACCOUNT_STATE_V1" || canonical_bytes)`
//! 2. Exact 64-bit limb-checked balance, escrow, and coinbase arithmetic (no field wraparound)
//! 3. FLASH replay non-membership, `expiry > cutoff` pruning, canonical ascending sort, and bijection
//! 4. Canonical Poseidon2 SMT update (`old_root -> new_root`) with 256-bit key-to-direction binding
//! 5. O(1) recursive folding across all state writes in a block (`fold_block_state_nodes`).

use p3_circuit::ops::{generate_poseidon2_trace, generate_recompose_trace, GoldilocksD2Width8, Poseidon2Config};
use p3_circuit::{Circuit, CircuitBuilder, ExprId, StateTransitionLayout, StatementExport};
use p3_circuit_prover::batch_stark_prover::{
    poseidon2_air_builders_for_configs, recompose_air_builders, KeccakF1600AirBuilder, KeccakF1600Preprocessor, KeccakF1600Prover,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor, PreparedCircuitProver,
    RecomposePreprocessor, StatementAirBuilder, StatementPreprocessor, StatementProver, TablePacking,
};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_recursion::artifact::{ArtifactLimits, PortableArtifactExport};
use p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8;
use p3_recursion::{
    BatchOnly, FriRecursionBackend, ProveNextLayerParams, TrustedPreparedAggregation, TrustedPreparedInput, TrustedPreparedSource,
};
use sahyadri_smt::{EMPTY, H256};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};

use crate::chain_recursion::build_chain_recursion_config;
use crate::config::{EF, F};
use crate::smt_stark::chain_blob::RecursionConfig;
use crate::smt_update_circuit::{
    alloc_key_bits_and_limbs, assert_eq_ef, bytes32_to_four_fields, circuit_hash_branch, circuit_hash_leaf, domain_fields, hash_12_ef,
    pack_pair, select_ef, smt_key_bit, SmtUpdateWitness, FULL_SMT_DEPTH,
};

pub const ACCOUNT_STATE_DOMAIN: &[u8] = b"SAHYADRI_ACCOUNT_STATE_V1";
pub const FLASH_PRUNE_BUFFER: u64 = 50;
/// Unified block state width: `[smt_root(4), escrow(2), coinbase(2), daa_score(2)]`.
pub const BLOCK_STATE_WIDTH: usize = 10;
pub const BLOCK_STATE_COUNT_BITS: u8 = 32;
pub const BLOCK_STATE_STATEMENT_LEN: usize = BLOCK_STATE_WIDTH * 2 + 1;

/// Public statement for a single or folded block state transition (Account + DID).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockStateStatement {
    pub old_root: H256,
    pub new_root: H256,
    pub escrow_start: u64,
    pub escrow_end: u64,
    pub coinbase_start: u64,
    pub coinbase_end: u64,
    pub daa_score: u64,
    pub step_count: u32,
}

impl BlockStateStatement {
    pub fn to_base_fields(&self) -> [F; BLOCK_STATE_STATEMENT_LEN] {
        let old_f = bytes32_to_four_fields(&self.old_root);
        let new_f = bytes32_to_four_fields(&self.new_root);
        let (es_lo, es_hi) = u64_to_u32_fields(self.escrow_start);
        let (ee_lo, ee_hi) = u64_to_u32_fields(self.escrow_end);
        let (cs_lo, cs_hi) = u64_to_u32_fields(self.coinbase_start);
        let (ce_lo, ce_hi) = u64_to_u32_fields(self.coinbase_end);
        let (cu_lo, cu_hi) = u64_to_u32_fields(self.daa_score);
        [
            old_f[0],
            old_f[1],
            old_f[2],
            old_f[3],
            es_lo,
            es_hi,
            cs_lo,
            cs_hi,
            cu_lo,
            cu_hi,
            new_f[0],
            new_f[1],
            new_f[2],
            new_f[3],
            ee_lo,
            ee_hi,
            ce_lo,
            ce_hi,
            cu_lo,
            cu_hi,
            F::from_u64(self.step_count as u64),
        ]
    }
}

pub fn block_state_transition_layout() -> Result<StateTransitionLayout, String> {
    StateTransitionLayout::base(BLOCK_STATE_WIDTH, BLOCK_STATE_COUNT_BITS).map_err(|e| format!("block state layout: {e:?}"))
}

pub struct BlockStateProofNode {
    pub proof: BatchStarkProof<RecursionConfig>,
    pub statement: BlockStateStatement,
    pub verifier: CircuitVerifier<RecursionConfig>,
}

impl BlockStateProofNode {
    /// Verify this O(1) block state proof against its claimed statement.
    pub fn verify(&self) -> Result<(), String> {
        let expected = self.statement.to_base_fields();
        self.verifier.verify(&self.proof, &expected).map_err(|e| format!("block state proof verify failed: {e:?}"))
    }

    /// Export canonical verifier artifact bytes for constant-shape verifier pinning checks.
    pub fn export_verifier_artifact(&self) -> Result<Vec<u8>, String> {
        self.verifier
            .encode_verifier_artifact(ArtifactLimits::default())
            .map_err(|e| format!("encode block state verifier artifact: {e}"))
    }
}

/// Canonical flash entry committed in `AccountState` (`block_hash` excluded).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AccountFlashRecord {
    pub flash_id: H256,
    pub expiry_daa_score: u64,
}

/// Canonical account snapshot matching `consensus::AccountState`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct AccountSnapshot {
    pub balance: u64,
    pub recent_flashes: Vec<AccountFlashRecord>,
}

impl AccountSnapshot {
    pub fn is_empty(&self) -> bool {
        self.balance == 0 && self.recent_flashes.is_empty()
    }

    pub fn canonical_sorted_flashes(&self) -> Vec<AccountFlashRecord> {
        let mut f = self.recent_flashes.clone();
        f.sort_by(|a, b| a.flash_id.cmp(&b.flash_id));
        f
    }

    /// Exact byte-for-byte match with `consensus::AccountState::content_hash()`.
    pub fn content_hash(&self) -> H256 {
        let sorted = self.canonical_sorted_flashes();
        let mut out = Vec::with_capacity(12 + sorted.len() * 40);
        out.extend_from_slice(&self.balance.to_le_bytes());
        out.extend_from_slice(&(sorted.len() as u32).to_le_bytes());
        for f in sorted {
            out.extend_from_slice(&f.flash_id);
            out.extend_from_slice(&f.expiry_daa_score.to_le_bytes());
        }
        let mut h = Sha3_256::new();
        h.update(ACCOUNT_STATE_DOMAIN);
        h.update(&out);
        h.finalize().into()
    }
}

/// Action kind for a single account state transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountOpKind {
    /// Sender debit (`amount + fee`): balance -= delta, escrow += delta, optional new flash.
    Debit,
    /// Recipient or fee sink credit: balance += delta, escrow -= delta.
    CreditFromEscrow,
    /// Coinbase reward credit: balance += delta, coinbase += delta.
    CoinbaseReward,
}

/// Witness for one account state transition + its canonical SMT update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountTransitionWitness {
    pub op: AccountOpKind,
    pub delta: u64,
    pub new_flash: Option<AccountFlashRecord>,
    pub old_account: AccountSnapshot,
    pub new_account: AccountSnapshot,
    pub escrow_start: u64,
    pub coinbase_start: u64,
    pub daa_score: u64,
    pub smt: SmtUpdateWitness,
}

fn u64_to_u32_fields(v: u64) -> (F, F) {
    (F::from_u64(v & 0xffff_ffff), F::from_u64(v >> 32))
}

pub(crate) fn u64_to_u16_limbs(v: u64) -> [u16; 4] {
    [(v & 0xffff) as u16, ((v >> 16) & 0xffff) as u16, ((v >> 32) & 0xffff) as u16, ((v >> 48) & 0xffff) as u16]
}

pub(crate) fn alloc_u8_checked(builder: &mut CircuitBuilder<EF>, label: &'static str) -> Result<ExprId, String> {
    let b = builder.alloc_private_input(label);
    let _bits = builder.decompose_to_bits::<F>(b, 8).map_err(|e| format!("u8 bits: {e:?}"))?;
    Ok(b)
}

pub(crate) fn alloc_u16_checked(builder: &mut CircuitBuilder<EF>, label: &'static str) -> Result<ExprId, String> {
    let x = builder.alloc_private_input(label);
    let _bits = builder.decompose_to_bits::<F>(x, 16).map_err(|e| format!("u16 bits: {e:?}"))?;
    Ok(x)
}

pub(crate) fn bytes8_to_u16_limbs(builder: &mut CircuitBuilder<EF>, bytes: &[ExprId; 8]) -> [ExprId; 4] {
    let c256 = builder.define_const(EF::from(F::from_u64(256)));
    core::array::from_fn(|k| builder.mul_add(bytes[2 * k + 1], c256, bytes[2 * k]))
}

pub(crate) fn u16_limbs_to_u32_pair(builder: &mut CircuitBuilder<EF>, limbs: &[ExprId; 4]) -> (ExprId, ExprId) {
    let c65536 = builder.define_const(EF::from(F::from_u64(65536)));
    (builder.mul_add(limbs[1], c65536, limbs[0]), builder.mul_add(limbs[3], c65536, limbs[2]))
}

/// Exact unsigned 64-bit addition `a + b + carry_in == c` (no overflow) on 4 `u16` limbs.
pub(crate) fn constrain_u64_add(
    builder: &mut CircuitBuilder<EF>,
    a: &[ExprId; 4],
    b: &[ExprId; 4],
    c: &[ExprId; 4],
    carry_in: ExprId,
    gate: ExprId,
    label: &'static str,
) {
    let c65536 = builder.define_const(EF::from(F::from_u64(65536)));
    let zero = builder.define_const(EF::ZERO);
    let mut carry = carry_in;
    for k in 0..4 {
        let next_carry = if k < 3 {
            let cy = builder.alloc_private_input(label);
            builder.assert_bool(cy);
            cy
        } else {
            zero
        };
        let ab = builder.add(a[k], b[k]);
        let lhs = builder.add(ab, carry);
        let rhs = builder.mul_add(next_carry, c65536, c[k]);
        let diff = builder.sub(lhs, rhs);
        let gated = builder.mul(gate, diff);
        builder.assert_zero(gated);
        carry = next_carry;
    }
}

/// Exact unsigned 64-bit comparison: enforces `gt == 1 <=> a > b`.
fn constrain_u64_gt(
    builder: &mut CircuitBuilder<EF>,
    a: &[ExprId; 4],
    b: &[ExprId; 4],
    gt: ExprId,
    gate: ExprId,
) -> Result<(), String> {
    let mut diff_limbs = [a[0]; 4];
    let mut lhs = [a[0]; 4];
    let mut rhs = [a[0]; 4];
    for k in 0..4 {
        diff_limbs[k] = alloc_u16_checked(builder, "gt_diff")?;
        lhs[k] = select_ef(builder, gt, a[k], b[k]);
        rhs[k] = select_ef(builder, gt, b[k], a[k]);
    }
    constrain_u64_add(builder, &lhs, &diff_limbs, &rhs, gt, gate, "gt_carry");
    Ok(())
}

/// Exact 256-bit big-endian lexicographic `<`: enforces `a < b` when `gate == 1`.
fn constrain_h256_lt(
    builder: &mut CircuitBuilder<EF>,
    a_bytes: &[ExprId; 32],
    b_bytes: &[ExprId; 32],
    gate: ExprId,
) -> Result<(), String> {
    let c256 = builder.define_const(EF::from(F::from_u64(256)));
    let c65536 = builder.define_const(EF::from(F::from_u64(65536)));
    let one = builder.define_const(EF::ONE);
    let zero = builder.define_const(EF::ZERO);

    // Big-endian u16 limbs: index 0 is MSB, index 15 is LSB
    let mut carry = one; // +1 for strict `<`
    for limb_rev in 0..16 {
        let idx = 15 - limb_rev;
        let a_be = builder.mul_add(a_bytes[2 * idx], c256, a_bytes[2 * idx + 1]);
        let b_be = builder.mul_add(b_bytes[2 * idx], c256, b_bytes[2 * idx + 1]);
        let d = alloc_u16_checked(builder, "lt_diff")?;
        let next_carry = if limb_rev < 15 {
            let cy = builder.alloc_private_input("lt_carry");
            builder.assert_bool(cy);
            cy
        } else {
            zero
        };
        let ad = builder.add(a_be, d);
        let lhs = builder.add(ad, carry);
        let rhs = builder.mul_add(next_carry, c65536, b_be);
        let diff = builder.sub(lhs, rhs);
        let gated = builder.mul(gate, diff);
        builder.assert_zero(gated);
        carry = next_carry;
    }
    Ok(())
}

/// Enforce `a != b` on two 32-byte arrays when `gate == 1` (8 x u32 chunks: injective in Goldilocks).
fn constrain_h256_ne(builder: &mut CircuitBuilder<EF>, a_bytes: &[ExprId; 32], b_bytes: &[ExprId; 32], gate: ExprId) {
    let one = builder.define_const(EF::ONE);
    let mut all_eq = one;
    for chunk in 0..8 {
        let mut a_acc = builder.define_const(EF::ZERO);
        let mut b_acc = builder.define_const(EF::ZERO);
        for j in 0..4 {
            let w = builder.define_const(EF::from(F::from_u64(1u64 << (8 * j))));
            a_acc = builder.mul_add(a_bytes[chunk * 4 + j], w, a_acc);
            b_acc = builder.mul_add(b_bytes[chunk * 4 + j], w, b_acc);
        }
        let diff = builder.sub(a_acc, b_acc);
        let inv = builder.alloc_private_input("ne_inv");
        let is_nz = builder.mul(diff, inv);
        builder.assert_bool(is_nz);
        let not_nz = builder.sub(one, is_nz);
        let zero_chk = builder.mul(diff, not_nz);
        builder.assert_zero(zero_chk);
        all_eq = builder.mul(all_eq, not_nz);
    }
    let violation = builder.mul(gate, all_eq);
    builder.assert_zero(violation);
}

/// Compute `SHA3-256("SAHYADRI_ACCOUNT_STATE_V1" || canonical_bytes)` in-circuit
/// and return the 4 Goldilocks base limbs of the 32-byte digest.
fn hash_account_state_in_circuit(
    builder: &mut CircuitBuilder<EF>,
    balance_bytes: &[ExprId; 8],
    flash_active: &[ExprId],
    flash_ids: &[[ExprId; 32]],
    flash_expiries: &[[ExprId; 8]],
) -> Result<[ExprId; 4], String> {
    let max_flashes = flash_active.len();
    let max_msg_bytes = ACCOUNT_STATE_DOMAIN.len() + 8 + 4 + max_flashes * 40;
    let max_msg_even = if max_msg_bytes % 2 == 0 { max_msg_bytes } else { max_msg_bytes + 1 };

    let zero = builder.define_const(EF::ZERO);
    let one = builder.define_const(EF::ONE);
    let c256 = builder.define_const(EF::from(F::from_u64(256)));

    let mut count = zero;
    for &act in flash_active {
        count = builder.add(count, act);
    }

    let mut bytes = Vec::with_capacity(max_msg_even);
    let mut active_bytes = Vec::with_capacity(max_msg_even);

    // 25-byte domain
    for &b in ACCOUNT_STATE_DOMAIN {
        bytes.push(builder.define_const(EF::from(F::from_u64(b as u64))));
        active_bytes.push(one);
    }
    // 8-byte balance
    for &b in balance_bytes {
        bytes.push(b);
        active_bytes.push(one);
    }
    // 4-byte count (LE; max_flashes < 256)
    bytes.push(count);
    bytes.push(zero);
    bytes.push(zero);
    bytes.push(zero);
    for _ in 0..4 {
        active_bytes.push(one);
    }
    // Flashes (40 bytes each)
    for i in 0..max_flashes {
        let act = flash_active[i];
        for b in &flash_ids[i] {
            bytes.push(builder.mul(act, *b));
            active_bytes.push(act);
        }
        for b in &flash_expiries[i] {
            bytes.push(builder.mul(act, *b));
            active_bytes.push(act);
        }
    }
    while bytes.len() < max_msg_even {
        bytes.push(zero);
        active_bytes.push(zero);
    }

    let packed_limbs: Vec<ExprId> = (0..max_msg_even / 2).map(|k| builder.mul_add(bytes[2 * k + 1], c256, bytes[2 * k])).collect();

    let base_len = builder.define_const(EF::from(F::from_u64((ACCOUNT_STATE_DOMAIN.len() + 12) as u64)));
    let c40 = builder.define_const(EF::from(F::from_u64(40)));
    let msg_len = builder.mul_add(count, c40, base_len);

    let digest_u16 = builder
        .sha3_256_variable_packed_bytes::<F>(&packed_limbs, max_msg_even, &active_bytes, msg_len)
        .map_err(|e| format!("account state sha3-256: {e:?}"))?;

    let c2_16 = builder.define_const(EF::from(F::from_u64(1u64 << 16)));
    let c2_32 = builder.define_const(EF::from(F::from_u64(1u64 << 32)));
    let c2_48 = builder.define_const(EF::from(F::from_u64(1u64 << 48)));

    let limbs: [ExprId; 4] = core::array::from_fn(|i| {
        let t1 = builder.mul_add(digest_u16[4 * i + 1], c2_16, digest_u16[4 * i]);
        let t2 = builder.mul_add(digest_u16[4 * i + 2], c2_32, t1);
        builder.mul_add(digest_u16[4 * i + 3], c2_48, t2)
    });
    Ok(limbs)
}

/// Prepared prover for single account transitions bound to canonical SMT updates.
pub struct AccountTransitionProver {
    max_depth: usize,
    max_flashes: usize,
    circuit: Circuit<EF>,
    prepared: PreparedCircuitProver<RecursionConfig>,
}

impl AccountTransitionProver {
    pub fn build(max_depth: usize, max_flashes: usize) -> Result<Self, String> {
        if max_depth == 0 || max_depth > FULL_SMT_DEPTH {
            return Err(format!("max_depth must be in 1..={FULL_SMT_DEPTH}"));
        }
        if max_flashes == 0 || max_flashes >= 256 {
            return Err("max_flashes must be in 1..=255".into());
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

        // Public inputs: start[10], end[10], step_count[1]
        let pis: Vec<ExprId> = (0..BLOCK_STATE_STATEMENT_LEN).map(|_| builder.public_input()).collect();
        let pub_old = [pis[0], pis[1], pis[2], pis[3]];
        let pub_es_lo = pis[4];
        let pub_es_hi = pis[5];
        let pub_cs_lo = pis[6];
        let pub_cs_hi = pis[7];
        let pub_cu_lo = pis[8];
        let pub_cu_hi = pis[9];

        let pub_new = [pis[10], pis[11], pis[12], pis[13]];
        let pub_ee_lo = pis[14];
        let pub_ee_hi = pis[15];
        let pub_ce_lo = pis[16];
        let pub_ce_hi = pis[17];
        let pub_cu_end_lo = pis[18];
        let pub_cu_end_hi = pis[19];
        let pub_step = pis[20];

        let step_active = builder.alloc_private_input("acct_step_active");
        builder.assert_bool(step_active);
        let step_inactive = builder.sub(one, step_active);
        assert_eq_ef(&mut builder, pub_step, step_active);
        assert_eq_ef(&mut builder, pub_cu_lo, pub_cu_end_lo);
        assert_eq_ef(&mut builder, pub_cu_hi, pub_cu_end_hi);

        let pub_old_ef =
            (pack_pair(&mut builder, pub_old[0], pub_old[1], false)?, pack_pair(&mut builder, pub_old[2], pub_old[3], false)?);
        let pub_new_ef =
            (pack_pair(&mut builder, pub_new[0], pub_new[1], false)?, pack_pair(&mut builder, pub_new[2], pub_new[3], false)?);

        // ── 1. Operation flags & 64-bit u16-limb state counters ──
        let is_debit = builder.alloc_private_input("op_is_debit");
        let is_credit_escrow = builder.alloc_private_input("op_is_credit_escrow");
        let is_coinbase = builder.alloc_private_input("op_is_coinbase");
        let has_new_flash = builder.alloc_private_input("has_new_flash");
        builder.assert_bool(is_debit);
        builder.assert_bool(is_credit_escrow);
        builder.assert_bool(is_coinbase);
        builder.assert_bool(has_new_flash);

        // Exactly one op kind when active == 1; all zero when active == 0 (identity)
        let op_sum = builder.add(is_debit, is_credit_escrow);
        let op_sum = builder.add(op_sum, is_coinbase);
        assert_eq_ef(&mut builder, op_sum, step_active);
        // New flash only permitted on Debit
        let not_debit = builder.sub(one, is_debit);
        let nf_gate = builder.mul(has_new_flash, not_debit);
        builder.assert_zero(nf_gate);

        let delta_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "delta_u16").unwrap());
        let es_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "es_u16").unwrap());
        let ee_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "ee_u16").unwrap());
        let cs_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "cs_u16").unwrap());
        let ce_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "ce_u16").unwrap());
        let daa_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "daa_u16").unwrap());
        let cu_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "cu_u16").unwrap());
        let ge_buf = builder.alloc_private_input("daa_ge_buf");
        builder.assert_bool(ge_buf);
        let lt_diff_u16: [ExprId; 4] = core::array::from_fn(|_| alloc_u16_checked(&mut builder, "daa_lt_diff").unwrap());
        let buf_u16 = [builder.define_const(EF::from(F::from_u64(FLASH_PRUNE_BUFFER))), zero, zero, zero];
        let not_ge_buf = builder.sub(one, ge_buf);
        // ge_buf == 1 => cu_u16 + FLASH_PRUNE_BUFFER == daa_u16
        constrain_u64_add(&mut builder, &cu_u16, &buf_u16, &daa_u16, zero, ge_buf, "cu_ge_c");
        // ge_buf == 0 => cu_u16 == 0 and daa_u16 + lt_diff_u16 + 1 == FLASH_PRUNE_BUFFER
        for k in 0..4 {
            let zc = builder.mul(not_ge_buf, cu_u16[k]);
            builder.assert_zero(zc);
        }
        constrain_u64_add(&mut builder, &daa_u16, &lt_diff_u16, &buf_u16, one, not_ge_buf, "cu_lt_c");

        // Bind limb representations to public statement u32 pairs
        let (es_lo, es_hi) = u16_limbs_to_u32_pair(&mut builder, &es_u16);
        let (ee_lo, ee_hi) = u16_limbs_to_u32_pair(&mut builder, &ee_u16);
        let (cs_lo, cs_hi) = u16_limbs_to_u32_pair(&mut builder, &cs_u16);
        let (ce_lo, ce_hi) = u16_limbs_to_u32_pair(&mut builder, &ce_u16);
        let (daa_lo, daa_hi) = u16_limbs_to_u32_pair(&mut builder, &daa_u16);
        assert_eq_ef(&mut builder, es_lo, pub_es_lo);
        assert_eq_ef(&mut builder, es_hi, pub_es_hi);
        assert_eq_ef(&mut builder, ee_lo, pub_ee_lo);
        assert_eq_ef(&mut builder, ee_hi, pub_ee_hi);
        assert_eq_ef(&mut builder, cs_lo, pub_cs_lo);
        assert_eq_ef(&mut builder, cs_hi, pub_cs_hi);
        assert_eq_ef(&mut builder, ce_lo, pub_ce_lo);
        assert_eq_ef(&mut builder, ce_hi, pub_ce_hi);
        assert_eq_ef(&mut builder, daa_lo, pub_cu_lo);
        assert_eq_ef(&mut builder, daa_hi, pub_cu_hi);

        // ── 2. Account old/new balances & FLASH tables ──
        let mut old_bal_bytes = [zero; 8];
        let mut new_bal_bytes = [zero; 8];
        for i in 0..8 {
            old_bal_bytes[i] = alloc_u8_checked(&mut builder, "old_bal_b")?;
            new_bal_bytes[i] = alloc_u8_checked(&mut builder, "new_bal_b")?;
        }
        let old_bal_u16 = bytes8_to_u16_limbs(&mut builder, &old_bal_bytes);
        let new_bal_u16 = bytes8_to_u16_limbs(&mut builder, &new_bal_bytes);

        // Balance arithmetic:
        // - Debit:  new_bal + delta == old_bal, escrow_start + delta == escrow_end, coinbase unchanged
        // - Credit: old_bal + delta == new_bal, escrow_end + delta == escrow_start, coinbase unchanged
        // - Coinbase: old_bal + delta == new_bal, escrow unchanged, coinbase_start + delta == coinbase_end
        let is_credit_any = builder.add(is_credit_escrow, is_coinbase);
        constrain_u64_add(&mut builder, &new_bal_u16, &delta_u16, &old_bal_u16, zero, is_debit, "bal_deb_c");
        constrain_u64_add(&mut builder, &old_bal_u16, &delta_u16, &new_bal_u16, zero, is_credit_any, "bal_crd_c");

        constrain_u64_add(&mut builder, &es_u16, &delta_u16, &ee_u16, zero, is_debit, "esc_inc_c");
        constrain_u64_add(&mut builder, &ee_u16, &delta_u16, &es_u16, zero, is_credit_escrow, "esc_dec_c");
        constrain_u64_add(&mut builder, &cs_u16, &delta_u16, &ce_u16, zero, is_coinbase, "cb_inc_c");

        // Unchanged counters when op doesn't touch them (including identity mode)
        let not_coinbase = builder.sub(one, is_coinbase);
        let esc_unch_flag = builder.add(is_coinbase, step_inactive);
        for k in 0..4 {
            let esc_diff = builder.sub(ee_u16[k], es_u16[k]);
            let esc_unch = builder.mul(esc_unch_flag, esc_diff);
            builder.assert_zero(esc_unch);

            let cb_diff = builder.sub(ce_u16[k], cs_u16[k]);
            let cb_unch = builder.mul(not_coinbase, cb_diff);
            builder.assert_zero(cb_unch);
        }

        // New flash witness (if has_new_flash == 1)
        let mut nf_id_bytes = [zero; 32];
        for i in 0..32 {
            nf_id_bytes[i] = alloc_u8_checked(&mut builder, "nf_id")?;
        }
        let mut nf_exp_bytes = [zero; 8];
        for i in 0..8 {
            nf_exp_bytes[i] = alloc_u8_checked(&mut builder, "nf_exp")?;
        }
        let nf_exp_u16 = bytes8_to_u16_limbs(&mut builder, &nf_exp_bytes);
        let nf_keep = builder.alloc_private_input("nf_keep");
        builder.assert_bool(nf_keep);
        // nf_keep = has_new_flash && (nf_exp > cutoff)
        let nf_gt = builder.alloc_private_input("nf_gt");
        builder.assert_bool(nf_gt);
        constrain_u64_gt(&mut builder, &nf_exp_u16, &cu_u16, nf_gt, has_new_flash)?;
        let expected_nf_keep = builder.mul(has_new_flash, nf_gt);
        assert_eq_ef(&mut builder, nf_keep, expected_nf_keep);

        // Old & new flash tables
        let mut old_f_act = Vec::with_capacity(max_flashes);
        let mut old_f_ids = Vec::with_capacity(max_flashes);
        let mut old_f_exps = Vec::with_capacity(max_flashes);
        let mut old_f_keep = Vec::with_capacity(max_flashes);

        let mut new_f_act = Vec::with_capacity(max_flashes);
        let mut new_f_ids = Vec::with_capacity(max_flashes);
        let mut new_f_exps = Vec::with_capacity(max_flashes);

        for i in 0..max_flashes {
            let oa = builder.alloc_private_input("old_f_act");
            builder.assert_bool(oa);
            if i > 0 {
                let not_prev = builder.sub(one, old_f_act[i - 1]);
                let mono = builder.mul(oa, not_prev);
                builder.assert_zero(mono);
            }
            let mut id_b = [zero; 32];
            for j in 0..32 {
                id_b[j] = alloc_u8_checked(&mut builder, "old_f_id")?;
            }
            let mut exp_b = [zero; 8];
            for j in 0..8 {
                exp_b[j] = alloc_u8_checked(&mut builder, "old_f_exp")?;
            }
            let exp_u16 = bytes8_to_u16_limbs(&mut builder, &exp_b);
            let gt = builder.alloc_private_input("old_f_gt");
            builder.assert_bool(gt);
            constrain_u64_gt(&mut builder, &exp_u16, &cu_u16, gt, oa)?;
            let keep = builder.mul(oa, gt);

            // Replay non-membership against old active flashes
            let replay_gate = builder.mul(has_new_flash, oa);
            constrain_h256_ne(&mut builder, &id_b, &nf_id_bytes, replay_gate);

            old_f_act.push(oa);
            old_f_ids.push(id_b);
            old_f_exps.push(exp_b);
            old_f_keep.push(keep);

            if i > 0 {
                // Canonical ascending sort on old active flashes
                constrain_h256_lt(&mut builder, &old_f_ids[i - 1], &old_f_ids[i], oa)?;
            }
        }

        for j in 0..max_flashes {
            let na = builder.alloc_private_input("new_f_act");
            builder.assert_bool(na);
            if j > 0 {
                let not_prev = builder.sub(one, new_f_act[j - 1]);
                let mono = builder.mul(na, not_prev);
                builder.assert_zero(mono);
            }
            let mut id_b = [zero; 32];
            for k in 0..32 {
                id_b[k] = alloc_u8_checked(&mut builder, "new_f_id")?;
            }
            let mut exp_b = [zero; 8];
            for k in 0..8 {
                exp_b[k] = alloc_u8_checked(&mut builder, "new_f_exp")?;
            }
            new_f_act.push(na);
            new_f_ids.push(id_b);
            new_f_exps.push(exp_b);

            if j > 0 {
                // Canonical ascending sort on new active flashes
                constrain_h256_lt(&mut builder, &new_f_ids[j - 1], &new_f_ids[j], na)?;
            }
        }

        // Exact bijection: new_flashes == kept(old_flashes) U ({new_flash} if nf_keep)
        let mut is_inserted = Vec::with_capacity(max_flashes);
        let mut ins_sum = zero;
        for j in 0..max_flashes {
            let ins = builder.alloc_private_input("f_is_ins");
            builder.assert_bool(ins);
            ins_sum = builder.add(ins_sum, ins);
            for k in 0..32 {
                let diff = builder.sub(new_f_ids[j][k], nf_id_bytes[k]);
                let chk = builder.mul(ins, diff);
                builder.assert_zero(chk);
            }
            for k in 0..8 {
                let diff = builder.sub(new_f_exps[j][k], nf_exp_bytes[k]);
                let chk = builder.mul(ins, diff);
                builder.assert_zero(chk);
            }
            is_inserted.push(ins);
        }
        assert_eq_ef(&mut builder, ins_sum, nf_keep);

        let mut col_sums = vec![zero; max_flashes];
        for i in 0..max_flashes {
            let mut row_sum = zero;
            for j in 0..max_flashes {
                let m = builder.alloc_private_input("f_match");
                builder.assert_bool(m);
                row_sum = builder.add(row_sum, m);
                col_sums[j] = builder.add(col_sums[j], m);
                for k in 0..32 {
                    let diff = builder.sub(old_f_ids[i][k], new_f_ids[j][k]);
                    let chk = builder.mul(m, diff);
                    builder.assert_zero(chk);
                }
                for k in 0..8 {
                    let diff = builder.sub(old_f_exps[i][k], new_f_exps[j][k]);
                    let chk = builder.mul(m, diff);
                    builder.assert_zero(chk);
                }
            }
            assert_eq_ef(&mut builder, row_sum, old_f_keep[i]);
        }
        for j in 0..max_flashes {
            let total_src = builder.add(col_sums[j], is_inserted[j]);
            assert_eq_ef(&mut builder, total_src, new_f_act[j]);
        }

        // ── 3. In-circuit AccountState SHA3-256 content_hash() ──
        let old_val_f = hash_account_state_in_circuit(&mut builder, &old_bal_bytes, &old_f_act, &old_f_ids, &old_f_exps)?;
        let new_val_f = hash_account_state_in_circuit(&mut builder, &new_bal_bytes, &new_f_act, &new_f_ids, &new_f_exps)?;

        // Empty account <=> absent from SMT
        let old_is_absent = builder.alloc_private_input("smt_old_is_absent");
        let new_is_absent = builder.alloc_private_input("smt_new_is_absent");
        builder.assert_bool(old_is_absent);
        builder.assert_bool(new_is_absent);

        // Enforce: is_absent == 1 <=> (bal_u16 == 0 && flash_act[0] == 0)
        for (is_abs, bal_u16, f0) in [(old_is_absent, &old_bal_u16, old_f_act[0]), (new_is_absent, &new_bal_u16, new_f_act[0])] {
            let mut all_zero = one;
            for &limb in bal_u16.iter().chain(core::iter::once(&f0)) {
                let z = builder.mul(is_abs, limb);
                builder.assert_zero(z);
                let inv = builder.alloc_private_input("empty_inv");
                let nz = builder.mul(limb, inv);
                builder.assert_bool(nz);
                let not_nz = builder.sub(one, nz);
                let zc = builder.mul(limb, not_nz);
                builder.assert_zero(zc);
                all_zero = builder.mul(all_zero, not_nz);
            }
            let not_abs = builder.sub(one, is_abs);
            let must_nonempty = builder.mul(not_abs, all_zero);
            builder.assert_zero(must_nonempty);
        }

        // ── 4. Canonical Poseidon2 SMT update bound to old_val_f / new_val_f ──
        let (key_bits, key_f) = alloc_key_bits_and_limbs(&mut builder, "smt_key_bit");
        let (other_key_bits, other_key_f) = alloc_key_bits_and_limbs(&mut builder, "smt_other_key_bit");
        let other_val_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_other_val"));

        let is_split = builder.alloc_private_input("smt_is_split");
        let is_collapse = builder.alloc_private_input("smt_is_collapse");
        builder.assert_bool(is_split);
        builder.assert_bool(is_collapse);

        let sc = builder.mul(is_split, is_collapse);
        builder.assert_zero(sc);
        let is_split_or_collapse = builder.add(is_split, is_collapse);

        let not_old_abs = builder.sub(one, old_is_absent);
        let not_new_abs = builder.sub(one, new_is_absent);
        let c1 = builder.mul(is_split, not_old_abs);
        let c2 = builder.mul(is_split, new_is_absent);
        let c3 = builder.mul(is_collapse, old_is_absent);
        let c4 = builder.mul(is_collapse, not_new_abs);
        builder.assert_zero(c1);
        builder.assert_zero(c2);
        builder.assert_zero(c3);
        builder.assert_zero(c4);

        let key_ef = (pack_pair(&mut builder, key_f[0], key_f[1], true)?, pack_pair(&mut builder, key_f[2], key_f[3], true)?);
        let other_key_ef = (
            pack_pair(&mut builder, other_key_f[0], other_key_f[1], true)?,
            pack_pair(&mut builder, other_key_f[2], other_key_f[3], true)?,
        );
        let old_val_ef =
            (pack_pair(&mut builder, old_val_f[0], old_val_f[1], true)?, pack_pair(&mut builder, old_val_f[2], old_val_f[3], true)?);
        let new_val_ef =
            (pack_pair(&mut builder, new_val_f[0], new_val_f[1], true)?, pack_pair(&mut builder, new_val_f[2], new_val_f[3], true)?);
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
        let simple_new = (
            select_ef(&mut builder, new_is_absent, new_leaf_hash.0, zero),
            select_ef(&mut builder, new_is_absent, new_leaf_hash.1, zero),
        );
        let mut cur_old = (
            select_ef(&mut builder, is_split, simple_old.0, other_leaf_hash.0),
            select_ef(&mut builder, is_split, simple_old.1, other_leaf_hash.1),
        );
        let mut cur_new = (
            select_ef(&mut builder, is_collapse, simple_new.0, other_leaf_hash.0),
            select_ef(&mut builder, is_collapse, simple_new.1, other_leaf_hash.1),
        );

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
            if d > 0 {
                let not_po = builder.sub(one, old_active[d - 1]);
                let mo = builder.mul(oa, not_po);
                builder.assert_zero(mo);
                let not_pn = builder.sub(one, new_active[d - 1]);
                let mn = builder.mul(na, not_pn);
                builder.assert_zero(mn);
            }
            let sib_f: [ExprId; 4] = core::array::from_fn(|_| builder.alloc_private_input("smt_sib"));
            sibs_ef.push((pack_pair(&mut builder, sib_f[0], sib_f[1], true)?, pack_pair(&mut builder, sib_f[2], sib_f[3], true)?));
        }

        let not_sc = builder.sub(one, is_split_or_collapse);
        let mut deeper_active = Vec::with_capacity(max_depth);
        let mut only_deeper = Vec::with_capacity(max_depth);
        for d in 0..max_depth {
            let deeper = select_ef(&mut builder, is_split, old_active[d], new_active[d]);
            let shallower = select_ef(&mut builder, is_split, new_active[d], old_active[d]);
            let diff = builder.sub(deeper, shallower);
            builder.assert_bool(diff);
            let seq = builder.mul(not_sc, diff);
            builder.assert_zero(seq);
            deeper_active.push(deeper);
            only_deeper.push(diff);
        }
        let not_d0 = builder.sub(one, deeper_active[0]);
        let sc_ne = builder.mul(is_split_or_collapse, not_d0);
        builder.assert_zero(sc_ne);

        for d in 0..max_depth {
            let is_deepest = if d + 1 < max_depth {
                let not_next = builder.sub(one, deeper_active[d + 1]);
                builder.mul(deeper_active[d], not_next)
            } else {
                deeper_active[d]
            };
            let bit_diff = builder.sub(key_bits[d], other_key_bits[d]);
            let bit_diff_sq = builder.mul(bit_diff, bit_diff);
            let not_diff = builder.sub(one, bit_diff_sq);
            let must_div = builder.mul(is_split_or_collapse, is_deepest);
            let div_chk = builder.mul(must_div, not_diff);
            builder.assert_zero(div_chk);

            let above = builder.sub(deeper_active[d], is_deepest);
            let must_m = builder.mul(is_split_or_collapse, above);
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
            let mid_g = builder.mul(is_split_or_collapse, mid_e);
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
            cur_old =
                (select_ef(&mut builder, old_active[d], cur_old.0, no.0), select_ef(&mut builder, old_active[d], cur_old.1, no.1));
            let nl = (select_ef(&mut builder, dir, cur_new.0, sib_ef.0), select_ef(&mut builder, dir, cur_new.1, sib_ef.1));
            let nr = (select_ef(&mut builder, dir, sib_ef.0, cur_new.0), select_ef(&mut builder, dir, sib_ef.1, cur_new.1));
            let nn = hash_12_ef(&mut builder, branch_dom_ef, nl, nr)?;
            cur_new =
                (select_ef(&mut builder, new_active[d], cur_new.0, nn.0), select_ef(&mut builder, new_active[d], cur_new.1, nn.1));
        }

        // Active transition: SMT roots must match public old/new roots.
        // Identity transition (step_active == 0): strict no-op pub_old == pub_new.
        for (a, b) in [(cur_old.0, pub_old_ef.0), (cur_old.1, pub_old_ef.1), (cur_new.0, pub_new_ef.0), (cur_new.1, pub_new_ef.1)] {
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
        let schema = builder.set_statement_exports::<F>(&exports).map_err(|e| format!("acct statement exports: {e:?}"))?;
        let circuit = builder.build().map_err(|e| format!("acct circuit build: {e:?}"))?;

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
            .map_err(|e| format!("prepare account prover: {e:?}"))?;

        Ok(Self { max_depth, max_flashes, circuit, prepared })
    }

    pub fn verifier(&self) -> CircuitVerifier<RecursionConfig> {
        self.prepared.verifier()
    }

    pub fn prove(&self, w: &AccountTransitionWitness) -> Result<BlockStateProofNode, String> {
        let old_sorted = w.old_account.canonical_sorted_flashes();
        let new_sorted = w.new_account.canonical_sorted_flashes();
        if old_sorted.len() > self.max_flashes || new_sorted.len() > self.max_flashes {
            return Err(format!("flash count exceeds max_flashes {}", self.max_flashes));
        }
        let needed_depth = w.smt.old_depth.max(w.smt.new_depth);
        if needed_depth > self.max_depth {
            return Err(format!("smt depth {needed_depth} exceeds prover max_depth {}", self.max_depth));
        }
        if w.smt.siblings.len() < needed_depth {
            return Err(format!("smt siblings {} < needed_depth {needed_depth}", w.smt.siblings.len()));
        }

        let (escrow_end, coinbase_end) = match w.op {
            AccountOpKind::Debit => (w.escrow_start.checked_add(w.delta).ok_or("escrow overflow")?, w.coinbase_start),
            AccountOpKind::CreditFromEscrow => (w.escrow_start.checked_sub(w.delta).ok_or("escrow underflow")?, w.coinbase_start),
            AccountOpKind::CoinbaseReward => (w.escrow_start, w.coinbase_start.checked_add(w.delta).ok_or("coinbase overflow")?),
        };

        // Compute old/new SMT roots natively
        let other_leaf = circuit_hash_leaf(&w.smt.other_key, &w.smt.other_value);
        let mut old_cur = if w.smt.is_split {
            other_leaf
        } else if w.old_account.is_empty() {
            EMPTY
        } else {
            circuit_hash_leaf(&w.smt.key, &w.old_account.content_hash())
        };
        let mut new_cur = if w.smt.is_collapse {
            other_leaf
        } else if w.new_account.is_empty() {
            EMPTY
        } else {
            circuit_hash_leaf(&w.smt.key, &w.new_account.content_hash())
        };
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
            escrow_start: w.escrow_start,
            escrow_end,
            coinbase_start: w.coinbase_start,
            coinbase_end,
            daa_score: w.daa_score,
            step_count: 1,
        };
        let pub_fields: Vec<EF> = statement.to_base_fields().into_iter().map(EF::from).collect();

        // Populate private witness in exact allocation order
        let mut priv_f: Vec<EF> = Vec::new();
        let push_b = |v: &mut Vec<EF>, b: bool| v.push(if b { EF::ONE } else { EF::ZERO });
        let push_u64_u16 = |v: &mut Vec<EF>, x: u64| {
            for l in u64_to_u16_limbs(x) {
                v.push(EF::from(F::from_u64(l as u64)));
            }
        };
        let push_u64_add_carries = |v: &mut Vec<EF>, a: u64, b: u64, c_in: u64, active: bool| {
            let al = u64_to_u16_limbs(a);
            let bl = u64_to_u16_limbs(b);
            let mut cy = if active { c_in } else { 0 };
            for k in 0..3 {
                let sum = if active { al[k] as u64 + bl[k] as u64 + cy } else { 0 };
                cy = sum >> 16;
                push_b(v, cy != 0);
            }
        };
        let push_u64_gt_witness = |v: &mut Vec<EF>, a: u64, b: u64, active: bool| -> bool {
            let gt = active && a > b;
            let diff = if !active {
                0
            } else if gt {
                a - b - 1
            } else {
                b - a
            };
            push_u64_u16(v, diff);
            let (lhs, c_in) = if gt { (b, 1) } else { (a, 0) };
            push_u64_add_carries(v, lhs, diff, c_in, active);
            gt
        };
        let push_h256_lt_witness = |v: &mut Vec<EF>, a: &H256, b: &H256, active: bool| {
            let mut cy = if active { 1u64 } else { 0u64 };
            for limb_rev in 0..16 {
                let idx = 15 - limb_rev;
                let a_be = u16::from_be_bytes([a[2 * idx], a[2 * idx + 1]]) as u64;
                let b_be = u16::from_be_bytes([b[2 * idx], b[2 * idx + 1]]) as u64;
                let (d, next_cy) = if !active {
                    (0u64, 0u64)
                } else {
                    let s = a_be + cy;
                    if b_be >= s {
                        (b_be - s, 0)
                    } else {
                        (b_be + 65536 - s, 1)
                    }
                };
                v.push(EF::from(F::from_u64(d)));
                if limb_rev < 15 {
                    push_b(v, next_cy != 0);
                }
                cy = next_cy;
            }
        };
        let push_h256_ne_witness = |v: &mut Vec<EF>, a: &H256, b: &H256| {
            for k in 0..8 {
                let av = F::from_u64(u32::from_le_bytes(a[k * 4..(k + 1) * 4].try_into().unwrap()) as u64);
                let bv = F::from_u64(u32::from_le_bytes(b[k * 4..(k + 1) * 4].try_into().unwrap()) as u64);
                let diff = av - bv;
                let inv = if diff == F::ZERO { F::ZERO } else { diff.inverse() };
                v.push(EF::from(inv));
            }
        };

        let is_debit = w.op == AccountOpKind::Debit;
        let is_credit_escrow = w.op == AccountOpKind::CreditFromEscrow;
        let is_coinbase = w.op == AccountOpKind::CoinbaseReward;
        let has_new_flash = w.new_flash.is_some();

        push_b(&mut priv_f, true); // acct_step_active = 1
        push_b(&mut priv_f, is_debit);
        push_b(&mut priv_f, is_credit_escrow);
        push_b(&mut priv_f, is_coinbase);
        push_b(&mut priv_f, has_new_flash);

        push_u64_u16(&mut priv_f, w.delta);
        push_u64_u16(&mut priv_f, w.escrow_start);
        push_u64_u16(&mut priv_f, escrow_end);
        push_u64_u16(&mut priv_f, w.coinbase_start);
        push_u64_u16(&mut priv_f, coinbase_end);
        let cutoff = w.daa_score.saturating_sub(FLASH_PRUNE_BUFFER);
        let ge_buf = w.daa_score >= FLASH_PRUNE_BUFFER;
        let lt_diff = if ge_buf { 0 } else { FLASH_PRUNE_BUFFER - w.daa_score - 1 };
        push_u64_u16(&mut priv_f, w.daa_score);
        push_u64_u16(&mut priv_f, cutoff);
        push_b(&mut priv_f, ge_buf);
        push_u64_u16(&mut priv_f, lt_diff);
        push_u64_add_carries(&mut priv_f, cutoff, FLASH_PRUNE_BUFFER, 0, ge_buf);
        push_u64_add_carries(&mut priv_f, w.daa_score, lt_diff, 1, !ge_buf);

        let ob = w.old_account.balance.to_le_bytes();
        let nb = w.new_account.balance.to_le_bytes();
        for i in 0..8 {
            priv_f.push(EF::from(F::from_u64(ob[i] as u64)));
            priv_f.push(EF::from(F::from_u64(nb[i] as u64)));
        }

        // Balance + escrow + coinbase carries
        push_u64_add_carries(&mut priv_f, w.new_account.balance, w.delta, 0, is_debit);
        push_u64_add_carries(&mut priv_f, w.old_account.balance, w.delta, 0, is_credit_escrow || is_coinbase);
        push_u64_add_carries(&mut priv_f, w.escrow_start, w.delta, 0, is_debit);
        push_u64_add_carries(&mut priv_f, escrow_end, w.delta, 0, is_credit_escrow);
        push_u64_add_carries(&mut priv_f, w.coinbase_start, w.delta, 0, is_coinbase);

        // New flash
        let nf = w.new_flash.unwrap_or_default();
        for b in nf.flash_id {
            priv_f.push(EF::from(F::from_u64(b as u64)));
        }
        for b in nf.expiry_daa_score.to_le_bytes() {
            priv_f.push(EF::from(F::from_u64(b as u64)));
        }
        let nf_gt = has_new_flash && nf.expiry_daa_score > cutoff;
        push_b(&mut priv_f, nf_gt); // nf_keep
        push_b(&mut priv_f, nf_gt); // nf_gt
        push_u64_gt_witness(&mut priv_f, nf.expiry_daa_score, cutoff, has_new_flash);

        // Old flashes
        let mut old_padded = vec![AccountFlashRecord::default(); self.max_flashes];
        for (i, f) in old_sorted.iter().enumerate() {
            old_padded[i] = *f;
        }
        let mut old_kept = vec![false; self.max_flashes];
        for i in 0..self.max_flashes {
            let act = i < old_sorted.len();
            push_b(&mut priv_f, act);
            for b in old_padded[i].flash_id {
                priv_f.push(EF::from(F::from_u64(b as u64)));
            }
            for b in old_padded[i].expiry_daa_score.to_le_bytes() {
                priv_f.push(EF::from(F::from_u64(b as u64)));
            }
            let gt = act && old_padded[i].expiry_daa_score > cutoff;
            old_kept[i] = gt;
            push_b(&mut priv_f, gt);
            push_u64_gt_witness(&mut priv_f, old_padded[i].expiry_daa_score, cutoff, act);
            push_h256_ne_witness(&mut priv_f, &old_padded[i].flash_id, &nf.flash_id);
            if i > 0 {
                push_h256_lt_witness(&mut priv_f, &old_padded[i - 1].flash_id, &old_padded[i].flash_id, act);
            }
        }

        // New flashes
        let mut new_padded = vec![AccountFlashRecord::default(); self.max_flashes];
        for (j, f) in new_sorted.iter().enumerate() {
            new_padded[j] = *f;
        }
        for j in 0..self.max_flashes {
            let act = j < new_sorted.len();
            push_b(&mut priv_f, act);
            for b in new_padded[j].flash_id {
                priv_f.push(EF::from(F::from_u64(b as u64)));
            }
            for b in new_padded[j].expiry_daa_score.to_le_bytes() {
                priv_f.push(EF::from(F::from_u64(b as u64)));
            }
            if j > 0 {
                push_h256_lt_witness(&mut priv_f, &new_padded[j - 1].flash_id, &new_padded[j].flash_id, act);
            }
        }

        // Bijection witness: is_inserted[j] and match M[i][j]
        let mut ins_slot = None;
        if nf_gt {
            for j in 0..new_sorted.len() {
                if new_padded[j] == nf {
                    ins_slot = Some(j);
                    break;
                }
            }
        }
        for j in 0..self.max_flashes {
            push_b(&mut priv_f, ins_slot == Some(j));
        }
        for i in 0..self.max_flashes {
            for j in 0..self.max_flashes {
                let matched = old_kept[i] && j < new_sorted.len() && ins_slot != Some(j) && old_padded[i] == new_padded[j];
                push_b(&mut priv_f, matched);
            }
        }

        // Empty-account flags & non-zero inverses
        push_b(&mut priv_f, w.old_account.is_empty());
        push_b(&mut priv_f, w.new_account.is_empty());
        for (bal, f0) in [(w.old_account.balance, !old_sorted.is_empty()), (w.new_account.balance, !new_sorted.is_empty())] {
            for l in u64_to_u16_limbs(bal) {
                let f = F::from_u64(l as u64);
                priv_f.push(EF::from(if f == F::ZERO { F::ZERO } else { f.inverse() }));
            }
            priv_f.push(if f0 { EF::ONE } else { EF::ZERO });
        }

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
        push_b(&mut priv_f, w.smt.is_collapse);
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
        let traces = runner.run_with_diagnostics().map_err(|e| format!("account circuit run:\n{e}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("account prove: {e:?}"))?;

        Ok(BlockStateProofNode { proof, statement, verifier: self.verifier() })
    }

    /// Prove a strict zero-step identity state transition preserving `(root, escrow, coinbase, daa_score)`
    /// under the exact same verifier artifact as `prove()`.
    pub fn prove_identity(&self, root: H256, escrow: u64, coinbase: u64, daa_score: u64) -> Result<BlockStateProofNode, String> {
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
        let push_u64_u16 = |v: &mut Vec<EF>, x: u64| {
            for l in u64_to_u16_limbs(x) {
                v.push(EF::from(F::from_u64(l as u64)));
            }
        };
        let push_u64_add_carries = |v: &mut Vec<EF>, a: u64, b: u64, c_in: u64, active: bool| {
            let al = u64_to_u16_limbs(a);
            let bl = u64_to_u16_limbs(b);
            let mut cy = if active { c_in } else { 0 };
            for k in 0..3 {
                let sum = if active { al[k] as u64 + bl[k] as u64 + cy } else { 0 };
                cy = sum >> 16;
                push_b(v, cy != 0);
            }
        };

        // acct_step_active = 0, op flags = 0, has_new_flash = 0
        for _ in 0..5 {
            push_b(&mut priv_f, false);
        }

        // delta = 0, es = ee = escrow, cs = ce = coinbase
        push_u64_u16(&mut priv_f, 0);
        push_u64_u16(&mut priv_f, escrow);
        push_u64_u16(&mut priv_f, escrow);
        push_u64_u16(&mut priv_f, coinbase);
        push_u64_u16(&mut priv_f, coinbase);

        // daa_score & cutoff derivation
        let cutoff = daa_score.saturating_sub(FLASH_PRUNE_BUFFER);
        let ge_buf = daa_score >= FLASH_PRUNE_BUFFER;
        let lt_diff = if ge_buf { 0 } else { FLASH_PRUNE_BUFFER - daa_score - 1 };
        push_u64_u16(&mut priv_f, daa_score);
        push_u64_u16(&mut priv_f, cutoff);
        push_b(&mut priv_f, ge_buf);
        push_u64_u16(&mut priv_f, lt_diff);
        push_u64_add_carries(&mut priv_f, cutoff, FLASH_PRUNE_BUFFER, 0, ge_buf);
        push_u64_add_carries(&mut priv_f, daa_score, lt_diff, 1, !ge_buf);

        // old_bal_b = 0, new_bal_b = 0 (16 bytes) + 5 * 3 carries = 15 zeros
        for _ in 0..(16 + 15) {
            priv_f.push(EF::ZERO);
        }

        // New flash: id(32) + exp(8) + nf_keep(1) + nf_gt(1) + diff_u16(4) + carries(3) = 49 zeros
        for _ in 0..49 {
            priv_f.push(EF::ZERO);
        }

        // Old flash table: for each slot i in 0..max_flashes:
        // act(1) + id(32) + exp(8) + gt(1) + gt_diff(4) + gt_carries(3) + h256_ne_inv(8) = 57
        // plus if i > 0: h256_lt (16 diffs + 15 carries = 31)
        for i in 0..self.max_flashes {
            for _ in 0..57 {
                priv_f.push(EF::ZERO);
            }
            if i > 0 {
                for _ in 0..31 {
                    priv_f.push(EF::ZERO);
                }
            }
        }

        // New flash table: for each slot j in 0..max_flashes:
        // act(1) + id(32) + exp(8) = 41, plus if j > 0: 31
        for j in 0..self.max_flashes {
            for _ in 0..41 {
                priv_f.push(EF::ZERO);
            }
            if j > 0 {
                for _ in 0..31 {
                    priv_f.push(EF::ZERO);
                }
            }
        }

        // Bijection: is_inserted(max_flashes) + match matrix(max_flashes * max_flashes)
        for _ in 0..(self.max_flashes + self.max_flashes * self.max_flashes) {
            priv_f.push(EF::ZERO);
        }

        // old_is_absent = 1, new_is_absent = 1; empty_inv = 0 (5 each * 2 = 10)
        push_b(&mut priv_f, true);
        push_b(&mut priv_f, true);
        for _ in 0..10 {
            priv_f.push(EF::ZERO);
        }

        // SMT witness: key_bits(256) + other_key_bits(256) + other_val(4) + is_split(1) + is_collapse(1)
        // + max_depth * (old_act(1) + new_act(1) + sib(4))
        for _ in 0..(FULL_SMT_DEPTH * 2 + 4 + 2 + self.max_depth * 6) {
            priv_f.push(EF::ZERO);
        }

        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&pub_fields).map_err(|e| format!("set acct identity pub: {e:?}"))?;
        runner.set_private_inputs(&priv_f).map_err(|e| format!("set acct identity priv: {e:?}"))?;
        let traces = runner.run().map_err(|e| format!("run acct identity witness: {e:?}"))?;
        let proof = self.prepared.prove(&traces).map_err(|e| format!("prove acct identity: {e:?}"))?;

        Ok(BlockStateProofNode { proof, statement, verifier: self.verifier() })
    }
}

/// Pad a slice of leaf `BlockStateProofNode`s with right-side identity leaves to exact power-of-two
/// width `1 << height` and fold pairwise into a single constant-shape `BlockStateProofNode`.
pub fn fold_state_subtree_fixed_height<FId>(
    mut leaves: Vec<BlockStateProofNode>,
    height: usize,
    start_root: H256,
    start_escrow: u64,
    start_coinbase: u64,
    daa_score: u64,
    make_identity: FId,
) -> Result<BlockStateProofNode, String>
where
    FId: Fn(H256, u64, u64, u64) -> Result<BlockStateProofNode, String>,
{
    let target_leaves = 1usize.checked_shl(height as u32).ok_or("fixed height overflow")?;
    if leaves.len() > target_leaves {
        return Err(format!("leaf count {} exceeds fixed-height capacity {target_leaves}", leaves.len()));
    }
    let (pad_root, pad_escrow, pad_coinbase) = if let Some(last) = leaves.last() {
        if leaves[0].statement.old_root != start_root
            || leaves[0].statement.escrow_start != start_escrow
            || leaves[0].statement.coinbase_start != start_coinbase
            || leaves[0].statement.daa_score != daa_score
        {
            return Err("first state leaf does not match expected start state".into());
        }
        (last.statement.new_root, last.statement.escrow_end, last.statement.coinbase_end)
    } else {
        (start_root, start_escrow, start_coinbase)
    };
    while leaves.len() < target_leaves {
        leaves.push(make_identity(pad_root, pad_escrow, pad_coinbase, daa_score)?);
    }
    fold_block_state_nodes(leaves)
}

pub fn verify_block_state_node(node: &BlockStateProofNode) -> Result<(), String> {
    let expected = node.statement.to_base_fields();
    node.verifier.verify(&node.proof, &expected).map_err(|e| format!("block state verify: {e:?}"))
}

/// Compose two contiguous `BlockStateProofNode`s into one O(1) proof.
type StatePairProver = Box<
    dyn Fn(
        &BatchStarkProof<RecursionConfig>,
        &[F; BLOCK_STATE_STATEMENT_LEN],
        &BatchStarkProof<RecursionConfig>,
        &[F; BLOCK_STATE_STATEMENT_LEN],
    ) -> Result<BatchStarkProof<RecursionConfig>, String>,
>;

thread_local! {
    static STATE_COMPOSE_CACHE: std::cell::RefCell<
        Option<(Vec<u8>, Vec<u8>, CircuitVerifier<RecursionConfig>, StatePairProver)>,
    > = std::cell::RefCell::new(None);
}

pub fn clear_state_compose_cache() {
    STATE_COMPOSE_CACHE.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

pub fn compose_two_block_state_nodes(left: &BlockStateProofNode, right: &BlockStateProofNode) -> Result<BlockStateProofNode, String> {
    if left.statement.new_root != right.statement.old_root
        || left.statement.escrow_end != right.statement.escrow_start
        || left.statement.coinbase_end != right.statement.coinbase_start
        || left.statement.daa_score != right.statement.daa_score
    {
        return Err("discontinuity between left and right block state nodes".into());
    }
    let step_count = left
        .statement
        .step_count
        .checked_add(right.statement.step_count)
        .ok_or_else(|| "block state step_count overflow".to_string())?;

    let left_vk = left
        .verifier
        .encode_verifier_artifact(p3_recursion::artifact::ArtifactLimits::default())
        .map_err(|e| format!("encode left state verifier: {e}"))?;
    let right_vk = right
        .verifier
        .encode_verifier_artifact(p3_recursion::artifact::ArtifactLimits::default())
        .map_err(|e| format!("encode right state verifier: {e}"))?;
    let left_stmt = left.statement.to_base_fields();
    let right_stmt = right.statement.to_base_fields();

    let (proof, verifier) =
        STATE_COMPOSE_CACHE.with(|cell| -> Result<(BatchStarkProof<RecursionConfig>, CircuitVerifier<RecursionConfig>), String> {
            let mut cache = cell.borrow_mut();
            let hit = cache.as_ref().map(|(lk, rk, _, _)| *lk == left_vk && *rk == right_vk).unwrap_or(false);
            if !hit {
                *cache = None;
                let layout = block_state_transition_layout()?;
                let output_config = build_chain_recursion_config()?;
                let backend = FriRecursionBackend::<8, 4, _>::new(Poseidon2Config::GOLDILOCKS_D2_W8).for_extension_degree::<2>();
                let owner =
                    TrustedPreparedAggregation::<RecursionConfig, RecursionConfig, BatchOnly, BatchOnly, _, 2>::new_state_transition(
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
                        layout,
                    )
                    .map_err(|e| format!("prepare block state composition: {e:?}"))?;
                let verifier = owner.verifier();
                let prove_fn: StatePairProver = Box::new(move |lp, ls, rp, rs| {
                    owner
                        .prove(
                            TrustedPreparedInput::BatchStark { proof: lp, statement: ls },
                            TrustedPreparedInput::BatchStark { proof: rp, statement: rs },
                        )
                        .map(|out| out.0)
                        .map_err(|e| format!("prove block state composition: {e:?}"))
                });
                *cache = Some((left_vk, right_vk, verifier, prove_fn));
            }
            let (_, _, verifier, prove_fn) = cache.as_ref().expect("cached state composer");
            let proof = prove_fn(&left.proof, &left_stmt, &right.proof, &right_stmt)?;
            Ok((proof, verifier.clone()))
        })?;

    let combined_stmt = BlockStateStatement {
        old_root: left.statement.old_root,
        new_root: right.statement.new_root,
        escrow_start: left.statement.escrow_start,
        escrow_end: right.statement.escrow_end,
        coinbase_start: left.statement.coinbase_start,
        coinbase_end: right.statement.coinbase_end,
        daa_score: left.statement.daa_score,
        step_count,
    };

    Ok(BlockStateProofNode { proof, statement: combined_stmt, verifier })
}

pub fn fold_block_state_nodes(mut nodes: Vec<BlockStateProofNode>) -> Result<BlockStateProofNode, String> {
    if nodes.is_empty() {
        return Err("cannot fold empty block state nodes".into());
    }
    while nodes.len() > 1 {
        let mut next_layer = Vec::with_capacity((nodes.len() + 1) / 2);
        let mut iter = nodes.into_iter();
        while let Some(left) = iter.next() {
            if let Some(right) = iter.next() {
                next_layer.push(compose_two_block_state_nodes(&left, &right)?);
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
    fn test_account_flash_transfer_and_o1_fold() {
        let prover = AccountTransitionProver::build(16, 4).expect("build account prover");
        let mut store = MemStore::default();
        let mut root = EMPTY;
        let cutoff = 100u64;

        let alice_key = sahyadri_smt::hash_key(b"alice-spk");
        let bob_key = sahyadri_smt::hash_key(b"bob-spk");

        // 1. Coinbase reward to Alice: 0 -> 1000 CSM
        let alice_0 = AccountSnapshot::default();
        let alice_1 = AccountSnapshot { balance: 1000, recent_flashes: vec![] };
        let (r1, smt1) = SmtUpdateWitness::apply_and_capture(&mut store, root, alice_key, Some(alice_1.content_hash())).unwrap();
        let n1 = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 1000,
                new_flash: None,
                old_account: alice_0,
                new_account: alice_1.clone(),
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: cutoff + FLASH_PRUNE_BUFFER,
                smt: smt1,
            })
            .expect("prove coinbase");
        assert_eq!(n1.statement.new_root, r1);
        verify_block_state_node(&n1).expect("verify coinbase");
        root = r1;

        // 2. Alice FLASH debit: 1000 -> 700 (delta = 300), records flash_id
        let flash = AccountFlashRecord { flash_id: [0xAB; 32], expiry_daa_score: 500 };
        let alice_2 = AccountSnapshot { balance: 700, recent_flashes: vec![flash] };
        let (r2, smt2) = SmtUpdateWitness::apply_and_capture(&mut store, root, alice_key, Some(alice_2.content_hash())).unwrap();
        let n2 = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::Debit,
                delta: 300,
                new_flash: Some(flash),
                old_account: alice_1,
                new_account: alice_2,
                escrow_start: 0,
                coinbase_start: 1000,
                daa_score: cutoff + FLASH_PRUNE_BUFFER,
                smt: smt2,
            })
            .expect("prove debit");
        assert_eq!(n2.statement.new_root, r2);
        verify_block_state_node(&n2).expect("verify debit");
        root = r2;

        // 3. Bob credit from escrow: 0 -> 300 (escrow returns to 0 => strict CSM conservation!)
        let bob_0 = AccountSnapshot::default();
        let bob_1 = AccountSnapshot { balance: 300, recent_flashes: vec![] };
        let (r3, smt3) = SmtUpdateWitness::apply_and_capture(&mut store, root, bob_key, Some(bob_1.content_hash())).unwrap();
        let n3 = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CreditFromEscrow,
                delta: 300,
                new_flash: None,
                old_account: bob_0,
                new_account: bob_1,
                escrow_start: 300,
                coinbase_start: 1000,
                daa_score: cutoff + FLASH_PRUNE_BUFFER,
                smt: smt3,
            })
            .expect("prove credit");
        assert_eq!(n3.statement.new_root, r3);
        verify_block_state_node(&n3).expect("verify credit");

        // Fold all 3 account transitions into 1 O(1) block state proof
        let folded = fold_block_state_nodes(vec![n1, n2, n3]).expect("fold block state");
        assert_eq!(folded.statement.old_root, EMPTY);
        assert_eq!(folded.statement.new_root, r3);
        assert_eq!(folded.statement.escrow_start, 0);
        assert_eq!(folded.statement.escrow_end, 0);
        assert_eq!(folded.statement.coinbase_end, 1000);
        assert_eq!(folded.statement.step_count, 3);
        verify_block_state_node(&folded).expect("verify folded o1 block state proof");
    }

    #[test]
    fn test_flash_replay_is_rejected() {
        let prover = AccountTransitionProver::build(8, 4).expect("build prover");
        let mut store = MemStore::default();
        let alice_key = sahyadri_smt::hash_key(b"alice-replay");
        let dup_flash = AccountFlashRecord { flash_id: [0xAB; 32], expiry_daa_score: 500 };

        let alice_old = AccountSnapshot { balance: 1000, recent_flashes: vec![dup_flash] };
        let alice_new = AccountSnapshot { balance: 700, recent_flashes: vec![dup_flash] };
        let (root0, _) = SmtUpdateWitness::apply_and_capture(&mut store, EMPTY, alice_key, Some(alice_old.content_hash())).unwrap();
        let (_, smt) = SmtUpdateWitness::apply_and_capture(&mut store, root0, alice_key, Some(alice_new.content_hash())).unwrap();

        let res = prover.prove(&AccountTransitionWitness {
            op: AccountOpKind::Debit,
            delta: 300,
            new_flash: Some(dup_flash),
            old_account: alice_old,
            new_account: alice_new,
            escrow_start: 0,
            coinbase_start: 0,
            daa_score: 100 + FLASH_PRUNE_BUFFER,
            smt,
        });
        assert!(res.is_err(), "replayed flash_id must be rejected by circuit");
    }

    #[test]
    fn test_flash_expiry_pruning_boundaries() {
        let prover = AccountTransitionProver::build(8, 4).expect("build prover");
        let mut store = MemStore::default();
        let alice_key = sahyadri_smt::hash_key(b"alice-boundary");
        let cutoff = 100u64;

        let f_at_cutoff = AccountFlashRecord { flash_id: [0x11; 32], expiry_daa_score: cutoff }; // MUST prune
        let f_above_cutoff = AccountFlashRecord { flash_id: [0x22; 32], expiry_daa_score: cutoff + 1 }; // MUST keep
        let alice_old = AccountSnapshot { balance: 500, recent_flashes: vec![f_at_cutoff, f_above_cutoff] };
        let (root0, _) = SmtUpdateWitness::apply_and_capture(&mut store, EMPTY, alice_key, Some(alice_old.content_hash())).unwrap();

        // 1. Valid: prunes expiry == cutoff, keeps expiry == cutoff + 1
        let alice_valid = AccountSnapshot { balance: 600, recent_flashes: vec![f_above_cutoff] };
        let mut s_ok = store.clone();
        let (_, smt_ok) = SmtUpdateWitness::apply_and_capture(&mut s_ok, root0, alice_key, Some(alice_valid.content_hash())).unwrap();
        let node = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 100,
                new_flash: None,
                old_account: alice_old.clone(),
                new_account: alice_valid,
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: cutoff + FLASH_PRUNE_BUFFER,
                smt: smt_ok,
            })
            .expect("valid boundary prune must pass");
        verify_block_state_node(&node).expect("verify valid boundary prune");

        // 2. Negative: keeping expiry == cutoff must fail
        let alice_keep_expired = AccountSnapshot { balance: 600, recent_flashes: vec![f_at_cutoff, f_above_cutoff] };
        let mut s_bad1 = store.clone();
        let (_, smt_bad1) =
            SmtUpdateWitness::apply_and_capture(&mut s_bad1, root0, alice_key, Some(alice_keep_expired.content_hash())).unwrap();
        assert!(
            prover
                .prove(&AccountTransitionWitness {
                    op: AccountOpKind::CoinbaseReward,
                    delta: 100,
                    new_flash: None,
                    old_account: alice_old.clone(),
                    new_account: alice_keep_expired,
                    escrow_start: 0,
                    coinbase_start: 0,
                    daa_score: cutoff + FLASH_PRUNE_BUFFER,
                    smt: smt_bad1,
                })
                .is_err(),
            "keeping flash with expiry == cutoff must be rejected"
        );

        // 3. Negative: dropping expiry == cutoff + 1 must fail
        let alice_drop_live = AccountSnapshot { balance: 600, recent_flashes: vec![] };
        let mut s_bad2 = store.clone();
        let (_, smt_bad2) =
            SmtUpdateWitness::apply_and_capture(&mut s_bad2, root0, alice_key, Some(alice_drop_live.content_hash())).unwrap();
        assert!(
            prover
                .prove(&AccountTransitionWitness {
                    op: AccountOpKind::CoinbaseReward,
                    delta: 100,
                    new_flash: None,
                    old_account: alice_old,
                    new_account: alice_drop_live,
                    escrow_start: 0,
                    coinbase_start: 0,
                    daa_score: cutoff + FLASH_PRUNE_BUFFER,
                    smt: smt_bad2,
                })
                .is_err(),
            "dropping flash with expiry == cutoff + 1 must be rejected"
        );
    }

    #[test]
    fn test_smt_depth_guard_rejects_oversized_witness() {
        let prover = AccountTransitionProver::build(4, 2).expect("build prover");
        let oversized_smt = SmtUpdateWitness {
            key: [0x01; 32],
            old_value: EMPTY,
            new_value: [0x02; 32],
            old_is_absent: true,
            new_is_absent: false,
            is_split: false,
            is_collapse: false,
            other_key: EMPTY,
            other_value: EMPTY,
            old_depth: 5,
            new_depth: 5,
            siblings: vec![EMPTY; 5],
        };
        let err = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 10,
                new_flash: None,
                old_account: AccountSnapshot::default(),
                new_account: AccountSnapshot { balance: 10, recent_flashes: vec![] },
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: 0,
                smt: oversized_smt,
            })
            .err()
            .expect("oversized depth must return Err");
        assert!(err.contains("exceeds prover max_depth"), "unexpected err: {err}");
    }

    #[test]
    fn test_flash_id_goldilocks_modulus_alias_not_falsely_rejected() {
        let prover = AccountTransitionProver::build(8, 4).expect("build prover");
        let mut store = MemStore::default();
        let alice_key = sahyadri_smt::hash_key(b"alice-goldilocks-alias");

        // p = 0xffffffff00000001 in LE aliases with 0 under naive 8-byte Goldilocks packing
        let mut modulus_id = [0u8; 32];
        modulus_id[0..8].copy_from_slice(&[0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff]);
        let old_flash = AccountFlashRecord { flash_id: modulus_id, expiry_daa_score: 500 };
        let new_flash = AccountFlashRecord { flash_id: [0u8; 32], expiry_daa_score: 500 };

        let alice_old = AccountSnapshot { balance: 1000, recent_flashes: vec![old_flash] };
        let alice_new = AccountSnapshot { balance: 700, recent_flashes: vec![new_flash, old_flash] };
        let (root0, _) = SmtUpdateWitness::apply_and_capture(&mut store, EMPTY, alice_key, Some(alice_old.content_hash())).unwrap();
        let (root1, smt) = SmtUpdateWitness::apply_and_capture(&mut store, root0, alice_key, Some(alice_new.content_hash())).unwrap();

        let node = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::Debit,
                delta: 300,
                new_flash: Some(new_flash),
                old_account: alice_old,
                new_account: alice_new,
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: 100 + FLASH_PRUNE_BUFFER,
                smt,
            })
            .expect("distinct flash_id aliasing mod Goldilocks p must be accepted");
        assert_eq!(node.statement.new_root, root1);
        verify_block_state_node(&node).expect("verify alias regression proof");
    }

    #[test]
    fn test_smt_insufficient_siblings_rejected() {
        let prover = AccountTransitionProver::build(8, 2).expect("build prover");
        let bad_smt = SmtUpdateWitness {
            key: [0x01; 32],
            old_value: EMPTY,
            new_value: [0x02; 32],
            old_is_absent: true,
            new_is_absent: false,
            is_split: false,
            is_collapse: false,
            other_key: EMPTY,
            other_value: EMPTY,
            old_depth: 2,
            new_depth: 2,
            siblings: vec![EMPTY; 1], // < needed_depth (2)
        };
        let err = prover
            .prove(&AccountTransitionWitness {
                op: AccountOpKind::CoinbaseReward,
                delta: 10,
                new_flash: None,
                old_account: AccountSnapshot::default(),
                new_account: AccountSnapshot { balance: 10, recent_flashes: vec![] },
                escrow_start: 0,
                coinbase_start: 0,
                daa_score: 0,
                smt: bad_smt,
            })
            .err()
            .expect("insufficient siblings must return Err");
        assert!(err.contains("smt siblings"), "unexpected err: {err}");
    }
}
