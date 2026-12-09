#!/usr/bin/env python3
"""Fail-closed migration of Sahyadri signatureless authorization to SAQAS v2.

Run from the Sahyadri repository root:
    python3 /mnt/data/patch_saqas_auth.py

The script replaces only crypto/plonky3/src/signatureless_auth.rs, formats it,
then runs cargo check and the focused tests. The previous file is backed up.
If formatting, checking, or tests fail, the original file is restored.

This is a protocol-breaking address/proof-format change: do not deploy without
coordinating wallet/address-version and consensus activation changes.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path.cwd().resolve()
TARGET = ROOT / "crypto/plonky3/src/signatureless_auth.rs"
DOC = ROOT / "crypto/plonky3/SAQAS_QROM_REDUCTION.md"

RUST_SOURCE = r'''//! SAQAS v2: signatureless STARK authorization over Goldilocks Poseidon2 W=8.
//!
//! Witness construction (8 Poseidon2 permutations):
//!   stages 0..3: absorb all 16 little-endian u32 limbs of the 64-byte secret.
//!               The capacity is initialized with DOMAIN_SK_TAG.
//!   stage 4:     derive sender address from DOMAIN_ADDR and the secret commitment.
//!   stage 5:     derive an authorization-key commitment from DOMAIN_AUTH and the
//!               same secret commitment.
//!   stages 6..7: absorb all 8 little-endian u32 limbs of the 32-byte tx hash,
//!                chaining the authorization-key commitment through capacity.
//!
//! The AIR carries an explicit stage column and 32-bit range witnesses for all
//! secret limbs. The public statement binds all 32 transaction-hash bytes.
//!
//! Privacy backend: HidingFriPcs + MerkleTreeHidingMmcs, both randomized from
//! OS entropy. This is materially different from TwoAdicFriPcs (ZK=false).
//! It is not, by itself, a claim of 128-bit end-to-end post-quantum security.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{extension::BinomialExtensionField, Field, PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_goldilocks::poseidon1::GOLDILOCKS_S_BOX_DEGREE;
use p3_goldilocks::{
    GenericPoseidon2LinearLayersGoldilocks, Goldilocks, Poseidon2Goldilocks,
    GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS, GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};
use p3_symmetric::{PaddingFreeSponge, Permutation, TruncatedPermutation};
use p3_uni_stark::{prove, verify, Proof, StarkConfig};
use rand::rngs::{StdRng, SysRng, Xoshiro256PlusPlus};
use rand::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::smt_stark::poseidon2_batch::{build_round_constants, Poseidon2W8Air};

pub type F = Goldilocks;
const WIDTH: usize = 8;
const RATE: usize = 4;
const SECRET_LIMBS: usize = 16;
const AUTH_TRACE_ROWS: usize = 8;
const STAGE_COLUMN_EXTRA: usize = 1;
const SECRET_BITS_PER_ROW: usize = 4 * 32;
const AUTH_PUBLIC_VALUES: usize = 16;
const SALT_ELEMS: usize = 2;
const RANDOM_CODEWORDS: usize = 2;

const SBOX_DEGREE: u64 = GOLDILOCKS_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8;

const FINAL_POST_OFFSET: usize =
    WIDTH + HALF_FULL_ROUNDS * WIDTH + PARTIAL_ROUNDS + (HALF_FULL_ROUNDS - 1) * WIDTH;

pub const DOMAIN_SK_TAG: u64 = 0x5341_4859_534B_5632; // "SAHYSKV2"
pub const DOMAIN_ADDR_TAG: u64 = 0x5341_4859_4144_5249; // "SAHYADRI"
pub const DOMAIN_AUTH_TAG: u64 = 0x5346_545F_4155_5448; // "SFT_AUTH"

/// Proof/address scheme version. Version 2 changes key encoding and address derivation.
pub const SIGNATURELESS_AUTH_VERSION: u8 = 2;

/// Plonky3 hiding PCS configuration, isolated from the protocol's other STARKs.
type AuthEF = BinomialExtensionField<Goldilocks, 2>;
type AuthPerm = Poseidon2Goldilocks<8>;
type AuthHash = PaddingFreeSponge<AuthPerm, 8, 4, 4>;
type AuthCompress = TruncatedPermutation<AuthPerm, 2, 4, 8>;
type AuthPacking = <F as Field>::Packing;
type AuthValMmcs = MerkleTreeHidingMmcs<
    AuthPacking,
    AuthPacking,
    AuthHash,
    AuthCompress,
    StdRng,
    2,
    4,
    SALT_ELEMS,
>;
type AuthChallengeMmcs = ExtensionMmcs<F, AuthEF, AuthValMmcs>;
type AuthDft = Radix2DitParallel<F>;
type AuthChallenger = DuplexChallenger<F, AuthPerm, 8, 4>;
type AuthPcs = HidingFriPcs<F, AuthDft, AuthValMmcs, AuthChallengeMmcs, StdRng>;
type SignaturelessAuthStarkConfig = StarkConfig<AuthPcs, AuthEF, AuthChallenger>;

/// Build a fresh hiding configuration. Prover-side randomness is sourced from the OS.
/// The verifier's RNG instances are not used to reconstruct prover masks.
fn fresh_hiding_rng() -> StdRng {
    let mut os_rng = SysRng;
    StdRng::try_from_rng(&mut os_rng).expect("OS entropy is required for hiding STARK randomness")
}

fn build_signatureless_auth_config() -> SignaturelessAuthStarkConfig {
    let mmcs_perm = p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8();
    let challenger_perm = p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8();

    let hash = AuthHash::new(mmcs_perm.clone());
    let compress = AuthCompress::new(mmcs_perm);
    let val_mmcs = AuthValMmcs::new(hash, compress, 0, fresh_hiding_rng());
    let challenge_mmcs = AuthChallengeMmcs::new(val_mmcs.clone());

    let fri_params = FriParameters {
        log_blowup: 3,
        log_final_poly_len: 0,
        max_log_arity: 1,
        num_queries: 60,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 20,
        batch_proof_of_work_bits: 0,
        mmcs: challenge_mmcs,
    };

    let pcs = AuthPcs::new(
        AuthDft::default(),
        val_mmcs,
        fri_params,
        RANDOM_CODEWORDS,
        fresh_hiding_rng(),
    );
    let challenger = AuthChallenger::new(challenger_perm);
    SignaturelessAuthStarkConfig::new(pcs, challenger)
}

/// Convert a 64-byte secret into sixteen injective little-endian u32 field limbs.
fn bytes64_to_limbs32(bytes: &[u8; 64]) -> [F; SECRET_LIMBS] {
    let mut out = [F::ZERO; SECRET_LIMBS];
    for (i, limb) in out.iter_mut().enumerate() {
        let offset = i * 4;
        let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4-byte chunk"));
        *limb = F::from_u64(word as u64);
    }
    out
}

/// Convert a full 32-byte transaction hash into eight injective little-endian u32 limbs.
fn bytes32_to_limbs32(bytes: &[u8; 32]) -> [F; 8] {
    let mut out = [F::ZERO; 8];
    for (i, limb) in out.iter_mut().enumerate() {
        let offset = i * 4;
        let word = u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("4-byte chunk"));
        *limb = F::from_u64(word as u64);
    }
    out
}

/// Parse a serialized four-field address/tag without modular reduction.
/// Non-canonical encodings are rejected instead of aliasing another field element.
fn canonical_bytes32_to_fields(bytes: &[u8; 32]) -> Result<[F; 4], String> {
    let mut out = [F::ZERO; 4];
    for i in 0..4 {
        let offset = i * 8;
        let word = u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8-byte chunk"));
        if word >= Goldilocks::ORDER_U64 {
            return Err(format!("non-canonical Goldilocks limb at index {i}"));
        }
        out[i] = F::from_u64(word);
    }
    Ok(out)
}

/// Legacy lossy conversion retained only for source compatibility. Do not use in auth.
#[deprecated(note = "lossy modulo-p encoding; use bytes32_to_limbs32 or canonical_bytes32_to_fields")]
pub fn bytes32_to_fields_legacy(bytes: &[u8; 32]) -> [F; 4] {
    let mut out = [F::ZERO; 4];
    for i in 0..4 {
        let offset = i * 8;
        let word = u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8-byte chunk"));
        out[i] = F::from_u64(word % Goldilocks::ORDER_U64);
    }
    out
}

/// Backward-compatible name for the old lossy conversion. Not used by v2 auth.
#[deprecated(note = "lossy modulo-p encoding; not used by signatureless auth v2")]
pub fn bytes32_to_fields(bytes: &[u8; 32]) -> [F; 4] {
    let mut out = [F::ZERO; 4];
    for i in 0..4 {
        let offset = i * 8;
        let word = u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8-byte chunk"));
        out[i] = F::from_u64(word % Goldilocks::ORDER_U64);
    }
    out
}

/// Backward-compatible old secret conversion. Not used by signatureless auth v2.
#[deprecated(note = "lossy modulo-p encoding; auth v2 uses injective 16 x u32 limbs")]
pub fn bytes64_to_fields(bytes: &[u8; 64]) -> [F; 8] {
    let mut out = [F::ZERO; 8];
    for i in 0..8 {
        let offset = i * 8;
        let word = u64::from_le_bytes(bytes[offset..offset + 8].try_into().expect("8-byte chunk"));
        out[i] = F::from_u64(word % Goldilocks::ORDER_U64);
    }
    out
}

/// Serialize four canonical Goldilocks field elements into 32 little-endian bytes.
pub fn fields_to_bytes32(fields: &[F; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, field) in fields.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&field.as_canonical_u64().to_le_bytes());
    }
    out
}

fn native_poseidon2_w8(mut state: [F; WIDTH]) -> [F; WIDTH] {
    let mut rng = Xoshiro256PlusPlus::seed_from_u64(1);
    let permutation = Poseidon2Goldilocks::<WIDTH>::new_from_rng_128(&mut rng);
    permutation.permute_mut(&mut state);
    state
}

/// Hash the complete 512-bit secret as four rate-4 absorptions with a domain IV.
fn secret_commitment(sk: &[u8; 64]) -> [F; 4] {
    let limbs = bytes64_to_limbs32(sk);
    let mut state = [F::ZERO; WIDTH];
    state[7] = F::from_u64(DOMAIN_SK_TAG);
    for chunk in 0..4 {
        state[0..RATE].copy_from_slice(&limbs[chunk * RATE..(chunk + 1) * RATE]);
        state = native_poseidon2_w8(state);
    }
    [state[0], state[1], state[2], state[3]]
}

fn address_from_commitment(sk_commit: &[F; 4]) -> [u8; 32] {
    let mut input = [F::ZERO; WIDTH];
    input[0] = F::from_u64(DOMAIN_ADDR_TAG);
    input[1..5].copy_from_slice(sk_commit);
    let output = native_poseidon2_w8(input);
    fields_to_bytes32(&[output[0], output[1], output[2], output[3]])
}

/// Derive a v2 signatureless address from the complete 64-byte secret.
pub fn derive_signatureless_address(sk: &[u8; 64]) -> [u8; 32] {
    address_from_commitment(&secret_commitment(sk))
}

/// Authorize all 256 bits of tx_hash using two chained rate-4 absorptions.
pub fn compute_auth_tag(sk: &[u8; 64], tx_hash: &[u8; 32]) -> [u8; 32] {
    let sk_commit = secret_commitment(sk);

    let mut auth_key_input = [F::ZERO; WIDTH];
    auth_key_input[0] = F::from_u64(DOMAIN_AUTH_TAG);
    auth_key_input[1..5].copy_from_slice(&sk_commit);
    let auth_key_state = native_poseidon2_w8(auth_key_input);

    let tx_limbs = bytes32_to_limbs32(tx_hash);
    let mut state = [F::ZERO; WIDTH];
    state[0..4].copy_from_slice(&tx_limbs[0..4]);
    state[4..8].copy_from_slice(&auth_key_state[0..4]);
    state = native_poseidon2_w8(state);

    let mut final_state = [F::ZERO; WIDTH];
    final_state[0..4].copy_from_slice(&tx_limbs[4..8]);
    final_state[4..8].copy_from_slice(&state[4..8]);
    state = native_poseidon2_w8(final_state);

    fields_to_bytes32(&[state[0], state[1], state[2], state[3]])
}

/// Build the eight Poseidon2 inputs used by both the prover and the AIR trace.
fn build_trace_inputs(sk: &[u8; 64], tx_hash: &[u8; 32]) -> (Vec<[F; WIDTH]>, [u8; 32], [u8; 32]) {
    let sk_limbs = bytes64_to_limbs32(sk);
    let tx_limbs = bytes32_to_limbs32(tx_hash);
    let mut inputs = Vec::with_capacity(AUTH_TRACE_ROWS);

    // Stages 0..3: injective 512-bit secret sponge, domain separated in capacity.
    let mut state = [F::ZERO; WIDTH];
    state[7] = F::from_u64(DOMAIN_SK_TAG);
    for chunk in 0..4 {
        state[0..4].copy_from_slice(&sk_limbs[chunk * 4..(chunk + 1) * 4]);
        inputs.push(state);
        state = native_poseidon2_w8(state);
    }
    let sk_commit = [state[0], state[1], state[2], state[3]];

    // Stage 4: public sender address.
    let mut address_input = [F::ZERO; WIDTH];
    address_input[0] = F::from_u64(DOMAIN_ADDR_TAG);
    address_input[1..5].copy_from_slice(&sk_commit);
    inputs.push(address_input);
    let address_state = native_poseidon2_w8(address_input);
    let sender_addr = fields_to_bytes32(&[
        address_state[0], address_state[1], address_state[2], address_state[3],
    ]);

    // Stage 5: domain-separated authorization-key state.
    let mut auth_key_input = [F::ZERO; WIDTH];
    auth_key_input[0] = F::from_u64(DOMAIN_AUTH_TAG);
    auth_key_input[1..5].copy_from_slice(&sk_commit);
    inputs.push(auth_key_input);
    let auth_key_state = native_poseidon2_w8(auth_key_input);

    // Stages 6..7: absorb all eight u32 transaction limbs; preserve capacity.
    let mut tx_first = [F::ZERO; WIDTH];
    tx_first[0..4].copy_from_slice(&tx_limbs[0..4]);
    tx_first[4..8].copy_from_slice(&auth_key_state[0..4]);
    inputs.push(tx_first);
    let tx_first_state = native_poseidon2_w8(tx_first);

    let mut tx_second = [F::ZERO; WIDTH];
    tx_second[0..4].copy_from_slice(&tx_limbs[4..8]);
    tx_second[4..8].copy_from_slice(&tx_first_state[4..8]);
    inputs.push(tx_second);
    let auth_state = native_poseidon2_w8(tx_second);
    let auth_tag = fields_to_bytes32(&[auth_state[0], auth_state[1], auth_state[2], auth_state[3]]);

    debug_assert_eq!(inputs.len(), AUTH_TRACE_ROWS);
    (inputs, sender_addr, auth_tag)
}

/// Poseidon2 AIR plus a stage counter and 128 secret-limb bit witnesses.
pub struct SignaturelessAuthAir {
    inner: Poseidon2W8Air,
}

impl SignaturelessAuthAir {
    pub fn new() -> Self {
        Self { inner: Poseidon2Air::new(build_round_constants()) }
    }
}

impl Default for SignaturelessAuthAir {
    fn default() -> Self { Self::new() }
}

impl BaseAir<F> for SignaturelessAuthAir {
    fn width(&self) -> usize {
        <Poseidon2W8Air as BaseAir<F>>::width(&self.inner) + STAGE_COLUMN_EXTRA + SECRET_BITS_PER_ROW
    }
    fn num_public_values(&self) -> usize { AUTH_PUBLIC_VALUES }
}

impl<AB> Air<AB> for SignaturelessAuthAir
where
    AB: AirBuilder<F = F>,
{
    fn eval(&self, builder: &mut AB) {
        <Poseidon2W8Air as Air<AB>>::eval(&self.inner, builder);

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let p2_width = <Poseidon2W8Air as BaseAir<F>>::width(&self.inner);
        let stage_col = p2_width;
        let bits_start = stage_col + 1;

        let mut pv: Vec<AB::Expr> = Vec::with_capacity(AUTH_PUBLIC_VALUES);
        for i in 0..AUTH_PUBLIC_VALUES {
            pv.push(builder.public_values()[i].into());
        }

        let zero = AB::Expr::from_u64(0);
        let one = AB::Expr::from_u64(1);
        let two = AB::Expr::from_u64(2);
        let three = AB::Expr::from_u64(3);
        let four = AB::Expr::from_u64(4);
        let five = AB::Expr::from_u64(5);
        let six = AB::Expr::from_u64(6);
        let seven = AB::Expr::from_u64(7);
        let domain_sk = AB::Expr::from_u64(DOMAIN_SK_TAG);
        let domain_addr = AB::Expr::from_u64(DOMAIN_ADDR_TAG);
        let domain_auth = AB::Expr::from_u64(DOMAIN_AUTH_TAG);

        let stage = local[stage_col].clone();
        let next_stage = next[stage_col].clone();
        builder.when_first_row().assert_zero(stage.clone());
        builder.when_transition().assert_eq(next_stage.clone(), stage.clone() + one.clone());
        builder.when_last_row().assert_eq(stage.clone(), seven.clone());

        // Secret sponge's initial capacity is a fixed domain IV.
        for k in 4..7 { builder.when_first_row().assert_zero(local[k].clone()); }
        builder.when_first_row().assert_eq(local[7].clone(), domain_sk);

        // Each secret limb is represented by exactly 32 boolean bits.
        for i in 0..SECRET_BITS_PER_ROW {
            let bit = local[bits_start + i].clone();
            builder.assert_zero(bit.clone() * (bit - one.clone()));
        }
        // Non-zero selector exactly on secret stages 0..3; zero on stages 4..7.
        let key_stage_selector = (stage.clone() - four.clone())
            * (stage.clone() - five.clone())
            * (stage.clone() - six.clone())
            * (stage.clone() - seven.clone());
        for limb in 0..4 {
            let mut reconstructed = zero.clone();
            for bit in 0..32 {
                let coefficient = AB::Expr::from_u64(1u64 << bit);
                reconstructed = reconstructed
                    + local[bits_start + limb * 32 + bit].clone() * coefficient;
            }
            builder.when_transition().assert_zero(
                key_stage_selector.clone() * (local[limb].clone() - reconstructed),
            );
        }

        // Stages 1..3: rate-4 secret chunks; carry the previous permutation capacity.
        for target in 1..=3u64 {
            let selector = next_stage.clone() - AB::Expr::from_u64(target);
            for k in 0..4 {
                builder.when_transition().assert_zero(
                    selector.clone()
                        * (next[4 + k].clone() - local[FINAL_POST_OFFSET + 4 + k].clone()),
                );
            }
        }

        // Stage 4: bind the address permutation to the secret sponge commitment.
        let stage4 = next_stage.clone() - four.clone();
        builder.when_transition().assert_zero(stage4.clone() * (next[0].clone() - domain_addr));
        for k in 0..4 {
            builder.when_transition().assert_zero(
                stage4.clone()
                    * (next[1 + k].clone() - local[FINAL_POST_OFFSET + k].clone()),
            );
        }
        for k in 5..8 {
            builder.when_transition().assert_zero(stage4.clone() * next[k].clone());
        }

        // Stage 5: require the same secret commitment under the auth domain.
        let stage5 = next_stage.clone() - five.clone();
        builder.when_transition().assert_zero(stage5.clone() * (next[0].clone() - domain_auth));
        for k in 0..4 {
            builder.when_transition().assert_zero(
                stage5.clone() * (next[1 + k].clone() - local[1 + k].clone()),
            );
        }
        for k in 5..8 {
            builder.when_transition().assert_zero(stage5.clone() * next[k].clone());
        }

        // Stage 6: absorb transaction-hash limbs 0..3 and the auth-key commitment.
        let stage6 = next_stage.clone() - six.clone();
        for k in 0..4 {
            builder.when_transition().assert_zero(stage6.clone() * (next[k].clone() - pv[4 + k].clone()));
            builder.when_transition().assert_zero(
                stage6.clone() * (next[4 + k].clone() - local[FINAL_POST_OFFSET + k].clone()),
            );
        }

        // Stage 7: absorb transaction-hash limbs 4..7 and carry capacity.
        let stage7 = next_stage.clone() - seven.clone();
        for k in 0..4 {
            builder.when_transition().assert_zero(stage7.clone() * (next[k].clone() - pv[8 + k].clone()));
            builder.when_transition().assert_zero(
                stage7.clone()
                    * (next[4 + k].clone() - local[FINAL_POST_OFFSET + 4 + k].clone()),
            );
        }

        // The stage-4 permutation output is the public sender address.
        let address_row_selector = next_stage.clone() - five.clone();
        for k in 0..4 {
            builder.when_transition().assert_zero(
                address_row_selector.clone()
                    * (local[FINAL_POST_OFFSET + k].clone() - pv[k].clone()),
            );
        }

        // The final stage output is the public authorization tag.
        for k in 0..4 {
            builder.when_last_row().assert_eq(local[FINAL_POST_OFFSET + k].clone(), pv[12 + k].clone());
        }

        // Keep the unused expression values referenced to avoid accidental API drift.
        let _ = (two, three);
    }
}

/// Versioned serialized signatureless authorization bundle.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignaturelessAuthProof {
    pub version: u8,
    pub auth_tag: [u8; 32],
    pub stark_proof_bytes: Vec<u8>,
}

fn build_public_values(
    sender_addr: &[u8; 32],
    tx_hash: &[u8; 32],
    auth_tag: &[u8; 32],
) -> Result<Vec<F>, String> {
    let address_fields = canonical_bytes32_to_fields(sender_addr)?;
    let tx_limbs = bytes32_to_limbs32(tx_hash);
    let tag_fields = canonical_bytes32_to_fields(auth_tag)?;

    let mut public = Vec::with_capacity(AUTH_PUBLIC_VALUES);
    public.extend_from_slice(&address_fields);
    public.extend_from_slice(&tx_limbs);
    public.extend_from_slice(&tag_fields);
    Ok(public)
}

fn build_auth_trace(inputs: &[[F; WIDTH]]) -> Result<RowMajorMatrix<F>, String> {
    if inputs.len() != AUTH_TRACE_ROWS {
        return Err(format!("expected {AUTH_TRACE_ROWS} Poseidon2 stages, got {}", inputs.len()));
    }
    let constants = build_round_constants();
    let base_trace = generate_trace_rows::<
        F,
        GenericPoseidon2LinearLayersGoldilocks,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >(inputs.to_vec(), &constants, 0);
    if base_trace.height() != AUTH_TRACE_ROWS {
        return Err(format!("unexpected Poseidon2 trace height {}", base_trace.height()));
    }

    let base_width = base_trace.width();
    let augmented_width = base_width + STAGE_COLUMN_EXTRA + SECRET_BITS_PER_ROW;
    let mut values = Vec::with_capacity(base_trace.height() * augmented_width);
    for row_index in 0..base_trace.height() {
        let row = base_trace.row_slice(row_index).ok_or("missing Poseidon2 trace row")?;
        values.extend_from_slice(&row);
        values.push(F::from_u64(row_index as u64));

        for limb in 0..4 {
            let word = if row_index < 4 {
                inputs[row_index][limb].as_canonical_u64()
            } else {
                0
            };
            if word > u32::MAX as u64 {
                return Err(format!("secret witness limb is not u32 at row {row_index}, limb {limb}"));
            }
            for bit in 0..32 {
                values.push(F::from_u64((word >> bit) & 1));
            }
        }
    }
    Ok(RowMajorMatrix::new(values, augmented_width))
}

/// Generate a v2 STARK proof authorizing tx_hash for sender_addr.
pub fn prove_signatureless_auth(
    sk: &[u8; 64],
    sender_addr: &[u8; 32],
    tx_hash: &[u8; 32],
) -> Result<SignaturelessAuthProof, String> {
    let (trace_inputs, derived_addr, auth_tag) = build_trace_inputs(sk, tx_hash);
    if &derived_addr != sender_addr {
        return Err("Secret key does not match sender_addr".into());
    }

    let trace = build_auth_trace(&trace_inputs)?;
    let public = build_public_values(sender_addr, tx_hash, &auth_tag)?;
    let config = build_signatureless_auth_config();
    let air = SignaturelessAuthAir::new();
    let proof: Proof<SignaturelessAuthStarkConfig> =
        prove(&config, &air, trace, &public).map_err(|e| format!("STARK auth proving failed: {e:?}"))?;
    let proof_bytes = bincode::serialize(&proof)
        .map_err(|e| format!("Failed to serialize auth proof: {e}"))?;

    Ok(SignaturelessAuthProof {
        version: SIGNATURELESS_AUTH_VERSION,
        auth_tag,
        stark_proof_bytes: proof_bytes,
    })
}

/// Verify a v2 signatureless STARK authorization proof.
pub fn verify_signatureless_auth(
    sender_addr: &[u8; 32],
    tx_hash: &[u8; 32],
    auth_proof: &SignaturelessAuthProof,
) -> Result<(), String> {
    if auth_proof.version != SIGNATURELESS_AUTH_VERSION {
        return Err(format!("unsupported signatureless auth version {}", auth_proof.version));
    }
    let public = build_public_values(sender_addr, tx_hash, &auth_proof.auth_tag)?;
    let proof: Proof<SignaturelessAuthStarkConfig> = bincode::deserialize(&auth_proof.stark_proof_bytes)
        .map_err(|e| format!("Invalid STARK auth proof encoding: {e}"))?;

    let config = build_signatureless_auth_config();
    let air = SignaturelessAuthAir::new();
    verify(&config, &air, &proof, &public)
        .map_err(|e| format!("Signatureless STARK verification failed: {e:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_signatureless_auth_roundtrip() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];
        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("proving should succeed");
        assert_eq!(proof.version, SIGNATURELESS_AUTH_VERSION);
        assert!(verify_signatureless_auth(&addr, &tx_hash, &proof).is_ok());
    }

    #[test]
    fn test_rejects_wrong_secret_key() {
        let owner = [0x11u8; 64];
        let attacker = [0x22u8; 64];
        let owner_addr = derive_signatureless_address(&owner);
        assert!(prove_signatureless_auth(&attacker, &owner_addr, &[0x55u8; 32]).is_err());
    }

    #[test]
    fn test_rejects_tampered_first_tx_hash_limb() {
        let sk = [0x33u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx = [0x77u8; 32];
        let proof = prove_signatureless_auth(&sk, &addr, &tx).unwrap();
        let mut tampered = tx;
        tampered[0] ^= 1;
        assert!(verify_signatureless_auth(&addr, &tampered, &proof).is_err());
    }

    #[test]
    fn test_rejects_tampered_last_tx_hash_limb() {
        let sk = [0x33u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx = [0x77u8; 32];
        let proof = prove_signatureless_auth(&sk, &addr, &tx).unwrap();
        let mut tampered = tx;
        tampered[31] ^= 1;
        assert!(verify_signatureless_auth(&addr, &tampered, &proof).is_err());
    }

    #[test]
    fn test_secret_limbs_are_injective_for_distinct_byte_strings() {
        let a = [0u8; 64];
        let mut b = a;
        b[63] = 1;
        assert_ne!(bytes64_to_limbs32(&a), bytes64_to_limbs32(&b));
    }

    #[test]
    fn test_tx_limbs_cover_all_32_bytes() {
        let a = [0u8; 32];
        let mut b = a;
        b[31] = 1;
        assert_ne!(bytes32_to_limbs32(&a), bytes32_to_limbs32(&b));
    }

    #[test]
    fn test_rejects_cross_account_replay() {
        let sk1 = [0xAAu8; 64];
        let sk2 = [0xBBu8; 64];
        let addr1 = derive_signatureless_address(&sk1);
        let addr2 = derive_signatureless_address(&sk2);
        let tx = [0xCCu8; 32];
        let proof = prove_signatureless_auth(&sk1, &addr1, &tx).unwrap();
        assert!(verify_signatureless_auth(&addr2, &tx, &proof).is_err());
    }

    #[test]
    fn test_rejects_noncanonical_address_limb() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx = [0x99u8; 32];
        let proof = prove_signatureless_auth(&sk, &addr, &tx).unwrap();
        let mut malformed = addr;
        malformed[0..8].copy_from_slice(&Goldilocks::ORDER_U64.to_le_bytes());
        assert!(verify_signatureless_auth(&malformed, &tx, &proof).is_err());
    }
}
'''

QROM_DOC = r'''# SAQAS: FRI / Fiat–Shamir QROM reduction mapping

## Existing theorem

Block, Garreta, Katz, Thaler, Tiwari and Zając, *Fiat-Shamir Security of FRI and
Related SNARKs*, ASIACRYPT 2023, IACR ePrint 2023/1071:

- https://eprint.iacr.org/2023/1071
- https://opencryptology.org/2023/1071

The paper proves Fiat–Shamir security for FRI and batched FRI by establishing
round-by-round (RBR) soundness / knowledge soundness and applying the relevant
Fiat–Shamir-in-the-QROM machinery. It also treats broader correlated protocol
classes and Plonk-like systems under stated hypotheses.

## What this does and does not establish for Sahyadri

The existence of that theorem does **not** automatically prove Sahyadri's
complete authorization protocol secure. SAQAS must instantiate the theorem for
the exact Plonky3 0.8.0 transcript, PCS parameters, AIR, and hiding wrapper.
In particular, this implementation uses `HidingFriPcs` and
`MerkleTreeHidingMmcs`, so the interactive protocol being analyzed must include
the hiding randomizers, salted commitments, and their transcript order.

Required reduction obligations:

1. Identify the exact interactive FRI protocol and show it matches the theorem's
   protocol and adversary interfaces.
2. Give the complete transcript schedule: trace commitment, quotient
   commitments, FRI layer commitments, challenges, openings, and grinding.
3. Prove RBR soundness / knowledge soundness for the actual STARK composition,
   not only the standalone FRI subprotocol.
4. Account for the hiding PCS random codewords and hiding-Merkle leaf salts.
5. State the quantum random-oracle model and distinguish the ideal random oracle
   from the concrete Poseidon2 challenger. A theorem in the QROM does not by
   itself prove that a concrete Poseidon2 transcript hash is a quantum-secure
   random oracle or quantum-indifferentiable.
6. Derive concrete soundness loss for the deployed degree bounds, blowup,
   query count, extension degree, folding schedule, and proof-of-work settings.

## Current implementation parameters

- Goldilocks base field; quadratic extension for FRI challenges.
- Poseidon2 challenger / Merkle hash: width 8, rate 4, digest 4.
- Blowup factor: 8 (`log_blowup = 3`).
- FRI queries: 60.
- Query grinding: 20 bits.
- Hiding Merkle salt: 2 Goldilocks elements per committed leaf.
- Hiding PCS random codewords: 2.

These values are configuration facts, **not** a computed security level. In
particular, no 128-bit post-quantum soundness claim follows merely from the
query count or the salt size. Concrete FRI soundness must be calculated with
the theorem's exact bound and the actual trace/degree parameters.

## Separate concrete-security warning

Block and Tiwari, *On the Concrete Security of Non-interactive FRI*, IACR
ePrint 2024/1161:

- https://eprint.iacr.org/2024/1161

This work compares conjectured and provable concrete bounds for deployed FRI
parameter sets and shows that the two can differ materially. SAQAS must publish
both the provable bound and any conjectured estimate, clearly separated.

## Status

This file records the research mapping and proof obligations. It is not a
completed security reduction, independent audit, or post-quantum security
certification.
'''


def run(cmd: list[str]) -> None:
    print("\n$", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def main() -> int:
    if not (ROOT / "Cargo.toml").is_file() or not TARGET.is_file():
        print("ERROR: run this script from the Sahyadri repository root.", file=sys.stderr)
        return 2

    free_bytes = shutil.disk_usage(ROOT).free
    min_free_bytes = 8 * 1024**3
    if free_bytes < min_free_bytes:
        print(
            f"ERROR: only {free_bytes / 1024**3:.2f} GiB free. "
            "Free at least 8 GiB before patch/build; no files changed.",
            file=sys.stderr,
        )
        return 4

    old = TARGET.read_text()
    required_markers = [
        "pub struct SignaturelessAuthAir",
        "pub fn prove_signatureless_auth(",
        "pub fn verify_signatureless_auth(",
        "const WIDTH: usize = 8;",
    ]
    if not all(marker in old for marker in required_markers):
        print("ERROR: source does not match the expected pre-patch signatureless_auth.rs; no files changed.", file=sys.stderr)
        return 3

    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup = TARGET.with_suffix(f".rs.bak-{stamp}")
    shutil.copy2(TARGET, backup)
    doc_existed = DOC.exists()
    old_doc = DOC.read_bytes() if doc_existed else None

    try:
        TARGET.write_text(RUST_SOURCE)
        DOC.write_text(QROM_DOC)
        run(["rustfmt", str(TARGET)])
        run(["cargo", "check", "-p", "sahyadri-plonky3"])
        run(["cargo", "check", "-p", "sahyadri-consensusprocessor"])
        run(["cargo", "test", "-p", "sahyadri-plonky3", "signatureless_auth", "--", "--nocapture"])
    except subprocess.CalledProcessError as exc:
        print(f"\nBUILD/TEST FAILED (exit {exc.returncode}); restoring original Rust file.", file=sys.stderr)
        shutil.copy2(backup, TARGET)
        if doc_existed:
            DOC.write_bytes(old_doc)
        elif DOC.exists():
            DOC.unlink()
        print(f"Original source restored. Backup retained at: {backup}", file=sys.stderr)
        return exc.returncode or 1
    except Exception as exc:  # fail closed
        print(f"\nPATCH FAILED: {exc}; restoring original Rust file.", file=sys.stderr)
        shutil.copy2(backup, TARGET)
        if doc_existed:
            DOC.write_bytes(old_doc)
        elif DOC.exists():
            DOC.unlink()
        print(f"Original source restored. Backup retained at: {backup}", file=sys.stderr)
        return 1

    print("\nPATCH + cargo check + focused tests completed.")
    print(f"Backup retained at: {backup}")
    print("NOTE: this changes address derivation and proof format to version 2.")
    print("NOTE: QROM theorem mapping is documented; the Sahyadri-specific reduction remains a research obligation.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
