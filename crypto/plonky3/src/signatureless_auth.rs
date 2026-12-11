//! Pure Signatureless STARK Authentication over Goldilocks Poseidon2 (W=8).
//!
//! Proves knowledge of a 512-bit (64-byte) secret `sk` (8 Goldilocks elements) such that:
//!   Row 0: Poseidon2([sk[0..8]])[0..4] == sk_commit[0..4]
//!   Row 1: Poseidon2([DOMAIN_ADDR, sk_commit[0..4], 0, 0, 0])[0..4] == sender_addr[0..4]
//!   Row 2: Poseidon2([DOMAIN_AUTH, sk_commit[0..4], tx_hash[0..3]])[0..4] == auth_tag[0..4]
//!   Row 3: Power-of-2 padding row (repeats Row 2)
//!
//! Zero public keys and zero lattice/asymmetric signatures are exposed on-chain or in mempool.

use bincode::Options;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::poseidon1::GOLDILOCKS_S_BOX_DEGREE;
use p3_goldilocks::{
    GenericPoseidon2LinearLayersGoldilocks, Goldilocks, Poseidon2Goldilocks, GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS,
    GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_matrix::Matrix;
use p3_poseidon2_air::{generate_trace_rows, Poseidon2Air};
use p3_symmetric::Permutation;
use p3_uni_stark::{prove, verify, Proof};
use rand::rngs::Xoshiro256PlusPlus;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};

use crate::config::{Challenger, Dft, MyCompress, MyHash, EF, F};
use crate::smt_stark::poseidon2_batch::{build_round_constants, Poseidon2W8Air};

// ------------------------------------------------------------------
// The authorization prover uses hiding commitments for its trace and FRI layers.
//
// Both the main trace commitment and the FRI commitments use hiding
// Merkle MMCS instances. Each instance has independent OS-seeded RNG.
// The shared Sahyadri STARK configuration remains unchanged.
// ------------------------------------------------------------------

type SignaturelessAuthPacking = <F as p3_field::Field>::Packing;

type SignaturelessAuthValMmcs = p3_merkle_tree::MerkleTreeHidingMmcs<
    SignaturelessAuthPacking,
    SignaturelessAuthPacking,
    MyHash,
    MyCompress,
    rand::rngs::StdRng,
    2,
    4,
    4,
>;

type SignaturelessAuthChallengeMmcs = p3_commit::ExtensionMmcs<F, EF, SignaturelessAuthValMmcs>;

type SignaturelessAuthPcs = p3_fri::HidingFriPcs<F, Dft, SignaturelessAuthValMmcs, SignaturelessAuthChallengeMmcs, rand::rngs::StdRng>;

type SignaturelessAuthStarkConfig = p3_uni_stark::StarkConfig<SignaturelessAuthPcs, EF, Challenger>;

/// Obtain fresh cryptographic randomness from the operating system.
/// Never replace this with a fixed seed or a deterministic test RNG.
fn fresh_signatureless_auth_rng() -> rand::rngs::StdRng {
    let mut os_rng = rand::rngs::SysRng;

    rand::rngs::StdRng::try_from_rng(&mut os_rng).expect("OS entropy is required for signatureless proof hiding")
}

use p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8;

const WIDTH: usize = 8;
const SBOX_DEGREE: u64 = GOLDILOCKS_S_BOX_DEGREE;
const SBOX_REGISTERS: usize = 0;
const HALF_FULL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_HALF_FULL_ROUNDS;
const PARTIAL_ROUNDS: usize = GOLDILOCKS_POSEIDON2_PARTIAL_ROUNDS_8;

const FINAL_POST_OFFSET: usize = WIDTH + HALF_FULL_ROUNDS * WIDTH + PARTIAL_ROUNDS + (HALF_FULL_ROUNDS - 1) * WIDTH;

/// Domain separation constants for address derivation and transaction authorization.

/// Injective encoding of a 32-byte value as eight u32 limbs.
///
/// Every limb is strictly smaller than the Goldilocks modulus, so no
/// modular reduction or information loss occurs.
pub fn bytes32_to_u32_fields(bytes: &[u8; 32]) -> [F; 8] {
    core::array::from_fn(|i| {
        let start = i * 4;
        let limb = u32::from_le_bytes(bytes[start..start + 4].try_into().expect("fixed-size limb"));
        F::from_u64(limb as u64)
    })
}

/// Injective encoding of a 64-byte (512-bit) secret as sixteen u32 limbs.
pub fn bytes64_to_u32_fields(bytes: &[u8; 64]) -> [F; 16] {
    core::array::from_fn(|i| {
        let start = i * 4;
        let limb = u32::from_le_bytes(bytes[start..start + 4].try_into().expect("fixed-size limb"));
        F::from_u64(limb as u64)
    })
}

/// Recover a 32-byte value from its eight canonical u32 field limbs.
pub fn u32_fields_to_bytes32(fields: &[F; 8]) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];

    for (i, field) in fields.iter().enumerate() {
        let value = field.as_canonical_u64();

        if value > u32::MAX as u64 {
            return Err(format!("field limb {i} is outside the u32 range"));
        }

        out[i * 4..(i + 1) * 4].copy_from_slice(&(value as u32).to_le_bytes());
    }

    Ok(out)
}

/// Recover a 64-byte secret from its sixteen canonical u32 field limbs.
pub fn u32_fields_to_bytes64(fields: &[F; 16]) -> Result<[u8; 64], String> {
    let mut out = [0u8; 64];

    for (i, field) in fields.iter().enumerate() {
        let value = field.as_canonical_u64();

        if value > u32::MAX as u64 {
            return Err(format!("field limb {i} is outside the u32 range"));
        }

        out[i * 4..(i + 1) * 4].copy_from_slice(&(value as u32).to_le_bytes());
    }

    Ok(out)
}

/// Sequential stage namespace. Each trace row increments this value by one.
/// All values remain canonical Goldilocks elements.
const AUTH_STAGE_BASE: u64 = 0x5341_4452_0000_0000;

pub const DOMAIN_SK_BLOCK_0: u64 = AUTH_STAGE_BASE;
pub const DOMAIN_SK_BLOCK_1: u64 = AUTH_STAGE_BASE + 1;
pub const DOMAIN_SK_BLOCK_2: u64 = AUTH_STAGE_BASE + 2;
pub const DOMAIN_SK_BLOCK_3: u64 = AUTH_STAGE_BASE + 3;

pub const DOMAIN_ADDR_TAG: u64 = AUTH_STAGE_BASE + 4;

pub const DOMAIN_AUTH_TAG: u64 = AUTH_STAGE_BASE + 5;
pub const DOMAIN_AUTH_BLOCK_1: u64 = AUTH_STAGE_BASE + 6;
pub const DOMAIN_AUTH_BLOCK_2: u64 = AUTH_STAGE_BASE + 7;

pub const DOMAIN_AUTH_PADDING: u64 = AUTH_STAGE_BASE + 8;

pub const NUM_AUTH_PUBLIC_VALUES: usize = 16;
pub const AUTH_TRACE_HEIGHT: usize = 128;

// Machine-readable identity for the currently deployed SAQAS baseline.
// This is a protocol identifier, NOT a claimed NIST security category.
pub const SIGNATURELESS_AUTH_PROFILE_ID: &str =
    "SAQAS-GOLDILOCKS-D2-POSEIDON2-W8-FRI-V2";

pub const SIGNATURELESS_AUTH_FRI_LOG_BLOWUP: usize = 4;
pub const SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN: usize = 0;
pub const SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY: usize = 1;
pub const SIGNATURELESS_AUTH_FRI_NUM_QUERIES: usize = 60;
pub const SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS: usize = 0;
pub const SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS: usize = 20;
pub const SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS: usize = 0;


// SAQAS AIR secret-range witness layout.
// Seven secret words maximum per Poseidon2 input row.
const AUTH_SECRET_WORDS_PER_ROW: usize = 7;
const AUTH_SECRET_BITS_PER_WORD: usize = 32;
const AUTH_SECRET_RANGE_BITS_COLUMNS: usize = AUTH_SECRET_WORDS_PER_ROW * AUTH_SECRET_BITS_PER_WORD;

/// Convert a 32-byte array into 4 canonical Goldilocks field elements.
pub fn bytes32_to_fields(bytes: &[u8; 32]) -> [F; 4] {
    let mut out = [F::ZERO; 4];
    for i in 0..4 {
        let chunk = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        out[i] = F::from_u64(chunk % Goldilocks::ORDER_U64);
    }
    out
}

/// Convert a 64-byte (512-bit) secret key into 8 canonical Goldilocks field elements.
pub fn bytes64_to_fields(bytes: &[u8; 64]) -> [F; 8] {
    let mut out = [F::ZERO; 8];
    for i in 0..8 {
        let chunk = u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap());
        out[i] = F::from_u64(chunk % Goldilocks::ORDER_U64);
    }
    out
}

/// Convert 4 Goldilocks field elements into a canonical 32-byte array.
pub fn fields_to_bytes32(fields: &[F; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..4 {
        let val = fields[i].as_canonical_u64();
        out[i * 8..(i + 1) * 8].copy_from_slice(&val.to_le_bytes());
    }
    out
}

fn native_poseidon2_w8(mut state: [F; WIDTH]) -> [F; WIDTH] {
    let mut rng = Xoshiro256PlusPlus::seed_from_u64(1);
    let perm = Poseidon2Goldilocks::<WIDTH>::new_from_rng_128(&mut rng);
    perm.permute_mut(&mut state);
    state
}

/// Strictly decode four canonical Goldilocks elements from 32 bytes.
///
/// Addresses and auth tags are serialized as four canonical field elements.
/// Reject non-canonical byte encodings instead of reducing modulo p.
fn bytes32_to_canonical_fields(bytes: &[u8; 32]) -> Result<[F; 4], String> {
    let mut out = [F::ZERO; 4];

    for i in 0..4 {
        let start = i * 8;
        let value = u64::from_le_bytes(bytes[start..start + 8].try_into().expect("fixed-size field encoding"));

        if value >= Goldilocks::ORDER_U64 {
            return Err(format!("non-canonical Goldilocks element in byte chunk {i}"));
        }

        out[i] = F::from_u64(value);
    }

    Ok(out)
}

/// Build four chained Poseidon2 permutations absorbing all 16 secret limbs.
///
/// Layout:
/// block 0 = [domain, secret[0..7]]
/// block 1 = [domain, previous_digest[0..4], secret[7..10]]
/// block 2 = [domain, previous_digest[0..4], secret[10..13]]
/// block 3 = [domain, previous_digest[0..4], secret[13..16]]
///
/// The resulting first four state elements are the secret commitment.
fn secret_commitment_rows(sk: &[u8; 64]) -> (Vec<[F; WIDTH]>, [F; WIDTH]) {
    let limbs = bytes64_to_u32_fields(sk);

    let block_domains = [DOMAIN_SK_BLOCK_0, DOMAIN_SK_BLOCK_1, DOMAIN_SK_BLOCK_2, DOMAIN_SK_BLOCK_3];

    let mut rows = Vec::with_capacity(4);

    let mut first = [F::ZERO; WIDTH];
    first[0] = F::from_u64(block_domains[0]);
    first[1..8].copy_from_slice(&limbs[0..7]);

    rows.push(first);
    let mut state = native_poseidon2_w8(first);

    for block in 1..4 {
        let mut row = [F::ZERO; WIDTH];

        row[0] = F::from_u64(block_domains[block]);
        row[1..5].copy_from_slice(&state[0..4]);

        let start = 7 + (block - 1) * 3;
        row[5..8].copy_from_slice(&limbs[start..start + 3]);

        rows.push(row);
        state = native_poseidon2_w8(row);
    }

    (rows, state)
}

fn commit_sk_64(sk: &[u8; 64]) -> [F; 4] {
    let (_, state) = secret_commitment_rows(sk);
    [state[0], state[1], state[2], state[3]]
}

fn address_input_from_commit(commit: &[F; 4]) -> [F; WIDTH] {
    let mut input = [F::ZERO; WIDTH];

    input[0] = F::from_u64(DOMAIN_ADDR_TAG);
    input[1..5].copy_from_slice(commit);

    input
}

fn derive_address_state(sk: &[u8; 64]) -> [F; WIDTH] {
    let commit = commit_sk_64(sk);
    native_poseidon2_w8(address_input_from_commit(&commit))
}

/// Derive the canonical 32-byte address from a 64-byte secret.
pub fn derive_signatureless_address(sk: &[u8; 64]) -> [u8; 32] {
    let state = derive_address_state(sk);

    fields_to_bytes32(&[state[0], state[1], state[2], state[3]])
}

/// Build three chained authorization permutations.
///
/// Every one of the eight transaction u32 limbs is absorbed:
/// block 0 = [domain, sender[0..4], tx[0..3]]
/// block 1 = [domain, previous_digest[0..4], tx[3..6]]
/// block 2 = [domain, previous_digest[0..4], tx[6..8], zero]
fn authorization_rows(address_state: &[F; WIDTH], tx_hash: &[u8; 32]) -> ([[F; WIDTH]; 3], [F; WIDTH]) {
    let tx = bytes32_to_u32_fields(tx_hash);
    let mut rows = [[F::ZERO; WIDTH]; 3];

    rows[0][0] = F::from_u64(DOMAIN_AUTH_TAG);
    rows[0][1..5].copy_from_slice(&address_state[0..4]);
    rows[0][5..8].copy_from_slice(&tx[0..3]);

    let mut state = native_poseidon2_w8(rows[0]);

    rows[1][0] = F::from_u64(DOMAIN_AUTH_BLOCK_1);
    rows[1][1..5].copy_from_slice(&state[0..4]);
    rows[1][5..8].copy_from_slice(&tx[3..6]);

    state = native_poseidon2_w8(rows[1]);

    rows[2][0] = F::from_u64(DOMAIN_AUTH_BLOCK_2);
    rows[2][1..5].copy_from_slice(&state[0..4]);
    rows[2][5..7].copy_from_slice(&tx[6..8]);
    rows[2][7] = F::ZERO;

    state = native_poseidon2_w8(rows[2]);

    (rows, state)
}

/// Compute the transaction authorization tag.
///
/// This tag binds the complete transaction hash and derived sender address.
pub fn compute_auth_tag(sk: &[u8; 64], tx_hash: &[u8; 32]) -> [u8; 32] {
    let address_state = derive_address_state(sk);
    let (_, auth_state) = authorization_rows(&address_state, tx_hash);

    fields_to_bytes32(&[auth_state[0], auth_state[1], auth_state[2], auth_state[3]])
}

/// Construct the eight authentication permutations and 120 valid padding
/// permutations. Padding is chained to the preceding Poseidon2 output.
fn build_authentication_trace_inputs(sk: &[u8; 64], tx_hash: &[u8; 32]) -> Vec<[F; WIDTH]> {
    let (mut rows, commit_state) = secret_commitment_rows(sk);

    let commit = [commit_state[0], commit_state[1], commit_state[2], commit_state[3]];

    let address_row = address_input_from_commit(&commit);
    let address_state = native_poseidon2_w8(address_row);
    rows.push(address_row);

    let (auth_rows, mut padding_state) = authorization_rows(&address_state, tx_hash);

    rows.extend(auth_rows);

    assert_eq!(rows.len(), 8, "authentication trace must contain exactly eight active stages");

    while rows.len() < AUTH_TRACE_HEIGHT {
        let mut row = [F::ZERO; WIDTH];

        row[0] = F::from_u64(DOMAIN_AUTH_PADDING);
        row[1..5].copy_from_slice(&padding_state[0..4]);

        rows.push(row);
        padding_state = native_poseidon2_w8(row);
    }

    rows
}

/// STARK AIR enforcing 512-bit secret preimage ownership and transaction hash binding.
pub struct SignaturelessAuthAir {
    inner: Poseidon2W8Air,
}

impl SignaturelessAuthAir {
    pub fn new() -> Self {
        Self { inner: Poseidon2Air::new(build_round_constants()) }
    }
}

impl Default for SignaturelessAuthAir {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct Poseidon2PrefixWindow<W> {
    inner: W,
    width: usize,
}

impl<T, W> p3_air::WindowAccess<T> for Poseidon2PrefixWindow<W>
where
    W: p3_air::WindowAccess<T>,
{
    fn current_slice(&self) -> &[T] {
        let row = p3_air::WindowAccess::current_slice(&self.inner);
        &row[..self.width]
    }

    fn next_slice(&self) -> &[T] {
        let row = p3_air::WindowAccess::next_slice(&self.inner);
        &row[..self.width]
    }
}

struct Poseidon2PrefixBuilder<'a, AB: p3_air::AirBuilder> {
    inner: &'a mut AB,
    width: usize,
}

impl<'a, AB: p3_air::AirBuilder> p3_air::AirBuilder for Poseidon2PrefixBuilder<'a, AB> {
    type F = AB::F;
    type Expr = AB::Expr;
    type Var = AB::Var;
    type PreprocessedWindow = AB::PreprocessedWindow;
    type MainWindow = Poseidon2PrefixWindow<AB::MainWindow>;
    type PublicVar = AB::PublicVar;
    type PeriodicVar = AB::PeriodicVar;

    const WINDOW: usize = AB::WINDOW;

    fn main(&self) -> Self::MainWindow {
        Poseidon2PrefixWindow { inner: p3_air::AirBuilder::main(self.inner), width: self.width }
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        p3_air::AirBuilder::preprocessed(self.inner)
    }

    fn is_first_row(&self) -> Self::Expr {
        p3_air::AirBuilder::is_first_row(self.inner)
    }

    fn is_last_row(&self) -> Self::Expr {
        p3_air::AirBuilder::is_last_row(self.inner)
    }

    fn is_transition(&self) -> Self::Expr {
        p3_air::AirBuilder::is_transition(self.inner)
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, value: I) {
        p3_air::AirBuilder::assert_zero(self.inner, value);
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        p3_air::AirBuilder::public_values(self.inner)
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        p3_air::AirBuilder::periodic_values(self.inner)
    }
}

impl BaseAir<F> for SignaturelessAuthAir {
    fn width(&self) -> usize {
        <Poseidon2W8Air as BaseAir<F>>::width(&self.inner) + AUTH_SECRET_RANGE_BITS_COLUMNS
    }

    fn num_public_values(&self) -> usize {
        NUM_AUTH_PUBLIC_VALUES
    }
}

/// Returns a selector that is non-zero only for `target` among the
/// nine permitted stage tags.
///
/// The stage-transition constraints below inductively restrict stage values
/// to this nine-element set. Therefore this polynomial acts as a stage gate.
fn auth_stage_selector<AB>(stage: AB::Expr, target: usize) -> AB::Expr
where
    AB: AirBuilder<F = F>,
{
    const TAGS: [u64; 9] = [
        DOMAIN_SK_BLOCK_0,
        DOMAIN_SK_BLOCK_1,
        DOMAIN_SK_BLOCK_2,
        DOMAIN_SK_BLOCK_3,
        DOMAIN_ADDR_TAG,
        DOMAIN_AUTH_TAG,
        DOMAIN_AUTH_BLOCK_1,
        DOMAIN_AUTH_BLOCK_2,
        DOMAIN_AUTH_PADDING,
    ];

    assert!(target < TAGS.len());

    let mut selector = AB::Expr::ONE;

    for (index, tag) in TAGS.iter().enumerate() {
        if index != target {
            selector = selector * (stage.clone() - AB::Expr::from_u64(*tag));
        }
    }

    selector
}

impl<AB> Air<AB> for SignaturelessAuthAir
where
    AB: AirBuilder<F = F>,
{
    fn eval(&self, builder: &mut AB) {
        // Every row must be a valid Poseidon2 W8 permutation.
        {
            let mut poseidon_builder =
                Poseidon2PrefixBuilder { inner: builder, width: <Poseidon2W8Air as BaseAir<F>>::width(&self.inner) };

            <Poseidon2W8Air as Air<Poseidon2PrefixBuilder<'_, AB>>>::eval(&self.inner, &mut poseidon_builder);
        }

        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();

        let mut pv: Vec<AB::Expr> = Vec::with_capacity(NUM_AUTH_PUBLIC_VALUES);

        for i in 0..NUM_AUTH_PUBLIC_VALUES {
            pv.push(builder.public_values()[i].into());
        }

        let stage: AB::Expr = local[0].clone().into();

        // ----------------------------------------------------
        // SAQAS secret range constraints.
        //
        // Secret block 0:
        //   state[1..8] = secret limbs 0..7
        //
        // Secret blocks 1..3:
        //   state[5..8] = secret limbs 7..16
        //
        // Every limb is reconstructed from 32 Boolean witnesses.
        // ----------------------------------------------------

        let secret_bits_start = <Poseidon2W8Air as BaseAir<F>>::width(&self.inner);

        let secret_stage_0 = auth_stage_selector::<AB>(stage.clone(), 0);
        let secret_stage_1 = auth_stage_selector::<AB>(stage.clone(), 1);
        let secret_stage_2 = auth_stage_selector::<AB>(stage.clone(), 2);
        let secret_stage_3 = auth_stage_selector::<AB>(stage.clone(), 3);

        macro_rules! constrain_secret_word {
            ($selector:expr, $slot:expr, $state_col:expr) => {{
                let selector = ($selector).clone();
                let mut reconstructed = AB::Expr::from_u64(0);

                for bit_index in 0..AUTH_SECRET_BITS_PER_WORD {
                    let witness_index = secret_bits_start + (($slot) * AUTH_SECRET_BITS_PER_WORD) + bit_index;

                    let bit: AB::Expr = local[witness_index].clone().into();

                    // Booleanity: b * (b - 1) = 0.
                    builder.when(selector.clone()).assert_zero(bit.clone() * (bit.clone() - AB::Expr::ONE));

                    reconstructed = reconstructed + bit * AB::Expr::from_u64(1u64 << bit_index);
                }

                // Bind all 32 bits to the actual Poseidon input limb.
                builder.when(selector).assert_zero(local[$state_col].clone().into() - reconstructed);
            }};
        }

        // Block 0 carries seven u32 secret limbs.
        for slot in 0..7 {
            constrain_secret_word!(secret_stage_0, slot, 1 + slot);
        }

        // Blocks 1, 2 and 3 each carry three u32 secret limbs.
        for slot in 0..3 {
            constrain_secret_word!(secret_stage_1, slot, 5 + slot);

            constrain_secret_word!(secret_stage_2, slot, 5 + slot);

            constrain_secret_word!(secret_stage_3, slot, 5 + slot);
        }

        // Unused witness slots in blocks 1..3 must be zero.
        for slot in 3..AUTH_SECRET_WORDS_PER_ROW {
            for bit_index in 0..AUTH_SECRET_BITS_PER_WORD {
                let index = secret_bits_start + slot * AUTH_SECRET_BITS_PER_WORD + bit_index;

                builder.when(secret_stage_1.clone()).assert_zero(local[index].clone());

                builder.when(secret_stage_2.clone()).assert_zero(local[index].clone());

                builder.when(secret_stage_3.clone()).assert_zero(local[index].clone());
            }
        }

        // All appended secret witness bits must be zero outside
        // the four secret commitment stages.
        for target_stage in 4..=8 {
            let selector = auth_stage_selector::<AB>(stage.clone(), target_stage);

            for slot in 0..AUTH_SECRET_WORDS_PER_ROW {
                for bit_index in 0..AUTH_SECRET_BITS_PER_WORD {
                    let index = secret_bits_start + slot * AUTH_SECRET_BITS_PER_WORD + bit_index;

                    builder.when(selector.clone()).assert_zero(local[index].clone());
                }
            }
        }

        let padding_tag = AB::Expr::from_u64(DOMAIN_AUTH_PADDING);

        // First row starts at secret block zero.
        builder.when_first_row().assert_eq(stage.clone(), AB::Expr::from_u64(DOMAIN_SK_BLOCK_0));

        // Final row is in the padding stage.
        builder.when_last_row().assert_eq(stage.clone(), padding_tag.clone());

        // Stages 0..7 advance by one.
        // Stage 8 remains stage 8 for all remaining padding rows.
        let next_stage: AB::Expr = next[0].clone().into();

        let non_padding = stage.clone() - padding_tag.clone();

        let increment_error = next_stage.clone() - stage.clone() - AB::Expr::ONE;

        builder.when_transition().assert_zero(non_padding * increment_error);

        // Padding-stage self-loop is a transition constraint.
        // Do not apply it on the final row, whose next-row window may wrap
        // around to the first trace row.
        let padding_transition_selector = auth_stage_selector::<AB>(stage.clone(), 8) * builder.is_transition();

        builder.when(padding_transition_selector).assert_eq(next_stage, padding_tag.clone());

        // Every permutation after the first absorbs the first four
        // elements of the previous Poseidon2 output.
        for k in 0..4 {
            builder.when_transition().assert_eq(next[1 + k].clone(), local[FINAL_POST_OFFSET + k].clone());
        }

        // Stage 4: derive and bind the public sender address.
        let address_selector = auth_stage_selector::<AB>(stage.clone(), 4);

        for k in 0..4 {
            builder.when(address_selector.clone()).assert_eq(local[FINAL_POST_OFFSET + k].clone(), pv[k].clone());
        }

        for k in 0..3 {
            builder.when(address_selector.clone()).assert_zero(local[5 + k].clone());
        }

        // Stage 5: bind transaction limbs 0, 1, 2.
        let tx_selector_0 = auth_stage_selector::<AB>(stage.clone(), 5);

        for k in 0..3 {
            builder.when(tx_selector_0.clone()).assert_eq(local[5 + k].clone(), pv[4 + k].clone());
        }

        // Stage 6: bind transaction limbs 3, 4, 5.
        let tx_selector_1 = auth_stage_selector::<AB>(stage.clone(), 6);

        for k in 0..3 {
            builder.when(tx_selector_1.clone()).assert_eq(local[5 + k].clone(), pv[7 + k].clone());
        }

        // Stage 7: bind the final two transaction limbs.
        let tx_selector_2 = auth_stage_selector::<AB>(stage.clone(), 7);

        builder.when(tx_selector_2.clone()).assert_eq(local[5].clone(), pv[10].clone());

        builder.when(tx_selector_2.clone()).assert_eq(local[6].clone(), pv[11].clone());

        builder.when(tx_selector_2.clone()).assert_zero(local[7].clone());

        // Stage 7 output is the public authorization tag.
        for k in 0..4 {
            builder.when(tx_selector_2.clone()).assert_eq(local[FINAL_POST_OFFSET + k].clone(), pv[12 + k].clone());
        }

        // Every padding permutation has a zero suffix.
        let padding_selector = auth_stage_selector::<AB>(stage.clone(), 8);

        for k in 0..3 {
            builder.when(padding_selector.clone()).assert_zero(local[5 + k].clone());
        }
    }
}

/// Proof envelope used by the signatureless authorization protocol.
///
/// The magic value and format version prevent incompatible proof encodings
/// from being interpreted as valid authorization proofs.
pub const SIGNATURELESS_AUTH_PROOF_MAGIC: [u8; 8] = *b"SAQASV2\0";
pub const SIGNATURELESS_AUTH_PROOF_VERSION: u16 = 2;

/// Maximum serialized inner STARK proof accepted by SAQAS V2.
/// This is a transport/resource bound, not a cryptographic parameter.
pub const MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES: usize = 4 * 1024 * 1024;

/// Outer Bincode envelope allowance: inner proof plus fixed metadata
/// and length-prefix overhead.
pub const MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES: usize = MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES + 64;

/// Serialized signatureless transaction authorization bundle.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignaturelessAuthProof {
    pub format_magic: [u8; 8],
    pub format_version: u16,
    pub auth_tag: [u8; 32],
    pub stark_proof_bytes: Vec<u8>,
}

/// Validate the in-memory SAQAS envelope before proof deserialization.
fn validate_signatureless_auth_envelope(proof: &SignaturelessAuthProof) -> Result<(), String> {
    if proof.format_magic != SIGNATURELESS_AUTH_PROOF_MAGIC {
        return Err("Invalid signatureless proof magic".into());
    }

    if proof.format_version != SIGNATURELESS_AUTH_PROOF_VERSION {
        return Err("Unsupported signatureless proof version".into());
    }

    if proof.stark_proof_bytes.is_empty() {
        return Err("Empty signatureless STARK proof".into());
    }

    if proof.stark_proof_bytes.len() > MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES {
        return Err(format!("Signatureless STARK proof exceeds {} byte limit", MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES));
    }

    Ok(())
}

/// Encode an authorization proof using the protocol's canonical Bincode settings.
///
/// This is the encoding that wallets and transaction builders should use
/// when placing an authorization proof into a transaction.
pub fn encode_signatureless_auth_proof(proof: &SignaturelessAuthProof) -> Result<Vec<u8>, String> {
    validate_signatureless_auth_envelope(proof)?;

    let encoded = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES as u64)
        .serialize(proof)
        .map_err(|e| format!("Failed to encode signatureless proof envelope: {}", e))?;

    if encoded.len() > MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES {
        return Err(format!("Encoded signatureless proof envelope exceeds {} byte limit", MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES));
    }

    Ok(encoded)
}

/// Decode the outer transaction envelope with bounded allocation/read budget.
///
/// The options deliberately match Bincode 1.x free-function encoding:
/// fixed-width integers and little-endian values. Trailing bytes are rejected.
pub fn decode_signatureless_auth_proof(bytes: &[u8]) -> Result<SignaturelessAuthProof, String> {
    if bytes.is_empty() {
        return Err("Empty signatureless proof envelope".into());
    }

    if bytes.len() > MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES {
        return Err(format!("Signatureless proof envelope exceeds {} byte limit", MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES));
    }

    let decoded: SignaturelessAuthProof = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|e| format!("Invalid bounded signatureless proof envelope: {}", e))?;

    validate_signatureless_auth_envelope(&decoded)?;

    Ok(decoded)
}

/// Deserialize the inner STARK proof under an independent byte budget.
fn deserialize_signatureless_stark_proof(bytes: &[u8]) -> Result<Proof<SignaturelessAuthStarkConfig>, String> {
    if bytes.is_empty() {
        return Err("Empty inner STARK proof".into());
    }

    if bytes.len() > MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES {
        return Err(format!("Inner STARK proof exceeds {} byte limit", MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES));
    }

    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|e| format!("Invalid bounded STARK proof encoding: {}", e))
}

fn build_public_values(sender_addr: &[u8; 32], tx_hash: &[u8; 32], auth_tag: &[u8; 32]) -> Result<Vec<F>, String> {
    let addr_f = bytes32_to_canonical_fields(sender_addr)?;
    let tx_f = bytes32_to_u32_fields(tx_hash);
    let tag_f = bytes32_to_canonical_fields(auth_tag)?;

    let mut pv = Vec::with_capacity(NUM_AUTH_PUBLIC_VALUES);

    pv.extend_from_slice(&addr_f);
    pv.extend_from_slice(&tx_f);
    pv.extend_from_slice(&tag_f);

    debug_assert_eq!(pv.len(), NUM_AUTH_PUBLIC_VALUES);

    Ok(pv)
}

/// Dedicated signatureless STARK configuration.
///
/// This keeps the shared Sahyadri config untouched. The larger blowup
/// accommodates the stage-selector constraints in this AIR.
fn build_signatureless_stark_config() -> SignaturelessAuthStarkConfig {
    let input_perm = fixed_goldilocks_poseidon2_8();

    let fri_perm = fixed_goldilocks_poseidon2_8();

    let challenger_perm = fixed_goldilocks_poseidon2_8();

    // Main trace commitment: its own hiding Merkle tree and RNG.
    let input_mmcs =
        SignaturelessAuthValMmcs::new(MyHash::new(input_perm.clone()), MyCompress::new(input_perm), 0, fresh_signatureless_auth_rng());

    // FRI commitments: separate hiding Merkle tree and RNG.
    let fri_base_mmcs =
        SignaturelessAuthValMmcs::new(MyHash::new(fri_perm.clone()), MyCompress::new(fri_perm), 0, fresh_signatureless_auth_rng());

    let fri_challenge_mmcs = SignaturelessAuthChallengeMmcs::new(fri_base_mmcs);

    // Conservative hiding budget:
    // 2 * (60 queries + 2 extension dimensions * 2 trace openings)
    // = 128, exactly matching AUTH_TRACE_HEIGHT.
    let fri_params = p3_fri::FriParameters {
        log_blowup: SIGNATURELESS_AUTH_FRI_LOG_BLOWUP,
        log_final_poly_len: SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY,
        num_queries: SIGNATURELESS_AUTH_FRI_NUM_QUERIES,
        commit_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS,
        query_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS,
        batch_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS,
        mmcs: fri_challenge_mmcs,
    };

    let pcs = SignaturelessAuthPcs::new(Dft::default(), input_mmcs, fri_params, 2, fresh_signatureless_auth_rng());

    let challenger = Challenger::new(challenger_perm);

    SignaturelessAuthStarkConfig::new(pcs, challenger)
}

/// Append 224 bit witnesses to each authentication trace row.
///
/// The first four rows contain all sixteen secret limbs:
/// row 0: seven limbs at state columns 1..7
/// row 1: three limbs at state columns 5..7
/// row 2: three limbs at state columns 5..7
/// row 3: three limbs at state columns 5..7
///
/// All remaining rows receive zero witness columns.
fn append_secret_range_witnesses(base_trace: RowMajorMatrix<F>, sk: &[u8; 64]) -> Result<RowMajorMatrix<F>, String> {
    if base_trace.height() != AUTH_TRACE_HEIGHT {
        return Err(format!("unexpected auth trace height: {}", base_trace.height()));
    }

    let base_width = base_trace.width();
    let augmented_width = base_width + AUTH_SECRET_RANGE_BITS_COLUMNS;

    let mut words = [0u32; 16];

    for (index, word) in words.iter_mut().enumerate() {
        let offset = index * 4;

        *word = u32::from_le_bytes(sk[offset..offset + 4].try_into().map_err(|_| "invalid secret limb")?);
    }

    let mut values = Vec::with_capacity(base_trace.height() * augmented_width);

    for row_index in 0..base_trace.height() {
        let row = base_trace.row_slice(row_index).ok_or_else(|| "missing base trace row".to_string())?;

        values.extend_from_slice(&*row);

        for slot in 0..AUTH_SECRET_WORDS_PER_ROW {
            let word = match row_index {
                0 => words[slot],
                1..=3 if slot < 3 => words[7 + (row_index - 1) * 3 + slot],
                _ => 0,
            };

            for bit_index in 0..AUTH_SECRET_BITS_PER_WORD {
                let bit = (word >> bit_index) & 1;
                values.push(F::from_u64(bit as u64));
            }
        }
    }

    Ok(RowMajorMatrix::new(values, augmented_width))
}

/// Generate a STARK proof authorizing `tx_hash` for `sender_addr` using 64-byte secret `sk`.
pub fn prove_signatureless_auth(sk: &[u8; 64], sender_addr: &[u8; 32], tx_hash: &[u8; 32]) -> Result<SignaturelessAuthProof, String> {
    let derived = derive_signatureless_address(sk);
    if &derived != sender_addr {
        return Err("Secret key does not match sender_addr".into());
    }

    let auth_tag = compute_auth_tag(sk, tx_hash);

    let trace_inputs = build_authentication_trace_inputs(sk, tx_hash);

    if trace_inputs.len() != AUTH_TRACE_HEIGHT {
        return Err(format!("Invalid authentication trace height: {}", trace_inputs.len()));
    }

    let constants = build_round_constants();

    let base_trace: RowMajorMatrix<F> = generate_trace_rows::<
        F,
        GenericPoseidon2LinearLayersGoldilocks,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >(trace_inputs, &constants, 0);

    let trace = append_secret_range_witnesses(base_trace, sk)?;

    let pv = build_public_values(sender_addr, tx_hash, &auth_tag)?;
    let config = build_signatureless_stark_config();
    let air = SignaturelessAuthAir::new();
    let proof: Proof<SignaturelessAuthStarkConfig> =
        prove(&config, &air, trace, &pv).map_err(|e| format!("STARK auth proving failed: {:?}", e))?;

    let stark_proof_bytes = bincode::serialize(&proof).map_err(|e| format!("Failed to serialize auth proof: {}", e))?;

    if stark_proof_bytes.is_empty() {
        return Err("Generated empty signatureless STARK proof".into());
    }

    if stark_proof_bytes.len() > MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES {
        return Err(format!(
            "Generated STARK proof exceeds {} byte limit: {}",
            MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES,
            stark_proof_bytes.len()
        ));
    }

    Ok(SignaturelessAuthProof {
        format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
        format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
        auth_tag,
        stark_proof_bytes,
    })
}

/// Verify a signatureless STARK authorization proof against `sender_addr` and `tx_hash`.
pub fn verify_signatureless_auth(
    sender_addr: &[u8; 32],
    tx_hash: &[u8; 32],
    auth_proof: &SignaturelessAuthProof,
) -> Result<(), String> {
    validate_signatureless_auth_envelope(auth_proof)?;

    let proof = deserialize_signatureless_stark_proof(&auth_proof.stark_proof_bytes)?;

    let pv = build_public_values(sender_addr, tx_hash, &auth_proof.auth_tag)?;
    let config = build_signatureless_stark_config();
    let air = SignaturelessAuthAir::new();

    verify(&config, &air, &proof, &pv).map_err(|e| format!("Signatureless STARK verification failed: {:?}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_named_signatureless_profile_parameters() {
        assert_eq!(
            SIGNATURELESS_AUTH_PROFILE_ID,
            "SAQAS-GOLDILOCKS-D2-POSEIDON2-W8-FRI-V2"
        );
        assert_eq!(AUTH_TRACE_HEIGHT, 128);
        assert_eq!(NUM_AUTH_PUBLIC_VALUES, 16);
        assert_eq!(SIGNATURELESS_AUTH_FRI_LOG_BLOWUP, 4);
        assert_eq!(SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN, 0);
        assert_eq!(SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY, 1);
        assert_eq!(SIGNATURELESS_AUTH_FRI_NUM_QUERIES, 60);
        assert_eq!(SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS, 0);
        assert_eq!(SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS, 20);
        assert_eq!(SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS, 0);
    }

    #[test]
    fn test_injective_u32_encoding_roundtrips() {
        let secret = core::array::from_fn::<_, 64, _>(|i| (i as u8).wrapping_mul(37).wrapping_add(11));

        let tx_hash = core::array::from_fn::<_, 32, _>(|i| (i as u8).wrapping_mul(19).wrapping_add(7));

        let secret_fields = bytes64_to_u32_fields(&secret);
        let tx_fields = bytes32_to_u32_fields(&tx_hash);

        assert_eq!(u32_fields_to_bytes64(&secret_fields).unwrap(), secret);
        assert_eq!(u32_fields_to_bytes32(&tx_fields).unwrap(), tx_hash);
    }

    #[test]
    fn test_injective_encoding_distinguishes_last_bytes() {
        let mut secret_a = [0u8; 64];
        let mut secret_b = secret_a;
        secret_b[63] = 1;

        assert_ne!(bytes64_to_u32_fields(&secret_a), bytes64_to_u32_fields(&secret_b));

        let tx_a = [0u8; 32];
        let mut tx_b = tx_a;
        tx_b[31] = 1;

        assert_ne!(bytes32_to_u32_fields(&tx_a), bytes32_to_u32_fields(&tx_b));

        secret_a[0] = 1;
        assert_ne!(bytes64_to_u32_fields(&secret_a), bytes64_to_u32_fields(&secret_b));
    }

    #[test]
    fn test_trace_stage_order_and_all_input_limbs() {
        let sk = [0x41u8; 64];
        let tx = core::array::from_fn::<_, 32, _>(|i| (i as u8).wrapping_mul(13).wrapping_add(9));

        let secret = bytes64_to_u32_fields(&sk);
        let transaction = bytes32_to_u32_fields(&tx);

        let rows = build_authentication_trace_inputs(&sk, &tx);

        assert_eq!(rows.len(), AUTH_TRACE_HEIGHT);

        for i in 0..AUTH_TRACE_HEIGHT {
            let expected_stage = AUTH_STAGE_BASE + (i.min(8) as u64);
            assert_eq!(rows[i][0], F::from_u64(expected_stage), "incorrect stage tag at row {i}");
        }

        // All sixteen secret limbs enter the four secret stages.
        assert_eq!(&rows[0][1..8], &secret[0..7]);
        assert_eq!(&rows[1][5..8], &secret[7..10]);
        assert_eq!(&rows[2][5..8], &secret[10..13]);
        assert_eq!(&rows[3][5..8], &secret[13..16]);

        // All eight transaction limbs enter the three auth stages.
        assert_eq!(&rows[5][5..8], &transaction[0..3]);
        assert_eq!(&rows[6][5..8], &transaction[3..6]);
        assert_eq!(&rows[7][5..7], &transaction[6..8]);
    }

    #[test]
    fn test_u32_decoder_rejects_non_u32_field() {
        let mut fields = [F::ZERO; 8];
        fields[7] = F::from_u64(u32::MAX as u64 + 1);

        assert!(u32_fields_to_bytes32(&fields).is_err());
    }

    #[test]
    fn test_valid_signatureless_auth_roundtrip() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];

        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("proving should succeed");
        assert!(verify_signatureless_auth(&addr, &tx_hash, &proof).is_ok());
    }

    #[test]
    fn test_rejects_wrong_secret_key() {
        let sk_owner = [0x11u8; 64];
        let sk_attacker = [0x22u8; 64];
        let addr_owner = derive_signatureless_address(&sk_owner);
        let tx_hash = [0x55u8; 32];

        assert!(prove_signatureless_auth(&sk_attacker, &addr_owner, &tx_hash).is_err());
    }

    #[test]
    fn test_rejects_tampered_tx_hash() {
        let sk = [0x33u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x77u8; 32];
        let mut tampered_tx_hash = tx_hash;
        tampered_tx_hash[0] ^= 0x01;

        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).unwrap();
        assert!(verify_signatureless_auth(&addr, &tampered_tx_hash, &proof).is_err());
    }

    #[test]
    fn test_rejects_tampered_last_transaction_byte() {
        let sk = [0x61u8; 64];
        let addr = derive_signatureless_address(&sk);

        let tx_hash = [0xA5u8; 32];
        let mut tampered = tx_hash;
        tampered[31] ^= 0x80;

        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("proof generation should succeed");

        assert!(verify_signatureless_auth(&addr, &tampered, &proof).is_err(), "the final transaction byte must be bound by the proof");
    }

    #[test]
    fn test_rejects_cross_account_replay() {
        let sk1 = [0xAAu8; 64];
        let sk2 = [0xBBu8; 64];
        let addr1 = derive_signatureless_address(&sk1);
        let addr2 = derive_signatureless_address(&sk2);
        let tx_hash = [0xCCu8; 32];

        let proof = prove_signatureless_auth(&sk1, &addr1, &tx_hash).unwrap();
        assert!(verify_signatureless_auth(&addr2, &tx_hash, &proof).is_err());
    }

    fn assert_malformed_secret_witness_rejected(replacement: F) {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];
        let auth_tag = compute_auth_tag(&sk, &tx_hash);

        let inputs = build_authentication_trace_inputs(&sk, &tx_hash);

        let constants = build_round_constants();

        let base_trace = generate_trace_rows::<
            F,
            GenericPoseidon2LinearLayersGoldilocks,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >(inputs, &constants, 0);

        let trace = append_secret_range_witnesses(base_trace, &sk).expect("valid witness construction");

        let width = trace.width();
        let height = trace.height();
        let bits_start = width - AUTH_SECRET_RANGE_BITS_COLUMNS;

        let mut values = Vec::with_capacity(width * height);

        for row_index in 0..height {
            let row = trace.row_slice(row_index).expect("trace row").to_vec();

            let mut row = row;

            // First bit of the first secret limb.
            if row_index == 0 {
                row[bits_start] = replacement;
            }

            values.extend_from_slice(&row);
        }

        let malformed_trace = RowMajorMatrix::new(values, width);

        let public_values = build_public_values(&addr, &tx_hash, &auth_tag).expect("valid public values");

        let config = build_signatureless_stark_config();
        let air = SignaturelessAuthAir::new();

        // A malformed witness may be rejected by the prover itself.
        // If a proof is produced, the verifier must reject it.
        // Plonky3 may panic in debug builds when its constraint
        // checker finds an invalid witness. Treat only an explicit
        // constraint-failure panic as successful rejection.
        let prove_result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&config, &air, malformed_trace, &public_values)));

        let panic_is_constraint_failure = |payload: &(dyn std::any::Any + Send)| -> bool {
            let message =
                payload.downcast_ref::<String>().map(|s| s.as_str()).or_else(|| payload.downcast_ref::<&str>().copied()).unwrap_or("");

            message.contains("constraints not satisfied")
        };

        match prove_result {
            // Debug constraint checker rejected the malformed trace.
            Err(payload) => {
                assert!(panic_is_constraint_failure(payload.as_ref()), "unexpected panic while proving malformed witness");
            }

            // Prover returned an ordinary rejection.
            Ok(Err(_)) => {}

            // If proving succeeds, verification must reject it.
            Ok(Ok(proof)) => {
                let verify_result =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify(&config, &air, &proof, &public_values)));

                match verify_result {
                    Err(payload) => {
                        assert!(panic_is_constraint_failure(payload.as_ref()), "unexpected panic while verifying malformed witness");
                    }
                    Ok(Err(_)) => {}
                    Ok(Ok(())) => {
                        panic!("malformed secret range witness was accepted");
                    }
                }
            }
        }
    }

    #[test]
    fn test_air_rejects_non_boolean_secret_witness_bit() {
        assert_malformed_secret_witness_rejected(F::from_u64(2));
    }

    #[test]
    fn test_air_rejects_boolean_but_incorrect_secret_witness() {
        // For [0x42; 64], the first secret limb's least-significant bit is 0.
        // Replacing it with 1 preserves Booleanity but breaks reconstruction.
        assert_malformed_secret_witness_rejected(F::ONE);
    }

    #[test]
    fn test_rejects_tampered_sender_address() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];

        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("valid proof");

        let mut tampered_addr = addr;
        tampered_addr[0] ^= 1;

        assert!(verify_signatureless_auth(&tampered_addr, &tx_hash, &proof).is_err(), "proof must be bound to the sender address");
    }

    #[test]
    fn test_rejects_tampered_middle_transaction_byte() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];

        let proof = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("valid proof");

        let mut tampered_tx = tx_hash;
        tampered_tx[16] ^= 1;

        assert!(verify_signatureless_auth(&addr, &tampered_tx, &proof).is_err(), "proof must bind middle transaction bytes");
    }

    #[test]
    fn test_repeated_proofs_use_fresh_hiding_randomness() {
        let sk = [0x42u8; 64];
        let addr = derive_signatureless_address(&sk);
        let tx_hash = [0x99u8; 32];

        let first = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("first proof should succeed");

        let second = prove_signatureless_auth(&sk, &addr, &tx_hash).expect("second proof should succeed");

        assert_eq!(first.format_magic, SIGNATURELESS_AUTH_PROOF_MAGIC);
        assert_eq!(second.format_magic, SIGNATURELESS_AUTH_PROOF_MAGIC);

        assert_eq!(first.format_version, SIGNATURELESS_AUTH_PROOF_VERSION);
        assert_eq!(second.format_version, SIGNATURELESS_AUTH_PROOF_VERSION);

        // The public deterministic authorization tag stays the same.
        assert_eq!(first.auth_tag, second.auth_tag);

        eprintln!("SAQAS_MEASURED_PROOF_BYTES={}", first.stark_proof_bytes.len());

        // Fresh hiding randomness must change the serialized proof.
        assert_ne!(
            first.stark_proof_bytes, second.stark_proof_bytes,
            "repeated proofs unexpectedly reused identical proof randomness"
        );

        assert!(verify_signatureless_auth(&addr, &tx_hash, &first).is_ok());
        assert!(verify_signatureless_auth(&addr, &tx_hash, &second).is_ok());

        let mut downgraded = first.clone();
        downgraded.format_version = 1;

        assert!(verify_signatureless_auth(&addr, &tx_hash, &downgraded).is_err(), "old proof version must be rejected");
    }

    #[test]
    fn test_bounded_envelope_roundtrip_and_trailing_rejection() {
        let sample = SignaturelessAuthProof {
            format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
            format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
            auth_tag: [0x35; 32],
            stark_proof_bytes: vec![1, 2, 3, 4],
        };

        let encoded = encode_signatureless_auth_proof(&sample).expect("canonical envelope encoding");

        let decoded = decode_signatureless_auth_proof(&encoded).expect("canonical V2 envelope should decode");

        assert_eq!(decoded, sample);

        let mut trailing = encoded;
        trailing.push(0);

        assert!(decode_signatureless_auth_proof(&trailing).is_err(), "trailing envelope bytes must be rejected");
    }

    #[test]
    fn test_rejects_wrong_magic_and_version() {
        let base = SignaturelessAuthProof {
            format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
            format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
            auth_tag: [0x35; 32],
            stark_proof_bytes: vec![1, 2, 3, 4],
        };

        let mut bad_magic = base.clone();
        bad_magic.format_magic[0] ^= 1;

        let bad_magic_bytes = bincode::serialize(&bad_magic).unwrap();

        assert!(encode_signatureless_auth_proof(&bad_magic).is_err());
        assert!(decode_signatureless_auth_proof(&bad_magic_bytes).is_err());

        let mut bad_version = base;
        bad_version.format_version = 1;

        let bad_version_bytes = bincode::serialize(&bad_version).unwrap();

        assert!(encode_signatureless_auth_proof(&bad_version).is_err());
        assert!(decode_signatureless_auth_proof(&bad_version_bytes).is_err());
    }

    #[test]
    fn test_rejects_oversized_outer_envelope_before_decode() {
        let oversized = vec![0u8; MAX_SIGNATURELESS_AUTH_ENVELOPE_BYTES + 1];

        let result = decode_signatureless_auth_proof(&oversized);

        assert!(result.is_err());
    }

    #[test]
    fn test_rejects_empty_inner_proof() {
        let sample = SignaturelessAuthProof {
            format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
            format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
            auth_tag: [0; 32],
            stark_proof_bytes: Vec::new(),
        };

        let encoded = bincode::serialize(&sample).unwrap();

        assert!(decode_signatureless_auth_proof(&encoded).is_err());
    }

    #[test]
    fn test_rejects_oversized_inner_proof_before_deserialization() {
        let proof = SignaturelessAuthProof {
            format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
            format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
            auth_tag: [0; 32],
            stark_proof_bytes: vec![0u8; MAX_SIGNATURELESS_AUTH_STARK_PROOF_BYTES + 1],
        };

        assert!(encode_signatureless_auth_proof(&proof).is_err(), "encoder must reject an oversized inner proof");

        let result = verify_signatureless_auth(&[0; 32], &[0; 32], &proof);

        assert!(result.is_err());
        assert!(result.unwrap_err().contains("exceeds"), "oversized inner proof should fail at the size guard");
    }

    #[test]
    fn test_malformed_inner_proof_returns_error() {
        let proof = SignaturelessAuthProof {
            format_magic: SIGNATURELESS_AUTH_PROOF_MAGIC,
            format_version: SIGNATURELESS_AUTH_PROOF_VERSION,
            auth_tag: [0; 32],
            stark_proof_bytes: vec![0u8; 32],
        };

        let result = verify_signatureless_auth(&[0; 32], &[0; 32], &proof);

        assert!(result.is_err());
    }
}
