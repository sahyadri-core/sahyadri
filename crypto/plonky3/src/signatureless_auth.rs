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
use p3_field::extension::CubicTrinomialExtensionField;
use p3_field::{BasedVectorSpace, PackedValue, PrimeCharacteristicRing, PrimeField64};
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

use crate::config::{Dft, F};
use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, FieldChallenger,
    GrindingChallenger, HashChallenger, SerializingChallenger64,
};

use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, MerkleCap};
use sha3::{Digest, Sha3_256};
use crate::smt_stark::poseidon2_batch::{build_round_constants, Poseidon2W8Air};

// ------------------------------------------------------------------
// The authorization prover uses hiding commitments for its trace and FRI layers.
//
// Both the main trace commitment and the FRI commitments use hiding
// Merkle MMCS instances. Each instance has independent OS-seeded RNG.
// The shared Sahyadri STARK configuration remains unchanged.
// ------------------------------------------------------------------

// SAQAS-only cubic challenge field; shared circuits retain config::SignaturelessAuthEF.
type SignaturelessAuthEF = CubicTrinomialExtensionField<F>;


type SignaturelessAuthPacking = <F as p3_field::Field>::Packing;

const SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS: usize = 8;
const SIGNATURELESS_AUTH_LEAF_DOMAIN: u8 = 0x01;
const SIGNATURELESS_AUTH_NODE_DOMAIN: u8 = 0x02;

#[derive(Clone, Copy, Debug)]
struct SaqasSha3FieldHasher {
    domain: u8,
}

impl SaqasSha3FieldHasher {
    const fn new(domain: u8) -> Self {
        Self { domain }
    }
}

/// Hash canonical Goldilocks encodings and represent SHA3-256 as eight
/// injective u32 limbs. Every output limb is strictly below 2^32 < p.
fn saqas_sha3_hash_fields(domain: u8, values: &[F]) -> [F; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS] {
    let mut hasher = Sha3_256::new();

    hasher.update(b"SAQAS/PCS/MERKLE/SHA3-256/V1");
    hasher.update([domain]);
    hasher.update((values.len() as u64).to_le_bytes());

    for value in values {
        hasher.update(value.as_canonical_u64().to_le_bytes());
    }

    let digest: [u8; 32] = hasher.finalize().into();

    core::array::from_fn(|index| {
        let offset = index * 4;
        let word = u32::from_le_bytes([
            digest[offset],
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        F::new(u64::from(word))
    })
}


/// Input adapter for scalar and packed SHA3 hashing.
///
/// The scalar and packed types are distinct concrete types. A single
/// CryptographicHasher implementation can therefore support both without
/// overlapping trait implementations.

/// Scalar and packed Goldilocks values share this adapter.
/// A scalar Goldilocks value is simply a packed value of width one.
trait SaqasSha3HashInput: Copy + Send + Sync + 'static {
    fn hash_domain(
        domain: u8,
        values: &[Self],
    ) -> [Self; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS];
}

impl<P> SaqasSha3HashInput for P
where
    P: PackedValue<Value = F>,
{
    fn hash_domain(
        domain: u8,
        values: &[Self],
    ) -> [Self; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS] {
        let lane_digests: Vec<[F; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS]> =
            (0..P::WIDTH)
                .map(|lane| {
                    let scalar_values: Vec<F> = values
                        .iter()
                        .map(|packed| packed.extract(lane))
                        .collect();

                    saqas_sha3_hash_fields(domain, &scalar_values)
                })
                .collect();

        core::array::from_fn(|limb| {
            P::from_fn(|lane| lane_digests[lane][limb])
        })
    }
}

impl<T> CryptographicHasher<T, [T; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS]>
    for SaqasSha3FieldHasher
where
    T: SaqasSha3HashInput,
{
    fn hash_iter<I>(
        &self,
        input: I,
    ) -> [T; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS]
    where
        I: IntoIterator<Item = T>,
    {
        let values: Vec<T> = input.into_iter().collect();
        T::hash_domain(self.domain, &values)
    }
}

type SignaturelessAuthNodeCompress =
    CompressionFunctionFromHasher<SaqasSha3FieldHasher, 2, SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS>;

type SignaturelessAuthValMmcs = p3_merkle_tree::MerkleTreeHidingMmcs<
    SignaturelessAuthPacking,
    SignaturelessAuthPacking,
    SaqasSha3FieldHasher,
    SignaturelessAuthNodeCompress,
    rand::rngs::StdRng,
    2,
    SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS,
    4,
>;

#[derive(Clone, Copy, Debug, Default)]
struct SaqasSha3TranscriptHasher;

impl CryptographicHasher<u8, [u8; 32]> for SaqasSha3TranscriptHasher {
    fn hash_iter<I>(&self, input: I) -> [u8; 32]
    where
        I: IntoIterator<Item = u8>,
    {
        let bytes: Vec<u8> = input.into_iter().collect();

        let mut hasher = Sha3_256::new();
        hasher.update(b"SAQAS/FIAT-SHAMIR/SHA3-256/V1");
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(&bytes);

        hasher.finalize().into()
    }
}


type SignaturelessAuthByteChallenger =
    SerializingChallenger64<F, HashChallenger<u8, SaqasSha3TranscriptHasher, 32>>;

/// Adds support for the field-valued eight-limb Merkle cap.
///
/// SerializingChallenger64 already serializes Goldilocks field values
/// canonically. This wrapper forwards each cap limb through that same
/// field-observation path.
#[derive(Clone)]
struct SignaturelessAuthChallenger(SignaturelessAuthByteChallenger);

impl SignaturelessAuthChallenger {
    fn observe_merkle_cap(&mut self, cap: &MerkleCap<F, [F; 8]>) {
        for digest in cap.roots() {
            for value in digest.iter().copied() {
                self.0.observe(value);
            }
        }
    }
}

impl CanObserve<F> for SignaturelessAuthChallenger {
    fn observe(&mut self, value: F) {
        self.0.observe(value);
    }
}

impl CanObserve<MerkleCap<F, [F; 8]>> for SignaturelessAuthChallenger {
    fn observe(&mut self, cap: MerkleCap<F, [F; 8]>) {
        self.observe_merkle_cap(&cap);
    }
}

impl CanObserve<&MerkleCap<F, [F; 8]>> for SignaturelessAuthChallenger {
    fn observe(&mut self, cap: &MerkleCap<F, [F; 8]>) {
        self.observe_merkle_cap(cap);
    }
}

impl CanSample<F> for SignaturelessAuthChallenger {
    fn sample(&mut self) -> F {
        self.0.sample()
    }
}

// D3 extension challenges are sampled coefficient-by-coefficient from the
// SHA3-backed base-field byte stream.
impl CanSample<SignaturelessAuthEF> for SignaturelessAuthChallenger {
    fn sample(&mut self) -> SignaturelessAuthEF {
        <SignaturelessAuthEF as BasedVectorSpace<F>>::from_basis_coefficients_fn(
            |_| -> F { self.0.sample() },
        )
    }
}

// Observe extension challenges through their canonical basis coefficients.
impl CanObserve<SignaturelessAuthEF> for SignaturelessAuthChallenger {
    fn observe(&mut self, value: SignaturelessAuthEF) {
        let coefficients: &[F] =
            <SignaturelessAuthEF as BasedVectorSpace<F>>::as_basis_coefficients_slice(&value);

        self.0.observe_slice(coefficients);
    }
}

impl CanSampleBits<usize> for SignaturelessAuthChallenger {
    fn sample_bits(&mut self, bits: usize) -> usize {
        self.0.sample_bits(bits)
    }
}

impl FieldChallenger<F> for SignaturelessAuthChallenger {}

impl GrindingChallenger for SignaturelessAuthChallenger {
    type Witness = F;

    fn grind(&mut self, bits: usize) -> Self::Witness {
        self.0.grind(bits)
    }

    fn check_witness(&mut self, bits: usize, witness: Self::Witness) -> bool {
        self.0.check_witness(bits, witness)
    }
}

fn new_signatureless_auth_challenger_for_domain(
    domain: &[u8],
) -> SignaturelessAuthChallenger {
    SignaturelessAuthChallenger(
        SignaturelessAuthByteChallenger::from_hasher(
            domain.to_vec(),
            SaqasSha3TranscriptHasher,
        ),
    )
}

fn new_signatureless_auth_challenger() -> SignaturelessAuthChallenger {
    new_signatureless_auth_challenger_for_domain(
        b"SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1",
    )
}




type SignaturelessAuthChallengeMmcs = p3_commit::ExtensionMmcs<F, SignaturelessAuthEF, SignaturelessAuthValMmcs>;

type SignaturelessAuthPcs = p3_fri::HidingFriPcs<F, Dft, SignaturelessAuthValMmcs, SignaturelessAuthChallengeMmcs, rand::rngs::StdRng>;

type SignaturelessAuthStarkConfig =
    p3_uni_stark::StarkConfig<SignaturelessAuthPcs, SignaturelessAuthEF, SignaturelessAuthChallenger>;

/// Obtain fresh cryptographic randomness from the operating system.
/// Never replace this with a fixed seed or a deterministic test RNG.
fn fresh_signatureless_auth_rng() -> rand::rngs::StdRng {
    let mut os_rng = rand::rngs::SysRng;

    rand::rngs::StdRng::try_from_rng(&mut os_rng).expect("OS entropy is required for signatureless proof hiding")
}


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
pub const AUTH_TRACE_HEIGHT: usize = 256;

// Machine-readable identity for the currently deployed SAQAS baseline.
// This is a protocol identifier, NOT a claimed NIST security category.
pub const SIGNATURELESS_AUTH_PROFILE_ID: &str = "SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1";

pub const SIGNATURELESS_AUTH_FRI_LOG_BLOWUP: usize = 4;
pub const SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN: usize = 0;
pub const SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY: usize = 1;
pub const SIGNATURELESS_AUTH_FRI_NUM_QUERIES: usize = 60;
pub const SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS: usize = 0;
pub const SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS: usize = 20;
pub const SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS: usize = 0;
pub const SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS: usize = 3;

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
pub const SIGNATURELESS_AUTH_PROOF_MAGIC: [u8; 8] = *b"SAQASV3\0";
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
    build_signatureless_stark_config_for_domain(
        b"SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1",
    )
}

fn build_signatureless_stark_config_for_domain(
    transcript_domain: &[u8],
) -> SignaturelessAuthStarkConfig {
    // Main trace commitment: dedicated SHA3-256 leaf/node domains and RNG.
    let input_mmcs = SignaturelessAuthValMmcs::new(
        SaqasSha3FieldHasher::new(SIGNATURELESS_AUTH_LEAF_DOMAIN),
        SignaturelessAuthNodeCompress::new(SaqasSha3FieldHasher::new(
            SIGNATURELESS_AUTH_NODE_DOMAIN,
        )),
        0,
        fresh_signatureless_auth_rng(),
    );

    // FRI commitments: independent hiding tree, SHA3 domains and RNG.
    let fri_base_mmcs = SignaturelessAuthValMmcs::new(
        SaqasSha3FieldHasher::new(SIGNATURELESS_AUTH_LEAF_DOMAIN),
        SignaturelessAuthNodeCompress::new(SaqasSha3FieldHasher::new(
            SIGNATURELESS_AUTH_NODE_DOMAIN,
        )),
        0,
        fresh_signatureless_auth_rng(),
    );

    let fri_challenge_mmcs = SignaturelessAuthChallengeMmcs::new(fri_base_mmcs);

    // HidingFriPcs enforces this runtime budget per committed matrix:
    // 2 * (FRI queries + extension dimension * opening points).
    // The SAQAS trace height must cover the two-point main-trace opening.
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

    let pcs = SignaturelessAuthPcs::new(
        Dft::default(),
        input_mmcs,
        fri_params,
        SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS,
        fresh_signatureless_auth_rng(),
    );

    let challenger =
        new_signatureless_auth_challenger_for_domain(transcript_domain);

    SignaturelessAuthStarkConfig::new(pcs, challenger)
}


#[cfg(test)]
mod signatureless_sha3_hash_tests {
    use super::*;
    use p3_challenger::{CanObserve, CanSample};

    #[test]
    fn packed_sha3_field_hash_matches_independent_scalar_lanes() {
        let leaf = SaqasSha3FieldHasher::new(SIGNATURELESS_AUTH_LEAF_DOMAIN);

        let packed = <SignaturelessAuthPacking as PackedValue>::from_fn(|lane| {
            F::new((lane as u64) + 0x1234)
        });

        let packed_digest =
            <SaqasSha3FieldHasher as CryptographicHasher<
                SignaturelessAuthPacking,
                [SignaturelessAuthPacking; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS],
            >>::hash_iter(&leaf, core::iter::once(packed));

        for lane in 0..SignaturelessAuthPacking::WIDTH {
            let scalar_digest =
                <SaqasSha3FieldHasher as CryptographicHasher<
                    F,
                    [F; SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS],
                >>::hash_iter(&leaf, core::iter::once(packed.extract(lane)));

            for limb in 0..SIGNATURELESS_AUTH_SHA3_DIGEST_ELEMS {
                assert_eq!(
                    packed_digest[limb].extract(lane),
                    scalar_digest[limb],
                    "packed SHA3 mismatch: lane={lane}, limb={limb}",
                );
            }
        }
    }

    #[test]
    fn leaf_and_internal_node_hashes_are_domain_separated() {
        let values = [
            F::new(7),
            F::new(11),
        ];

        let leaf = SaqasSha3FieldHasher::new(SIGNATURELESS_AUTH_LEAF_DOMAIN);
        let node = SaqasSha3FieldHasher::new(SIGNATURELESS_AUTH_NODE_DOMAIN);

        let leaf_digest =
            <SaqasSha3FieldHasher as CryptographicHasher<F, [F; 8]>>::hash_iter(
                &leaf,
                values,
            );

        let node_digest =
            <SaqasSha3FieldHasher as CryptographicHasher<F, [F; 8]>>::hash_iter(
                &node,
                values,
            );

        assert_ne!(leaf_digest, node_digest);
    }

    #[test]
    fn sha3_fiat_shamir_challenger_clone_stays_in_sync() {
        let mut prover = new_signatureless_auth_challenger();
        prover.observe(F::new(42));

        let mut verifier = prover.clone();

        for _ in 0..12 {
            let prover_sample: F = prover.sample();
            let verifier_sample: F = verifier.sample();
            assert_eq!(prover_sample, verifier_sample);
        }
    }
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
    fn test_native_poseidon2_matches_fixed_builtin_vectors() {
        // This checks that the SAQAS native helper and the fixed Plonky3
        // builtin instantiate the same W8 permutation on deterministic inputs.
        // It is an implementation-parity test, NOT a cryptanalytic security proof.
        let vectors: [[F; WIDTH]; 4] = [
            [F::ZERO; WIDTH],
            core::array::from_fn(|i| F::from_u64(i as u64 + 1)),
            core::array::from_fn(|i| {
                F::from_u64((i as u64 + 1) * 0x1_0000_0001u64)
            }),
            core::array::from_fn(|i| F::from_u64(u64::MAX - i as u64)),
        ];

        let fixed = p3_recursion::builtin_config::fixed_goldilocks_poseidon2_8();
        for input in vectors {
            let native_output = native_poseidon2_w8(input);
            let mut fixed_output = input;
            fixed.permute_mut(&mut fixed_output);
            assert_eq!(native_output, fixed_output);
        }
    }

    #[test]
    fn test_named_signatureless_profile_parameters() {
        assert_eq!(SIGNATURELESS_AUTH_PROFILE_ID, "SAQAS-GOLDILOCKS-D3-POSEIDON2-AIR-SHA3-PCS-FS-V1");
        assert_eq!(AUTH_TRACE_HEIGHT, 256);
        assert_eq!(NUM_AUTH_PUBLIC_VALUES, 16);
        assert_eq!(SIGNATURELESS_AUTH_FRI_LOG_BLOWUP, 4);
        assert_eq!(SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN, 0);
        assert_eq!(SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY, 1);
        assert_eq!(SIGNATURELESS_AUTH_FRI_NUM_QUERIES, 60);
        assert_eq!(SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS, 0);
        assert_eq!(SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS, 20);
        assert_eq!(SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS, 0);
        assert_eq!(SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS, 3);
        assert_eq!(<SignaturelessAuthEF as p3_field::BasedVectorSpace<F>>::DIMENSION, 3);
    }

    // Derives the deployed SAQAS AIR/PCS geometry from the actual implementation.
    // Collision resistance receives zero credit until independently established.
    fn floor_log2_power(base: u64, exponent: usize) -> usize {
        let mut limbs = vec![1u64];

        for _ in 0..exponent {
            let mut carry = 0u128;

            for limb in &mut limbs {
                let product = (*limb as u128) * (base as u128) + carry;
                *limb = product as u64;
                carry = product >> 64;
            }

            if carry != 0 {
                limbs.push(carry as u64);
            }
        }

        let top = *limbs.last().expect("integer power has a limb");
        (limbs.len() - 1) * 64 + (63 - top.leading_zeros() as usize)
    }

    #[test]
    fn test_emit_source_derived_security_geometry() {
        // Exact floor(log2(p^d)) checks; bit length itself is one greater here.
        assert_eq!(floor_log2_power(F::ORDER_U64, 1), 63);
        assert_eq!(floor_log2_power(F::ORDER_U64, 2), 127);
        assert_eq!(floor_log2_power(F::ORDER_U64, 3), 191);

        let air = SignaturelessAuthAir::new();

        let extension_degree = <SignaturelessAuthEF as p3_field::BasedVectorSpace<F>>::DIMENSION;

        assert_eq!(
            extension_degree, SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS,
            "HidingFriPcs needs at least one random codeword per extension coordinate",
        );

        let trace_log = AUTH_TRACE_HEIGHT.trailing_zeros() as usize;
        let trace_domain = p3_field::coset::TwoAdicMultiplicativeCoset::new(F::ONE, trace_log)
            .expect("SAQAS trace domain must be a valid two-adic coset");

        let layout = p3_air::symbolic::AirLayout::from_air(&air);

        let has_main_next = !air.main_next_row_columns().is_empty();
        let has_preprocessed_next = !air.preprocessed_next_row_columns().is_empty();

        let max_combo = 1 + usize::from(has_main_next || has_preprocessed_next);

        // The unit value is used only as the unused MMCS type parameter.
        // security_regime() and grinding_sites() map the same scalar fields
        // that production FriParameters uses.
        let fri_params = p3_fri::FriParameters {
            log_blowup: SIGNATURELESS_AUTH_FRI_LOG_BLOWUP,
            log_final_poly_len: SIGNATURELESS_AUTH_FRI_LOG_FINAL_POLY_LEN,
            max_log_arity: SIGNATURELESS_AUTH_FRI_MAX_LOG_ARITY,
            num_queries: SIGNATURELESS_AUTH_FRI_NUM_QUERIES,
            batch_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_BATCH_POW_BITS,
            commit_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_COMMIT_POW_BITS,
            query_proof_of_work_bits: SIGNATURELESS_AUTH_FRI_QUERY_POW_BITS,
            mmcs: (),
        };

        let runtime_config = build_signatureless_stark_config();
        let mut grinding = fri_params.grinding_sites();
        grinding.out_of_domain = p3_uni_stark::StarkGenericConfig::ood_proof_of_work_bits(&runtime_config);

        let field_modulus_bits = floor_log2_power(F::ORDER_U64, extension_degree);

        let security_params = p3_uni_stark::StarkSecurityParams::from_air::<F, SignaturelessAuthEF, _>(
            fri_params.security_regime(),
            &air,
            layout,
            trace_domain,
            field_modulus_bits,
            0, // No collision-resistance credit: currently NOT ESTABLISHED.
            max_combo,
            p3_uni_stark::OpeningShape::hiding(SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS),
            grinding,
        );

        // HidingFriPcs checks both the one-point commit budget and the
        // two-point main-trace opening budget.
        let commit_budget = 2 * (extension_degree + SIGNATURELESS_AUTH_FRI_NUM_QUERIES);
        let opening_budget = 2 * (extension_degree * 2 + SIGNATURELESS_AUTH_FRI_NUM_QUERIES);

        assert!(AUTH_TRACE_HEIGHT >= commit_budget, "SAQAS trace is too short for the PCS commit hiding budget",);
        assert!(AUTH_TRACE_HEIGHT >= opening_budget, "SAQAS trace is too short for the two-point PCS opening hiding budget",);

        println!("SAQAS_SECURITY_GEOMETRY_BEGIN");
        println!("profile_id={}", SIGNATURELESS_AUTH_PROFILE_ID);
        println!("extension_type={}", core::any::type_name::<SignaturelessAuthEF>());
        println!("extension_degree={}", extension_degree);
        println!("base_field_modulus={}", F::ORDER_U64);
        println!("fri_field_log2_cardinality_floor={}", field_modulus_bits);

        println!("trace_height={}", AUTH_TRACE_HEIGHT);
        println!("trace_log2={}", trace_log);
        println!("zk_committed_trace_height={}", AUTH_TRACE_HEIGHT * 2);
        println!("main_width={}", air.width());
        println!("public_values={}", air.num_public_values());
        println!("has_main_next_row={}", has_main_next);
        println!("has_preprocessed_next_row={}", has_preprocessed_next);

        println!("fri_log_blowup={}", security_params.fri_log_blowup);
        println!("fri_num_queries={}", security_params.fri_num_queries);
        println!("fri_log_final_poly_len={}", security_params.fri_log_final_poly_len);
        println!("fri_max_log_arity={}", security_params.fri_max_log_arity);
        println!("fri_commit_pow_bits={}", security_params.fri_commit_proof_of_work_bits);
        println!("fri_query_pow_bits={}", security_params.fri_query_proof_of_work_bits);

        println!("random_codewords={}", SIGNATURELESS_AUTH_FRI_RANDOM_CODEWORDS);
        println!("hiding_commit_budget_rows={}", commit_budget);
        println!("hiding_two_point_open_budget_rows={}", opening_budget);
        println!("hiding_open_budget_margin_rows={}", AUTH_TRACE_HEIGHT - opening_budget);

        println!("air_constraints={}", security_params.num_constraints);
        println!("air_max_constraint_degree={}", security_params.air_max_constraint_degree);
        println!("quotient_chunks={}", security_params.num_quotient_chunks);
        println!("max_combo={}", security_params.max_combo);
        println!("num_batched_functions={}", security_params.num_batched_functions);

        println!("ood_pow_bits={}", security_params.grinding.out_of_domain);
        println!("batch_combination_pow_bits={}", security_params.grinding.batch_combination);
        println!("lookup_pow_bits={}", security_params.grinding.lookup_challenge);

        println!("collision_resistance_bits=0");
        println!("collision_resistance_status=NOT_ESTABLISHED");
        println!("security_category=NOT_ESTABLISHED");
        println!("SAQAS_SECURITY_GEOMETRY_END");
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


// -----------------------------------------------------------------------------
// Experimental SHA3 authorization circuit.
//
// This is deliberately separate from the existing Poseidon2 production path.
// It proves the complete SHA3 address + transaction-authorization relation
// through the Goldilocks D3 Keccak Batch STARK table.
// -----------------------------------------------------------------------------

#[cfg(test)]
mod signatureless_sha3_auth_circuit_tests {
    use super::*;

    use p3_circuit::{
        Circuit,
        CircuitBuilder,
        StatementExport,
        StatementSchema,
    };
    use p3_circuit::ops::NpoTypeId;
    use p3_circuit_prover::ConstraintProfile;
    use p3_circuit_prover::batch_stark_prover::{
        BatchStarkProver,
        KeccakF1600AirBuilder,
        KeccakF1600Preprocessor,
        KeccakF1600Prover,
        StatementAirBuilder,
        StatementPreprocessor,
        StatementProver,
        TablePacking,
    };
    use p3_circuit_prover::common::{
        NpoAirBuilder,
        NpoPreprocessor,
    };
    use p3_field::PrimeCharacteristicRing;
    use sha3::{Digest, Sha3_256};

    type EF = F;

    const ADDRESS_DOMAIN: &[u8] = b"SAQAS/ADDRESS/V1";
    const AUTH_DOMAIN: &[u8] = b"SAQAS/AUTHORIZATION/V1";

    fn ef_from_u16(value: u16) -> EF {
        EF::from(F::from_u64(value as u64))
    }

    fn packed_bytes_to_ef(bytes: &[u8]) -> Vec<EF> {
        assert_eq!(bytes.len() % 2, 0);

        bytes
            .chunks_exact(2)
            .map(|pair| ef_from_u16(u16::from_le_bytes([pair[0], pair[1]])))
            .collect()
    }

    fn native_sha3(parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha3_256::new();

        for part in parts {
            hasher.update(part);
        }

        hasher.finalize().into()
    }

    fn public_fields(
        address: &[u8; 32],
        tx_hash: &[u8; 32],
        auth_tag: &[u8; 32],
    ) -> Vec<EF> {
        let mut values = Vec::with_capacity(48);

        values.extend(packed_bytes_to_ef(address));
        values.extend(packed_bytes_to_ef(tx_hash));
        values.extend(packed_bytes_to_ef(auth_tag));

        values
    }

    fn build_sha3_auth_fixture(
        secret: &[u8; 64],
        tx_hash: &[u8; 32],
    ) -> (
        Circuit<EF>,
        Vec<EF>,
        Vec<EF>,
        StatementSchema,
        [u8; 32],
        [u8; 32],
    ) {
        assert_eq!(ADDRESS_DOMAIN.len() % 2, 0);
        assert_eq!(AUTH_DOMAIN.len() % 2, 0);

        let address = native_sha3(&[ADDRESS_DOMAIN, secret]);
        let auth_tag = native_sha3(&[AUTH_DOMAIN, secret, &address, tx_hash]);

        let mut builder = CircuitBuilder::<EF>::new();

        // Register the Keccak-f non-primitive operation before using SHA3.
        builder.enable_keccak_f1600::<F>();

        // Private input: 64-byte secret represented as 32 packed u16 limbs.
        let secret_targets =
            builder.alloc_private_inputs(32, "saqas_private_secret_u16");

        // Public statement: address || transaction hash || authorization tag.
        let address_targets =
            builder.alloc_public_inputs(16, "saqas_public_address_u16");

        let tx_targets =
            builder.alloc_public_inputs(16, "saqas_public_transaction_hash_u16");

        let auth_targets =
            builder.alloc_public_inputs(16, "saqas_public_auth_tag_u16");

        // The verifier's expected statement is ordered as:
        // address || transaction hash || authorization tag.
        let mut statement_exports = Vec::with_capacity(48);
        statement_exports.extend(
            address_targets.iter().copied().map(StatementExport::Base),
        );
        statement_exports.extend(
            tx_targets.iter().copied().map(StatementExport::Base),
        );
        statement_exports.extend(
            auth_targets.iter().copied().map(StatementExport::Base),
        );

        let statement_schema = builder
            .set_statement_exports::<F>(&statement_exports)
            .expect("bind SHA3 authorization public statement");

        let one = builder.define_const(EF::ONE);

        // ADDRESS = SHA3-256(ADDRESS_DOMAIN || secret).
        let mut address_message: Vec<_> = ADDRESS_DOMAIN
            .chunks_exact(2)
            .map(|pair| {
                builder.define_const(ef_from_u16(u16::from_le_bytes([
                    pair[0], pair[1],
                ])))
            })
            .collect();

        address_message.extend(secret_targets.iter().copied());

        let address_message_bytes = ADDRESS_DOMAIN.len() + 64;
        let address_active = vec![one; address_message_bytes];

        let address_length =
            builder.define_const(EF::from(F::from_u64(address_message_bytes as u64)));

        let address_digest = builder
            .sha3_256_variable_packed_bytes::<F>(
                &address_message,
                address_message_bytes,
                &address_active,
                address_length,
            )
            .expect("build address SHA3 circuit");

        for (computed, expected) in
            address_digest.iter().zip(address_targets.iter())
        {
            builder.connect(*computed, *expected);
        }

        // AUTH_TAG = SHA3-256(
        //     AUTH_DOMAIN || secret || derived_address || transaction_hash
        // ).
        let mut auth_message: Vec<_> = AUTH_DOMAIN
            .chunks_exact(2)
            .map(|pair| {
                builder.define_const(ef_from_u16(u16::from_le_bytes([
                    pair[0], pair[1],
                ])))
            })
            .collect();

        auth_message.extend(secret_targets.iter().copied());
        auth_message.extend(address_digest.iter().copied());
        auth_message.extend(tx_targets.iter().copied());

        let auth_message_bytes = AUTH_DOMAIN.len() + 64 + 32 + 32;
        let auth_active = vec![one; auth_message_bytes];

        let auth_length =
            builder.define_const(EF::from(F::from_u64(auth_message_bytes as u64)));

        let computed_auth_tag = builder
            .sha3_256_variable_packed_bytes::<F>(
                &auth_message,
                auth_message_bytes,
                &auth_active,
                auth_length,
            )
            .expect("build transaction authorization SHA3 circuit");

        for (computed, expected) in
            computed_auth_tag.iter().zip(auth_targets.iter())
        {
            builder.connect(*computed, *expected);
        }

        let circuit = builder.build().expect("build SHA3 authorization circuit");

        let private_values = packed_bytes_to_ef(secret);
        let public_values = public_fields(&address, tx_hash, &auth_tag);

        (
            circuit,
            private_values,
            public_values,
            statement_schema,
            address,
            auth_tag,
        )
    }

    fn assert_circuit_rejects(
        circuit: &Circuit<EF>,
        private_values: &[EF],
        public_values: &[EF],
    ) {
        let mut runner = circuit.runner();

        runner
            .set_private_inputs(private_values)
            .expect("set private witness");

        runner
            .set_public_inputs(public_values)
            .expect("set public statement");

        assert!(
            runner.run().is_err(),
            "SHA3 authorization circuit accepted an invalid relation"
        );
    }

    #[test]
    fn sha3_auth_relation_proves_with_goldilocks_d3_batch_stark() {
        let secret = [0x42u8; 64];
        let tx_hash = [0x99u8; 32];

        let (
            circuit,
            private_values,
            public_values,
            statement_schema,
            address,
            auth_tag,
        ) = build_sha3_auth_fixture(&secret, &tx_hash);

        assert_eq!(public_values.len(), 48);

        // First execute the circuit and collect all primitive and Keccak traces.
        let mut runner = circuit.runner();

        runner
            .set_private_inputs(&private_values)
            .expect("set secret witness");

        runner
            .set_public_inputs(&public_values)
            .expect("set public statement");

        let traces = runner
            .run()
            .expect("valid SHA3 authorization witness must execute");

        // Use the existing SHA3 PCS + SHA3 Fiat-Shamir stack, with a distinct
        // transcript domain for this SHA3 authorization relation.
        let config = build_signatureless_stark_config_for_domain(
            b"SAQAS-GOLDILOCKS-D3-SHA3-AUTH-AIR-SHA3-PCS-FS-V1",
        );

        let packing = TablePacking::new(1, 1)
            .with_min_trace_height(256)
            .with_npo_min_height(NpoTypeId::keccak_f1600(), 256)
            .with_npo_min_height(NpoTypeId::statement(), 256);

        let mut prover =
            BatchStarkProver::new(config).with_table_packing(packing);

        // Registration order must match the AIR-builder order below.
        prover.register_table_prover(Box::new(KeccakF1600Prover::<1>));
        prover.register_table_prover(Box::new(
            StatementProver::<1>::new(statement_schema.clone()),
        ));

        let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            Box::new(KeccakF1600Preprocessor),
            Box::new(StatementPreprocessor::new(statement_schema.clone())),
        ];

        let air_builders: Vec<
            Box<dyn NpoAirBuilder<SignaturelessAuthStarkConfig, 1>>,
        > = vec![
            Box::new(KeccakF1600AirBuilder::<1>),
            Box::new(StatementAirBuilder::<1>::new(statement_schema)),
        ];

        let prepared = prover
            .prepare_circuit::<EF, 1>(
                &circuit,
                &preprocessors,
                &air_builders,
                ConstraintProfile::Standard,
            )
            .expect("prepare SHA3 circuit with hiding budget and trusted statement");

        let proof = prepared
            .prove(&traces)
            .expect("prove SHA3 authorization circuit");

        let verifier = prepared.verifier();

        verifier
            .verify(&proof, &public_values)
            .expect("verify against expected address, transaction and auth tag");

        // Substituting any of the three public components must fail at the
        // independently retained trusted verifier boundary.
        for index in [0usize, 16usize, 32usize] {
            let mut substituted_statement = public_values.clone();
            substituted_statement[index] += F::ONE;

            assert!(
                verifier.verify(&proof, &substituted_statement).is_err(),
                "trusted verifier accepted substituted statement slot {index}"
            );
        }

        // Negative relation checks. These are native circuit executions, not
        // merely mutations of an already accepted proof.
        let wrong_secret = [0x43u8; 64];
        let wrong_private = packed_bytes_to_ef(&wrong_secret);

        assert_circuit_rejects(&circuit, &wrong_private, &public_values);

        let mut wrong_address = address;
        wrong_address[0] ^= 1;

        let wrong_address_public =
            public_fields(&wrong_address, &tx_hash, &auth_tag);

        assert_circuit_rejects(
            &circuit,
            &private_values,
            &wrong_address_public,
        );

        let mut wrong_tx_hash = tx_hash;
        wrong_tx_hash[31] ^= 1;

        let wrong_tx_public =
            public_fields(&address, &wrong_tx_hash, &auth_tag);

        assert_circuit_rejects(
            &circuit,
            &private_values,
            &wrong_tx_public,
        );

        let mut wrong_auth_tag = auth_tag;
        wrong_auth_tag[31] ^= 1;

        let wrong_tag_public =
            public_fields(&address, &tx_hash, &wrong_auth_tag);

        assert_circuit_rejects(
            &circuit,
            &private_values,
            &wrong_tag_public,
        );

        eprintln!("SAQAS_SHA3_AUTH_D3_CHALLENGE_PROOF=VERIFIED");
        eprintln!("SAQAS_SHA3_AUTH_PUBLIC_INPUTS={}", public_values.len());
        eprintln!("SAQAS_SHA3_AUTH_ADDRESS={}", hex::encode(address));
        eprintln!("SAQAS_SHA3_AUTH_TAG={}", hex::encode(auth_tag));
    }
}
