//!
//! # Transaction
//!
//! This module implements consensus [`Transaction`] structure and related types.
//!

#![allow(non_snake_case)]

mod script_public_key;
use borsh::{BorshDeserialize, BorshSerialize};
use sahyadri_utils::hex::ToHex;
use sahyadri_utils::mem_size::MemSizeEstimator;
use sahyadri_utils::{serde_bytes, serde_bytes_fixed_ref};
pub use script_public_key::{
    SCRIPT_VECTOR_SIZE, ScriptPublicKey, ScriptPublicKeyT, ScriptPublicKeyVersion, ScriptPublicKeys, ScriptVec, scriptvec,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::SeqCst;
use std::{
    fmt::Display,
    ops::Range,
    str::{self},
};
use wasm_bindgen::prelude::*;

use crate::mass::{ContextualMasses, NonContextualMasses};
use crate::{
    hashing,
    subnets::{self, SubnetworkId},
};

/// COINBASE_TRANSACTION_INDEX is the index of the coinbase transaction in every block
pub const COINBASE_TRANSACTION_INDEX: usize = 0;
/// A 32-byte Sahyadri transaction identifier.
pub type TransactionId = sahyadri_hashes::Hash;

/// Holds details about an individual transaction output in a registry_unit
/// set such as whether or not it was contained in a coinbase tx, the daa
/// score of the block that accepts the tx, its public key script, and how
/// much it pays.
/// @category Consensus
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
#[wasm_bindgen(inspectable, js_name = TransactionRegistryUnit)]
pub struct RegistryUnit {
    pub amount: u64,
    #[wasm_bindgen(js_name = scriptPublicKey, getter_with_clone)]
    pub script_public_key: ScriptPublicKey,
    #[wasm_bindgen(js_name = blockDaaScore)]
    pub block_daa_score: u64,
    #[wasm_bindgen(js_name = isCoinbase)]
    pub is_coinbase: bool,
}

impl RegistryUnit {
    pub fn new(amount: u64, script_public_key: ScriptPublicKey, block_daa_score: u64, is_coinbase: bool) -> Self {
        Self { amount, script_public_key, block_daa_score, is_coinbase }
    }
}

impl MemSizeEstimator for RegistryUnit {}

pub type TransactionIndexType = u32;

/// Represents a Sahyadri transaction outpoint
#[derive(Eq, Default, Hash, PartialEq, Debug, Copy, Clone, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryRef {
    #[serde(with = "serde_bytes_fixed_ref")]
    pub transaction_id: TransactionId,
    pub index: TransactionIndexType,
}

impl RegistryRef {
    pub fn new(transaction_id: TransactionId, index: u32) -> Self {
        Self { transaction_id, index }
    }
}

impl Display for RegistryRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "({}, {})", self.transaction_id, self.index)
    }
}

/// Represents a Sahyadri transaction input
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionInput {
    pub previous_outpoint: RegistryRef,
    #[serde(with = "serde_bytes")]
    pub signature_script: Vec<u8>, // TODO: Consider using SmallVec
    pub sequence: u64,
    pub sig_op_count: u8,
}

impl TransactionInput {
    pub fn new(previous_outpoint: RegistryRef, signature_script: Vec<u8>, sequence: u64, sig_op_count: u8) -> Self {
        Self { previous_outpoint, signature_script, sequence, sig_op_count }
    }
}

impl std::fmt::Debug for TransactionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransactionInput")
            .field("previous_outpoint", &self.previous_outpoint)
            .field("signature_script", &self.signature_script.to_hex())
            .field("sequence", &self.sequence)
            .field("sig_op_count", &self.sig_op_count)
            .finish()
    }
}

/// Represents a Sahyadrid transaction output
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionOutput {
    pub value: u64,
    pub script_public_key: ScriptPublicKey,
}

impl TransactionOutput {
    pub fn new(value: u64, script_public_key: ScriptPublicKey) -> Self {
        Self { value, script_public_key }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TransactionMass(AtomicU64); // TODO: using atomic as a temp solution for mutating this field through the mempool

impl Eq for TransactionMass {}

impl PartialEq for TransactionMass {
    fn eq(&self, other: &Self) -> bool {
        self.0.load(SeqCst) == other.0.load(SeqCst)
    }
}

impl Clone for TransactionMass {
    fn clone(&self) -> Self {
        Self(AtomicU64::new(self.0.load(SeqCst)))
    }
}

impl BorshDeserialize for TransactionMass {
    fn deserialize_reader<R: std::io::Read>(reader: &mut R) -> std::io::Result<Self> {
        let mass: u64 = borsh::BorshDeserialize::deserialize_reader(reader)?;
        Ok(Self(AtomicU64::new(mass)))
    }
}

impl BorshSerialize for TransactionMass {
    fn serialize<W: std::io::prelude::Write>(&self, writer: &mut W) -> std::io::Result<()> {
        borsh::BorshSerialize::serialize(&self.0.load(SeqCst), writer)
    }
}

/// Represents a Sahyadri transaction
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, BorshSerialize, BorshDeserialize)]
#[serde(rename_all = "camelCase")]
pub struct Transaction {
    pub version: u16,
    pub inputs: Vec<TransactionInput>,
    pub outputs: Vec<TransactionOutput>,
    pub lock_time: u64,
    pub subnetwork_id: SubnetworkId,
    pub gas: u64,
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,

    /// Holds a commitment to the storage mass (KIP-0009)
    /// TODO: rename field and related methods to storage_mass
    #[serde(default)]
    mass: TransactionMass,

    // A field that is used to cache the transaction ID.
    // Always use the corresponding self.id() instead of accessing this field directly
    #[serde(with = "serde_bytes_fixed_ref")]
    id: TransactionId,
}

impl Transaction {
    pub fn new(
        version: u16,
        inputs: Vec<TransactionInput>,
        outputs: Vec<TransactionOutput>,
        lock_time: u64,
        subnetwork_id: SubnetworkId,
        gas: u64,
        payload: Vec<u8>,
    ) -> Self {
        let mut tx = Self::new_non_finalized(version, inputs, outputs, lock_time, subnetwork_id, gas, payload);
        tx.finalize();
        tx
    }

    pub fn new_with_mass(
        version: u16,
        inputs: Vec<TransactionInput>,
        outputs: Vec<TransactionOutput>,
        lock_time: u64,
        subnetwork_id: SubnetworkId,
        gas: u64,
        payload: Vec<u8>,
        mass: u64,
    ) -> Self {
        let mut tx = Self::new_non_finalized(version, inputs, outputs, lock_time, subnetwork_id, gas, payload);
        tx.set_mass(mass);
        tx.finalize();
        tx
    }

    pub fn new_non_finalized(
        version: u16,
        inputs: Vec<TransactionInput>,
        outputs: Vec<TransactionOutput>,
        lock_time: u64,
        subnetwork_id: SubnetworkId,
        gas: u64,
        payload: Vec<u8>,
    ) -> Self {
        Self { version, inputs, outputs, lock_time, subnetwork_id, gas, payload, mass: Default::default(), id: Default::default() }
    }
}

impl Transaction {
    /// Determines whether or not a transaction is a coinbase transaction. A coinbase
    /// transaction is a special transaction created by miners that distributes fees and block subsidy
    /// to the previous blocks' miners, and specifies the script_pub_key that will be used to pay the current
    /// miner in future blocks.
    /// Computes the exact SHA-256 sighash for an Account-based transaction
    pub fn compute_account_tx_sighash(&self, signable_payload: &[u8], network_prefix: &[u8]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"SAHYADRI_ACCOUNT_TX_V1");
        hasher.update(network_prefix);
        hasher.update(self.version.to_le_bytes());
        for output in &self.outputs {
            hasher.update(output.value.to_le_bytes());
            hasher.update(output.script_public_key.version.to_le_bytes());
            let script = output.script_public_key.script();
            hasher.update((script.len() as u64).to_le_bytes());
            hasher.update(script);
        }
        hasher.update(self.lock_time.to_le_bytes());
        hasher.update(self.subnetwork_id.as_bytes());
        hasher.update(self.gas.to_le_bytes());
        hasher.update((signable_payload.len() as u64).to_le_bytes());
        hasher.update(signable_payload);
        hasher.finalize().into()
    }
    pub fn is_coinbase(&self) -> bool {
        self.subnetwork_id == subnets::SUBNETWORK_ID_COINBASE
    }

    /// Recompute and finalize the tx id based on updated tx fields
    pub fn finalize(&mut self) {
        self.id = hashing::tx::id(self);
    }

    /// Returns the transaction ID
    pub fn id(&self) -> TransactionId {
        self.id
    }

    /// Set the storage mass commitment field of this transaction. This field has been activated on mainnet as part
    /// of the Raigad hardfork. The field has no effect on tx ID so no need to finalize following this call.
    pub fn set_mass(&self, mass: u64) {
        self.mass.0.store(mass, SeqCst)
    }

    /// Read the storage mass commitment
    pub fn mass(&self) -> u64 {
        self.mass.0.load(SeqCst)
    }

    /// Set the storage mass commitment of the passed transaction
    pub fn with_mass(self, mass: u64) -> Self {
        self.set_mass(mass);
        self
    }
}

impl MemSizeEstimator for Transaction {
    fn estimate_mem_bytes(&self) -> usize {
        // Calculates mem bytes of the transaction (for cache tracking purposes)
        size_of::<Self>()
            + self.payload.len()
            + self
                .inputs
                .iter()
                .map(|i| i.signature_script.len() + size_of::<TransactionInput>())
                .chain(self.outputs.iter().map(|o| {
                    // size_of::<TransactionOutput>() already counts SCRIPT_VECTOR_SIZE bytes within, so we only add the delta
                    o.script_public_key.script().len().saturating_sub(SCRIPT_VECTOR_SIZE) + size_of::<TransactionOutput>()
                }))
                .sum::<usize>()
    }
}

/// Represents any kind of transaction which has populated REGISTRY_UNIT entry data and can be verified/signed etc
pub trait VerifiableTransaction {
    fn tx(&self) -> &Transaction;

    /// Returns the `i`'th populated input
    fn populated_input(&self, index: usize) -> (&TransactionInput, &RegistryUnit);

    /// Returns an iterator over populated `(input, entry)` pairs
    fn populated_inputs(&self) -> PopulatedInputIterator<'_, Self>
    where
        Self: Sized,
    {
        PopulatedInputIterator::new(self)
    }

    fn inputs(&self) -> &[TransactionInput] {
        &self.tx().inputs
    }

    fn outputs(&self) -> &[TransactionOutput] {
        &self.tx().outputs
    }

    fn is_coinbase(&self) -> bool {
        self.tx().is_coinbase()
    }

    fn id(&self) -> TransactionId {
        self.tx().id()
    }

    fn registry_unit(&self, index: usize) -> Option<&RegistryUnit>;
}

/// A custom iterator written only so that `populated_inputs` has a known return type and can de defined on the trait level
pub struct PopulatedInputIterator<'a, T: VerifiableTransaction> {
    tx: &'a T,
    r: Range<usize>,
}

impl<T: VerifiableTransaction> Clone for PopulatedInputIterator<'_, T> {
    fn clone(&self) -> Self {
        Self { tx: self.tx, r: self.r.clone() }
    }
}

impl<'a, T: VerifiableTransaction> PopulatedInputIterator<'a, T> {
    pub fn new(tx: &'a T) -> Self {
        Self { tx, r: (0..tx.inputs().len()) }
    }
}

impl<'a, T: VerifiableTransaction> Iterator for PopulatedInputIterator<'a, T> {
    type Item = (&'a TransactionInput, &'a RegistryUnit);

    fn next(&mut self) -> Option<Self::Item> {
        self.r.next().map(|i| self.tx.populated_input(i))
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.r.size_hint()
    }
}

impl<T: VerifiableTransaction> ExactSizeIterator for PopulatedInputIterator<'_, T> {}

/// Represents a read-only referenced transaction along with fully populated REGISTRY_UNIT entry data
pub struct PopulatedTransaction<'a> {
    pub tx: &'a Transaction,
    pub entries: Vec<RegistryUnit>,
}

impl<'a> PopulatedTransaction<'a> {
    pub fn new(tx: &'a Transaction, entries: Vec<RegistryUnit>) -> Self {
        assert_eq!(tx.inputs.len(), entries.len());
        Self { tx, entries }
    }
}

impl VerifiableTransaction for PopulatedTransaction<'_> {
    fn tx(&self) -> &Transaction {
        self.tx
    }

    fn populated_input(&self, index: usize) -> (&TransactionInput, &RegistryUnit) {
        (&self.tx.inputs[index], &self.entries[index])
    }

    fn registry_unit(&self, index: usize) -> Option<&RegistryUnit> {
        self.entries.get(index)
    }
}

/// Represents a validated transaction with populated REGISTRY_UNIT entry data and a calculated fee
pub struct ValidatedTransaction<'a> {
    pub tx: &'a Transaction,
    pub entries: Vec<RegistryUnit>,
    pub calculated_fee: u64,
}

impl<'a> ValidatedTransaction<'a> {
    pub fn new(populated_tx: PopulatedTransaction<'a>, calculated_fee: u64) -> Self {
        Self { tx: populated_tx.tx, entries: populated_tx.entries, calculated_fee }
    }

    pub fn new_coinbase(tx: &'a Transaction) -> Self {
        assert!(tx.is_coinbase());
        Self { tx, entries: Vec::new(), calculated_fee: 0 }
    }

    /// SAHYADRI ACCOUNT MODEL BYPASS:
    /// Builds a ValidatedTransaction with no REGISTRY_UNIT context and zero fee, for
    /// non-coinbase account-model transactions during the migration period.
    /// Unlike new_coinbase(), this does NOT assert tx.is_coinbase() — callers
    /// are responsible for knowing this tx is an account-model tx, not a coinbase.
    pub fn new_account_bypass(tx: &'a Transaction) -> Self {
        Self { tx, entries: Vec::new(), calculated_fee: 0 }
    }
}

impl VerifiableTransaction for ValidatedTransaction<'_> {
    fn tx(&self) -> &Transaction {
        self.tx
    }

    fn populated_input(&self, index: usize) -> (&TransactionInput, &RegistryUnit) {
        (&self.tx.inputs[index], &self.entries[index])
    }

    fn registry_unit(&self, index: usize) -> Option<&RegistryUnit> {
        self.entries.get(index)
    }
}

impl AsRef<Transaction> for Transaction {
    fn as_ref(&self) -> &Transaction {
        self
    }
}

/// Represents a generic mutable/readonly/pointer transaction type along
/// with partially filled REGISTRY_UNIT entry data and optional fee and mass
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MutableTransaction<T: AsRef<Transaction> = std::sync::Arc<Transaction>> {
    /// The inner transaction
    pub tx: T,
    /// Partially filled REGISTRY_UNIT entry data
    pub entries: Vec<Option<RegistryUnit>>,
    /// Populated fee
    pub calculated_fee: Option<u64>,
    /// Populated non-contextual masses (does not include the storage mass)
    pub calculated_non_contextual_masses: Option<NonContextualMasses>,
}

impl<T: AsRef<Transaction>> MutableTransaction<T> {
    pub fn new(tx: T) -> Self {
        let num_inputs = tx.as_ref().inputs.len();
        Self { tx, entries: vec![None; num_inputs], calculated_fee: None, calculated_non_contextual_masses: None }
    }

    pub fn id(&self) -> TransactionId {
        self.tx.as_ref().id()
    }

    pub fn with_entries(tx: T, entries: Vec<RegistryUnit>) -> Self {
        assert_eq!(tx.as_ref().inputs.len(), entries.len());
        Self { tx, entries: entries.into_iter().map(Some).collect(), calculated_fee: None, calculated_non_contextual_masses: None }
    }

    /// Returns the tx wrapped as a [`VerifiableTransaction`]. Note that this function
    /// must be called only once all REGISTRY_UNIT entries are populated, otherwise it panics.
    pub fn as_verifiable(&self) -> impl VerifiableTransaction + '_ {
        assert!(self.is_verifiable());
        MutableTransactionVerifiableWrapper { inner: self }
    }

    pub fn is_verifiable(&self) -> bool {
        assert_eq!(self.entries.len(), self.tx.as_ref().inputs.len());
        self.entries.iter().all(|e| e.is_some())
    }

    pub fn is_fully_populated(&self) -> bool {
        self.is_verifiable() && self.calculated_fee.is_some() && self.calculated_non_contextual_masses.is_some()
    }

    pub fn missing_outpoints(&self) -> impl Iterator<Item = RegistryRef> + '_ {
        assert_eq!(self.entries.len(), self.tx.as_ref().inputs.len());
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(i, entry)| if entry.is_none() { Some(self.tx.as_ref().inputs[i].previous_outpoint) } else { None })
    }

    pub fn clear_entries(&mut self) {
        for entry in self.entries.iter_mut() {
            *entry = None;
        }
    }

    /// Returns the calculated feerate. The feerate is calculated as the amount of fee this
    /// transactions pays per gram of the aggregated contextual mass (max over compute, transient
    /// and storage masses). The function returns a value when calculated fee and calculated masses
    /// exist, otherwise `None` is returned.
    pub fn calculated_feerate(&self) -> Option<f64> {
        self.calculated_non_contextual_masses
            .map(|non_contextual_masses| ContextualMasses::new(self.tx.as_ref().mass()).max(non_contextual_masses))
            .and_then(|max_mass| self.calculated_fee.map(|fee| fee as f64 / max_mass as f64))
    }

    /// A function for estimating the amount of memory bytes used by this transaction (dedicated to mempool usage).
    /// We need consistency between estimation calls so only this function should be used for this purpose since
    /// `estimate_mem_bytes` is sensitive to pointer wrappers such as Arc
    pub fn mempool_estimated_bytes(&self) -> usize {
        self.estimate_mem_bytes()
    }

    pub fn has_parent(&self, possible_parent: TransactionId) -> bool {
        self.tx.as_ref().inputs.iter().any(|x| x.previous_outpoint.transaction_id == possible_parent)
    }

    pub fn has_parent_in_set(&self, possible_parents: &HashSet<TransactionId>) -> bool {
        self.tx.as_ref().inputs.iter().any(|x| possible_parents.contains(&x.previous_outpoint.transaction_id))
    }
}

impl<T: AsRef<Transaction>> MemSizeEstimator for MutableTransaction<T> {
    fn estimate_mem_bytes(&self) -> usize {
        size_of::<Self>()
            + self
                .entries
                .iter()
                .map(|op| {
                    // size_of::<Option<RegistryUnit>>() already counts SCRIPT_VECTOR_SIZE bytes within, so we only add the delta
                    size_of::<Option<RegistryUnit>>()
                        + op.as_ref().map_or(0, |e| e.script_public_key.script().len().saturating_sub(SCRIPT_VECTOR_SIZE))
                })
                .sum::<usize>()
            + self.tx.as_ref().estimate_mem_bytes()
    }
}

impl<T: AsRef<Transaction>> AsRef<Transaction> for MutableTransaction<T> {
    fn as_ref(&self) -> &Transaction {
        self.tx.as_ref()
    }
}

/// Private struct used to wrap a [`MutableTransaction`] as a [`VerifiableTransaction`]
struct MutableTransactionVerifiableWrapper<'a, T: AsRef<Transaction>> {
    inner: &'a MutableTransaction<T>,
}

impl<T: AsRef<Transaction>> VerifiableTransaction for MutableTransactionVerifiableWrapper<'_, T> {
    fn tx(&self) -> &Transaction {
        self.inner.tx.as_ref()
    }

    fn populated_input(&self, index: usize) -> (&TransactionInput, &RegistryUnit) {
        (
            &self.inner.tx.as_ref().inputs[index],
            self.inner.entries[index].as_ref().expect("expected to be called only following full REGISTRY_UNIT population"),
        )
    }

    fn registry_unit(&self, index: usize) -> Option<&RegistryUnit> {
        self.inner.entries.get(index).and_then(Option::as_ref)
    }
}

/// Specialized impl for `T=Arc<Transaction>`
impl MutableTransaction {
    pub fn from_tx(tx: Transaction) -> Self {
        Self::new(std::sync::Arc::new(tx))
    }
}

/// Alias for a fully mutable and owned transaction which can be populated with external data
/// and can also be modified internally and signed etc.
pub type SignableTransaction = MutableTransaction<Transaction>;

#[derive(Debug, Clone)]
pub enum TransactionType {
    Transaction,
    SignableTransaction,
}

#[derive(Debug, Clone)]
pub enum TransactionQueryResult {
    Transaction(Arc<Vec<Transaction>>),
    SignableTransaction(Arc<Vec<SignableTransaction>>),
}

// ═══════════════════════════════════════════════════════════════
// SAHYADRI FLASH TRANSACTION (SFT) — nonce-less transaction layer
// ═══════════════════════════════════════════════════════════════

#[derive(Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize, PartialEq, Eq)]
pub struct FlashTransaction {
    pub version: u16,
    pub pubkey: Vec<u8>,
    pub recipient: Vec<u8>,
    pub amount: u64,
    pub fee: u64,
    pub expiry_daa_score: u64,
    pub salt: [u8; 16],
    pub signature: Vec<u8>,
}

impl FlashTransaction {
    pub fn flash_id(&self) -> sahyadri_hashes::Hash {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_FLASH_ID_V1");
        h.update(self.version.to_le_bytes());
        h.update(&self.pubkey);
        h.update(&self.recipient);
        h.update(self.amount.to_le_bytes());
        h.update(self.fee.to_le_bytes());
        h.update(self.expiry_daa_score.to_le_bytes());
        h.update(&self.salt);
        let out: [u8; 32] = h.finalize().into();
        sahyadri_hashes::Hash::from_bytes(out)
    }

    pub fn sighash(&self, network_prefix: &[u8]) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_FLASH_TX_V1");
        h.update(network_prefix);
        h.update(self.version.to_le_bytes());
        h.update(&self.pubkey);
        h.update(&self.recipient);
        h.update(self.amount.to_le_bytes());
        h.update(self.fee.to_le_bytes());
        h.update(self.expiry_daa_score.to_le_bytes());
        h.update(&self.salt);
        h.finalize().into()
    }
    /// Encode this FlashTransaction into a Transaction (for block inclusion).
    /// Uses magic prefix `FLASH_V1` in the payload.
    pub fn to_transaction(&self) -> Transaction {
        let mut payload = Vec::with_capacity(8 + 4096);
        payload.extend_from_slice(b"FLASH_V1");
        payload.extend_from_slice(&self.version.to_le_bytes());
        payload.extend_from_slice(&(self.pubkey.len() as u32).to_le_bytes());
        payload.extend_from_slice(&self.pubkey);
        payload.extend_from_slice(&(self.recipient.len() as u32).to_le_bytes());
        payload.extend_from_slice(&self.recipient);
        payload.extend_from_slice(&self.amount.to_le_bytes());
        payload.extend_from_slice(&self.fee.to_le_bytes());
        payload.extend_from_slice(&self.expiry_daa_score.to_le_bytes());
        payload.extend_from_slice(&self.salt);
        payload.extend_from_slice(&(self.signature.len() as u32).to_le_bytes());
        payload.extend_from_slice(&self.signature);

        Transaction::new(0, vec![], vec![], 0, crate::subnets::SubnetworkId::from_bytes([0u8; 20]), 0, payload)
    }

    /// Decode a FlashTransaction from a Transaction, if it carries our magic prefix.
    pub fn from_transaction(tx: &Transaction) -> Option<FlashTransaction> {
        let p = &tx.payload;
        if p.len() < 8 || &p[..8] != b"FLASH_V1" {
            return None;
        }
        let mut off = 8;

        // version: u16
        if off + 2 > p.len() {
            return None;
        }
        let version = u16::from_le_bytes(p[off..off + 2].try_into().ok()?);
        off += 2;

        // pubkey
        if off + 4 > p.len() {
            return None;
        }
        let pk_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + pk_len > p.len() {
            return None;
        }
        let pubkey = p[off..off + pk_len].to_vec();
        off += pk_len;

        // recipient
        if off + 4 > p.len() {
            return None;
        }
        let rc_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + rc_len > p.len() {
            return None;
        }
        // recipient MUST be exactly 20 bytes.
        // Without this, a flash tx with a shorter recipient passed parse and
        // hit an `assert!` in `hash20_to_p2pkh_spk` — release-build assert →
        // every verifying node panicked simultaneously. Reject at parse time.
        if rc_len != 20 {
            return None;
        }
        let recipient = p[off..off + rc_len].to_vec();
        off += rc_len;

        // amount, fee, expiry
        if off + 24 > p.len() {
            return None;
        }
        let amount = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;
        let fee = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;
        let expiry_daa_score = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        // salt: [u8; 16]
        if off + 16 > p.len() {
            return None;
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&p[off..off + 16]);
        off += 16;

        // signature
        if off + 4 > p.len() {
            return None;
        }
        let sig_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + sig_len > p.len() {
            return None;
        }
        let signature = p[off..off + sig_len].to_vec();

        Some(FlashTransaction { version, pubkey, recipient, amount, fee, expiry_daa_score, salt, signature })
    }
}

// ═══════════════════════════════════════════════════════════════
// SAHYADRI SIGNATURELESS FLASH TRANSACTION (SFT_STARK)
// Pure zero-pubkey, zero-signature transaction container.
// ═══════════════════════════════════════════════════════════════

#[derive(Clone, Debug, Serialize, Deserialize, BorshSerialize, BorshDeserialize, PartialEq, Eq)]
pub struct StarkFlashTransaction {
    pub version: u16,
    /// 32-byte Poseidon2(DOMAIN_ADDR || sk) sender address (no public key exposed).
    pub sender_addr: [u8; 32],
    /// 32-byte Poseidon2(DOMAIN_ADDR || recipient_sk) recipient address.
    pub recipient: [u8; 32],
    pub amount: u64,
    pub fee: u64,
    pub expiry_daa_score: u64,
    pub salt: [u8; 16],
    /// Serialized SignaturelessAuthProof bytes (empty when stripped after block recursive proof folding).
    pub auth_proof: Vec<u8>,
}

impl StarkFlashTransaction {
    pub fn flash_id(&self) -> sahyadri_hashes::Hash {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_SFT_STARK_ID_V1");
        h.update(self.version.to_le_bytes());
        h.update(&self.sender_addr);
        h.update(&self.recipient);
        h.update(self.amount.to_le_bytes());
        h.update(self.fee.to_le_bytes());
        h.update(self.expiry_daa_score.to_le_bytes());
        h.update(&self.salt);
        let out: [u8; 32] = h.finalize().into();
        sahyadri_hashes::Hash::from_bytes(out)
    }

    /// Hash the canonical StarkFlash transaction intent.
    ///
    /// Binds network prefix, version, sender, recipient, amount, fee,
    /// expiry DAA score and salt. `auth_proof` is deliberately excluded:
    /// the proof authorizes this digest and including it would be circular.
    pub fn tx_hash(&self, network_prefix: &[u8]) -> [u8; 32] {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_SFT_STARK_V1");
        h.update(network_prefix);
        h.update(self.version.to_le_bytes());
        h.update(&self.sender_addr);
        h.update(&self.recipient);
        h.update(self.amount.to_le_bytes());
        h.update(self.fee.to_le_bytes());
        h.update(self.expiry_daa_score.to_le_bytes());
        h.update(&self.salt);
        h.finalize().into()
    }

    /// Encode with client STARK proof for mempool propagation.
    pub fn to_transaction(&self) -> Transaction {
        let mut payload = Vec::with_capacity(140 + self.auth_proof.len());
        payload.extend_from_slice(b"FLASH_STARK");
        payload.extend_from_slice(&self.version.to_le_bytes());
        payload.extend_from_slice(&self.sender_addr);
        payload.extend_from_slice(&self.recipient);
        payload.extend_from_slice(&self.amount.to_le_bytes());
        payload.extend_from_slice(&self.fee.to_le_bytes());
        payload.extend_from_slice(&self.expiry_daa_score.to_le_bytes());
        payload.extend_from_slice(&self.salt);
        payload.extend_from_slice(&(self.auth_proof.len() as u32).to_le_bytes());
        payload.extend_from_slice(&self.auth_proof);

        Transaction::new(0, vec![], vec![], 0, crate::subnets::SubnetworkId::from_bytes([0u8; 20]), 0, payload)
    }

    /// Strip client proof for 0-byte authentication storage once covered by block recursive proof.
    pub fn to_stripped_transaction(&self) -> Transaction {
        let mut stripped = self.clone();
        stripped.auth_proof.clear();
        stripped.to_transaction()
    }

    /// Decode a StarkFlashTransaction from a consensus Transaction payload.
    pub fn from_transaction(tx: &Transaction) -> Option<Self> {
        let p = &tx.payload;
        if p.len() < 11 || &p[..11] != b"FLASH_STARK" {
            return None;
        }
        let mut off = 11;

        if off + 2 + 32 + 32 + 24 + 16 + 4 > p.len() {
            return None;
        }
        let version = u16::from_le_bytes(p[off..off + 2].try_into().ok()?);
        off += 2;

        let mut sender_addr = [0u8; 32];
        sender_addr.copy_from_slice(&p[off..off + 32]);
        off += 32;

        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&p[off..off + 32]);
        off += 32;

        let amount = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;
        let fee = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;
        let expiry_daa_score = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        let mut salt = [0u8; 16];
        salt.copy_from_slice(&p[off..off + 16]);
        off += 16;

        let proof_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + proof_len != p.len() {
            return None;
        }
        let auth_proof = p[off..off + proof_len].to_vec();

        Some(Self { version, sender_addr, recipient, amount, fee, expiry_daa_score, salt, auth_proof })
    }
}


// ============================================================================
// SAHYADRI SALHER TRANSACTION — Stateful Hash-Chain Authorization
// ============================================================================

pub const SALHER_TX_MAGIC: &[u8; 9] = b"SALHER_TX";
pub const SALHER_TX_VERSION: u16 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalherTransaction {
    pub version: u16,
    /// 32-byte SALHER account address H(domain || profile || salt || C_0).
    pub sender_addr: [u8; 32],
    /// 32-byte recipient address (same csm1s 32-byte raw format).
    pub recipient: [u8; 32],
    pub amount: u64,
    pub fee: u64,
    /// Monotonic one-time authorization state index (0 for first spend, ratchets +1 per spend).
    pub state_index: u64,
    pub expiry_daa_score: u64,
    /// Serialized SalherPayload (2200 B for state_index == 0, 2184 B for state_index >= 1, empty when stripped).
    pub auth_payload: Vec<u8>,
}

impl SalherTransaction {
    pub fn salher_id(&self) -> sahyadri_hashes::Hash {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_SALHER_ID");
        h.update(self.version.to_le_bytes());
        h.update(&self.sender_addr);
        h.update(&self.recipient);
        h.update(self.amount.to_le_bytes());
        h.update(self.fee.to_le_bytes());
        h.update(self.state_index.to_le_bytes());
        h.update(self.expiry_daa_score.to_le_bytes());
        let out: [u8; 32] = h.finalize().into();
        sahyadri_hashes::Hash::from_bytes(out)
    }

    /// Canonical transaction body bytes bound by SALHER authorize() / verify().
    pub fn signing_bytes(&self, network_prefix: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(network_prefix.len() + 98);
        out.extend_from_slice(network_prefix);
        out.extend_from_slice(&self.version.to_le_bytes());
        out.extend_from_slice(&self.sender_addr);
        out.extend_from_slice(&self.recipient);
        out.extend_from_slice(&self.amount.to_le_bytes());
        out.extend_from_slice(&self.fee.to_le_bytes());
        out.extend_from_slice(&self.state_index.to_le_bytes());
        out.extend_from_slice(&self.expiry_daa_score.to_le_bytes());
        out
    }

    /// Encode with SALHER authorization payload for mempool and block propagation.
    pub fn to_transaction(&self) -> Transaction {
        let mut payload = Vec::with_capacity(111 + self.auth_payload.len());
        payload.extend_from_slice(SALHER_TX_MAGIC);
        payload.extend_from_slice(&self.version.to_le_bytes());
        payload.extend_from_slice(&self.sender_addr);
        payload.extend_from_slice(&self.recipient);
        payload.extend_from_slice(&self.amount.to_le_bytes());
        payload.extend_from_slice(&self.fee.to_le_bytes());
        payload.extend_from_slice(&self.state_index.to_le_bytes());
        payload.extend_from_slice(&self.expiry_daa_score.to_le_bytes());
        payload.extend_from_slice(&(self.auth_payload.len() as u32).to_le_bytes());
        payload.extend_from_slice(&self.auth_payload);

        Transaction::new(
            0,
            vec![],
            vec![],
            0,
            crate::subnets::SubnetworkId::from_bytes([0u8; 20]),
            0,
            payload,
        )
    }

    /// Strip authorization payload once covered by recursive block proof folding.
    pub fn to_stripped_transaction(&self) -> Transaction {
        let mut stripped = self.clone();
        stripped.auth_payload.clear();
        stripped.to_transaction()
    }

    /// Decode a SalherTransaction from a consensus Transaction payload.
    pub fn from_transaction(tx: &Transaction) -> Option<Self> {
        let p = &tx.payload;
        if p.len() < 111 || &p[..9] != SALHER_TX_MAGIC {
            return None;
        }
        let mut off = 9;

        let version = u16::from_le_bytes(p[off..off + 2].try_into().ok()?);
        off += 2;

        let mut sender_addr = [0u8; 32];
        sender_addr.copy_from_slice(&p[off..off + 32]);
        off += 32;

        let mut recipient = [0u8; 32];
        recipient.copy_from_slice(&p[off..off + 32]);
        off += 32;

        let amount = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        let fee = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        let state_index = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        let expiry_daa_score = u64::from_le_bytes(p[off..off + 8].try_into().ok()?);
        off += 8;

        let auth_len = u32::from_le_bytes(p[off..off + 4].try_into().ok()?) as usize;
        off += 4;

        if off.checked_add(auth_len)? != p.len() {
            return None;
        }
        let auth_payload = p[off..off + auth_len].to_vec();

        Some(Self {
            version,
            sender_addr,
            recipient,
            amount,
            fee,
            state_index,
            expiry_daa_score,
            auth_payload,
        })
    }

    pub fn is_salher_tx(tx: &Transaction) -> bool {
        tx.payload.len() >= 9 && &tx.payload[..9] == SALHER_TX_MAGIC
    }
}


// ============================================================================
// SAHYADRI SALHER TRANSACTION — Stateful Hash-Chain Authorization
// ============================================================================



#[cfg(test)]
mod tests {
    use super::*;
    use consensus_core::subnets::SUBNETWORK_ID_COINBASE;
    use smallvec::smallvec;

    fn test_transaction() -> Transaction {
        let script_public_key = ScriptPublicKey::new(
            0,
            smallvec![
                0x76, 0xa9, 0x21, 0x03, 0x2f, 0x7e, 0x43, 0x0a, 0xa4, 0xc9, 0xd1, 0x59, 0x43, 0x7e, 0x84, 0xb9, 0x75, 0xdc, 0x76,
                0xd9, 0x00, 0x3b, 0xf0, 0x92, 0x2c, 0xf3, 0xaa, 0x45, 0x28, 0x46, 0x4b, 0xab, 0x78, 0x0d, 0xba, 0x5e
            ],
        );
        Transaction::new(
            1,
            vec![
                TransactionInput {
                    previous_outpoint: RegistryRef {
                        transaction_id: TransactionId::from_slice(&[
                            0x16, 0x5e, 0x38, 0xe8, 0xb3, 0x91, 0x45, 0x95, 0xd9, 0xc6, 0x41, 0xf3, 0xb8, 0xee, 0xc2, 0xf3, 0x46,
                            0x11, 0x89, 0x6b, 0x82, 0x1a, 0x68, 0x3b, 0x7a, 0x4e, 0xde, 0xfe, 0x2c, 0x00, 0x00, 0x00,
                        ]),
                        index: 0xfffffffa,
                    },
                    signature_script: vec![
                        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
                        0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
                    ],
                    sequence: 2,
                    sig_op_count: 3,
                },
                TransactionInput {
                    previous_outpoint: RegistryRef {
                        transaction_id: TransactionId::from_slice(&[
                            0x4b, 0xb0, 0x75, 0x35, 0xdf, 0xd5, 0x8e, 0x0b, 0x3c, 0xd6, 0x4f, 0xd7, 0x15, 0x52, 0x80, 0x87, 0x2a,
                            0x04, 0x71, 0xbc, 0xf8, 0x30, 0x95, 0x52, 0x6a, 0xce, 0x0e, 0x38, 0xc6, 0x00, 0x00, 0x00,
                        ]),
                        index: 0xfffffffb,
                    },
                    signature_script: vec![
                        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31,
                        0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
                    ],
                    sequence: 4,
                    sig_op_count: 5,
                },
            ],
            vec![
                TransactionOutput { value: 6, script_public_key: script_public_key.clone() },
                TransactionOutput { value: 7, script_public_key },
            ],
            8,
            SUBNETWORK_ID_COINBASE,
            9,
            vec![
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12,
                0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25,
                0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b,
                0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e,
                0x5f, 0x60, 0x61, 0x62, 0x63,
            ],
        )
    }

    #[test]
    fn test_transaction_bincode() {
        let tx = test_transaction();
        let bts = bincode::serialize(&tx).unwrap();

        // standard, based on https://github.com/sahyadrinet/sahyadri/commit/7e947a06d2434daf4bc7064d4cd87dc1984b56fe
        let expected_bts = vec![
            1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 22, 94, 56, 232, 179, 145, 69, 149, 217, 198, 65, 243, 184, 238, 194, 243, 70, 17, 137, 107,
            130, 26, 104, 59, 122, 78, 222, 254, 44, 0, 0, 0, 250, 255, 255, 255, 32, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
            9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 2, 0, 0, 0, 0, 0, 0, 0, 3, 75,
            176, 117, 53, 223, 213, 142, 11, 60, 214, 79, 215, 21, 82, 128, 135, 42, 4, 113, 188, 248, 48, 149, 82, 106, 206, 14, 56,
            198, 0, 0, 0, 251, 255, 255, 255, 32, 0, 0, 0, 0, 0, 0, 0, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
            48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 4, 0, 0, 0, 0, 0, 0, 0, 5, 2, 0, 0, 0, 0, 0, 0, 0, 6, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 118, 169, 33, 3, 47, 126, 67, 10, 164, 201, 209, 89, 67, 126, 132, 185,
            117, 220, 118, 217, 0, 59, 240, 146, 44, 243, 170, 69, 40, 70, 75, 171, 120, 13, 186, 94, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            36, 0, 0, 0, 0, 0, 0, 0, 118, 169, 33, 3, 47, 126, 67, 10, 164, 201, 209, 89, 67, 126, 132, 185, 117, 220, 118, 217, 0,
            59, 240, 146, 44, 243, 170, 69, 40, 70, 75, 171, 120, 13, 186, 94, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
            13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42,
            43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72,
            73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 0, 0, 0, 0, 0,
            0, 0, 0, 69, 146, 193, 64, 98, 49, 45, 0, 77, 32, 25, 122, 77, 15, 211, 252, 61, 210, 82, 177, 39, 153, 127, 33, 188, 172,
            138, 38, 67, 75, 241, 176,
        ];
        assert_eq!(expected_bts, bts);
        assert_eq!(tx, bincode::deserialize(&bts).unwrap());
    }

    #[test]
    fn test_transaction_json() {
        let tx = test_transaction();
        let str = serde_json::to_string_pretty(&tx).unwrap();
        let expected_str = r#"{
  "version": 1,
  "inputs": [
    {
      "previousOutpoint": {
        "transactionId": "165e38e8b3914595d9c641f3b8eec2f34611896b821a683b7a4edefe2c000000",
        "index": 4294967290
      },
      "signatureScript": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
      "sequence": 2,
      "sigOpCount": 3
    },
    {
      "previousOutpoint": {
        "transactionId": "4bb07535dfd58e0b3cd64fd7155280872a0471bcf83095526ace0e38c6000000",
        "index": 4294967291
      },
      "signatureScript": "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
      "sequence": 4,
      "sigOpCount": 5
    }
  ],
  "outputs": [
    {
      "value": 6,
      "scriptPublicKey": "000076a921032f7e430aa4c9d159437e84b975dc76d9003bf0922cf3aa4528464bab780dba5e"
    },
    {
      "value": 7,
      "scriptPublicKey": "000076a921032f7e430aa4c9d159437e84b975dc76d9003bf0922cf3aa4528464bab780dba5e"
    }
  ],
  "lockTime": 8,
  "subnetworkId": "0100000000000000000000000000000000000000",
  "gas": 9,
  "payload": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60616263",
  "mass": 0,
  "id": "4592c14062312d004d20197a4d0fd3fc3dd252b127997f21bcac8a26434bf1b0"
}"#;
        assert_eq!(expected_str, str);
        assert_eq!(tx, serde_json::from_str(&str).unwrap());
    }

    #[test]
    fn test_spk_serde_json() {
        let vec = (0..SCRIPT_VECTOR_SIZE as u8).collect::<Vec<_>>();
        let spk = ScriptPublicKey::from_vec(0xc0de, vec.clone());
        let hex: String = serde_json::to_string(&spk).unwrap();
        assert_eq!("\"c0de000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122\"", hex);
        let spk = serde_json::from_str::<ScriptPublicKey>(&hex).unwrap();
        assert_eq!(spk.version, 0xc0de);
        assert_eq!(spk.script.as_slice(), vec.as_slice());
        let result = "00".parse::<ScriptPublicKey>();
        assert!(matches!(result, Err(faster_hex::Error::InvalidLength(2))));
        let result = "0000".parse::<ScriptPublicKey>();
        let _empty = ScriptPublicKey { version: 0, script: ScriptVec::new() };
        assert!(matches!(result, Ok(_empty)));
    }

    #[test]
    fn test_spk_borsh() {
        // Tests for ScriptPublicKey Borsh ser/deser since we manually implemented them
        let spk = ScriptPublicKey::from_vec(12, vec![32; 20]);
        let bin = borsh::to_vec(&spk).unwrap();
        let spk2: ScriptPublicKey = BorshDeserialize::try_from_slice(&bin).unwrap();
        assert_eq!(spk, spk2);

        let spk = ScriptPublicKey::from_vec(55455, vec![11; 200]);
        let bin = borsh::to_vec(&spk).unwrap();
        let spk2: ScriptPublicKey = BorshDeserialize::try_from_slice(&bin).unwrap();
        assert_eq!(spk, spk2);
    }

    // use wasm_bindgen_test::wasm_bindgen_test;
    // #[wasm_bindgen_test]
    // pub fn test_wasm_serde_spk_constructor() {
    // let str = "sahyadri:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j";
    // let a = Address::constructor(str);
    // let value = to_value(&a).unwrap();
    //
    // assert_eq!(JsValue::from_str("string"), value.js_typeof());
    // assert_eq!(value, JsValue::from_str(str));
    // assert_eq!(a, from_value(value).unwrap());
    // }
    //
    // #[wasm_bindgen_test]
    // pub fn test_wasm_js_serde_spk_object() {
    // let expected = Address::constructor("sahyadri:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j");
    //
    // use web_sys::console;
    // console::log_4(&"address: ".into(), &expected.version().into(), &expected.prefix().into(), &expected.payload().into());
    //
    // let obj = Object::new();
    // obj.set("version", &JsValue::from_str("PubKey")).unwrap();
    // obj.set("prefix", &JsValue::from_str("csm")).unwrap();
    // obj.set("payload", &JsValue::from_str("qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j")).unwrap();
    //
    // assert_eq!(JsValue::from_str("object"), obj.js_typeof());
    //
    // let obj_js = obj.into_js_result().unwrap();
    // let actual = from_value(obj_js).unwrap();
    // assert_eq!(expected, actual);
    // }
    //
    // #[wasm_bindgen_test]
    // pub fn test_wasm_serde_spk_object() {
    // use wasm_bindgen::convert::IntoWasmAbi;
    //
    // let expected = Address::constructor("sahyadri:qpauqsvk7yf9unexwmxsnmg547mhyga37csh0kj53q6xxgl24ydxjsgzthw5j");
    // let wasm_js_value: JsValue = expected.clone().into_abi().into();
    //
    // // use web_sys::console;
    // // console::log_4(&"address: ".into(), &expected.version().into(), &expected.prefix().into(), &expected.payload().into());
    //
    // let actual = from_value(wasm_js_value).unwrap();
    // assert_eq!(expected, actual);
    // }

    fn saqas_test_stark_flash_tx() -> StarkFlashTransaction {
        StarkFlashTransaction {
            version: 1,
            sender_addr: [0x11; 32],
            recipient: [0x22; 32],
            amount: 123_456,
            fee: 1_000,
            expiry_daa_score: 9_876,
            salt: [0xA5; 16],
            auth_proof: Vec::new(),
        }
    }

    #[test]
    fn stark_flash_tx_hash_binds_all_intent_fields_and_network_prefix() {
        let base = saqas_test_stark_flash_tx();
        let network = b"sahyadri";
        let base_hash = base.tx_hash(network);
        let base_id = base.flash_id();

        macro_rules! assert_intent_mutation {
            ($mutation:expr) => {{
                let mut changed = base.clone();
                ($mutation)(&mut changed);

                assert_ne!(base_hash, changed.tx_hash(network), "transaction hash failed to bind a changed intent field");
                assert_ne!(base_id, changed.flash_id(), "flash replay ID failed to bind a changed intent field");
            }};
        }

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.version = tx.version.wrapping_add(1);
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.sender_addr[0] ^= 1;
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.recipient[31] ^= 1;
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.amount = tx.amount.checked_add(1).unwrap();
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.fee = tx.fee.checked_add(1).unwrap();
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.expiry_daa_score = tx.expiry_daa_score.checked_add(1).unwrap();
        });

        assert_intent_mutation!(|tx: &mut StarkFlashTransaction| {
            tx.salt[8] ^= 1;
        });

        assert_ne!(base_hash, base.tx_hash(b"sahyadri-testnet"), "transaction hash must be domain-separated by network prefix");
    }

    #[test]
    fn stark_flash_auth_proof_is_excluded_from_intent_hash() {
        let base = saqas_test_stark_flash_tx();
        let base_hash = base.tx_hash(b"sahyadri");
        let base_id = base.flash_id();

        let mut with_proof = base.clone();
        with_proof.auth_proof = vec![0xA1, 0xB2, 0xC3, 0xD4];

        assert_eq!(base_hash, with_proof.tx_hash(b"sahyadri"), "auth proof must not be part of the digest it authorizes");
        assert_eq!(base_id, with_proof.flash_id(), "auth proof must not change the replay identity");

        let decoded = StarkFlashTransaction::from_transaction(&with_proof.to_transaction()).expect("full transaction should decode");

        assert_eq!(decoded, with_proof);
        assert_eq!(decoded.tx_hash(b"sahyadri"), base_hash);
    }

    #[test]
    fn stark_flash_transaction_payload_roundtrip_preserves_proof() {
        let mut original = saqas_test_stark_flash_tx();
        original.auth_proof = (0u8..=127).collect();

        let raw = original.to_transaction();
        let decoded = StarkFlashTransaction::from_transaction(&raw).expect("serialized StarkFlash transaction should decode");

        assert_eq!(decoded, original);

        let stripped_raw = original.to_stripped_transaction();
        let stripped = StarkFlashTransaction::from_transaction(&stripped_raw).expect("stripped StarkFlash transaction should decode");

        assert!(stripped.auth_proof.is_empty());
        assert_eq!(stripped.version, original.version);
        assert_eq!(stripped.sender_addr, original.sender_addr);
        assert_eq!(stripped.recipient, original.recipient);
        assert_eq!(stripped.amount, original.amount);
        assert_eq!(stripped.fee, original.fee);
        assert_eq!(stripped.expiry_daa_score, original.expiry_daa_score);
        assert_eq!(stripped.salt, original.salt);

        // Stripping the proof must not alter the authorization digest.
        assert_eq!(stripped.tx_hash(b"sahyadri"), original.tx_hash(b"sahyadri"));
        assert_eq!(stripped.flash_id(), original.flash_id());
    }
}
