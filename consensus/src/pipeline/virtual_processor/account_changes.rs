//! Account state transition function.
//!
//! This module contains the pure function that computes the account
//! commitment for a block, given the parent's commitment and the block's
//! effects. Both the verify path and the block template path call this
//! function with identical inputs, guaranteeing byte-identical roots.
//!
//! The function:
//! 1. Starts from `parent_root`
//! 2. Applies flash tx effects (debit sender, credit recipient, record flash_id)
//! 3. Applies coinbase rewards (credit miner(s))
//! 4. Prunes expired flash entries on all touched accounts
//! 5. Updates the SMT overlay and returns the new root + list of changes
//!
//! The caller is responsible for persisting the overlay's pending nodes
//! and the new root. This function does not touch any persistent store.

<<<<<<< Updated upstream
use sahyadri_consensus_core::tx::{FlashTransaction, ScriptPublicKey};
=======
use sahyadri_consensus_core::tx::{FlashTransaction, SalherTransaction, ScriptPublicKey, StarkFlashTransaction};
>>>>>>> Stashed changes
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;
use sahyadri_smt::{self, NodeStore, H256};

use crate::model::stores::account_states::AccountStatesStoreReader;
use crate::model::stores::account_store::{AccountState, FlashEntry};
use crate::pipeline::virtual_processor::salher_tx::{flash_pubkey_to_spk, hash20_to_p2pkh_spk};


use sahyadri_consensus_core::model::proof::{
    AccountProof, AccountProofFlashEntry, AccountProofPayload, AccountProofState,
    AccountProofTerminal,
};

#[derive(Debug)]
pub enum AccountError {
    Smt(sahyadri_smt::SmtError),
    Store(StoreError),
    /// sender cannot cover amount + fee.
    InsufficientFunds,
    /// arithmetic overflow in balance math.
    ArithmeticOverflow,
}

impl From<sahyadri_smt::SmtError> for AccountError {
    fn from(e: sahyadri_smt::SmtError) -> Self {
        AccountError::Smt(e)
    }
}

impl From<StoreError> for AccountError {
    fn from(e: StoreError) -> Self {
        AccountError::Store(e)
    }
}

/// Deterministic SMT key for an account.
///
/// `sha3("SAHYADRI_SMT_KEY_V1" || version_le(2) || script_bytes)`
pub fn account_key_hash(spk: &ScriptPublicKey) -> H256 {
    let mut bytes = spk.version().to_le_bytes().to_vec();
    bytes.extend_from_slice(spk.script());
    sahyadri_smt::hash_key(&bytes)
}

/// Read the current account state via SMT → state_hash → state_store.
pub(crate) fn read_account_state(
    smt_overlay: &impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    root: H256,
    spk: &ScriptPublicKey,
) -> Result<AccountState, AccountError> {
    let key = account_key_hash(spk);
    match sahyadri_smt::get(smt_overlay, root, &key)? {
        None => Ok(AccountState::default()),
        Some(state_hash_bytes) => {
            let state_hash = Hash::from_bytes(state_hash_bytes);
            match state_store.get(state_hash) {
                Ok(state) => Ok(state),
                Err(e) => Err(AccountError::Store(e)),
            }
        }
    }
}

/// Compute the new SMT root and the set of account changes for a block.
///
/// Inputs:
/// - `parent_root`: SMT root of the block's selected parent (genesis = `sahyadri_smt::EMPTY`)
/// - `smt_overlay`: an `OverlayStore` on top of the persistent SMT node store
/// - `state_store`: content-addressed state snapshots (read-only)
/// - `flash_txs`: FlashTransactions accepted by this block, in canonical order
/// - `rewards`: block subsidy shares: `(spk, amount)`
/// - `fee_sinks`: miner and treasury accounts that receive the fees of the flash txs
///   applied by this call (90% / 10%)
/// - `daa_score`: current DAA score (for flash pruning)
///
/// Returns:
/// - `new_root`: SMT root after all changes
/// - `changes`: `(SPK, new_state)` for each account modified. Order is
/// unspecified (HashMap iteration); the SMT root is order-independent.
///
/// The changes carry `block_hash = Hash::default()`. Callers that persist
/// to the live `account_store` should overwrite this field with the actual
/// block hash for reorg tracking.
pub fn compute_block_account_changes(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    rewards: &[(ScriptPublicKey, u64)],
    daa_score: u64,
    fee_sinks: Option<&FeeSinks>,
) -> Result<(H256, Vec<(ScriptPublicKey, AccountState)>), AccountError> {
<<<<<<< Updated upstream
=======
    compute_block_account_changes_with_salher(parent_root, smt_overlay, state_store, flash_txs, &[], rewards, daa_score, fee_sinks)
}

pub fn compute_block_account_changes_with_salher(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    salher_txs: &[SalherTransaction],
    rewards: &[(ScriptPublicKey, u64)],
    daa_score: u64,
    fee_sinks: Option<&FeeSinks>,
) -> Result<(H256, Vec<(ScriptPublicKey, AccountState)>), AccountError> {
>>>>>>> Stashed changes
    use std::collections::HashMap;

    let mut touched: HashMap<ScriptPublicKey, AccountState> = HashMap::new();

    let mut applied_fee_total: u64 = 0;

    // ── 1. Apply flash txs ─────────────────────────────────────
    for tx in flash_txs {
        let sender_spk = flash_pubkey_to_spk(&tx.pubkey);
        let recipient_spk = hash20_to_p2pkh_spk(&tx.recipient);

        if !touched.contains_key(&sender_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &sender_spk)?;
            touched.insert(sender_spk.clone(), s);
        }
        if !touched.contains_key(&recipient_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &recipient_spk)?;
            touched.insert(recipient_spk.clone(), s);
        }

        // deterministic replay check against parent_root-derived state.
        // If flash_id was already applied in an ancestor block, skip here.
        // This runs identically during verify and commit (same parent_root),
        // so both produce the same filtered set and the same SMT root.
        let flash_id = tx.flash_id();
        if touched
            .get(&sender_spk)
            .unwrap()
            .recent_flashes
            .iter()
            .any(|f| f.flash_id == flash_id)
        {
            log::debug!(
                "flash_id already in parent chain state, skipping: {:?}",
                flash_id
            );
            continue;
        }

        // Checked arithmetic. A tx whose sender cannot fund amount + fee is skipped
        // deterministically (like a replayed tx) instead of invalidating the block.
        // Verify, commit and template all run this same function, so they agree.
        let Some(total_debit) = tx.amount.checked_add(tx.fee) else { continue };
        let sender_after = match touched.get(&sender_spk).unwrap().balance.checked_sub(total_debit) {
            Some(v) => v,
            None => {
                log::debug!("flash tx skipped, insufficient balance: {:?}", flash_id);
                continue;
            }
        };
        let recipient_before =
            if sender_spk == recipient_spk { sender_after } else { touched.get(&recipient_spk).unwrap().balance };
        if recipient_before.checked_add(tx.amount).is_none() {
            continue;
        }
        let Some(new_fee_total) = applied_fee_total.checked_add(tx.fee) else { continue };
        {
            let sender = touched.get_mut(&sender_spk).unwrap();
            sender.balance = sender_after;
<<<<<<< Updated upstream
            sender.recent_flashes.push(FlashEntry {
                flash_id,
                expiry_daa_score: tx.expiry_daa_score,
                block_hash: Hash::default(),
            });
=======
            sender.recent_flashes.push(FlashEntry { flash_id, expiry_daa_score: tx.expiry_daa_score, block_hash: Hash::default() });
>>>>>>> Stashed changes
        }
        {
            let recipient = touched.get_mut(&recipient_spk).unwrap();
            recipient.balance = recipient_before + tx.amount;
        }
        applied_fee_total = new_fee_total;
    }
<<<<<<< Updated upstream
=======

    apply_salher_txs_on_state(parent_root, smt_overlay, state_store, salher_txs, &mut touched, &mut applied_fee_total)?;
>>>>>>> Stashed changes

    // ── 1b. Credit the fees of the flash txs applied above ────
    // Only txs that were actually applied contribute (replayed txs are skipped
    // above and pay nothing), so the sender debit of amount + fee is matched
    // exactly by the miner and treasury credits: nothing is minted or burned.
    if applied_fee_total > 0 {
        if let Some(sinks) = fee_sinks {
            let (miner_fee, treasury_fee) = if sinks.treasury.is_some() {
                split_transaction_fees(applied_fee_total)
            } else {
                (applied_fee_total, 0)
            };
            let credits = [(Some(&sinks.miner), miner_fee), (sinks.treasury.as_ref(), treasury_fee)];
            for (spk, amount) in credits {
                let Some(spk) = spk else { continue };
                if amount == 0 {
                    continue;
                }
                if !touched.contains_key(spk) {
                    let s = read_account_state(smt_overlay, state_store, parent_root, spk)?;
                    touched.insert(spk.clone(), s);
                }
                let acct = touched.get_mut(spk).unwrap();
                acct.balance = acct.balance.checked_add(amount).ok_or(AccountError::ArithmeticOverflow)?;
            }
        }
    }

    // ── 2. Apply coinbase rewards ──────────────────────────────
    for (miner_spk, amount) in rewards {
        if !touched.contains_key(miner_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, miner_spk)?;
            touched.insert(miner_spk.clone(), s);
        }
        let miner = touched.get_mut(miner_spk).unwrap();
        miner.balance = miner
            .balance
            .checked_add(*amount)
            .ok_or(AccountError::ArithmeticOverflow)?;
    }

    // ── 3. Prune expired flashes on all touched accounts ───────
    for state in touched.values_mut() {
        state.prune_recent_flashes(daa_score);
    }

    // ── 4. Update SMT and produce the new root ─────────────────
    let mut root = parent_root;
    for (spk, state) in touched.iter() {
        let key = account_key_hash(spk);
        let leaf = if state.is_empty() {
            None // absent account
        } else {
            Some(state.content_hash().as_bytes())
        };
        root = sahyadri_smt::update(smt_overlay, root, &key, leaf)?;
    }

    Ok((root, touched.into_iter().collect()))
}

// ═══════════════════════════════════════════════════════════════
// Block effects extraction — existing commit logic pure it
// ═══════════════════════════════════════════════════════════════

use crate::processes::coinbase::{CoinbaseManager, split_block_subsidy, split_transaction_fees};
use sahyadri_consensus_core::tx::Transaction;

/// Convert treasury pubkey hex ko SPK.
/// Existing `commit_virtual_state` jaisa — `ScriptPublicKey::from_vec(0, raw_pubkey)`.
fn treasury_spk_from_hex(hex: &str) -> Option<ScriptPublicKey> {
    if hex.is_empty() {
        return None;
    }
<<<<<<< Updated upstream
    // Dilithium pubkey size = 1952 bytes
    let mut bytes = vec![0u8; 1952];
    if faster_hex::hex_decode(hex.as_bytes(), &mut bytes).is_ok() {
        Some(ScriptPublicKey::from_vec(0, bytes))
    } else {
        None
    }
=======
    let mut addr32 = [0u8; 32];
    if faster_hex::hex_decode(hex.as_bytes(), &mut addr32).is_ok() { Some(super::salher_tx::stark_addr_to_spk(&addr32)) } else { None }
>>>>>>> Stashed changes
}

/// Block ke txs se account-model effects nikalo.
///
/// **Ye function pure hai** — kuch mutate nahi karta.
///
/// Returns:
/// - `flash_txs`: block ke flash txs, canonical order me
/// - `rewards`: `[(spk, amount)]` — miner + treasury credit
///
/// DID txs aur legacy account txs **ignore** hote hain — ye SMT state ka
/// part nahi hain (DID alag store me, legacy dead hai).
pub fn extract_block_effects(
    txs: &[Transaction],
    coinbase_manager: &CoinbaseManager,
    treasury_hex: &str,
) -> (Vec<FlashTransaction>, Vec<(ScriptPublicKey, u64)>) {
    let mut flash_txs = Vec::new();
    let mut rewards = Vec::new();

    if txs.is_empty() {
        return (flash_txs, rewards);
    }

    // Coinbase reward split: 95% miner / 5% treasury.
    //
    // Only the block subsidy is split here. Flash transaction fees are split in
    // compute_block_account_changes, from the txs that were actually applied.
    if let Ok(cb) = coinbase_manager.deserialize_coinbase_payload(&txs[0].payload) {
        let total = cb.subsidy;
        if total > 0 {
            let (miner_reward, dev_fee) = if treasury_hex.is_empty() {
                (total, 0)
            } else {
                split_block_subsidy(total)
            };

            rewards.push((cb.miner_data.script_public_key.clone(), miner_reward));

            if dev_fee > 0 {
                if let Some(spk) = treasury_spk_from_hex(treasury_hex) {
                    rewards.push((spk, dev_fee));
                }
            }
        }
    }

    // ── Flash txs (skip coinbase) ──
    //
    // Only FLASH_V1 transactions contribute to account state here. Legacy
    // account transactions are rejected at mempool admission (isolation
    // validator), so they cannot appear in a committed block. DID operations
    // are folded into the same header commitment via compute_block_did_changes
    // on a separate path.
    for tx in txs.iter().skip(1) {
        if let Some(flash) = FlashTransaction::from_transaction(tx) {
            flash_txs.push(flash);
        }
    }

    (flash_txs, rewards)
}

// ═══════════════════════════════════════════════════════════════
// ACCOUNT PROOF GENERATION (light-client support)
// ═══════════════════════════════════════════════════════════════

/// Generate a proof of account membership / absence against `root`.
pub fn prove_account<S: NodeStore>(
    smt_store: &S,
    account_states_store: &dyn AccountStatesStoreReader,
    root: H256,
    spk: &ScriptPublicKey,
) -> Result<AccountProof, AccountError> {
    let key = account_key_hash(spk);

    // 1. SMT proof
    let smt_proof = sahyadri_smt::prove(smt_store, root, &key)
        .map_err(AccountError::Smt)?;

    // 2. Translate into serde-friendly shape
    let siblings = smt_proof.siblings.clone();
    let terminal = match smt_proof.terminal {
        sahyadri_smt::Terminal::Empty => AccountProofTerminal::Empty,
        sahyadri_smt::Terminal::Leaf { key, value } => {
            AccountProofTerminal::Leaf { key, value }
        }
    };

    // 3. Resolve account state via leaf value.
    //
    // Two exclusion cases exist:
    // (a) Empty terminal — path ends in an empty subtree.
    // (b) Divergent leaf — path ends at a leaf whose key differs from
    // the queried key. In that case the queried account is absent
    // and we MUST NOT return the divergent account's state.
    let (state, state_hash) = match &terminal {
        AccountProofTerminal::Empty => (None, [0u8; 32]),
        AccountProofTerminal::Leaf { key: leaf_key, value } => {
            if *leaf_key != key {
                // Divergent leaf — queried account is absent.
                (None, [0u8; 32])
            } else {
                // Inclusion — fetch the AccountState keyed by its content hash.
                match account_states_store.get(Hash::from_bytes(*value)) {
                    Ok(s) => (
                        Some(AccountProofState {
                            balance: s.balance,
                            recent_flashes: s
                                .recent_flashes
                                .iter()
                                .map(|f| AccountProofFlashEntry {
                                    flash_id: f.flash_id,
                                    expiry_daa_score: f.expiry_daa_score,
                                })
                                .collect(),
                            salher_index: s.salher_index,
                            salher_commitment: s.salher_commitment,
                            salher_used_bitmap: s.salher_used_bitmap,
                        }),
                        *value,
                    ),
                    Err(_) => (None, *value),
                }
            }
        }
    };

    Ok(AccountProof {
        block_hash: Default::default(),   // caller sets
        account_root: Hash::from_bytes(root),
        key,
        proof: AccountProofPayload { siblings, terminal },
        state,
        state_hash,
    })
}


/// Accounts that receive the flash transaction fees of one block.
#[derive(Clone, Debug)]
pub struct FeeSinks {
    pub miner: ScriptPublicKey,
    pub treasury: Option<ScriptPublicKey>,
}

/// Builds the fee recipients of a block from its coinbase payload. Returns
/// `None` when the payload cannot be decoded (coinbase validation rejects
/// such a block anyway).
pub fn fee_sinks_for_block(
    txs: &[Transaction],
    coinbase_manager: &CoinbaseManager,
    treasury_hex: &str,
) -> Option<FeeSinks> {
    let cb = coinbase_manager.deserialize_coinbase_payload(&txs.first()?.payload).ok()?;
    let treasury = if treasury_hex.is_empty() { None } else { treasury_spk_from_hex(treasury_hex) };
    Some(FeeSinks { miner: cb.miner_data.script_public_key.clone(), treasury })
}

#[cfg(test)]
mod proof_generation_tests {
    use super::*;
    use sahyadri_smt::{MemStore, EMPTY as SMT_EMPTY};
    use std::collections::HashMap;

    /// In-memory mock of `AccountStatesStoreReader` for tests.
    struct MockStatesStore(HashMap<Hash, AccountState>);

    impl AccountStatesStoreReader for MockStatesStore {
        fn get(&self, state_hash: Hash) -> Result<AccountState, StoreError> {
            self.0
                .get(&state_hash)
                .cloned()
                .ok_or_else(|| StoreError::DataInconsistency(format!("state not found: {state_hash}")))
        }
    }

    fn test_spk(seed: u8) -> ScriptPublicKey {
        ScriptPublicKey::from_vec(0, vec![seed; 20])
    }

    fn test_state(balance: u64) -> AccountState {
        AccountState { balance, recent_flashes: vec![], salher_index: 0, salher_commitment: None, salher_used_bitmap: 0 }
    }

    /// Insert an account into a fresh SMT, return (store, root, state_hash, state_store).
    fn setup_one_account(
        spk: &ScriptPublicKey,
        balance: u64,
    ) -> (MemStore, H256, Hash, MockStatesStore) {
        let mut smt = MemStore::default();
        let key = account_key_hash(spk);
        let state = test_state(balance);
        let state_hash = state.content_hash();
        let value: [u8; 32] = state_hash.as_bytes().try_into().unwrap();
        let root = sahyadri_smt::update(&mut smt, SMT_EMPTY, &key, Some(value)).unwrap();

        let mut states = HashMap::new();
        states.insert(state_hash, state);
        (smt, root, state_hash, MockStatesStore(states))
    }

    fn to_smt_proof(p: &AccountProofPayload) -> sahyadri_smt::Proof {
        sahyadri_smt::Proof {
            siblings: p.siblings.clone(),
            terminal: match &p.terminal {
                AccountProofTerminal::Empty => sahyadri_smt::Terminal::Empty,
                AccountProofTerminal::Leaf { key, value } => {
                    sahyadri_smt::Terminal::Leaf { key: *key, value: *value }
                }
            },
        }
    }

    #[test]
    fn test_prove_account_inclusion() {
        let spk = test_spk(1);
        let (smt, root, state_hash, states) = setup_one_account(&spk, 1_000);

        let proof = prove_account(&smt, &states, root, &spk).expect("proof generation failed");

        // Leaf terminal expected
        assert!(matches!(proof.proof.terminal, AccountProofTerminal::Leaf { .. }));
        assert_eq!(proof.account_root, Hash::from_bytes(root));
        assert_eq!(proof.key, account_key_hash(&spk));
        let expected_value: [u8; 32] = state_hash.as_bytes().try_into().unwrap();
        assert_eq!(proof.state_hash, expected_value);

        // Resolved state
        let s = proof.state.as_ref().expect("state should be Some");
        assert_eq!(s.balance, 1_000);
        assert!(s.recent_flashes.is_empty());

        // Cryptographic verification
        let value: [u8; 32] = state_hash.as_bytes().try_into().unwrap();
        let smt_proof = to_smt_proof(&proof.proof);
        assert!(
            sahyadri_smt::verify_inclusion(&root, &proof.key, &value, &smt_proof),
            "inclusion proof must verify against root"
        );
    }

    #[test]
    fn test_prove_account_exclusion() {
        // Tree has account #1, we query #2
        let existing = test_spk(1);
        let (smt, root, _, states) = setup_one_account(&existing, 500);

        let absent = test_spk(2);
        let proof = prove_account(&smt, &states, root, &absent).expect("proof generation failed");

        // Absence shape: either an empty terminal OR a divergent leaf
        // (a leaf whose key differs from the queried key).
        match &proof.proof.terminal {
            AccountProofTerminal::Empty => {}
            AccountProofTerminal::Leaf { key, .. } => {
                assert_ne!(*key, proof.key, "divergent leaf must not carry the queried key");
            }
        }

        // Either way, the queried account is absent.
        assert!(proof.state.is_none(), "exclusion proof must not yield a state");
        assert_eq!(proof.state_hash, [0u8; 32]);

        // Cryptographic verification (handles both exclusion cases).
        let smt_proof = to_smt_proof(&proof.proof);
        assert!(
            sahyadri_smt::verify_exclusion(&root, &proof.key, &smt_proof),
            "exclusion proof must verify against root"
        );
    }

    #[test]
    fn test_prove_account_against_empty_tree() {
        let smt = MemStore::default();
        let root = SMT_EMPTY;
        let states = MockStatesStore(HashMap::new());

        let spk = test_spk(3);
        let proof = prove_account(&smt, &states, root, &spk).expect("proof generation failed");

        assert!(matches!(proof.proof.terminal, AccountProofTerminal::Empty));
        assert!(proof.state.is_none());

        let smt_proof = to_smt_proof(&proof.proof);
        assert!(sahyadri_smt::verify_exclusion(&root, &proof.key, &smt_proof));
    }
}

#[cfg(test)]
mod fee_policy_tests {
    use crate::processes::coinbase::split_transaction_fees;

    #[test]
    fn fee_split_is_ninety_ten_and_conserves_every_kana() {
        assert_eq!(split_transaction_fees(1000), (900, 100));
        for f in [0u64, 1, 9, 10, 11, 999, 1001, 123_456_789, u64::MAX] {
            let (miner, treasury) = split_transaction_fees(f);
            assert_eq!(miner.checked_add(treasury), Some(f));
        }
    }

    #[test]
    fn treasury_key_is_decodable() {
        let hex = super::super::processor::SAHYADRI_TREASURY_PUBKEY_HEX;
        if !hex.is_empty() {
            assert!(super::treasury_spk_from_hex(hex).is_some());
        }
    }
}
<<<<<<< Updated upstream
=======

/// Extract all `FLASH_STARK` transactions from a block's transaction list (skipping coinbase).

pub fn extract_salher_txs(txs: &[Transaction]) -> Vec<SalherTransaction> {
    if txs.len() <= 1 {
        return Vec::new();
    }
    txs.iter().skip(1).filter_map(SalherTransaction::from_transaction).collect()
}

pub fn apply_salher_txs_on_state(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    salher_txs: &[SalherTransaction],
    touched: &mut std::collections::HashMap<ScriptPublicKey, AccountState>,
    applied_fee_total: &mut u64,
) -> Result<(), AccountError> {
    for tx in salher_txs {
        let sender_spk = super::salher_tx::stark_addr_to_spk(&tx.sender_addr);
        let recipient_spk = super::salher_tx::stark_addr_to_spk(&tx.recipient);

        if !touched.contains_key(&sender_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &sender_spk)?;
            touched.insert(sender_spk.clone(), s);
        }
        if !touched.contains_key(&recipient_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &recipient_spk)?;
            touched.insert(recipient_spk.clone(), s);
        }

        let slots = salher::params::EPOCH_SLOTS as u64;
        let epoch = tx.state_index / slots;
        let slot = (tx.state_index % slots) as u8;
        let slot_mask = 1u64 << slot;
        {
            let cur = touched.get(&sender_spk).unwrap();
            if cur.salher_index != epoch || (cur.salher_used_bitmap & slot_mask) != 0 {
                continue;
            }
        }

        let Ok(payload) = salher::epoch::SalherEpochPayload::from_bytes(&tx.auth_payload, epoch == 0) else {
            continue;
        };
        if payload.epoch != epoch || payload.slot != slot {
            continue;
        }

        let Some(total_debit) = tx.amount.checked_add(tx.fee) else { continue };
        let Some(sender_after) = touched.get(&sender_spk).unwrap().balance.checked_sub(total_debit) else {
            continue;
        };
        let recipient_before = if sender_spk == recipient_spk {
            sender_after
        } else {
            touched.get(&recipient_spk).unwrap().balance
        };
        if recipient_before.checked_add(tx.amount).is_none() {
            continue;
        }
        let Some(new_fee_total) = applied_fee_total.checked_add(tx.fee) else { continue };

        {
            let sender = touched.get_mut(&sender_spk).unwrap();
            sender.balance = sender_after;
            let new_bitmap = sender.salher_used_bitmap | slot_mask;
            if payload.rotate_epoch || new_bitmap == salher::params::EPOCH_FULL_MASK {
                sender.salher_index = sender.salher_index.saturating_add(1);
                sender.salher_commitment = Some(payload.next_epoch_root);
                sender.salher_used_bitmap = 0;
            } else {
                sender.salher_used_bitmap = new_bitmap;
            }
        }
        {
            let recipient = touched.get_mut(&recipient_spk).unwrap();
            recipient.balance = recipient_before + tx.amount;
        }
        *applied_fee_total = new_fee_total;
    }
    Ok(())
}

pub fn extract_stark_flash_txs(txs: &[Transaction]) -> Vec<StarkFlashTransaction> {
    if txs.is_empty() {
        return Vec::new();
    }
    txs.iter().skip(1).filter_map(StarkFlashTransaction::from_transaction).collect()
}
>>>>>>> Stashed changes
