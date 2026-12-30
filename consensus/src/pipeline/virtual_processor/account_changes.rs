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

use sahyadri_consensus_core::tx::{FlashTransaction, ScriptPublicKey};
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;
use sahyadri_smt::{self, H256, NodeStore};

use crate::model::stores::account_states::AccountStatesStoreReader;
use crate::model::stores::account_store::AccountState;

use sahyadri_consensus_core::model::proof::{
    AccountProof, AccountProofFlashEntry, AccountProofPayload, AccountProofPendingReward, AccountProofState, AccountProofTerminal,
};

#[derive(Debug)]
pub enum AccountError {
    Smt(sahyadri_smt::SmtError),
    Store(StoreError),
    /// sender cannot cover amount + fee.
    InsufficientFunds,
    /// arithmetic overflow in balance math.
    ArithmeticOverflow,
    InvalidFlashAuthorization,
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
pub fn compute_block_account_changes_with_saras_flash(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    rewards: &[(ScriptPublicKey, u64)],
    daa_score: u64,
    fee_sinks: Option<&FeeSinks>,
) -> Result<(H256, Vec<(ScriptPublicKey, AccountState)>), AccountError> {
    compute_block_account_changes_with_saras_flash_context(
        parent_root, smt_overlay, state_store, flash_txs, rewards, daa_score, fee_sinks, 0, b"",
    )
}

pub fn compute_block_account_changes_with_saras_flash_context(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    rewards: &[(ScriptPublicKey, u64)],
    daa_score: u64,
    fee_sinks: Option<&FeeSinks>,
    saras_net_id: u32,
    saras_network_domain: &[u8],
) -> Result<(H256, Vec<(ScriptPublicKey, AccountState)>), AccountError> {
    compute_block_account_changes_with_saras_flash_maturity(
        parent_root,
        smt_overlay,
        state_store,
        flash_txs,
        rewards,
        daa_score,
        fee_sinks,
        saras_net_id,
        saras_network_domain,
        0,
    )
}

pub fn compute_block_account_changes_with_saras_flash_maturity(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    rewards: &[(ScriptPublicKey, u64)],
    daa_score: u64,
    fee_sinks: Option<&FeeSinks>,
    saras_net_id: u32,
    saras_network_domain: &[u8],
    coinbase_maturity: u64,
) -> Result<(H256, Vec<(ScriptPublicKey, AccountState)>), AccountError> {
    use std::collections::HashMap;

    let mut touched: HashMap<ScriptPublicKey, AccountState> = HashMap::new();

    let mut applied_fee_total: u64 = 0;

    apply_flash_transactions(
        parent_root, smt_overlay, state_store, flash_txs,
        &mut touched, &mut applied_fee_total, daa_score,
        saras_net_id, saras_network_domain,
    )?;

    // ── 1b. Credit the fees of the flash txs applied above ────
    // Only txs that were actually applied contribute (replayed txs are skipped
    // above and pay nothing), so the sender debit of amount + fee is matched
    // exactly by the miner and treasury credits: nothing is minted or burned.
    if applied_fee_total > 0 {
        if let Some(sinks) = fee_sinks {
            let (miner_fee, treasury_fee) =
                if sinks.treasury.is_some() { split_transaction_fees(applied_fee_total) } else { (applied_fee_total, 0) };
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
        miner.mature_pending_rewards(daa_score).map_err(|_| AccountError::ArithmeticOverflow)?;
        if coinbase_maturity == 0 {
            miner.balance = miner.balance.checked_add(*amount).ok_or(AccountError::ArithmeticOverflow)?;
        } else {
            let mature_daa = daa_score.saturating_add(coinbase_maturity);
            miner.add_pending_reward(*amount, mature_daa).map_err(|_| AccountError::ArithmeticOverflow)?;
        }
    }

    // ── 3. Prune expired flashes & promote mature rewards ──────
    for state in touched.values_mut() {
        state.prune_recent_flashes(daa_score);
        state.mature_pending_rewards(daa_score).map_err(|_| AccountError::ArithmeticOverflow)?;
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

/// Convert 32-byte signatureless treasury address hex (64 hex chars) to SPK.
pub(super) fn treasury_spk_from_hex(hex: &str) -> Option<ScriptPublicKey> {
    if hex.len() != 64 {
        return None;
    }
    let mut addr32 = [0u8; 32];
    if faster_hex::hex_decode(hex.as_bytes(), &mut addr32).is_ok() { Some(super::flash_tx::flash_addr_to_spk(&addr32)) } else { None }
}

///
/// Returns:
/// - `rewards`: `[(spk, amount)]` — miner + treasury credit
///
pub fn extract_block_effects(
    txs: &[Transaction],
    coinbase_manager: &CoinbaseManager,
    treasury_hex: &str,
    network_fund_hex: &str,
) -> (Vec<FlashTransaction>, Vec<(ScriptPublicKey, u64)>) {
    let mut flash_txs = Vec::new();
    let mut rewards = Vec::new();

    if txs.is_empty() {
        return (flash_txs, rewards);
    }

    // Coinbase reward split: 90% miner / 5% treasury / 5% network fund.
    //
    // Only the block subsidy is split here. Flash transaction fees are split in
    // compute_block_account_changes, from the txs that were actually applied.
    if let Ok(cb) = coinbase_manager.deserialize_coinbase_payload(&txs[0].payload) {
        let total = cb.subsidy;
        if total > 0 {
            let (base_miner, raw_treasury, raw_netfund) = split_block_subsidy(total);
            let treasury_spk = if treasury_hex.is_empty() { None } else { treasury_spk_from_hex(treasury_hex) };
            let netfund_spk = if network_fund_hex.is_empty() { None } else { treasury_spk_from_hex(network_fund_hex) };

            let treasury_reward = if treasury_spk.is_some() { raw_treasury } else { 0 };
            let netfund_reward = if netfund_spk.is_some() { raw_netfund } else { 0 };
            let miner_reward = base_miner + (raw_treasury - treasury_reward) + (raw_netfund - netfund_reward);

            rewards.push((cb.miner_data.script_public_key.clone(), miner_reward));

            if treasury_reward > 0 {
                if let Some(spk) = treasury_spk {
                    rewards.push((spk, treasury_reward));
                }
            }
            if netfund_reward > 0 {
                if let Some(spk) = netfund_spk {
                    rewards.push((spk, netfund_reward));
                }
            }
        }
    }

    // Flash transactions (skip coinbase). The decoder accepts canonical
    // canonical FLASH_TX only so old mined blocks remain verifiable.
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
    let smt_proof = sahyadri_smt::prove(smt_store, root, &key).map_err(AccountError::Smt)?;

    // 2. Translate into serde-friendly shape
    let siblings = smt_proof.siblings.clone();
    let terminal = match smt_proof.terminal {
        sahyadri_smt::Terminal::Empty => AccountProofTerminal::Empty,
        sahyadri_smt::Terminal::Leaf { key, value } => AccountProofTerminal::Leaf { key, value },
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
                                .map(|f| AccountProofFlashEntry { flash_id: f.flash_id, expiry_daa_score: f.expiry_daa_score })
                                .collect(),
                            saras_index: s.saras_index,
                            saras_commitment: s.saras_commitment,
                            saras_used_bitmap: s.saras_used_bitmap,
                            pending_rewards: s
                                .pending_rewards
                                .iter()
                                .map(|r| AccountProofPendingReward {
                                    amount: r.amount,
                                    mature_daa_score: r.mature_daa_score,
                                })
                                .collect(),
                        }),
                        *value,
                    ),
                    Err(_) => (None, *value),
                }
            }
        }
    };

    Ok(AccountProof {
        block_hash: Default::default(), // caller sets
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
pub fn fee_sinks_for_block(txs: &[Transaction], coinbase_manager: &CoinbaseManager, treasury_hex: &str) -> Option<FeeSinks> {
    let cb = coinbase_manager.deserialize_coinbase_payload(&txs.first()?.payload).ok()?;
    let treasury = if treasury_hex.is_empty() { None } else { treasury_spk_from_hex(treasury_hex) };
    Some(FeeSinks { miner: cb.miner_data.script_public_key.clone(), treasury })
}

#[cfg(test)]
mod proof_generation_tests {
    use super::*;
    use sahyadri_smt::{EMPTY as SMT_EMPTY, MemStore};
    use std::collections::HashMap;

    /// In-memory mock of `AccountStatesStoreReader` for tests.
    struct MockStatesStore(HashMap<Hash, AccountState>);

    impl AccountStatesStoreReader for MockStatesStore {
        fn get(&self, state_hash: Hash) -> Result<AccountState, StoreError> {
            self.0.get(&state_hash).cloned().ok_or_else(|| StoreError::DataInconsistency(format!("state not found: {state_hash}")))
        }
    }

    fn test_spk(seed: u8) -> ScriptPublicKey {
        ScriptPublicKey::from_vec(0, vec![seed; 20])
    }

    fn test_state(balance: u64) -> AccountState {
        AccountState::new(balance)
    }

    /// Insert an account into a fresh SMT, return (store, root, state_hash, state_store).
    fn setup_one_account(spk: &ScriptPublicKey, balance: u64) -> (MemStore, H256, Hash, MockStatesStore) {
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
                AccountProofTerminal::Leaf { key, value } => sahyadri_smt::Terminal::Leaf { key: *key, value: *value },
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
        assert!(sahyadri_smt::verify_inclusion(&root, &proof.key, &value, &smt_proof), "inclusion proof must verify against root");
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
        assert!(sahyadri_smt::verify_exclusion(&root, &proof.key, &smt_proof), "exclusion proof must verify against root");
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
    fn subsidy_split_is_ninety_five_five_and_conserves_every_kana() {
        use crate::processes::coinbase::split_block_subsidy;
        assert_eq!(split_block_subsidy(1000), (900, 50, 50));
        for s in [0u64, 1, 19, 20, 21, 999, 1001, 123_456_789, u64::MAX] {
            let (miner, treasury, netfund) = split_block_subsidy(s);
            assert_eq!(miner.checked_add(treasury).and_then(|v| v.checked_add(netfund)), Some(s));
        }
    }

    #[test]
    fn treasury_key_is_decodable() {
        let hex = super::super::processor::SAHYADRI_TREASURY_PUBKEY_HEX;
        if !hex.is_empty() {
            assert!(super::treasury_spk_from_hex(hex).is_some());
        }
        let nf_hex = super::super::processor::SAHYADRI_NETWORK_FUND_PUBKEY_HEX;
        if !nf_hex.is_empty() {
            assert!(super::treasury_spk_from_hex(nf_hex).is_some());
        }
    }
}


pub fn extract_flash_transactions(txs: &[Transaction]) -> Vec<FlashTransaction> {
    if txs.len() <= 1 {
        return Vec::new();
    }
    txs.iter().skip(1).filter_map(FlashTransaction::from_transaction).collect()
}

pub fn apply_flash_transactions(
    parent_root: H256,
    smt_overlay: &mut impl NodeStore,
    state_store: &dyn AccountStatesStoreReader,
    flash_txs: &[FlashTransaction],
    touched: &mut std::collections::HashMap<ScriptPublicKey, AccountState>,
    applied_fee_total: &mut u64,
    daa_score: u64,
    saras_net_id: u32,
    saras_network_domain: &[u8],
) -> Result<(), AccountError> {
    for tx in flash_txs {
        let sender_spk = super::flash_tx::flash_addr_to_spk(&tx.sender_addr);
        let recipient_spk = super::flash_tx::flash_addr_to_spk(&tx.recipient);

        if !touched.contains_key(&sender_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &sender_spk)?;
            touched.insert(sender_spk.clone(), s);
        }
        if !touched.contains_key(&recipient_spk) {
            let s = read_account_state(smt_overlay, state_store, parent_root, &recipient_spk)?;
            touched.insert(recipient_spk.clone(), s);
        }

        if daa_score > tx.expiry_daa_score || tx.fee < 1_000 || tx.auth_payload.is_empty() {
            return Err(AccountError::InvalidFlashAuthorization);
        }

        let slots = saras::params::EPOCH_SLOTS as u64;
        let epoch = tx.state_index / slots;
        let slot = (tx.state_index % slots) as u8;

        let current_state = {
            let cur = touched.get(&sender_spk).unwrap();
            if cur.saras_index != epoch {
                return Err(AccountError::InvalidFlashAuthorization);
            }

            saras::epoch::AccountEpochState {
                epoch: cur.saras_index,
                epoch_root: cur.saras_commitment,
                used_bitmap: cur.saras_used_bitmap,
            }
        };

        let Ok(payload) =
            saras::epoch::SarasEpochPayload::from_bytes(&tx.auth_payload, epoch == 0)
        else {
            return Err(AccountError::InvalidFlashAuthorization);
        };

        if payload.epoch != epoch || payload.slot != slot {
            return Err(AccountError::InvalidFlashAuthorization);
        }

        let signing_bytes = tx.signing_bytes(saras_network_domain);

        let next_state = match saras::epoch::verify_epoch(
            &saras::hash_suite::Shake256Suite,
            saras_net_id,
            saras::params::ActionDomain::PaymentTx,
            &tx.sender_addr,
            &current_state,
            &signing_bytes,
            &payload,
        ) {
            Ok(state) => state,
            Err(error) => {
                log::debug!(
                    "SARAS payment authorization rejected for {:?}: {:?}",
                    tx.flash_id(),
                    error
                );
                return Err(AccountError::InvalidFlashAuthorization);
            }
        };

        let Some(total_debit) = tx.amount.checked_add(tx.fee) else { return Err(AccountError::ArithmeticOverflow); };
        touched
            .get_mut(&sender_spk)
            .unwrap()
            .mature_pending_rewards(daa_score)
            .map_err(|_| AccountError::ArithmeticOverflow)?;
        let Some(sender_after) = touched.get(&sender_spk).unwrap().balance.checked_sub(total_debit) else {
            return Err(AccountError::InvalidFlashAuthorization);
        };

        let recipient_before = if sender_spk == recipient_spk {
            sender_after
        } else {
            touched.get(&recipient_spk).unwrap().balance
        };

        if recipient_before.checked_add(tx.amount).is_none() {
            return Err(AccountError::InvalidFlashAuthorization);
        }

        let Some(new_fee_total) = applied_fee_total.checked_add(tx.fee) else { return Err(AccountError::ArithmeticOverflow); };

        {
            let sender = touched.get_mut(&sender_spk).unwrap();
            sender.balance = sender_after;
            sender.saras_index = next_state.epoch;
            sender.saras_commitment = next_state.epoch_root;
            sender.saras_used_bitmap = next_state.used_bitmap;
        }

        {
            let recipient = touched.get_mut(&recipient_spk).unwrap();
            recipient.balance = recipient_before + tx.amount;
        }

        *applied_fee_total = new_fee_total;
    }
    Ok(())
}
