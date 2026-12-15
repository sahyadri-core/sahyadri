//! Sahyadri Flash Transaction (SFT) — apply / reorg / SPK helpers.
//!
//! These functions are the runtime side of the nonce-less transaction
//! layer. They are called from `processor.rs` when a block commits or
//! reorgs. Splitting them out keeps `processor.rs` focused on the
//! commit/reorg orchestration and lets the flash-tx logic be tested
//! independently.

use crate::model::stores::account_store::{AccountStore, AccountStoreReader, DbAccountStore};
use rocksdb::WriteBatch;
use sahyadri_consensus_core::tx::{FlashTransaction, ScriptPublicKey};
use sahyadri_database::prelude::StoreError;
use sahyadri_hashes::Hash;

/// Convert a 20-byte address hash into a P2PKH script (`0x14 <20> 0xac`).
pub fn hash20_to_p2pkh_spk(hash20: &[u8]) -> ScriptPublicKey {
    assert!(hash20.len() >= 20, "recipient hash must be >= 20 bytes");
    let mut script = Vec::with_capacity(22);
    script.push(0x14);
    script.extend_from_slice(&hash20[..20]);
    script.push(0xac);
    ScriptPublicKey::from_vec(0, script)
}

/// Convert a sender pubkey (1952 bytes) into a P2PKH script.
/// Matches the wallet SDK's `pubkeyToAddress` derivation: `sha3(pubkey)[..20]`.
pub fn flash_pubkey_to_spk(pubkey: &[u8]) -> ScriptPublicKey {
    use sha3::{Digest, Sha3_256};
    let mut h = Sha3_256::new();
    h.update(pubkey);
    let hash = h.finalize();
    let hash20 = &hash[..20];
    let mut script = Vec::with_capacity(22);
    script.push(0x14);
    script.extend_from_slice(hash20);
    script.push(0xac);
    ScriptPublicKey::from_vec(0, script)
}

/// Apply a `FlashTransaction` from a specific block.
///
/// - Debits sender by `amount + fee`
/// - Credits recipient by `amount`
/// - Records `flash_id` with the source `block_hash` for reorg tracking
pub fn apply_flash_tx(
    account_store: &DbAccountStore,
    batch: &mut WriteBatch,
    tx: &FlashTransaction,
    block_hash: Hash,
) -> Result<(), StoreError> {
    let sender_spk = flash_pubkey_to_spk(&tx.pubkey);
    let recipient_spk = hash20_to_p2pkh_spk(&tx.recipient);

    // 1. Debit sender
    let mut sender = account_store.get(&sender_spk)?;
    let total_debit = tx
        .amount
        .checked_add(tx.fee)
        .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("flash debit overflow".to_string()))?;
    sender.balance = sender
        .balance
        .checked_sub(total_debit)
        .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("flash sender balance too low".to_string()))?;
    sender.record_flash(tx.flash_id(), tx.expiry_daa_score, block_hash);
    account_store.set_batch(batch, &sender_spk, sender)?;

    // 2. Credit recipient
    let mut recipient = account_store.get(&recipient_spk)?;
    recipient.balance = recipient
        .balance
        .checked_add(tx.amount)
        .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("flash credit overflow".to_string()))?;
    account_store.set_batch(batch, &recipient_spk, recipient)?;

    Ok(())
}

/// Reorg a block's `FlashTransaction`s.
///
/// Only unwinds entries whose `block_hash` matches the disconnected block.
/// This is safe under Ashwa Ordering: parallel flash-txs from *other* blocks stay
/// intact and remain replay-protected.
pub fn reorg_flash_block(
    account_store: &DbAccountStore,
    batch: &mut WriteBatch,
    block_hash: Hash,
    txs: &[FlashTransaction],
) -> Result<u64, StoreError> {
    // Returns the sum of fees actually unwound from this block. The caller
    // uses this to reverse the miner and treasury fee credits that were
    // applied in commit_virtual_state when this block was first added.
    // Without this reversal, every reorg would leave the credited fees in
    // circulation and inflate total supply.
    let mut fee_reversed: u64 = 0;
    for tx in txs {
        let sender_spk = flash_pubkey_to_spk(&tx.pubkey);
        let recipient_spk = hash20_to_p2pkh_spk(&tx.recipient);

        let mut sender = account_store.get(&sender_spk)?;
        if !sender.reorg_block_flashes(&block_hash) {
            // This block did not add the entry — nothing to unwind.
            continue;
        }
        // The recipient must still hold what this tx credited. Checked before any write,
        // so a failure never refunds the sender for money that no longer exists.
        if sender_spk != recipient_spk && account_store.get(&recipient_spk)?.balance < tx.amount {
            return Err(sahyadri_database::prelude::StoreError::DataInconsistency(
                "flash reorg: recipient balance below credited amount".to_string(),
            ));
        }
        let total_credit = tx.amount.saturating_add(tx.fee);
        sender.balance = sender.balance.saturating_add(total_credit);
        account_store.set_batch(batch, &sender_spk, sender)?;

        fee_reversed = fee_reversed.saturating_add(tx.fee);

        let mut recipient = account_store.get(&recipient_spk)?;
        recipient.balance = recipient
            .balance
            .checked_sub(tx.amount)
            .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("flash reorg: recipient underflow".to_string()))?;
        account_store.set_batch(batch, &recipient_spk, recipient)?;
    }

    Ok(fee_reversed)
}

/// Prune expired flash entries from the given set of accounts.
/// Cheap — only touches accounts that actually have flash history.
pub fn prune_flashes_for_accounts(
    account_store: &DbAccountStore,
    batch: &mut WriteBatch,
    accounts: &[ScriptPublicKey],
    current_daa_score: u64,
) -> Result<(), StoreError> {
    for spk in accounts {
        let mut acc = account_store.get(spk)?;
        if acc.recent_flashes.is_empty() {
            continue;
        }
        let before = acc.recent_flashes.len();
        acc.prune_recent_flashes(current_daa_score);
        if acc.recent_flashes.len() != before {
            account_store.set_batch(batch, spk, acc)?;
        }
    }
    Ok(())
}
<<<<<<< Updated upstream:consensus/src/pipeline/virtual_processor/flash_tx.rs
=======

/// Map the complete 32-byte signatureless address to its account-state key.
pub fn stark_addr_to_spk(addr32: &[u8; 32]) -> ScriptPublicKey {
    let mut script = Vec::with_capacity(34);
    script.push(0x20);
    script.extend_from_slice(addr32);
    script.push(0xac);
    ScriptPublicKey::from_vec(0, script)
}

/// Apply a `SalherTransaction` from a specific block.
pub fn apply_salher_flash_tx(
    account_store: &DbAccountStore,
    batch: &mut WriteBatch,
    tx: &sahyadri_consensus_core::tx::SalherTransaction,
    block_hash: Hash,
) -> Result<(), StoreError> {
    let sender_spk = stark_addr_to_spk(&tx.sender_addr);
    let recipient_spk = stark_addr_to_spk(&tx.recipient);

    let mut sender = account_store.get(&sender_spk)?;
    let total_debit =
        tx.amount.checked_add(tx.fee).ok_or_else(|| StoreError::DataInconsistency("salher flash debit overflow".to_string()))?;
    sender.balance = sender
        .balance
        .checked_sub(total_debit)
        .ok_or_else(|| StoreError::DataInconsistency("salher flash sender balance too low".to_string()))?;
    sender.record_flash(tx.salher_id(), tx.expiry_daa_score, block_hash);
    account_store.set_batch(batch, &sender_spk, sender)?;

    let mut recipient = account_store.get(&recipient_spk)?;
    recipient.balance = recipient
        .balance
        .checked_add(tx.amount)
        .ok_or_else(|| StoreError::DataInconsistency("stark flash credit overflow".to_string()))?;
    account_store.set_batch(batch, &recipient_spk, recipient)?;

    Ok(())
}

/// Reorg a block's `SalherTransaction`s safely under Ashwa Ordering.
pub fn reorg_salher_flash_block(
    account_store: &DbAccountStore,
    batch: &mut WriteBatch,
    block_hash: Hash,
    txs: &[sahyadri_consensus_core::tx::SalherTransaction],
) -> Result<u64, StoreError> {
    let mut fee_reversed: u64 = 0;
    for tx in txs {
        let sender_spk = stark_addr_to_spk(&tx.sender_addr);
        let recipient_spk = stark_addr_to_spk(&tx.recipient);

        let mut sender = account_store.get(&sender_spk)?;
        if !sender.reorg_block_flashes(&block_hash) {
            continue;
        }
        if sender_spk != recipient_spk && account_store.get(&recipient_spk)?.balance < tx.amount {
            return Err(StoreError::DataInconsistency("stark flash reorg: recipient balance below credited amount".to_string()));
        }
        let total_credit = tx.amount.saturating_add(tx.fee);
        sender.balance = sender.balance.saturating_add(total_credit);
        account_store.set_batch(batch, &sender_spk, sender)?;

        fee_reversed = fee_reversed.saturating_add(tx.fee);

        let mut recipient = account_store.get(&recipient_spk)?;
        recipient.balance = recipient
            .balance
            .checked_sub(tx.amount)
            .ok_or_else(|| StoreError::DataInconsistency("stark flash reorg: recipient underflow".to_string()))?;
        account_store.set_batch(batch, &recipient_spk, recipient)?;
    }

    Ok(fee_reversed)
}

#[cfg(test)]
mod salher_e2e_tests {
    use super::*;
    use crate::model::stores::account_states::AccountStatesStoreReader;
    use crate::model::stores::account_store::AccountState;
    use crate::pipeline::virtual_processor::account_changes::{
        compute_block_account_changes_with_salher, extract_salher_txs, read_account_state,
    };
    use sahyadri_consensus_core::tx::{SalherTransaction, Transaction};
    use sahyadri_database::prelude::{StoreError, StoreResult};
    use sahyadri_smt::MemStore as SmtMemoryStore;
    use std::collections::HashMap;
    use std::sync::RwLock;

    struct InMemoryStatesStore(RwLock<HashMap<Hash, AccountState>>);

    impl InMemoryStatesStore {
        fn new() -> Self {
            Self(RwLock::new(HashMap::new()))
        }
        fn insert(&self, state: AccountState) {
            self.0.write().unwrap().insert(state.content_hash(), state);
        }
    }

    impl AccountStatesStoreReader for InMemoryStatesStore {
        fn get(&self, state_hash: Hash) -> StoreResult<AccountState> {
            self.0
                .read()
                .unwrap()
                .get(&state_hash)
                .cloned()
                .ok_or(StoreError::KeyNotFound(sahyadri_database::prelude::DbKey::new(b"account_states", state_hash)))
        }
    }

    #[test]
    fn test_salher_tx_end_to_end_smt_ratchet_and_replay() {
        let hasher = salher::hash_suite::Shake256Suite;
        let sender_sk = salher::MasterSecret([0x17u8; 32]);
        let recipient_sk = salher::MasterSecret([0x29u8; 32]);
        let sender_id = salher::epoch::keygen_epoch(&hasher, &sender_sk);
        let recipient_id = salher::epoch::keygen_epoch(&hasher, &recipient_sk);

        let sender_spk = stark_addr_to_spk(&sender_id.address);
        let recipient_spk = stark_addr_to_spk(&recipient_id.address);

        let mut smt_store = SmtMemoryStore::default();
        let state_store = InMemoryStatesStore::new();

        let (root1, changes1) = compute_block_account_changes_with_salher(
            sahyadri_smt::EMPTY,
            &mut smt_store,
            &state_store,
            &[],
            &[],
            &[(sender_spk.clone(), 1_000_000)],
            100,
            None,
        )
        .unwrap();
        for (_, st) in changes1 {
            state_store.insert(st);
        }

        // Out-of-order slot 3 in epoch 0 (state_index = 0 * 16 + 3 = 3)
        let mut stx = SalherTransaction {
            version: 1,
            sender_addr: sender_id.address,
            recipient: recipient_id.address,
            amount: 400_000,
            fee: 2_000,
            state_index: 3,
            expiry_daa_score: 500,
            auth_payload: Vec::new(),
        };
        let mut net_id_bytes = [0u8; 4];
        salher::hash_suite::HashSuite::xof(&hasher, b"SALHER_NET_ID", &[b"sahyadri-mainnet"], &mut net_id_bytes);
        let net_id = u32::from_le_bytes(net_id_bytes);
        let signing_bytes = stx.signing_bytes(b"sahyadri-mainnet");
        let (payload, _) = salher::epoch::authorize_epoch(
            &hasher,
            &sender_id,
            &sender_sk,
            net_id,
            salher::params::ActionDomain::PaymentTx,
            0,
            3,
            false,
            &signing_bytes,
            50_000,
        )
        .unwrap();
        stx.auth_payload = payload.to_bytes();

        let raw_tx = stx.to_transaction();
        let dummy_cb = Transaction::new(
            0,
            vec![],
            vec![],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([0u8; 20]),
            0,
            vec![],
        );
        let extracted = extract_salher_txs(&[dummy_cb, raw_tx]);
        assert_eq!(extracted.len(), 1);

        let decoded = salher::epoch::SalherEpochPayload::from_bytes(&extracted[0].auth_payload, true).unwrap();
        let genesis = salher::epoch::AccountEpochState::genesis();
        let next_state = salher::epoch::verify_epoch(
            &hasher,
            net_id,
            salher::params::ActionDomain::PaymentTx,
            &extracted[0].sender_addr,
            &genesis,
            &extracted[0].signing_bytes(b"sahyadri-mainnet"),
            &decoded,
        )
        .expect("SALHER epoch verify must pass");
        assert_eq!(next_state.epoch, 0);
        assert_eq!(next_state.used_bitmap, 1u64 << 3);

        let (root2, changes2) = compute_block_account_changes_with_salher(
            root1,
            &mut smt_store,
            &state_store,
            &[],
            &extracted,
            &[],
            105,
            None,
        )
        .unwrap();
        for (_, st) in changes2 {
            state_store.insert(st);
        }

        let sender_after = read_account_state(&smt_store, &state_store, root2, &sender_spk).unwrap();
        let recipient_after = read_account_state(&smt_store, &state_store, root2, &recipient_spk).unwrap();
        assert_eq!(sender_after.balance, 598_000);
        assert_eq!(sender_after.salher_index, 0);
        assert_eq!(sender_after.salher_used_bitmap, 1u64 << 3);
        assert_eq!(sender_after.salher_commitment, None);
        assert_eq!(recipient_after.balance, 400_000);

        let (root3, _) = compute_block_account_changes_with_salher(
            root2,
            &mut smt_store,
            &state_store,
            &[],
            &extracted,
            &[],
            110,
            None,
        )
        .unwrap();
        let sender_replay = read_account_state(&smt_store, &state_store, root3, &sender_spk).unwrap();
        assert_eq!(sender_replay.balance, 598_000);
        assert_eq!(sender_replay.salher_index, 0);
        assert_eq!(sender_replay.salher_used_bitmap, 1u64 << 3);
    }
}
>>>>>>> Stashed changes:consensus/src/pipeline/virtual_processor/salher_tx.rs
