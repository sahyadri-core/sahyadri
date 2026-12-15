//! Account-model mempool state tracker (replaces legacy `MempoolRegistryUnitSet`).
//!
//! In the account model there are no outpoints. The only two invariants the
//! mempool must enforce are:
//!   1. Flash-tx replay: same `flash_id` must not enter mempool twice.
//!   2. Aggregate over-spend: sum of (amount+fee) per sender must not exceed
//!      the sender's on-chain balance.
//!
//! RBF is expressed as: same sender, same flash_id → treated as double-spend,
//! and the higher-feerate version replaces the older one.

use std::collections::HashMap;

use crate::mempool::{
    errors::{RuleError, RuleResult},
    model::tx::DoubleSpend,
};
<<<<<<< Updated upstream
use sahyadri_consensus_core::tx::{FlashTransaction, MutableTransaction, TransactionId, RegistryRef};
=======
use sahyadri_consensus_core::tx::{FlashTransaction, MutableTransaction, RegistryRef, SalherTransaction, TransactionId};
>>>>>>> Stashed changes
use sahyadri_hashes::Hash;

pub(crate) struct MempoolAccountSet {
    /// flash_id → mempool tx id (replay + RBF owner lookup)
    flash_owners: HashMap<Hash, TransactionId>,
    /// (sender_addr, salher state_index) → mempool tx id (one-time ratchet conflict guard)
    salher_index_owners: HashMap<(Vec<u8>, u64), TransactionId>,
    /// sender key/address → total pending debit across DAG/mempool
    pending_debits: HashMap<Vec<u8>, u64>,
    /// tx_id → (sender key/address, debit, optional (sender_addr, state_index))
    tx_debits: HashMap<TransactionId, (Vec<u8>, u64, Option<(Vec<u8>, u64)>)>,
}

impl MempoolAccountSet {
    pub(crate) fn new() -> Self {
        Self {
            flash_owners: HashMap::new(),
<<<<<<< Updated upstream
=======
            salher_index_owners: HashMap::new(),
>>>>>>> Stashed changes
            pending_debits: HashMap::new(),
            tx_debits: HashMap::new(),
        }
    }

<<<<<<< Updated upstream
    fn extract_flash_debit(tx: &MutableTransaction) -> Option<(Vec<u8>, u64, Hash)> {
        let flash = FlashTransaction::from_transaction(&tx.tx)?;
        let debit = flash.amount.checked_add(flash.fee)?;
        Some((flash.pubkey.clone(), debit, flash.flash_id()))
=======
    fn extract_flash_debit(tx: &MutableTransaction) -> Option<(Vec<u8>, u64, Hash, Option<(Vec<u8>, u64)>)> {
        if let Some(flash) = FlashTransaction::from_transaction(&tx.tx) {
            let debit = flash.amount.checked_add(flash.fee)?;
            return Some((flash.pubkey.clone(), debit, flash.flash_id(), None));
        }
        if let Some(salher_tx) = SalherTransaction::from_transaction(&tx.tx) {
            let debit = salher_tx.amount.checked_add(salher_tx.fee)?;
            let sender_vec = salher_tx.sender_addr.to_vec();
            let slot = Some((sender_vec.clone(), salher_tx.state_index));
            return Some((sender_vec, debit, tx.id(), slot));
        }
        None
>>>>>>> Stashed changes
    }

    /// Register a newly-added mempool tx.
    /// Rejects mempool-level replay of same flash_id or conflicting (sender, state_index).
    pub(crate) fn add_transaction(&mut self, transaction: &MutableTransaction) -> RuleResult<()> {
        let tx_id = transaction.id();

        if let Some((pubkey, debit, flash_id, slot)) = Self::extract_flash_debit(transaction) {
            if let Some(existing) = self.flash_owners.get(&flash_id) {
                return Err(RuleError::RejectDuplicate(*existing));
            }
            if let Some(ref s) = slot {
                if let Some(existing) = self.salher_index_owners.get(s) {
                    return Err(RuleError::RejectDuplicate(*existing));
                }
            }

            self.flash_owners.insert(flash_id, tx_id);
            if let Some(s) = slot.clone() {
                self.salher_index_owners.insert(s, tx_id);
            }
            let entry = self.pending_debits.entry(pubkey.clone()).or_insert(0);
            *entry = entry.saturating_add(debit);
            self.tx_debits.insert(tx_id, (pubkey, debit, slot));
        }

        Ok(())
    }

    pub(crate) fn remove_transaction(&mut self, transaction: &MutableTransaction) {
        let tx_id = transaction.id();
        if let Some((pubkey, debit, slot)) = self.tx_debits.remove(&tx_id) {
            if let Some(entry) = self.pending_debits.get_mut(&pubkey) {
                *entry = entry.saturating_sub(debit);
                if *entry == 0 {
                    self.pending_debits.remove(&pubkey);
                }
            }
            if let Some(s) = slot {
                self.salher_index_owners.remove(&s);
            }
            self.flash_owners.retain(|_, owner| *owner != tx_id);
        }
    }

    #[allow(dead_code)]
    pub(crate) fn pending_debit_for(&self, pubkey: &[u8]) -> u64 {
        self.pending_debits.get(pubkey).copied().unwrap_or(0)
    }

    /// Account-model double-spend: flash_id collision with an existing mempool tx.
    pub(crate) fn check_double_spends(&self, transaction: &MutableTransaction) -> RuleResult<()> {
        if let Some((_, _, flash_id, slot)) = Self::extract_flash_debit(transaction) {
            if let Some(owner) = self.flash_owners.get(&flash_id) {
                return Err(RuleError::RejectDuplicate(*owner));
            }
            if let Some(ref s) = slot {
                if let Some(owner) = self.salher_index_owners.get(s) {
                    return Err(RuleError::RejectDuplicate(*owner));
                }
            }
        }
        Ok(())
    }

    /// Legacy outpoint lookup — in account model there are no outpoints.
    /// Always returns `None`. Kept for API compatibility with
    /// `handle_new_block_transactions.rs`.
    pub(crate) fn get_outpoint_owner_id(&self, _outpoint: &RegistryRef) -> Option<&TransactionId> {
        None
    }

    /// Return all pending mempool txs that conflict with `transaction`
    /// (same flash_id). Used by `replace_by_fee.rs` for RBF feerate comparison.
    pub(crate) fn get_double_spend_transaction_ids(&self, transaction: &MutableTransaction) -> Vec<DoubleSpend> {
        if let Some((_, _, flash_id, slot)) = Self::extract_flash_debit(transaction) {
            if let Some(owner) = self.flash_owners.get(&flash_id) {
                let outpoint = RegistryRef::new(flash_id, 0);
                return vec![DoubleSpend::new(outpoint, *owner)];
            }
            if let Some(ref s) = slot {
                if let Some(owner) = self.salher_index_owners.get(s) {
                    let outpoint = RegistryRef::new(flash_id, s.1 as u32);
                    return vec![DoubleSpend::new(outpoint, *owner)];
                }
            }
        }
        vec![]
    }
}


#[cfg(test)]
mod salher_mempool_tests {
    use super::*;
    use sahyadri_consensus_core::tx::SalherTransaction;

    fn sample_salher_mtx(sender: [u8; 32], recipient: [u8; 32], amount: u64, fee: u64, state_index: u64) -> MutableTransaction {
        let stx = SalherTransaction {
            version: 1,
            sender_addr: sender,
            recipient,
            amount,
            fee,
            state_index,
            expiry_daa_score: 50_000,
            auth_payload: vec![0xAB; 64],
        };
        MutableTransaction::from_tx(stx.to_transaction())
    }

    #[test]
    fn test_salher_mempool_replay_slot_conflict_and_debit_tracking() {
        let mut set = MempoolAccountSet::new();
        let sender = [0x11u8; 32];
        let recipient_a = [0x22u8; 32];
        let recipient_b = [0x33u8; 32];

        let tx0 = sample_salher_mtx(sender, recipient_a, 1_000, 10, 0);
        set.add_transaction(&tx0).expect("first SALHER tx at state_index=0 should be accepted");
        assert_eq!(set.pending_debit_for(&sender), 1_010);

        // Exact replay of tx0 must be rejected
        assert!(matches!(set.check_double_spends(&tx0), Err(RuleError::RejectDuplicate(_))));
        assert!(matches!(set.add_transaction(&tx0), Err(RuleError::RejectDuplicate(_))));

        // Conflicting spend using the same (sender, state_index=0) to another recipient must be rejected
        let tx0_conflict = sample_salher_mtx(sender, recipient_b, 900, 20, 0);
        assert!(matches!(set.check_double_spends(&tx0_conflict), Err(RuleError::RejectDuplicate(_))));
        assert!(matches!(set.add_transaction(&tx0_conflict), Err(RuleError::RejectDuplicate(_))));

        // Sequential spend at state_index=1 in same mempool window is allowed & accumulates debit
        let tx1 = sample_salher_mtx(sender, recipient_b, 500, 10, 1);
        set.add_transaction(&tx1).expect("next ratchet index=1 should be accepted");
        assert_eq!(set.pending_debit_for(&sender), 1_520);

        // Removing tx0 frees state_index=0 and subtracts its debit cleanly
        set.remove_transaction(&tx0);
        assert_eq!(set.pending_debit_for(&sender), 510);
        set.add_transaction(&tx0_conflict).expect("freed state_index=0 slot can now be accepted");
        assert_eq!(set.pending_debit_for(&sender), 1_430);
    }
}
