use super::coinbase_mock::CoinbaseManagerMock;
use sahyadri_consensus_core::{
    api::{
        ConsensusApi,
        args::{TransactionValidationArgs, TransactionValidationBatchArgs},
    },
    block::{BlockTemplate, MutableBlock, TemplateBuildMode, TemplateTransactionSelector, VirtualStateApproxId},
    coinbase::MinerData,
    constants::BLOCK_VERSION,
    errors::{
        block::RuleError,
        coinbase::CoinbaseResult,
        tx::{TxResult, TxRuleError},
    },
    header::{CompressedParents, Header},
    mass::{ContextualMasses, NonContextualMasses, transaction_estimated_serialized_size},
    merkle::calc_hash_merkle_root,
    tx::{MutableTransaction, RegistryRef, RegistryUnit, Transaction, TransactionId},
};
use sahyadri_core::time::unix_now;
use sahyadri_hashes::{Hash, ZERO_HASH};

use parking_lot::RwLock;
use std::{collections::HashMap, sync::Arc};

type RegistryUnitCollection = HashMap<RegistryRef, RegistryUnit>;

pub(crate) struct ConsensusMock {
    transactions: RwLock<HashMap<TransactionId, Arc<Transaction>>>,
    statuses: RwLock<HashMap<TransactionId, TxResult<()>>>,
    registry_units: RwLock<RegistryUnitCollection>,
}

impl ConsensusMock {
    pub(crate) fn new() -> Self {
        Self {
            transactions: RwLock::new(HashMap::default()),
            statuses: RwLock::new(HashMap::default()),
            registry_units: RwLock::new(HashMap::default()),
        }
    }

    pub(crate) fn set_status(&self, transaction_id: TransactionId, status: TxResult<()>) {
        self.statuses.write().insert(transaction_id, status);
    }

    pub(crate) fn add_transaction(&self, transaction: Transaction, block_daa_score: u64) {
        let transaction = MutableTransaction::from_tx(transaction);
        let mut transactions = self.transactions.write();
        let mut registry_units = self.registry_units.write();

        // Remove the spent REGISTRY_UNITs
        transaction.tx.inputs.iter().for_each(|x| {
            registry_units.remove(&x.previous_outpoint);
        });
        // Create the new REGISTRY_UNITs
        transaction.tx.outputs.iter().enumerate().for_each(|(i, x)| {
            registry_units.insert(
                RegistryRef::new(transaction.id(), i as u32),
                RegistryUnit::new(x.value, x.script_public_key.clone(), block_daa_score, transaction.tx.is_coinbase()),
            );
        });
        // Register the transaction
        transactions.insert(transaction.id(), transaction.tx);
    }

    pub(crate) fn can_finance_transaction(&self, transaction: &MutableTransaction) -> bool {
        let registry_units = self.registry_units.read();
        for outpoint in transaction.missing_outpoints() {
            if !registry_units.contains_key(&outpoint) {
                return false;
            }
        }
        true
    }
}

impl ConsensusApi for ConsensusMock {
    fn get_block_proof(
        &self,
        _block_hash: sahyadri_consensus_core::Hash,
    ) -> Result<Option<sahyadri_consensus_core::api::BlockProof>, sahyadri_consensus_core::errors::consensus::ConsensusError> {
        Ok(None)
    }

    fn get_chain_proof(
        &self,
        _block_hash: sahyadri_consensus_core::Hash,
    ) -> Result<Option<sahyadri_consensus_core::api::ChainProofDto>, sahyadri_consensus_core::errors::consensus::ConsensusError> {
        Ok(None)
    }

    fn verify_and_insert_block_proof(
        &self,
        _block_hash: sahyadri_consensus_core::Hash,
        _blue_score: u64,
        _aggregated_count: u32,
        _proof_bytes: Vec<u8>,
    ) -> Result<(), sahyadri_consensus_core::errors::consensus::ConsensusError> {
        Ok(())
    }

    fn get_did_document(&self, _did: &str) -> Option<sahyadri_consensus_core::api::DidDocumentDto> {
        None
    }
    fn get_did_by_address(&self, _address: &str) -> Option<sahyadri_consensus_core::api::DidDocumentDto> {
        None
    }
    fn build_block_template(
        &self,
        miner_data: MinerData,
        mut tx_selector: Box<dyn TemplateTransactionSelector>,
        _build_mode: TemplateBuildMode,
    ) -> Result<BlockTemplate, RuleError> {
        let mut txs = tx_selector.select_transactions();
        let coinbase_manager = CoinbaseManagerMock::new();
        let coinbase = coinbase_manager.expected_coinbase_transaction(miner_data.clone());
        txs.insert(0, coinbase.tx);
        let now = unix_now();
        let hash_merkle_root = self.calc_transaction_hash_merkle_root(&txs);
        let header = Header::new_finalized(
            BLOCK_VERSION,
            CompressedParents::default(),
            hash_merkle_root,
            ZERO_HASH,
            ZERO_HASH,
            now,
            123456789u32,
            0,
            0,
            0.into(),
            0,
            ZERO_HASH,
        );
        let mutable_block = MutableBlock::new(header, txs);

        Ok(BlockTemplate::new(mutable_block, miner_data, coinbase.has_red_reward, now, 0, ZERO_HASH, vec![]))
    }

    fn get_account_balance(&self, _address: &sahyadri_addresses::Address) -> Option<u64> {
        None
    }

    fn validate_mempool_transaction(&self, mutable_tx: &mut MutableTransaction, _: &TransactionValidationArgs) -> TxResult<()> {
        // If a predefined status was registered to simulate an error, return it right away
        if let Some(status) = self.statuses.read().get(&mutable_tx.id())
            && status.is_err()
        {
            return status.clone();
        }
        let registry_units = self.registry_units.read();
        let mut has_missing_outpoints = false;
        for i in 0..mutable_tx.tx.inputs.len() {
            // Keep existing entries
            if mutable_tx.entries[i].is_some() {
                continue;
            }
            // Try add missing entries
            if let Some(entry) = registry_units.get(&mutable_tx.tx.inputs[i].previous_outpoint) {
                mutable_tx.entries[i] = Some(entry.clone());
            } else {
                has_missing_outpoints = true;
            }
        }
        if has_missing_outpoints {
            return Err(TxRuleError::MissingTxOutpoints);
        }
        // At this point we know all REGISTRY_UNIT entries are populated, so we can safely calculate the fee
        let total_in: u64 = mutable_tx.entries.iter().map(|x| x.as_ref().unwrap().amount).sum();
        let total_out: u64 = mutable_tx.tx.outputs.iter().map(|x| x.value).sum();
        mutable_tx.tx.set_mass(self.calculate_transaction_contextual_masses(mutable_tx).unwrap().storage_mass);

        if mutable_tx.calculated_fee.is_none() {
            let calculated_fee = total_in - total_out;
            mutable_tx.calculated_fee = Some(calculated_fee);
        }
        Ok(())
    }

    fn validate_mempool_transactions_in_parallel(
        &self,
        transactions: &mut [MutableTransaction],
        _: &TransactionValidationBatchArgs,
    ) -> Vec<TxResult<()>> {
        transactions.iter_mut().map(|x| self.validate_mempool_transaction(x, &Default::default())).collect()
    }

    fn populate_mempool_transactions_in_parallel(&self, transactions: &mut [MutableTransaction]) -> Vec<TxResult<()>> {
        transactions.iter_mut().map(|x| self.validate_mempool_transaction(x, &Default::default())).collect()
    }

    fn calculate_transaction_non_contextual_masses(&self, transaction: &Transaction) -> NonContextualMasses {
        let mass = if transaction.is_coinbase() { 0 } else { transaction_estimated_serialized_size(transaction) };
        NonContextualMasses::new(mass, mass)
    }

    fn calculate_transaction_contextual_masses(&self, _transaction: &MutableTransaction) -> Option<ContextualMasses> {
        Some(ContextualMasses::new(0))
    }

    fn get_virtual_daa_score(&self) -> u64 {
        0
    }

    fn get_virtual_state_approx_id(&self) -> VirtualStateApproxId {
        VirtualStateApproxId::new(self.get_virtual_daa_score(), 0.into(), ZERO_HASH)
    }

    fn modify_coinbase_payload(&self, payload: Vec<u8>, miner_data: &MinerData) -> CoinbaseResult<Vec<u8>> {
        let coinbase_manager = CoinbaseManagerMock::new();
        Ok(coinbase_manager.modify_coinbase_payload(payload, miner_data))
    }

    fn calc_transaction_hash_merkle_root(&self, txs: &[Transaction]) -> Hash {
        calc_hash_merkle_root(txs.iter())
    }
}
