use std::{collections::HashSet, sync::Arc};

use super::BlockBodyProcessor;
use crate::errors::{BlockProcessResult, RuleError};
use sahyadri_consensus_core::{
    block::Block,
    mass::{ContextualMasses, Mass, NonContextualMasses},
    merkle::calc_hash_merkle_root,
    tx::RegistryRef,
};

impl BlockBodyProcessor {
    pub fn validate_body_in_isolation(self: &Arc<Self>, block: &Block) -> BlockProcessResult<Mass> {
        Self::check_has_transactions(block)?;
        Self::check_hash_merkle_root(block)?;
        Self::check_only_one_coinbase(block)?;
        self.check_transactions_in_isolation(block)?;
        let mass = self.check_block_mass(block)?;
        self.check_duplicate_transactions(block)?;
        self.check_block_double_spends(block)?;
        self.check_no_chained_transactions(block)?;
        Ok(mass)
    }

    fn check_has_transactions(block: &Block) -> BlockProcessResult<()> {
        // We expect the outer flow to not queue blocks with no transactions for body validation,
        // but we still check it in case the outer flow changes.
        if block.transactions.is_empty() {
            return Err(RuleError::NoTransactions);
        }
        Ok(())
    }

    fn check_hash_merkle_root(block: &Block) -> BlockProcessResult<()> {
        let calculated = calc_hash_merkle_root(block.transactions.iter());
        if calculated != block.header.hash_merkle_root {
            return Err(RuleError::BadMerkleRoot(block.header.hash_merkle_root, calculated));
        }
        Ok(())
    }

    fn check_only_one_coinbase(block: &Block) -> BlockProcessResult<()> {
        if !block.transactions[0].is_coinbase() {
            return Err(RuleError::FirstTxNotCoinbase);
        }

        if let Some(i) = block.transactions[1..].iter().position(|tx| tx.is_coinbase()) {
            return Err(RuleError::MultipleCoinbases(i));
        }

        Ok(())
    }

    fn check_transactions_in_isolation(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        for tx in block.transactions.iter() {
            if let Err(e) = self.transaction_validator.validate_tx_in_isolation(tx) {
                return Err(RuleError::TxInIsolationValidationFailed(tx.id(), e));
            }
        }
        Ok(())
    }

    fn check_block_mass(self: &Arc<Self>, block: &Block) -> BlockProcessResult<Mass> {
        let mut total_compute_mass: u64 = 0;
        let mut total_transient_mass: u64 = 0;
        let mut total_storage_mass: u64 = 0;
        for tx in block.transactions.iter() {
            // Calculate the non-contextual masses
            let NonContextualMasses { compute_mass, transient_mass } = self.mass_calculator.calc_non_contextual_masses(tx);

            // For inputless non-coinbase account transactions, derive storage mass directly
            // from the computed non-contextual mass instead of trusting a miner-declared value.
            let storage_mass_commitment = if !tx.is_coinbase() && tx.inputs.is_empty() {
                compute_mass
            } else {
                tx.mass()
            };

            // Sum over the various masses separately
            total_compute_mass = total_compute_mass.saturating_add(compute_mass);
            total_transient_mass = total_transient_mass.saturating_add(transient_mass);
            total_storage_mass = total_storage_mass.saturating_add(storage_mass_commitment);

            // Verify all limits
            if total_compute_mass > self.max_block_mass {
                return Err(RuleError::ExceedsComputeMassLimit(total_compute_mass, self.max_block_mass));
            }
            if total_transient_mass > self.max_block_mass {
                return Err(RuleError::ExceedsTransientMassLimit(total_transient_mass, self.max_block_mass));
            }
            if total_storage_mass > self.max_block_mass {
                return Err(RuleError::ExceedsStorageMassLimit(total_storage_mass, self.max_block_mass));
            }
        }
        Ok((NonContextualMasses::new(total_compute_mass, total_transient_mass), ContextualMasses::new(total_storage_mass)))
    }

    fn check_block_double_spends(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        let mut existing = HashSet::new();
        for input in block.transactions.iter().flat_map(|tx| &tx.inputs) {
            if !existing.insert(input.previous_outpoint) {
                return Err(RuleError::DoubleSpendInSameBlock(input.previous_outpoint));
            }
        }
        Ok(())
    }

    fn check_no_chained_transactions(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        let mut block_created_outpoints = HashSet::new();
        for tx in block.transactions.iter() {
            for index in 0..tx.outputs.len() {
                block_created_outpoints.insert(RegistryRef { transaction_id: tx.id(), index: index as u32 });
            }
        }

        for input in block.transactions.iter().flat_map(|tx| &tx.inputs) {
            if block_created_outpoints.contains(&input.previous_outpoint) {
                return Err(RuleError::ChainedTransaction(input.previous_outpoint));
            }
        }
        Ok(())
    }

    fn check_duplicate_transactions(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        let mut ids = HashSet::new();
        for tx in block.transactions.iter() {
            if !ids.insert(tx.id()) {
                return Err(RuleError::DuplicateTransactions(tx.id()));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        config::ConfigBuilder,
        consensus::test_consensus::TestConsensus,
        errors::RuleError,
        params::MAINNET_PARAMS,
    };
    use sahyadri_consensus_core::{
        api::{BlockValidationFutures, ConsensusApi},
        merkle::calc_hash_merkle_root,
        subnets::{SUBNETWORK_ID_COINBASE, SUBNETWORK_ID_NATIVE},
        tx::{FlashTransaction, Transaction},
    };
    use sahyadri_core::assert_match;

    #[test]
    fn validate_body_in_isolation_test() {
        let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
        let consensus = TestConsensus::new(&config);
        let wait_handles = consensus.init();

        let body_processor = consensus.block_body_processor();

        let make_flash_tx = |state_index: u64| -> Transaction {
            FlashTransaction {
                version: 1,
                sender_addr: [0x11; 32],
                recipient: [0x22; 32],
                amount: 100_000,
                fee: 1_000,
                state_index,
                expiry_daa_score: 100,
                auth_payload: vec![0xAA; saras::params::EPOCH_GENESIS_PAYLOAD_BYTES],
            }
            .to_transaction()
        };

        let example_block = consensus.build_block_with_parents_and_transactions(
            1.into(),
            vec![config.genesis.hash],
            vec![make_flash_tx(0), make_flash_tx(1)],
        );

        body_processor.validate_body_in_isolation(&example_block.clone().to_immutable()).unwrap();

        // Empty block
        {
            let mut block = example_block.clone();
            block.transactions.clear();
            assert_match!(body_processor.validate_body_in_isolation(&block.to_immutable()), Err(RuleError::NoTransactions));
        }

        // Bad merkle root
        {
            let mut block = example_block.clone();
            block.transactions[1].version += 1;
            assert_match!(body_processor.validate_body_in_isolation(&block.to_immutable()), Err(RuleError::BadMerkleRoot(_, _)));
        }

        // Duplicate transaction
        {
            let mut block = example_block.clone();
            let dup = block.transactions[1].clone();
            block.transactions.push(dup);
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());
            assert_match!(
                body_processor.validate_body_in_isolation(&block.to_immutable()),
                Err(RuleError::DuplicateTransactions(_))
            );
        }

        // Multiple coinbases
        {
            let mut block = example_block.clone();
            block.transactions[1].subnetwork_id = SUBNETWORK_ID_COINBASE;
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());
            assert_match!(
                body_processor.validate_body_in_isolation(&block.to_immutable()),
                Err(RuleError::MultipleCoinbases(_))
            );
        }

        // First tx not coinbase
        {
            let mut block = example_block.clone();
            block.transactions[0].subnetwork_id = SUBNETWORK_ID_NATIVE;
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());
            assert_match!(
                body_processor.validate_body_in_isolation(&block.to_immutable()),
                Err(RuleError::FirstTxNotCoinbase)
            );
        }

        // Non-canonical outer envelope rejected in isolation
        {
            let mut block = example_block.clone();
            block.transactions[1].lock_time = 1;
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());
            assert_match!(
                body_processor.validate_body_in_isolation(&block.to_immutable()),
                Err(RuleError::TxInIsolationValidationFailed(_, _))
            );
        }

        // Exceeds block mass limit
        {
            let mut block = example_block;
            let needed = (config.max_block_mass / 10_000) + 10;
            for i in 2..=needed {
                block.transactions.push(make_flash_tx(i));
            }
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());
            assert_match!(
                body_processor.validate_body_in_isolation(&block.to_immutable()),
                Err(RuleError::ExceedsComputeMassLimit(_, _)
                    | RuleError::ExceedsTransientMassLimit(_, _)
                    | RuleError::ExceedsStorageMassLimit(_, _))
            );
        }

        consensus.shutdown(wait_handles);
    }

    #[tokio::test]
    async fn merkle_root_missing_parents_known_invalid_test() {
        let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
        let consensus = TestConsensus::new(&config);
        let wait_handles = consensus.init();

        let mut block = consensus.build_block_with_parents_and_transactions(1.into(), vec![config.genesis.hash], vec![]);
        block.transactions[0].version += 1;

        let BlockValidationFutures { block_task, virtual_state_task } =
            consensus.validate_and_insert_block(block.clone().to_immutable());

        assert_match!(block_task.await, Err(RuleError::BadMerkleRoot(_, _)));
        // Assert that both tasks return the same error
        assert_match!(virtual_state_task.await, Err(RuleError::BadMerkleRoot(_, _)));

        // BadMerkleRoot shouldn't mark the block as known invalid
        assert_match!(
            consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
            Err(RuleError::BadMerkleRoot(_, _))
        );

        let mut block = consensus.build_block_with_parents_and_transactions(1.into(), vec![config.genesis.hash], vec![]);
        block.header.parents_by_level.set_direct_parents(vec![0.into()]);

        assert_match!(
            consensus.validate_and_insert_block(block.clone().to_immutable()).virtual_state_task.await,
            Err(RuleError::MissingParents(_))
        );

        // MissingParents shouldn't mark the block as known invalid
        assert_match!(
            consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
            Err(RuleError::MissingParents(_))
        );

        consensus.shutdown(wait_handles);
    }
}
