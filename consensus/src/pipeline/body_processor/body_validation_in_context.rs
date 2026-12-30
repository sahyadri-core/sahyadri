use super::BlockBodyProcessor;
use crate::{
    errors::{BlockProcessResult, RuleError},
    model::stores::{ashwa_metrics::AshwaMetricsStoreReader, statuses::StatusesStoreReader},
    processes::transaction_validator::{
        TransactionValidator,
        tx_validation_in_header_context::{LockTimeArg, LockTimeType},
    },
};
use once_cell::unsync::Lazy;
use sahyadri_consensus_core::block::Block;
use sahyadri_database::prelude::StoreResultExt;
use sahyadri_hashes::Hash;
use std::sync::Arc;

impl BlockBodyProcessor {
    pub fn validate_body_in_context(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        self.check_parent_bodies_exist(block)?;
        self.check_coinbase_blue_score_and_subsidy(block)?;
        self.check_block_transactions_in_context(block)
    }

    fn check_block_transactions_in_context(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        // Use lazy evaluation to avoid unnecessary work, as most of the time we expect the txs not to have lock time.
        // ASHWA_BODY_PMT_AUTHORITY_V1
        // Compute persisted-block PMT once, and fail closed on missing or
        // inconsistent Ashwa metadata.
        let lazy_ashwa_pmt_res = Lazy::new(|| {
            let ashwa_window = self
                .ashwa_daa_engine
                .build_window(block.hash(), self.ashwa_pmt_params)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("body Ashwa PMT window for {}: {error:?}", block.hash())))?;

            if ashwa_window.daa_score != block.header.daa_score {
                return Err(RuleError::UnexpectedHeaderDaaScore(ashwa_window.daa_score, block.header.daa_score));
            }

            self.ashwa_daa_engine
                .calculate_past_median_time(block.hash(), &ashwa_window)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("body Ashwa PMT for {}: {error:?}", block.hash())))
        });

        for tx in block.transactions.iter() {
            let lock_time_arg = match TransactionValidator::get_lock_time_type(tx) {
                LockTimeType::Finalized => LockTimeArg::Finalized,
                LockTimeType::DaaScore => LockTimeArg::DaaScore(block.header.daa_score),
                // We only evaluate the pmt calculation when actually needed
                LockTimeType::Time => {
                    let ashwa_pmt = (*lazy_ashwa_pmt_res).clone()?;
                    LockTimeArg::MedianTime(ashwa_pmt)
                }
            };
            if let Err(e) = self.transaction_validator.validate_tx_in_header_context(tx, lock_time_arg) {
                return Err(RuleError::TxInContextFailed(tx.id(), e));
            };
        }
        Ok(())
    }

    fn check_parent_bodies_exist(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        let statuses_read_guard = self.statuses_store.read();
        let missing: Vec<Hash> = block
            .header
            .direct_parents()
            .iter()
            .copied()
            .filter(|parent| {
                let status_option = statuses_read_guard.get(*parent).optional().unwrap();
                status_option.is_none_or(|s| !s.has_block_body())
            })
            .collect();
        if !missing.is_empty() {
            return Err(RuleError::MissingParents(missing));
        }

        Ok(())
    }

    fn check_coinbase_blue_score_and_subsidy(self: &Arc<Self>, block: &Block) -> BlockProcessResult<()> {
        match self.coinbase_manager.deserialize_coinbase_payload(&block.transactions[0].payload) {
            Ok(data) => {
                if data.blue_score != block.header.blue_score {
                    return Err(RuleError::BadCoinbasePayloadBlueScore(data.blue_score, block.header.blue_score));
                }

                let ashwa_metrics = self.ashwa_metrics_store.get_metrics(block.header.hash).map_err(|error| {
                    RuleError::AshwaConsensusFailed(format!(
                        "missing Ashwa metrics for coinbase validation {}: {error:?}",
                        block.header.hash
                    ))
                })?;
                let expected_subsidy = self.coinbase_manager.calc_block_subsidy(ashwa_metrics.dag_score);

                if data.subsidy != expected_subsidy {
                    return Err(RuleError::WrongSubsidy(expected_subsidy, data.subsidy));
                }

                Ok(())
            }
            Err(e) => Err(RuleError::BadCoinbasePayload(e)),
        }
    }
}

#[cfg(test)]
mod tests {

    use crate::{
        config::ConfigBuilder, consensus::test_consensus::TestConsensus, constants::TX_VERSION, errors::RuleError,
        processes::coinbase::subsidy_for,
    };
    use sahyadri_consensus_core::{
        api::ConsensusApi,
        config::params::MAINNET_PARAMS,
        merkle::calc_hash_merkle_root,
        subnets::SUBNETWORK_ID_NATIVE,
        tx::{RegistryRef, Transaction, TransactionInput},
    };
    use sahyadri_core::assert_match;

    #[tokio::test]
    async fn validate_body_in_context_test() {
        let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
        let consensus = TestConsensus::new(&config);
        let wait_handles = consensus.init();
        let body_processor = consensus.block_body_processor();

        consensus.add_header_only_block_with_parents(1.into(), vec![config.genesis.hash]).await.unwrap();

        {
            let block = consensus.build_block_with_parents_and_transactions(2.into(), vec![1.into()], vec![]);
            // We expect a missing parents error since the parent is header only.
            assert_match!(body_processor.validate_body_in_context(&block.to_immutable()), Err(RuleError::MissingParents(_)));
        }

        let valid_block = consensus.build_block_with_parents_and_transactions(3.into(), vec![config.genesis.hash], vec![]);
        consensus.validate_and_insert_block(valid_block.to_immutable()).virtual_state_task.await.unwrap();
        {
            let mut block = consensus.build_block_with_parents_and_transactions(2.into(), vec![3.into()], vec![]);
            let expected_subsidy = subsidy_for(block.header.daa_score, config.bps());
            block.transactions[0].payload[8..16].copy_from_slice(&(5_u64).to_le_bytes());
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());

            assert_match!(
                consensus.validate_and_insert_block(block.clone().to_immutable()).virtual_state_task.await,
                Err(RuleError::WrongSubsidy(expected, _)) if expected == expected_subsidy
            );

            // The second time we send an invalid block we expect it to be a known invalid.
            assert_match!(
                consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
                Err(RuleError::KnownInvalid)
            );
        }

        {
            let mut block = consensus.build_block_with_parents_and_transactions(4.into(), vec![3.into()], vec![]);
            block.transactions[0].payload[0..8].copy_from_slice(&(100_u64).to_le_bytes());
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());

            assert_match!(
                consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
                Err(RuleError::BadCoinbasePayloadBlueScore(_, _))
            );
        }

        {
            let mut block = consensus.build_block_with_parents_and_transactions(5.into(), vec![3.into()], vec![]);
            block.transactions[0].payload = vec![];
            block.header.hash_merkle_root = calc_hash_merkle_root(block.transactions.iter());

            assert_match!(
                consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
                Err(RuleError::BadCoinbasePayload(_))
            );
        }

        let valid_block_child = consensus.build_block_with_parents_and_transactions(6.into(), vec![3.into()], vec![]);
        consensus.validate_and_insert_block(valid_block_child.clone().to_immutable()).virtual_state_task.await.unwrap();

        // Account-model transactions with non-zero lock_time are rejected before context
        // (canonical zeroed envelope), while legacy input-based transactions are rejected in isolation.
        {
            let legacy_tx = Transaction::new(
                TX_VERSION,
                vec![TransactionInput::new(RegistryRef::new(1.into(), 0), vec![], 0, 0)],
                vec![],
                0,
                SUBNETWORK_ID_NATIVE,
                0,
                vec![],
            );
            let block = consensus.build_block_with_parents_and_transactions(7.into(), vec![6.into()], vec![legacy_tx]);
            assert_match!(
                consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await,
                Err(RuleError::TxInIsolationValidationFailed(_, _))
            );
        }

        consensus.shutdown(wait_handles);
    }
}
