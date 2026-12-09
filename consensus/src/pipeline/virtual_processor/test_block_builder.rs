use std::{ops::Deref, sync::Arc};

use crate::model::stores::{pruning::PruningStoreReader, virtual_state::VirtualStateStoreReader};
use sahyadri_consensus_core::{
    block::BlockTemplate, blockhash::ORIGIN, coinbase::MinerData, errors::block::RuleError, tx::Transaction,
};
use sahyadri_hashes::Hash;

use super::VirtualStateProcessor;

/// Wrapper for virtual processor with util methods for building a block with any parent context
pub struct TestBlockBuilder {
    processor: Arc<VirtualStateProcessor>,
}

impl Deref for TestBlockBuilder {
    type Target = VirtualStateProcessor;

    fn deref(&self) -> &Self::Target {
        &self.processor
    }
}

impl TestBlockBuilder {
    pub fn new(processor: Arc<VirtualStateProcessor>) -> Self {
        Self { processor }
    }

    /// Test-only helper method for building a block template with specific parents
    pub(crate) fn build_block_template_with_parents(
        &self,
        parents: Vec<Hash>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
    ) -> Result<BlockTemplate, RuleError> {
        //
        // In the context of this method "pov virtual" is the virtual block which has `parents` as tips and not the actual virtual
        //
        let pruning_point = self.pruning_point_store.read().pruning_point().unwrap();
        let virtual_read = self.virtual_stores.read();
        let virtual_state = virtual_read.state.get().unwrap();
        let finality_point = ORIGIN; // No real finality point since we are not actually building virtual here
        let (sink, _, _) = self.ashwa_candidate_context(&virtual_state.parents)?;
        // Search for the sink block from the PoV of this virtual
        let (pov_sink, virtual_parent_candidates) = self.sink_search_algorithm(sink, parents, finality_point, pruning_point);
        let (pov_virtual_parents, pov_virtual_ashwa_consensus_data) =
            self.pick_virtual_parents(pov_sink, virtual_parent_candidates, finality_point, pruning_point)?;
        // Call mein se pub(crate) hatao
        let pov_virtual_state = self.calculate_virtual_state(&virtual_read, pov_virtual_parents, pov_virtual_ashwa_consensus_data)?;

        self.validate_block_template_transactions(&txs, &pov_virtual_state)?;
        drop(virtual_read);
        self.build_block_template_from_virtual_state(pov_virtual_state, miner_data, txs, vec![])
    }

    /// Test-only direct-parent template builder with an explicit state context.
    ///
    /// Unlike the normal PoV helper, this preserves the supplied parent set:
    /// it does not run sink search or virtual-parent filtering.
    pub(crate) fn build_block_template_with_parents_and_state_context(
        &self,
        parents: Vec<Hash>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
        state_context: crate::model::ashwa_state_context::AshwaStateContextData,
    ) -> Result<BlockTemplate, RuleError> {
        let virtual_read = self.virtual_stores.read();

        let consensus_data = self.ashwa_virtual_state_data(&parents)?;

        let pov_virtual_state = self.calculate_virtual_state(&virtual_read, parents, consensus_data)?;

        self.validate_block_template_transactions(&txs, &pov_virtual_state)?;
        drop(virtual_read);

        // Monetary consensus always retains the full-DAG score.
        let ashwa_dag_score = self.ashwa_candidate_context(&pov_virtual_state.parents)?.2;

        self.build_block_template_from_virtual_state_with_state_context(
            pov_virtual_state,
            miner_data,
            txs,
            vec![],
            state_context,
            ashwa_dag_score.dag_score,
        )
    }
}
