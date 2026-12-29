use std::{cmp::min, collections::HashSet, sync::Arc};

use parking_lot::RwLock;
use sahyadri_consensus_core::{
    blockhash::ORIGIN,
    errors::sync::{SyncManagerError, SyncManagerResult},
};
use sahyadri_database::prelude::StoreResultExt;
use sahyadri_hashes::Hash;
use sahyadri_math::uint::malachite_base::num::arithmetic::traits::CeilingLogBase2;

use crate::model::{
    services::reachability::{MTReachabilityService, ReachabilityService},
    stores::{
        ashwa_consensus::AshwaConsensusStoreReader, ashwa_metrics::AshwaMetricsStoreReader,
        ashwa_ordered_mergeset::AshwaOrderedMergesetStoreReader, headers_selected_tip::HeadersSelectedTipStoreReader,
        pruning::PruningStoreReader, reachability::ReachabilityStoreReader, selected_chain::SelectedChainStoreReader,
        statuses::StatusesStoreReader,
    },
};

#[derive(Clone)]
pub struct SyncManager<
    T: ReachabilityStoreReader,
    U: AshwaConsensusStoreReader,
    V: AshwaOrderedMergesetStoreReader,
    W: AshwaMetricsStoreReader,
    X: SelectedChainStoreReader,
    Y: HeadersSelectedTipStoreReader,
    Z: PruningStoreReader,
    AA: StatusesStoreReader,
> {
    mergeset_size_limit: u64,
    reachability_service: MTReachabilityService<T>,
    ashwa_consensus_store: Arc<U>,
    ashwa_ordered_mergeset_store: Arc<V>,
    ashwa_metrics_store: Arc<W>,
    selected_chain_store: Arc<RwLock<X>>,
    _header_selected_tip_store: Arc<RwLock<Y>>,
    pruning_point_store: Arc<RwLock<Z>>,
    statuses_store: Arc<RwLock<AA>>,
}

impl<
    T: ReachabilityStoreReader,
    U: AshwaConsensusStoreReader,
    V: AshwaOrderedMergesetStoreReader,
    W: AshwaMetricsStoreReader,
    X: SelectedChainStoreReader,
    Y: HeadersSelectedTipStoreReader,
    Z: PruningStoreReader,
    AA: StatusesStoreReader,
> SyncManager<T, U, V, W, X, Y, Z, AA>
{
    pub fn new(
        mergeset_size_limit: u64,
        reachability_service: MTReachabilityService<T>,
        ashwa_consensus_store: Arc<U>,
        ashwa_ordered_mergeset_store: Arc<V>,
        ashwa_metrics_store: Arc<W>,
        selected_chain_store: Arc<RwLock<X>>,
        header_selected_tip_store: Arc<RwLock<Y>>,
        pruning_point_store: Arc<RwLock<Z>>,
        statuses_store: Arc<RwLock<AA>>,
    ) -> Self {
        Self {
            mergeset_size_limit,
            reachability_service,
            ashwa_consensus_store,
            ashwa_ordered_mergeset_store,
            ashwa_metrics_store,
            selected_chain_store,
            _header_selected_tip_store: header_selected_tip_store,
            pruning_point_store,
            statuses_store,
        }
    }

    fn chain_parent(&self, hash: Hash) -> Option<Hash> {
        let data = self
            .ashwa_consensus_store
            .get_data(hash)
            .unwrap_or_else(|error| panic!("missing Ashwa consensus metadata for {hash}: {error:?}"));
        data.chain_parent.filter(|parent| *parent != ORIGIN)
    }

    fn is_ashwa_chain_ancestor(&self, ancestor: Hash, mut descendant: Hash) -> bool {
        let mut visited = HashSet::new();

        loop {
            if descendant == ancestor {
                return true;
            }
            if !visited.insert(descendant) {
                return false;
            }
            let Some(parent) = self.chain_parent(descendant) else {
                return false;
            };
            descendant = parent;
        }
    }

    fn chain_path_after(&self, ancestor: Hash, tip: Hash) -> Vec<Hash> {
        let mut path = Vec::new();
        let mut current = tip;
        let mut visited = HashSet::new();

        while current != ancestor {
            assert!(visited.insert(current), "cycle in Ashwa chain-parent metadata at {current}");
            path.push(current);
            current = self.chain_parent(current).unwrap_or_else(|| panic!("{ancestor} is not an Ashwa chain ancestor of {tip}"));
        }

        path.reverse();
        path
    }

    fn lowest_chain_block_at_or_above_dag_score(&self, mut current: Hash, target_score: u64) -> Hash {
        loop {
            let Some(parent) = self.chain_parent(current) else {
                return current;
            };
            let parent_score = self
                .ashwa_metrics_store
                .get_metrics(parent)
                .unwrap_or_else(|error| panic!("missing Ashwa metrics for chain parent {parent}: {error:?}"))
                .dag_score;
            if parent_score < target_score {
                return current;
            }
            current = parent;
        }
    }

    /// Returns the hashes between low's antipast and high's antipast, or up to `max_blocks`.
    /// The result excludes low and includes high. Ashwa chain-parent and ORDER-DAG order
    /// define the canonical sequence; no legacy ordering blue-work ordering is consulted.
    pub fn antipast_hashes_between(&self, low: Hash, high: Hash, max_blocks: Option<usize>) -> (Vec<Hash>, Hash) {
        let max_blocks = max_blocks.unwrap_or(usize::MAX);
        assert!(max_blocks >= self.mergeset_size_limit as usize);

        let original_low = low;
        let low = self.find_highest_common_chain_block(low, high);

        let low_score = self
            .ashwa_metrics_store
            .get_metrics(low)
            .unwrap_or_else(|error| panic!("missing Ashwa metrics for low block {low}: {error:?}"))
            .dag_score;
        let high_score = self
            .ashwa_metrics_store
            .get_metrics(high)
            .unwrap_or_else(|error| panic!("missing Ashwa metrics for high block {high}: {error:?}"))
            .dag_score;
        assert!(low_score <= high_score, "Ashwa DAG score must not decrease along chain-parent ancestry");

        let capacity = usize::try_from(high_score.saturating_sub(low_score)).unwrap_or(usize::MAX);
        let mut blocks = Vec::with_capacity(min(max_blocks, capacity));
        let mut emitted = HashSet::new();
        let mut highest_reached = low;

        for current in self.chain_path_after(low, high) {
            let data = self
                .ashwa_consensus_store
                .get_data(current)
                .unwrap_or_else(|error| panic!("missing Ashwa consensus metadata for {current}: {error:?}"));
            let ordered_mergeset = self
                .ashwa_ordered_mergeset_store
                .get_ordered_mergeset(current)
                .unwrap_or_else(|error| panic!("missing Ashwa ORDER-DAG mergeset for {current}: {error:?}"));

            // Treat the chain-parent plus its ORDER-DAG mergeset as one atomic sync group.
            let group_size = ordered_mergeset.len().saturating_add(1);
            if blocks.len().saturating_add(group_size) > max_blocks {
                break;
            }

            if let Some(parent) = data.chain_parent.filter(|parent| *parent != ORIGIN) {
                if !self.reachability_service.is_dag_ancestor_of(parent, original_low) && emitted.insert(parent) {
                    blocks.push(parent);
                }
            }

            for merge in ordered_mergeset.iter().copied() {
                if !self.reachability_service.is_dag_ancestor_of(merge, original_low) && emitted.insert(merge) {
                    blocks.push(merge);
                }
            }

            highest_reached = current;
        }

        if low != highest_reached && emitted.insert(highest_reached) {
            blocks.push(highest_reached);
        }

        (blocks, highest_reached)
    }

    /// Returns the nearest common ancestor on the Ashwa chain-parent paths.
    pub fn find_highest_common_chain_block(&self, low: Hash, high: Hash) -> Hash {
        let mut high_ancestors = HashSet::new();
        let mut current = high;
        loop {
            assert!(high_ancestors.insert(current), "cycle in Ashwa chain-parent path from {high}");
            match self.chain_parent(current) {
                Some(parent) => current = parent,
                None => break,
            }
        }

        let mut current = low;
        let mut visited = HashSet::new();
        loop {
            if high_ancestors.contains(&current) {
                return current;
            }
            assert!(visited.insert(current), "cycle in Ashwa chain-parent path from {low}");
            let Some(parent) = self.chain_parent(current) else {
                break;
            };
            current = parent;
        }

        panic!("no common Ashwa chain-parent ancestor for low={low} and high={high}");
    }

    /// Returns logarithmically sampled blocks from the virtual selected chain.
    /// Both endpoints must be present in the selected-chain index.
    pub fn create_virtual_selected_chain_block_locator(&self, low: Option<Hash>, high: Option<Hash>) -> SyncManagerResult<Vec<Hash>> {
        let low = low.unwrap_or_else(|| self.pruning_point_store.read().pruning_point().unwrap());
        let sc_read = self.selected_chain_store.read();
        let high = high.unwrap_or_else(|| sc_read.get_tip().unwrap().1);
        if low == high {
            return Ok(vec![low]);
        }

        let low_index = match sc_read.get_by_hash(low).optional().unwrap() {
            Some(index) => index,
            None => return Err(SyncManagerError::BlockNotInSelectedParentChain(low)),
        };

        let high_index = match sc_read.get_by_hash(high).optional().unwrap() {
            Some(index) => index,
            None => return Err(SyncManagerError::BlockNotInSelectedParentChain(high)),
        };

        if low_index > high_index {
            return Err(SyncManagerError::LowHashHigherThanHighHash(low, high));
        }

        let mut locator = Vec::with_capacity((high_index - low_index).ceiling_log_base_2() as usize);
        let mut step = 1;
        let mut current_index = high_index;
        while current_index > low_index {
            locator.push(sc_read.get_by_index(current_index).unwrap());
            if current_index < step {
                break;
            }

            current_index -= step;
            step *= 2;
        }

        locator.push(low);
        Ok(locator)
    }

    pub fn get_missing_block_body_hashes(&self, high: Hash) -> SyncManagerResult<Vec<Hash>> {
        let pruning_point = self.pruning_point_store.read().pruning_point().unwrap();
        if !self.is_ashwa_chain_ancestor(pruning_point, high) {
            return Err(SyncManagerError::PruningPointNotInChain(pruning_point, high));
        }

        let pruning_status = self.statuses_store.read().get(pruning_point).unwrap();
        let mut highest_with_body = pruning_status.has_block_body().then_some(pruning_point);

        for current in self.chain_path_after(pruning_point, high) {
            let status = self.statuses_store.read().get(current).unwrap();
            if status.is_header_only() {
                break;
            }
            if status.has_block_body() {
                highest_with_body = Some(current);
            }
        }

        let Some(highest_with_body) = highest_with_body else {
            return Ok(vec![]);
        };
        if highest_with_body == high {
            return Ok(vec![]);
        }

        let (mut hashes_between, _) = self.antipast_hashes_between(highest_with_body, high, None);
        let statuses = self.statuses_store.read();
        hashes_between.retain(|hash| statuses.get(*hash).unwrap().is_header_only());
        Ok(hashes_between)
    }

    pub fn create_block_locator_from_pruning_point(
        &self,
        high: Hash,
        low: Hash,
        limit: Option<usize>,
    ) -> SyncManagerResult<Vec<Hash>> {
        if !self.is_ashwa_chain_ancestor(low, high) {
            return Err(SyncManagerError::LocatorLowHashNotInHighHashChain(low, high));
        }

        let low_score = self
            .ashwa_metrics_store
            .get_metrics(low)
            .unwrap_or_else(|error| panic!("missing Ashwa metrics for locator low block {low}: {error:?}"))
            .dag_score;
        let mut current = high;
        let mut step = 1u64;
        let mut locator = Vec::new();

        loop {
            locator.push(current);
            if limit == Some(locator.len()) {
                break;
            }

            let current_score = self
                .ashwa_metrics_store
                .get_metrics(current)
                .unwrap_or_else(|error| panic!("missing Ashwa metrics for locator block {current}: {error:?}"))
                .dag_score;
            if current_score <= low_score {
                break;
            }

            let next_score = current_score.saturating_sub(step).max(low_score);
            current = self.lowest_chain_block_at_or_above_dag_score(current, next_score);
            step = step.saturating_mul(2).max(1);
        }

        Ok(locator)
    }
}
