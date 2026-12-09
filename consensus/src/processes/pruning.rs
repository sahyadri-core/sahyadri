use std::{
    collections::{HashSet, VecDeque},
    sync::Arc,
};

use crate::model::stores::{
    ashwa_consensus::AshwaConsensusStoreReader, ashwa_metrics::AshwaMetricsStoreReader, headers::HeaderStoreReader,
    headers_selected_tip::HeadersSelectedTipStoreReader, past_pruning_points::PastPruningPointsStoreReader,
    pruning_samples::PruningSamplesStore,
};
use parking_lot::RwLock;
use sahyadri_consensus_core::{
    blockhash::ORIGIN,
    errors::pruning::{PruningImportError, PruningImportResult},
};
use sahyadri_database::prelude::StoreResultUnitExt;
use sahyadri_hashes::Hash;

pub struct PruningPointReply {
    pub pruning_sample: Hash,
    pub pruning_point: Hash,
}

#[derive(Clone)]
pub struct PruningPointManager<
    A: AshwaConsensusStoreReader,
    M: AshwaMetricsStoreReader,
    U: HeaderStoreReader,
    V: PastPruningPointsStoreReader,
    W: HeadersSelectedTipStoreReader,
    Y: PruningSamplesStore,
> {
    pruning_depth: u64,
    finality_depth: u64,
    genesis_hash: Hash,

    ashwa_consensus_store: Arc<A>,
    ashwa_metrics_store: Arc<M>,
    headers_store: Arc<U>,
    past_pruning_points_store: Arc<V>,
    _header_selected_tip_store: Arc<RwLock<W>>,
    pruning_samples_store: Arc<Y>,

    pruning_samples_steps: u64,
}

impl<
    A: AshwaConsensusStoreReader,
    M: AshwaMetricsStoreReader,
    U: HeaderStoreReader,
    V: PastPruningPointsStoreReader,
    W: HeadersSelectedTipStoreReader,
    Y: PruningSamplesStore,
> PruningPointManager<A, M, U, V, W, Y>
{
    pub fn new(
        pruning_depth: u64,
        finality_depth: u64,
        genesis_hash: Hash,
        ashwa_consensus_store: Arc<A>,
        ashwa_metrics_store: Arc<M>,
        headers_store: Arc<U>,
        past_pruning_points_store: Arc<V>,
        header_selected_tip_store: Arc<RwLock<W>>,
        pruning_samples_store: Arc<Y>,
    ) -> Self {
        assert!(pruning_depth > 0, "pruning depth must be nonzero");
        assert!(finality_depth > 0, "finality depth must be nonzero");

        let pruning_samples_steps = pruning_depth.div_ceil(finality_depth);

        Self {
            pruning_depth,
            finality_depth,
            genesis_hash,
            ashwa_consensus_store,
            ashwa_metrics_store,
            headers_store,
            past_pruning_points_store,
            _header_selected_tip_store: header_selected_tip_store,
            pruning_samples_store,
            pruning_samples_steps,
        }
    }

    fn chain_parent_of(&self, block: Hash) -> Result<Option<Hash>, String> {
        self.ashwa_consensus_store
            .get_data(block)
            .map(|data| data.chain_parent)
            .map_err(|error| format!("Ashwa chain-parent lookup for {block}: {error:?}"))
    }

    fn dag_score_of(&self, block: Hash) -> Result<u64, String> {
        self.ashwa_metrics_store
            .get_metrics(block)
            .map(|metrics| metrics.dag_score)
            .map_err(|error| format!("Ashwa DAG-score lookup for {block}: {error:?}"))
    }

    fn is_ashwa_chain_ancestor(&self, ancestor: Hash, descendant: Hash) -> Result<bool, String> {
        crate::processes::ashwa::depth::is_chain_ancestor(ancestor, descendant, |block| self.chain_parent_of(block))
    }

    fn is_pruning_sample_at_score(&self, candidate_score: u64, chain_parent_score: u64) -> bool {
        candidate_score / self.finality_depth > chain_parent_score / self.finality_depth
    }

    /// Calculates the expected pruning sample and pruning point from
    /// the Ashwa chain-parent and full-DAG score of a candidate.
    pub fn expected_header_pruning_point(
        &self,
        chain_parent: Option<Hash>,
        candidate_dag_score: u64,
    ) -> Result<PruningPointReply, String> {
        let Some(parent) = chain_parent.filter(|parent| *parent != ORIGIN) else {
            return Ok(PruningPointReply { pruning_sample: self.genesis_hash, pruning_point: self.genesis_hash });
        };

        let parent_score = self.dag_score_of(parent)?;

        let parent_sample = if parent == self.genesis_hash {
            self.genesis_hash
        } else {
            self.pruning_samples_store
                .pruning_sample_from_pov(parent)
                .map_err(|error| format!("missing Ashwa pruning sample for {parent}: {error:?}"))?
        };

        let parent_sample_score = self.dag_score_of(parent_sample)?;

        let pruning_sample = if self.is_pruning_sample_at_score(parent_score, parent_sample_score) { parent } else { parent_sample };

        let is_candidate_sample = self.is_pruning_sample_at_score(candidate_dag_score, parent_score);

        let parent_header = self
            .headers_store
            .get_header(parent)
            .map_err(|error| format!("header lookup for Ashwa chain parent {parent}: {error:?}"))?;

        let parent_pruning_point = parent_header.pruning_point;

        if parent_pruning_point != ORIGIN
            && parent_pruning_point != Hash::default()
            && parent_pruning_point != self.genesis_hash
            && !self.is_ashwa_chain_ancestor(parent_pruning_point, parent)?
        {
            return Err(format!(
                "parent pruning point {parent_pruning_point} is not on \
                 the Ashwa chain-parent path of {parent}"
            ));
        }

        let mut steps = 1u64;
        let mut current = pruning_sample;

        let pruning_point = loop {
            if current == self.genesis_hash {
                break current;
            }

            let current_score = self.dag_score_of(current)?;

            if current_score.saturating_add(self.pruning_depth) <= candidate_dag_score {
                break current;
            }

            // Preserve the bounded sample interval when a candidate crosses
            // more than one finality epoch.
            if is_candidate_sample && steps == self.pruning_samples_steps {
                break current;
            }

            // Keep pruning-point progression monotonic.
            if current == parent_pruning_point {
                break current;
            }

            current = self
                .pruning_samples_store
                .pruning_sample_from_pov(current)
                .map_err(|error| format!("missing preceding Ashwa pruning sample for {current}: {error:?}"))?;

            steps = steps.checked_add(1).ok_or_else(|| "Ashwa pruning sample step overflow".to_string())?;
        };

        Ok(PruningPointReply { pruning_sample, pruning_point })
    }

    /// A block is an Ashwa pruning sample when its DAG-score epoch advances
    /// beyond the epoch of its canonical chain parent.
    pub fn is_pruning_sample(&self, candidate: Hash) -> Result<bool, String> {
        let data = self
            .ashwa_consensus_store
            .get_data(candidate)
            .map_err(|error| format!("Ashwa consensus data for {candidate}: {error:?}"))?;

        let Some(parent) = data.chain_parent.filter(|parent| *parent != ORIGIN) else {
            return Ok(false);
        };

        let candidate_score = self.dag_score_of(candidate)?;
        let parent_score = self.dag_score_of(parent)?;

        Ok(self.is_pruning_sample_at_score(candidate_score, parent_score))
    }

    /// Checks pruning depth from a virtual candidate whose metrics may include
    /// blocks beyond its chain parent.
    pub fn is_pruning_point_valid_for_candidate(
        &self,
        pruning_point: Hash,
        chain_parent: Option<Hash>,
        candidate_dag_score: u64,
    ) -> bool {
        if pruning_point == self.genesis_hash {
            return true;
        }

        let Some(parent) = chain_parent.filter(|parent| *parent != ORIGIN) else {
            return false;
        };

        match self.is_ashwa_chain_ancestor(pruning_point, parent) {
            Ok(true) => {}
            Ok(false) | Err(_) => return false,
        }

        let pruning_score = match self.dag_score_of(pruning_point) {
            Ok(score) => score,
            Err(_) => return false,
        };

        candidate_dag_score >= pruning_score.saturating_add(self.pruning_depth)
    }

    pub fn next_pruning_points(&self, sink_chain_parent: Option<Hash>, sink_dag_score: u64, current_pruning_point: Hash) -> Vec<Hash> {
        if !self.is_pruning_point_valid_for_candidate(current_pruning_point, sink_chain_parent, sink_dag_score) {
            return vec![];
        }

        let reply = match self.expected_header_pruning_point(sink_chain_parent, sink_dag_score) {
            Ok(reply) => reply,
            Err(error) => {
                log::error!("ASHWA_PRUNING: expected pruning point failed: {error}");
                return vec![];
            }
        };

        if reply.pruning_point == current_pruning_point {
            return vec![];
        }

        match self.is_ashwa_chain_ancestor(current_pruning_point, reply.pruning_point) {
            Ok(true) => {}
            Ok(false) | Err(_) => return vec![],
        }

        let mut current = reply.pruning_point;
        let mut deque = VecDeque::new();
        let mut visited = HashSet::new();

        while current != current_pruning_point {
            if current == self.genesis_hash || !visited.insert(current) {
                return vec![];
            }

            deque.push_front(current);

            current = match self.pruning_samples_store.pruning_sample_from_pov(current) {
                Ok(previous) => previous,
                Err(error) => {
                    log::error!("ASHWA_PRUNING: missing sample while walking from {current}: {error:?}");
                    return vec![];
                }
            };
        }

        deque.into()
    }

    pub fn is_valid_pruning_point(&self, pruning_point: Hash, tip: Hash) -> bool {
        if pruning_point == self.genesis_hash {
            return true;
        }

        let tip_score = match self.dag_score_of(tip) {
            Ok(score) => score,
            Err(_) => return false,
        };

        self.is_pruning_point_valid_for_candidate(pruning_point, Some(tip), tip_score)
    }

    /// Returns pruning points on the Ashwa chain-parent path, newest first.
    pub fn pruning_points_on_path_to_syncer_sink(
        &self,
        pruning_point: Hash,
        syncer_sink: Hash,
    ) -> PruningImportResult<VecDeque<Hash>> {
        let mut reverse_path = Vec::new();
        let mut visited = HashSet::new();
        let mut current = syncer_sink;

        while current != pruning_point {
            if current == self.genesis_hash || current == ORIGIN || !visited.insert(current) {
                return Err(PruningImportError::MissingPointedPruningPoint);
            }

            reverse_path.push(current);

            let parent = self.chain_parent_of(current).map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            let Some(parent) = parent else {
                return Err(PruningImportError::MissingPointedPruningPoint);
            };

            current = parent;
        }

        reverse_path.reverse();

        let mut pps_on_path = VecDeque::new();

        for block in reverse_path {
            let header = self.headers_store.get_header(block).map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            let data = self.ashwa_consensus_store.get_data(block).map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            let metrics = self.ashwa_metrics_store.get_metrics(block).map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            let reply = self
                .expected_header_pruning_point(data.chain_parent, metrics.dag_score)
                .map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            if reply.pruning_point != header.pruning_point {
                return Err(PruningImportError::WrongHeaderPruningPoint(header.pruning_point, block));
            }

            self.pruning_samples_store
                .insert(block, reply.pruning_sample)
                .idempotent()
                .map_err(|_| PruningImportError::MissingPointedPruningPoint)?;

            if pps_on_path.front().is_none_or(|&hash| hash != header.pruning_point) {
                pps_on_path.push_front(header.pruning_point);
            }
        }

        Ok(pps_on_path)
    }

    pub fn are_pruning_points_in_valid_chain(
        &self,
        synced_pruning_point: Hash,
        synced_pp_index: u64,
        syncer_sink: Hash,
    ) -> PruningImportResult<()> {
        let mut expected_pps_queue = self.pruning_points_on_path_to_syncer_sink(synced_pruning_point, syncer_sink)?;

        while let Some(&future_pp) = expected_pps_queue.front() {
            if future_pp == synced_pruning_point {
                break;
            }
            expected_pps_queue.pop_front();
        }

        if expected_pps_queue.is_empty() {
            return Err(PruningImportError::MissingPointedPruningPoint);
        }

        for idx in (0..=synced_pp_index).rev() {
            let pp = self.past_pruning_points_store.get(idx).unwrap();
            let pp_header = self.headers_store.get_header(pp).unwrap();

            let Some(expected_pp) = expected_pps_queue.pop_front() else {
                return Err(PruningImportError::MissingPointedPruningPoint);
            };

            if expected_pp != pp {
                return Err(PruningImportError::WrongPointedPruningPoint);
            }

            if idx == 0 {
                if !expected_pps_queue.is_empty() || pp != self.genesis_hash {
                    return Err(PruningImportError::UnpointedPruningPoint);
                }
                break;
            }

            match expected_pps_queue.back() {
                Some(last_added_pp) => {
                    if *last_added_pp != pp_header.pruning_point {
                        expected_pps_queue.push_back(pp_header.pruning_point);
                    }
                }
                None => {
                    return Err(PruningImportError::MissingPointedPruningPoint);
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use sahyadri_consensus_core::{config::params::Params, network::NetworkType};

    #[test]
    fn assert_pruning_depth_consistency() {
        for net in NetworkType::iter() {
            let params: Params = net.into();

            let pruning_depth = params.pruning_depth();
            let finality_depth = params.finality_depth();
            let k = params.sahyadri_consensus_k();

            let mod_after = pruning_depth % finality_depth;
            assert!((k as u64) < mod_after && mod_after < finality_depth - k as u64);
        }
    }
}
