//! Immutable Ashwa ORDER-DAG execution over the existing Sahyadri DAG.
//!
//! The bounded runner supplies canonical ordering to live virtual selection
//! and staged candidate validation. It reads original DAG relations and
//! does not mutate relation topology or consensus storage.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use super::relations_loader::AppendOnlyAshwaParentReader;
use crate::processes::dagknight::order_dag::{OrderDagCache, OrderDagCacheStats};

use sahyadri_hashes::Hash;

use crate::processes::dagknight::{DagSnapshot, DagSnapshotError};

use super::{
    AshwaBlockConsensusResult, AshwaError, AshwaHashOrder, AshwaMergesetError, AshwaOrchestrator, AshwaOrderingResult, DagContext,
    DagContextError, DagParentReader, RelationsDagLoadError, RelationsDagLoader,
};

#[derive(Debug)]
pub enum AshwaShadowError {
    Relations(RelationsDagLoadError),
    Ordering(AshwaError),
    CandidateAlreadyStored(Hash),
    CandidateIsAnchor,
    CandidateHasNoParents,
    DuplicateCandidateParent(Hash),
    CandidateParentLimitExceeded { limit: usize },
    CandidateParentEdgeLimitExceeded { limit: usize },
    CandidateParentNotInContext(Hash),
    CandidateParentsNotAntichain,
    InvalidCandidateSnapshot(DagSnapshotError<Hash>),
    InvalidCandidateContext(DagContextError<Hash>),
    CandidateContextMissingParents(Hash),
    CandidateNotUniqueTip,
    Consensus(AshwaMergesetError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AshwaShadowResult {
    pub anchor: Hash,
    pub context_block_count: usize,
    pub input_tips: Vec<Hash>,
    pub ordering: AshwaOrderingResult<Hash>,
}

/// Result of ordering a new, not-yet-stored candidate block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AshwaCandidateShadowResult {
    pub candidate: Hash,
    pub direct_parents: Vec<Hash>,
    pub context_block_count: usize,
    pub ordering: AshwaOrderingResult<Hash>,
    pub block_consensus: AshwaBlockConsensusResult<Hash>,
}

/// Immutable candidate context prepared from RelationsStore.
///
/// Owns its DAG context and does not borrow the RelationsStore.
/// This allows CPU-heavy ordering after the database read lock is released.
pub struct AshwaPreparedCandidate {
    candidate: Hash,
    direct_parents: Vec<Hash>,
    context: DagContext<Hash>,
    use_cache: bool,
}

pub struct AshwaShadowRunner {
    loader: RelationsDagLoader,
    orchestrator: AshwaOrchestrator<AshwaHashOrder>,
    order_cache: Arc<OrderDagCache<Hash>>,
}

impl AshwaShadowRunner {
    pub fn new(anchor: Hash, max_blocks: usize, max_parent_edges: usize) -> Self {
        Self::new_with_cache_budget(anchor, max_blocks, max_parent_edges, 64 * 1024 * 1024)
    }

    /// Derives state context using the runner's OrderDagCache when the projected
    /// DAG is topology-identical to `full_dag` (no invalid ancestors bypassed).
    /// Falls back to uncached ordering whenever any invalid ancestor was bypassed.
    pub fn derive_state_context_with_cache(
        &self,
        full_dag: &crate::processes::dagknight::DagSnapshot<Hash>,
        projection: &crate::processes::ashwa::state_projection::StateValidDagProjection<Hash>,
    ) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, String> {
        let unmodified = projection.dag().blocks().all(|block| {
            match (projection.dag().parents_of(block), full_dag.parents_of(block)) {
                (Some(proj_parents), Some(full_parents)) => proj_parents.iter().eq(full_parents.iter()),
                _ => false,
            }
        });

        if !unmodified {
            return crate::processes::ashwa::state_projection::derive_ashwa_state_context(projection);
        }

        let candidate = projection.candidate();
        let context = super::dag_context::DagContext::from_snapshot(projection.dag().clone())
            .map_err(|error| format!("Ashwa state projection context: {error:?}"))?;

        let ordering = self
            .orchestrator
            .order_ephemeral_candidate_with_cache(&context, &self.order_cache)
            .map_err(|error| format!("Ashwa state projection ORDER-DAG: {error:?}"))?;

        let consensus = ordering
            .block_consensus_result(context.dag(), candidate)
            .map_err(|error| format!("Ashwa state projection mergeset: {error:?}"))?;

        let state_parent = consensus
            .chain_parent
            .ok_or_else(|| "non-root state projection candidate has no state parent".to_string())?;

        Ok(crate::model::ashwa_state_context::AshwaStateContextData::from_projection(
            state_parent,
            consensus.ordered_mergeset,
        ))
    }

    /// Creates a runner with an explicit cache-owned memory budget.
    /// The runner must remain scoped to one immutable original-parent store
    /// and one set of canonical ordering rules.
    pub fn new_with_cache_budget(anchor: Hash, max_blocks: usize, max_parent_edges: usize, cache_max_bytes: usize) -> Self {
        Self {
            loader: RelationsDagLoader::new(anchor, max_blocks, max_parent_edges),
            orchestrator: AshwaOrchestrator::canonical(),
            order_cache: Arc::new(OrderDagCache::new(cache_max_bytes)),
        }
    }

    /// Creates a lightweight windowed runner sharing this runner's `OrderDagCache`.
    /// Entries are keyed by `(window_anchor, block_hash)`, so sharing across
    /// dominator anchors within one immutable original-parent store is sound.
    pub fn with_anchor(&self, anchor: Hash) -> Self {
        Self {
            loader: RelationsDagLoader::new(anchor, self.loader.max_blocks(), self.loader.max_parent_edges()),
            orchestrator: AshwaOrchestrator::canonical(),
            order_cache: Arc::clone(&self.order_cache),
        }
    }

    /// Returns thread-safe cache counters for diagnostics and tests.
    pub fn cache_stats(&self) -> OrderDagCacheStats {
        self.order_cache.stats()
    }

    /// Loads an immutable original-parent DAG and exposes its snapshot
    /// to a read-only operation without leaking the internal DagContext.
    ///
    /// This is used by state-projection validation. The callback must not
    /// mutate original DAG topology or consensus metadata.
    pub fn with_dag_snapshot<R, I, T, F>(&self, relations: &R, tips: I, inspect: F) -> Result<T, AshwaShadowError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
        F: FnOnce(&DagSnapshot<Hash>) -> T,
    {
        let context = self.loader.load(relations, tips).map_err(AshwaShadowError::Relations)?;
        Ok(inspect(context.dag()))
    }

    /// Loads a candidate's complete original-parent DAG and exposes
    /// its immutable snapshot to a read-only operation.
    ///
    /// The candidate itself is conceptual and is not persisted.
    pub(crate) fn with_candidate_dag_snapshot<R, I, T, F>(
        &self,
        relations: &R,
        candidate: Hash,
        direct_parents: I,
        inspect: F,
    ) -> Result<T, AshwaShadowError>
    where
        R: AppendOnlyAshwaParentReader,
        I: IntoIterator<Item = Hash>,
        F: FnOnce(&DagSnapshot<Hash>) -> T,
    {
        let prepared = self.prepare_candidate_with_cache(relations, candidate, direct_parents)?;

        Ok(inspect(prepared.context.dag()))
    }

    /// Orders an existing DAG context identified by its current tips.
    pub fn run<R, I>(&self, relations: &R, tips: I) -> Result<AshwaShadowResult, AshwaShadowError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        let context = self.loader.load(relations, tips).map_err(AshwaShadowError::Relations)?;

        let input_tips = context.tips();
        let context_block_count = context.len();

        let ordering = self.orchestrator.order(&context).map_err(AshwaShadowError::Ordering)?;

        Ok(AshwaShadowResult { anchor: self.loader.anchor(), context_block_count, input_tips, ordering })
    }

    /// Calculates canonical per-block Ashwa results for selected blocks
    /// within one complete, locally loaded DAG context.
    ///
    /// The ORDER-DAG algorithm runs once. Each requested block then gets
    /// its chain-parent and canonical ordered mergeset from that same result.
    ///
    /// This is intended for trusted/pruning imports where multiple peer
    /// metadata claims must be independently checked against one DAG.
    /// Calculates canonical per-block Ashwa results for selected blocks
    /// inside one complete, locally loaded DAG context.
    ///
    /// Each requested block is ordered in its own inclusive-past context.
    /// This is important because DAGKnight conflict ranks are contextual:
    /// a multi-tip DAG's total order must not be assumed to equal every
    /// block's independently calculated past order.
    ///
    /// The immutable-parent cache safely reuses recursive results between
    /// these per-block ORDER-DAG executions.
    pub(crate) fn run_with_block_consensus<R, I, B>(
        &self,
        relations: &R,
        tips: I,
        blocks: B,
    ) -> Result<BTreeMap<Hash, super::ordering::AshwaBlockConsensusResult<Hash>>, AshwaShadowError>
    where
        R: AppendOnlyAshwaParentReader,
        I: IntoIterator<Item = Hash>,
        B: IntoIterator<Item = Hash>,
    {
        let context = self.loader.load(relations, tips).map_err(AshwaShadowError::Relations)?;

        let mut block_results = BTreeMap::new();

        for block in blocks {
            if block_results.contains_key(&block) {
                continue;
            }

            if !context.dag().contains(block) {
                return Err(AshwaShadowError::Consensus(super::ordering::AshwaMergesetError::BlockNotInDag));
            }

            // Build the exact inclusive-past DAG for this block.
            let block_past = context.dag().past(block);
            let mut entries = Vec::with_capacity(block_past.len());

            for past_block in block_past.iter().copied() {
                let parents = context
                    .dag()
                    .parents_of(past_block)
                    .ok_or(AshwaShadowError::CandidateContextMissingParents(past_block))?
                    .iter()
                    .copied()
                    .filter(|parent| block_past.contains(parent))
                    .collect::<Vec<_>>();

                entries.push((past_block, parents));
            }

            let snapshot = DagSnapshot::new(entries).map_err(AshwaShadowError::InvalidCandidateSnapshot)?;

            let block_context = DagContext::from_snapshot(snapshot).map_err(AshwaShadowError::InvalidCandidateContext)?;

            // The inclusive past of a block must have that block as its
            // unique maximal element.
            if block_context.tips() != vec![block] {
                return Err(AshwaShadowError::CandidateNotUniqueTip);
            }

            let ordering =
                self.orchestrator.order_with_cache(&block_context, &self.order_cache).map_err(AshwaShadowError::Ordering)?;

            let result = ordering.block_consensus_result(block_context.dag(), block).map_err(AshwaShadowError::Consensus)?;

            block_results.insert(block, result);
        }

        Ok(block_results)
    }

    /// Calculates Ashwa ordering for a candidate header before it is committed.
    ///
    /// The existing direct parents must be an antichain and must be the
    /// maximal blocks of their complete ancestor context.
    /// Calculates a candidate context using a general parent reader.
    /// This path deliberately avoids the persistent cache because a general
    /// reader may expose mutable or pruning-sensitive topology.
    pub fn prepare_candidate<R, I>(
        &self,
        relations: &R,
        candidate: Hash,
        direct_parents: I,
    ) -> Result<AshwaPreparedCandidate, AshwaShadowError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        self.prepare_candidate_internal(relations, candidate, direct_parents, false)
    }

    /// Cached preparation is restricted to the sealed append-only Ashwa reader.
    pub(crate) fn prepare_candidate_with_cache<R, I>(
        &self,
        relations: &R,
        candidate: Hash,
        direct_parents: I,
    ) -> Result<AshwaPreparedCandidate, AshwaShadowError>
    where
        R: AppendOnlyAshwaParentReader,
        I: IntoIterator<Item = Hash>,
    {
        self.prepare_candidate_internal(relations, candidate, direct_parents, true)
    }

    fn prepare_candidate_internal<R, I>(
        &self,
        relations: &R,
        candidate: Hash,
        direct_parents: I,
        use_cache: bool,
    ) -> Result<AshwaPreparedCandidate, AshwaShadowError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        if candidate == self.loader.anchor() {
            return Err(AshwaShadowError::CandidateIsAnchor);
        }

        let parent_limit = self.loader.max_blocks();
        let parent_edge_limit = self.loader.max_parent_edges();

        if parent_limit == 0 {
            return Err(AshwaShadowError::Relations(RelationsDagLoadError::InvalidBlockLimit));
        }

        if relations.has(candidate).map_err(|error| AshwaShadowError::Relations(RelationsDagLoadError::Store(error)))? {
            return Err(AshwaShadowError::CandidateAlreadyStored(candidate));
        }

        let mut parent_set = BTreeSet::new();

        for parent in direct_parents {
            if !parent_set.insert(parent) {
                return Err(AshwaShadowError::DuplicateCandidateParent(parent));
            }

            if parent_set.len() > parent_edge_limit {
                return Err(AshwaShadowError::CandidateParentEdgeLimitExceeded { limit: parent_edge_limit });
            }

            let minimum_required_blocks = parent_set
                .len()
                .checked_add(usize::from(!parent_set.contains(&self.loader.anchor())))
                .ok_or(AshwaShadowError::CandidateParentLimitExceeded { limit: parent_limit })?;

            if minimum_required_blocks > parent_limit {
                return Err(AshwaShadowError::CandidateParentLimitExceeded { limit: parent_limit });
            }
        }

        if parent_set.is_empty() {
            return Err(AshwaShadowError::CandidateHasNoParents);
        }

        // Load the complete ancestor closure of direct parents.
        let parent_context = self
            .loader
            .load_with_reserved_parent_edges(relations, parent_set.iter().copied(), parent_set.len())
            .map_err(AshwaShadowError::Relations)?;

        // Direct parents must form an antichain.
        let parents: Vec<Hash> = parent_set.iter().copied().collect();
        for (index, &left) in parents.iter().enumerate() {
            for &right in parents.iter().skip(index + 1) {
                if parent_context.dag().is_ancestor(left, right) || parent_context.dag().is_ancestor(right, left) {
                    return Err(AshwaShadowError::CandidateParentsNotAntichain);
                }
            }
        }

        let mut entries = Vec::with_capacity(parent_context.len());
        for block in parent_context.dag().blocks() {
            let Some(stored_parents) = parent_context.dag().parents_of(block) else {
                return Err(AshwaShadowError::CandidateContextMissingParents(block));
            };
            entries.push((block, stored_parents.iter().copied().collect::<Vec<_>>()));
        }

        // The candidate is conceptual until the normal commit path stores it.
        entries.push((candidate, parents.clone()));

        let snapshot = DagSnapshot::new(entries).map_err(AshwaShadowError::InvalidCandidateSnapshot)?;
        let context = DagContext::from_snapshot(snapshot).map_err(AshwaShadowError::InvalidCandidateContext)?;

        if context.tips() != vec![candidate] {
            return Err(AshwaShadowError::CandidateNotUniqueTip);
        }

        Ok(AshwaPreparedCandidate { candidate, direct_parents: parents, context, use_cache })
    }

    /// Executes Ashwa ordering on an already prepared candidate.
    ///
    /// This method does not access RelationsStore.
    pub fn order_prepared_candidate(&self, prepared: AshwaPreparedCandidate) -> Result<AshwaCandidateShadowResult, AshwaShadowError> {
        let context_block_count = prepared.context.len();

        let ordering = if prepared.use_cache {
            self.orchestrator.order_with_cache(&prepared.context, &self.order_cache)
        } else {
            self.orchestrator.order(&prepared.context)
        }
        .map_err(AshwaShadowError::Ordering)?;

        let block_consensus =
            ordering.block_consensus_result(prepared.context.dag(), prepared.candidate).map_err(AshwaShadowError::Consensus)?;

        Ok(AshwaCandidateShadowResult {
            candidate: prepared.candidate,
            direct_parents: prepared.direct_parents,
            context_block_count,
            ordering,
            block_consensus,
        })
    }

    /// Orders a virtual candidate whose identifier is synthetic and may be
    /// reused between virtual-state recalculations with different parent sets.
    /// Only immutable real-ancestor pasts are allowed into the reusable cache.
    pub(crate) fn order_prepared_virtual_candidate(
        &self,
        prepared: AshwaPreparedCandidate,
    ) -> Result<AshwaCandidateShadowResult, AshwaShadowError> {
        let context_block_count = prepared.context.len();
        let ordering = if prepared.use_cache {
            self.orchestrator.order_ephemeral_candidate_with_cache(&prepared.context, &self.order_cache)
        } else {
            self.orchestrator.order(&prepared.context)
        }
        .map_err(AshwaShadowError::Ordering)?;

        let block_consensus =
            ordering.block_consensus_result(prepared.context.dag(), prepared.candidate).map_err(AshwaShadowError::Consensus)?;

        Ok(AshwaCandidateShadowResult {
            candidate: prepared.candidate,
            direct_parents: prepared.direct_parents,
            context_block_count,
            ordering,
            block_consensus,
        })
    }

    /// Compatibility API: prepares and orders a candidate in one call.
    pub fn run_candidate<R, I>(
        &self,
        relations: &R,
        candidate: Hash,
        direct_parents: I,
    ) -> Result<AshwaCandidateShadowResult, AshwaShadowError>
    where
        R: DagParentReader,
        I: IntoIterator<Item = Hash>,
    {
        let prepared = self.prepare_candidate(relations, candidate, direct_parents)?;

        self.order_prepared_candidate(prepared)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::processes::ashwa::AshwaOriginalParentsReader;

    use sahyadri_consensus_core::blockhash::{BlockHashes, ORIGIN};

    use crate::model::stores::ashwa_relations::AshwaRelationsStoreReader;
    use crate::processes::relations::delete_level_relations;
    use crate::{model::stores::relations::MemoryRelationsStore, processes::relations::RelationsStoreExtensions};
    use sahyadri_database::prelude::{MemoryWriter, StoreError};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn hash(value: u64) -> Hash {
        Hash::from(value)
    }

    fn insert(relations: &mut MemoryRelationsStore, block: Hash, parents: Vec<Hash>) {
        relations.insert(block, BlockHashes::new(parents)).unwrap();
    }

    #[derive(Default)]
    struct MemoryAshwaRelationsStore {
        records: BTreeMap<Hash, Vec<Hash>>,
    }

    impl MemoryAshwaRelationsStore {
        fn insert(&mut self, block: Hash, parents: Vec<Hash>) {
            assert!(self.records.insert(block, parents).is_none(), "Original parent records are append-only");
        }
    }

    impl AshwaRelationsStoreReader for MemoryAshwaRelationsStore {
        fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
            let parents = self.records.get(&hash).expect("Test requested a known original-parent record");
            Ok(Arc::new(parents.clone()))
        }

        fn has(&self, hash: Hash) -> Result<bool, StoreError> {
            Ok(self.records.contains_key(&hash))
        }
    }

    #[test]
    fn candidate_hash_does_not_change_chain_parent_or_ordered_mergeset() {
        let mut relations = MemoryAshwaRelationsStore::default();
        let genesis = hash(1);
        let left = hash(2);
        let right = hash(3);
        let left_tip = hash(4);
        let right_tip = hash(5);
        relations.insert(ORIGIN, vec![]);
        relations.insert(genesis, vec![ORIGIN]);
        relations.insert(left, vec![genesis]);
        relations.insert(right, vec![genesis]);
        relations.insert(left_tip, vec![left]);
        relations.insert(right_tip, vec![right]);

        let runner = AshwaShadowRunner::new(ORIGIN, 1_000, 4_000);
        let original_parents = AshwaOriginalParentsReader::new(&relations);
        let first = runner.run_candidate(&original_parents, hash(90), [left_tip, right_tip]).unwrap();
        let second = runner.run_candidate(&original_parents, hash(91), [left_tip, right_tip]).unwrap();
        assert_eq!(first.block_consensus, second.block_consensus);
    }

    #[test]
    fn reused_ephemeral_candidate_id_does_not_reuse_root_past_cache() {
        let mut relations = MemoryAshwaRelationsStore::default();
        let genesis = hash(1);
        let common = hash(2);
        let left = hash(3);
        let right = hash(4);
        let candidate = hash(90);

        relations.insert(ORIGIN, vec![]);
        relations.insert(genesis, vec![ORIGIN]);
        relations.insert(common, vec![genesis]);
        relations.insert(left, vec![common]);
        relations.insert(right, vec![common]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let first = {
            let reader = AshwaOriginalParentsReader::new(&relations);
            let prepared = runner.prepare_candidate_with_cache(&reader, candidate, [left]).unwrap();
            runner.order_prepared_virtual_candidate(prepared).unwrap()
        };
        assert_eq!(first.block_consensus.chain_parent, Some(left));

        let hits_before_second = runner.cache_stats().hits;
        let second = {
            let reader = AshwaOriginalParentsReader::new(&relations);
            let prepared = runner.prepare_candidate_with_cache(&reader, candidate, [right]).unwrap();
            runner.order_prepared_virtual_candidate(prepared).unwrap()
        };

        assert_eq!(second.block_consensus.chain_parent, Some(right));
        assert!(
            runner.cache_stats().hits > hits_before_second,
            "the common real ancestor should still benefit from the reusable cache"
        );
    }

    #[test]
    fn multi_tip_import_matches_independent_per_block_ordering() {
        let mut relations = MemoryAshwaRelationsStore::default();

        let genesis = hash(1);
        let left = hash(2);
        let right = hash(3);
        let left_tip = hash(4);
        let right_tip = hash(5);
        let left_merge = hash(6);
        let right_merge = hash(7);

        relations.insert(ORIGIN, vec![]);
        relations.insert(genesis, vec![ORIGIN]);
        relations.insert(left, vec![genesis]);
        relations.insert(right, vec![genesis]);
        relations.insert(left_tip, vec![left]);
        relations.insert(right_tip, vec![right]);

        // Two distinct incomparable tips. Their pasts overlap but are not equal.
        relations.insert(left_merge, vec![left_tip, right]);
        relations.insert(right_merge, vec![left, right_tip]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);
        let original_parents = AshwaOriginalParentsReader::new(&relations);

        let multi_tip_results =
            runner.run_with_block_consensus(&original_parents, [left_merge, right_merge], [left_merge, right_merge]).unwrap();

        for block in [left_merge, right_merge] {
            let single_tip_results = runner.run_with_block_consensus(&original_parents, [block], [block]).unwrap();

            assert_eq!(
                multi_tip_results.get(&block),
                single_tip_results.get(&block),
                "Block {block} must have the same Ashwa result whether ordered alone or inside a multi-tip import"
            );
        }
    }

    #[test]
    fn reuses_cached_past_ordering_across_append_only_candidates() {
        let mut relations = MemoryAshwaRelationsStore::default();

        let genesis = hash(1);
        let parent = hash(2);
        let first_candidate = hash(3);
        let second_candidate = hash(4);

        relations.insert(ORIGIN, vec![]);
        relations.insert(genesis, vec![ORIGIN]);
        relations.insert(parent, vec![genesis]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let first_prepared = {
            let original_parents = AshwaOriginalParentsReader::new(&relations);
            runner.prepare_candidate_with_cache(&original_parents, first_candidate, [parent]).unwrap()
        };
        let first_result = runner.order_prepared_candidate(first_prepared).unwrap();
        assert_eq!(first_result.ordering.chain_parents.get(&first_candidate), Some(&parent));

        // Commit the first candidate's immutable original-parent record.
        relations.insert(first_candidate, vec![parent]);
        let hits_before_second_candidate = runner.cache_stats().hits;

        let second_prepared = {
            let original_parents = AshwaOriginalParentsReader::new(&relations);
            runner.prepare_candidate_with_cache(&original_parents, second_candidate, [first_candidate]).unwrap()
        };
        let second_result = runner.order_prepared_candidate(second_prepared).unwrap();

        assert_eq!(second_result.ordering.chain_parents.get(&second_candidate), Some(&first_candidate),);

        let stats = runner.cache_stats();
        assert!(stats.hits > hits_before_second_candidate, "Second candidate should reuse immutable past-order results: {:?}", stats,);
        assert!(stats.entries > 0);
        assert!(stats.retained_bytes <= 64 * 1024 * 1024);
    }

    #[test]
    fn runs_canonical_ashwa_ordering_over_memory_relations() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let block = hash(2);
        let tip = hash(3);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, block, vec![genesis]);
        insert(&mut relations, tip, vec![block]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let result = runner.run(&relations, [tip]).unwrap();

        assert_eq!(result.anchor, ORIGIN);
        assert_eq!(result.context_block_count, 4);
        assert_eq!(result.input_tips, vec![tip]);
        assert_eq!(result.ordering.selected_tip, tip);
        assert_eq!(result.ordering.order, vec![ORIGIN, genesis, block, tip]);

        assert_eq!(relations.get_parents(tip).unwrap().as_slice(), [block]);
        assert_eq!(relations.get_parents(block).unwrap().as_slice(), [genesis]);
    }

    #[test]
    fn orders_candidate_before_it_is_stored() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let parent = hash(2);
        let candidate = hash(3);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, parent, vec![genesis]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let result = runner.run_candidate(&relations, candidate, [parent]).unwrap();

        assert_eq!(result.candidate, candidate);
        assert_eq!(result.direct_parents, vec![parent]);
        assert_eq!(result.context_block_count, 4);
        assert_eq!(result.ordering.selected_tip, candidate);

        assert_eq!(result.ordering.chain_parents.get(&candidate), Some(&parent));

        // Candidate must not be committed by shadow execution.
        assert!(!relations.has(candidate).unwrap());
        // Mutable legacy-reader execution must not populate the persistent cache.
        assert_eq!(runner.cache_stats().entries, 0);
        assert_eq!(result.block_consensus.chain_parent, Some(parent));
        assert!(result.block_consensus.ordered_mergeset.is_empty());
    }

    #[test]
    fn candidate_result_contains_chain_parent_and_canonical_mergeset() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let left = hash(2);
        let right = hash(3);
        let candidate = hash(4);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, left, vec![genesis]);
        insert(&mut relations, right, vec![genesis]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let result = runner.run_candidate(&relations, candidate, [left, right]).unwrap();

        let chain_parent = result.block_consensus.chain_parent.expect("Non-genesis candidate must have a DAGKnight chain-parent");

        assert!(chain_parent == left || chain_parent == right, "DAGKnight chain-parent must be an immediate candidate parent");

        assert_eq!(result.ordering.chain_parents.get(&candidate), Some(&chain_parent));

        let other_parent = if chain_parent == left { right } else { left };

        assert_eq!(
            result.block_consensus.ordered_mergeset,
            vec![other_parent],
            "The other parallel branch must be the candidate's canonical mergeset"
        );
    }

    #[test]
    fn rejects_excessive_candidate_parent_iterator_before_consuming_all() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let candidate = hash(90);
        let parent_a = hash(91);
        let parent_b = hash(92);

        let runner = AshwaShadowRunner::new(ORIGIN, 2, 100);

        let mut consumed = 0usize;

        let parents = std::iter::from_fn(|| {
            consumed += 1;

            match consumed {
                1 => Some(parent_a),
                2 => Some(parent_b),
                _ => panic!("Candidate shadow consumed parents beyond its limit"),
            }
        });

        assert!(matches!(
            runner.run_candidate(&relations, candidate, parents),
            Err(AshwaShadowError::CandidateParentLimitExceeded { limit: 2 })
        ));

        assert_eq!(consumed, 2, "Candidate processing should stop at the first parent beyond the configured limit",);

        assert!(!relations.has(candidate).unwrap(), "Candidate shadow execution must not commit the candidate",);
    }

    #[test]
    fn rejects_candidate_direct_parent_edges_over_shared_limit() {
        let mut relations = MemoryRelationsStore::new();

        insert(&mut relations, ORIGIN, vec![]);

        let candidate = hash(90);
        let parents = [hash(91), hash(92), hash(93)];

        for &parent in &parents {
            insert(&mut relations, parent, vec![ORIGIN]);
        }

        // Three candidate edges exceed the configured limit of two.
        let runner = AshwaShadowRunner::new(ORIGIN, 100, 2);

        assert!(matches!(
            runner.run_candidate(&relations, candidate, parents),
            Err(AshwaShadowError::CandidateParentEdgeLimitExceeded { limit: 2 })
        ));

        assert!(!relations.has(candidate).unwrap(), "Candidate shadow execution must not commit the candidate");
    }

    #[test]
    fn enforces_combined_candidate_and_ancestor_parent_edge_limit() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let parent = hash(2);
        let candidate = hash(3);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, parent, vec![genesis]);

        // Candidate contributes one edge.
        // Its stored ancestry contributes two more edges.
        // Total = 3, exceeding the configured limit of 2.
        let runner = AshwaShadowRunner::new(ORIGIN, 100, 2);

        assert!(matches!(
            runner.run_candidate(&relations, candidate, [parent]),
            Err(AshwaShadowError::Relations(RelationsDagLoadError::ParentEdgeLimitExceeded { limit: 2 }))
        ));

        assert!(!relations.has(candidate).unwrap(), "Candidate shadow execution must not commit the candidate");
    }

    #[test]
    fn accepts_candidate_when_combined_parent_edges_equal_limit() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let parent = hash(2);
        let candidate = hash(3);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, parent, vec![genesis]);

        // Candidate contributes one edge.
        // Stored ancestry contributes two edges.
        // Exactly three edges are allowed.
        let runner = AshwaShadowRunner::new(ORIGIN, 100, 3);

        let result = runner.run_candidate(&relations, candidate, [parent]).unwrap();

        assert_eq!(result.candidate, candidate);
        assert_eq!(result.context_block_count, 4);
        assert_eq!(result.ordering.selected_tip, candidate);
        assert_eq!(result.ordering.chain_parents.get(&candidate), Some(&parent));
    }

    #[test]
    fn prepared_candidate_can_be_ordered_after_relations_store_is_dropped() {
        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let candidate = hash(3);
        let parent = hash(2);

        let prepared = {
            let mut relations = MemoryRelationsStore::new();

            insert(&mut relations, ORIGIN, vec![]);
            insert(&mut relations, hash(1), vec![ORIGIN]);
            insert(&mut relations, parent, vec![hash(1)]);

            runner.prepare_candidate(&relations, candidate, [parent]).unwrap()
        };

        // `relations` has been dropped here.
        let result = runner.order_prepared_candidate(prepared).unwrap();

        assert_eq!(result.candidate, candidate);
        assert_eq!(result.ordering.selected_tip, candidate);
        assert_eq!(result.ordering.chain_parents.get(&candidate), Some(&parent),);
    }

    #[test]
    fn propagates_loader_limit_errors() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let tip = hash(2);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, tip, vec![genesis]);

        let runner = AshwaShadowRunner::new(ORIGIN, 2, 100);

        assert!(matches!(
            runner.run(&relations, [tip]),
            Err(AshwaShadowError::Relations(RelationsDagLoadError::BlockLimitExceeded { limit: 2 }))
        ));
    }

    #[test]
    fn pruning_can_change_existing_ashwa_chain_parent() {
        let mut relations = MemoryRelationsStore::new();

        let genesis = hash(1);
        let left = hash(2);
        let right = hash(3);
        let merge = hash(4);

        insert(&mut relations, ORIGIN, vec![]);
        insert(&mut relations, genesis, vec![ORIGIN]);
        insert(&mut relations, left, vec![genesis]);
        insert(&mut relations, right, vec![genesis]);
        insert(&mut relations, merge, vec![left, right]);

        let runner = AshwaShadowRunner::new(ORIGIN, 100, 100);

        let before = runner.run(&relations, [merge]).unwrap();
        let before_parent = before.ordering.chain_parents[&merge];

        assert!(before_parent == left || before_parent == right, "Merge chain-parent must be one of its direct parents.");

        // Prune the parent currently selected by ORDER-DAG.
        let (pruned_parent, remaining_parent) = if before_parent == left { (left, right) } else { (right, left) };

        delete_level_relations(MemoryWriter, &mut relations, pruned_parent).unwrap();

        // The actual level-0 relations graph must now contain only
        // the surviving direct parent of the merge.
        assert_eq!(relations.get_parents(merge).unwrap().as_slice(), [remaining_parent]);

        let after = runner.run(&relations, [merge]).unwrap();
        let after_parent = after.ordering.chain_parents[&merge];

        assert_eq!(after_parent, remaining_parent);
        assert_ne!(before_parent, after_parent, "Pruning changed the DAG relations, but the recomputed chain-parent did not change.");
    }
}
