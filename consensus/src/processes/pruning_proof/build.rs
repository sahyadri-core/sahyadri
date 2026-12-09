use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashSet, VecDeque},
    sync::Arc,
};

use itertools::Itertools;

use sahyadri_consensus_core::{
    BlockHashMap, BlockHashSet, BlockLevel, HashMapCustomHasher,
    blockhash::{BlockHashes, ORIGIN},
    header::Header,
    pruning::PruningPointProof,
};
use sahyadri_core::{debug, trace};
use sahyadri_database::prelude::*;
use sahyadri_hashes::Hash;
use sahyadri_utils::binary_heap::TopK;

use crate::{
    model::{
        services::reachability::ReachabilityService,
        stores::{
            ashwa_metrics::AshwaMetricsStoreReader,
            ashwa_relations::DbAshwaRelationsStore,
            headers::{HeaderStoreReader, HeaderWithBlockLevel},
            pruning::{PruningProofDescriptor, PruningStoreReader},
            relations::{DbRelationsStore, RelationsStoreReader},
        },
    },
    processes::{
        ashwa::{AshwaOriginalParentsReader, AshwaShadowRunner},
        pruning_proof::ProofInternalError,
        relations::RelationsStoreExtensions,
    },
};

use super::{ProofInternalResult, PruningProofManager};

#[derive(Clone)]
struct LevelProofContext {
    chain_parents: BTreeMap<Hash, Option<Hash>>,
    dag_scores: BTreeMap<Hash, u64>,
    tip: Hash,
    root: Hash,
    count: u64,
}

impl LevelProofContext {
    /// Finds the closest chain-parent ancestor at least `depth`
    /// DAG-score units below the selected tip.
    fn block_at_depth(&self, depth: u64) -> Option<Hash> {
        let tip_score = self.dag_scores.get(&self.tip).copied()?;
        let target_score = tip_score.saturating_sub(depth);

        let mut current = self.tip;
        let mut visited = BTreeSet::new();

        loop {
            if !visited.insert(current) {
                return None;
            }

            let current_score = self.dag_scores.get(&current).copied()?;

            if current_score <= target_score {
                return Some(current);
            }

            match self.chain_parents.get(&current).copied().flatten() {
                Some(parent) if parent != ORIGIN => current = parent,
                _ => return Some(self.root),
            }
        }
    }
}

impl PruningProofManager {
    /// Builds a pruning-point proof for `pp` by computing per-level MLS proof contexts and
    /// collecting the headers in `future(root) ∩ past(tip)` for each level.
    /// Temporary stores are used during construction, and headers are shared (via arcs)
    /// across levels in the final proof.

    pub(crate) fn build_pruning_point_proof(&self, pruning_point: Hash) -> PruningPointProof {
        let previous_descriptor = self.pruning_point_store.read().pruning_proof_descriptor().optional().unwrap();

        // A descriptor for the current pruning point may have been
        // created by the former consensus implementation. Rebuild it
        // instead of treating it as an Ashwa descriptor.
        let previous_descriptor =
            previous_descriptor.as_deref().filter(|descriptor| descriptor.pruning_point != pruning_point && !descriptor.external);

        let descriptor = if pruning_point == self.genesis_hash {
            let (tips, roots, counts) = (0..=self.max_block_level).map(|_| (self.genesis_hash, self.genesis_hash, 1)).multiunzip();

            PruningProofDescriptor::new(self.genesis_hash, tips, roots, counts)
        } else {
            self.calc_new_proof(pruning_point, previous_descriptor)
        };

        let proof = self.proof_from_descriptor(&descriptor);

        self.pruning_point_store.write().set_pruning_proof_descriptor(descriptor).unwrap();

        proof
    }

    fn ashwa_dag_score(&self, hash: Hash) -> ProofInternalResult<u64> {
        self.ashwa_metrics_store
            .get_metrics(hash)
            .map(|metrics| metrics.dag_score)
            .map_err(|error| ProofInternalError::NotEnoughHeadersToBuildProof(format!("missing Ashwa metrics for {hash}: {error:?}")))
    }

    /// Selects the canonical tip of the supplied parent set using
    /// the locally stored original-parent DAG.
    fn select_ashwa_tip(&self, candidates: &[Hash]) -> ProofInternalResult<Hash> {
        if candidates.is_empty() {
            return Err(ProofInternalError::NotEnoughHeadersToBuildProof(
                "no reachable parents are available for Ashwa selection".to_string(),
            ));
        }

        let candidates = candidates.iter().copied().collect::<BTreeSet<_>>();

        // Remove candidates that are ancestors of other candidates.
        // The remaining set is the maximal tip set for their combined past.
        let all_candidates = candidates.iter().copied().collect_vec();

        let maximal_tips = all_candidates
            .iter()
            .copied()
            .filter(|candidate| {
                !all_candidates
                    .iter()
                    .any(|other| candidate != other && self.reachability_service.is_dag_ancestor_of(*candidate, *other))
            })
            .collect::<Vec<_>>();

        if maximal_tips.is_empty() {
            return Err(ProofInternalError::NotEnoughHeadersToBuildProof(
                "Ashwa parent selection produced no maximal tips".to_string(),
            ));
        }

        let max_blocks =
            std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS").ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(20_000);

        let max_parent_edges = std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100_000);

        let runner = AshwaShadowRunner::new(ORIGIN, max_blocks, max_parent_edges);

        let original_parents = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        let result = runner
            .run(&original_parents, maximal_tips.iter().copied())
            .map_err(|error| ProofInternalError::NotEnoughHeadersToBuildProof(format!("Ashwa parent selection failed: {error:?}")))?;

        let selected_tip = result.ordering.selected_tip;

        if !maximal_tips.contains(&selected_tip) {
            return Err(ProofInternalError::NotEnoughHeadersToBuildProof(
                "Ashwa selected a block outside the supplied parent set".to_string(),
            ));
        }

        Ok(selected_tip)
    }

    /// Reconstructs the pruning proof described by `descriptor` by loading headers from storage
    /// and collecting, per level, the blocks in `future(root) ∩ past(tip)`.
    ///
    /// Uses a local header-arc cache to deduplicate headers shared across levels.

    fn proof_from_descriptor(&self, descriptor: &PruningProofDescriptor) -> PruningPointProof {
        let mut cache = BlockHashMap::<Arc<Header>>::with_capacity(4 * self.pruning_proof_m as usize);

        let mut get_header = |hash| cache.entry(hash).or_insert_with_key(|&hash| self.headers_store.get_header(hash).unwrap()).clone();

        let (_db_lifetime, temp_db) = sahyadri_database::create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let cache_policy = CachePolicy::Count(2 * self.pruning_proof_m as usize);

        (0..=self.max_block_level)
            .map(|level| {
                let index = level as usize;
                let tip = descriptor.tips[index];
                let root = descriptor.roots[index];
                let expected_count = descriptor.counts[index];

                let mut headers = VecDeque::with_capacity(2 * self.pruning_proof_m as usize);

                let mut relations_store = DbRelationsStore::new_temp(temp_db.clone(), level, 0, cache_policy, cache_policy);

                // Reverse topological traversal. The global Ashwa score
                // strictly increases from every DAG parent to its child.
                let mut queue = BinaryHeap::<(u64, Hash)>::new();
                let mut visited = BlockHashSet::new();

                let tip_score = self.ashwa_dag_score(tip).unwrap_or_else(|error| panic!("cannot rebuild Ashwa proof: {error}"));

                queue.push((tip_score, tip));

                while let Some((_, current)) = queue.pop() {
                    if !visited.insert(current) {
                        continue;
                    }

                    if !self.reachability_service.is_dag_ancestor_of(root, current) {
                        continue;
                    }

                    let header = get_header(current);

                    let parents: BlockHashes = self.reachable_parents_at_level(level, &header).collect::<Vec<_>>().into();

                    for parent in parents.iter().copied() {
                        let parent_score =
                            self.ashwa_dag_score(parent).unwrap_or_else(|error| panic!("missing Ashwa parent metrics: {error}"));

                        queue.push((parent_score, parent));
                    }

                    relations_store.insert(current, parents).unwrap();
                }

                // Emit headers from root to tip.
                let mut bottom_up_queue = BinaryHeap::<Reverse<(u64, Hash)>>::new();

                let mut bottom_up_visited = BlockHashSet::new();

                let root_score = self.ashwa_dag_score(root).unwrap_or_else(|error| panic!("missing Ashwa root metrics: {error}"));

                bottom_up_queue.push(Reverse((root_score, root)));

                while let Some(Reverse((_, current))) = bottom_up_queue.pop() {
                    if !bottom_up_visited.insert(current) {
                        continue;
                    }

                    if !self.reachability_service.is_dag_ancestor_of(current, tip) {
                        continue;
                    }

                    headers.push_back(get_header(current));

                    let children = relations_store.get_children(current).unwrap();

                    let children = children.read().iter().copied().collect_vec();

                    for child in children {
                        let child_score =
                            self.ashwa_dag_score(child).unwrap_or_else(|error| panic!("missing Ashwa child metrics: {error}"));

                        bottom_up_queue.push(Reverse((child_score, child)));
                    }
                }

                assert_eq!(
                    expected_count,
                    headers.len() as u64,
                    "rebuilt Ashwa proof level {} count {} does not match descriptor count {}",
                    level,
                    headers.len(),
                    expected_count,
                );

                headers.into()
            })
            .collect()
    }

    /// Computes level-proof contexts for all levels, processing levels from high to low to satisfy
    /// MLS inter-level constraints, and aggregates the results into a pruning-proof descriptor.

    fn calc_new_proof(&self, pruning_point: Hash, previous_descriptor: Option<&PruningProofDescriptor>) -> PruningProofDescriptor {
        let (_db_lifetime, temp_db) = sahyadri_database::create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let pp_header = self.headers_store.get_header_with_block_level(pruning_point).unwrap();

        let mut contexts: Vec<Option<LevelProofContext>> = vec![None; self.max_block_level as usize + 1];

        for level in (0..=self.max_block_level).rev() {
            let index = level as usize;

            let required_block = if level != self.max_block_level {
                let next_context = contexts[index + 1].as_ref().expect("the next proof level must already exist");

                Some(
                    next_context
                        .block_at_depth(self.pruning_proof_m)
                        .unwrap_or_else(|| panic!("Ashwa MLS depth lookup failed for level {}", level + 1,)),
                )
            } else {
                None
            };

            let context = self
                .calc_level_proof_context(
                    &pp_header,
                    level,
                    required_block,
                    previous_descriptor.map(|descriptor| descriptor.tips[index]),
                    previous_descriptor.map(|descriptor| descriptor.roots[index]),
                    temp_db.clone(),
                )
                .unwrap_or_else(|error| panic!("Ashwa proof construction failed at level {}: {}", level, error,));

            contexts[index] = Some(context);
        }

        let (tips, roots, counts) =
            contexts.into_iter().map(Option::unwrap).map(|context| (context.tip, context.root, context.count)).multiunzip();

        PruningProofDescriptor::new(pruning_point, tips, roots, counts)
    }

    /// Computes a level-proof context by incrementally expanding the level relations subgraph and
    /// periodically attempting to anchor a proof between a candidate `root` and the selected `tip`.
    ///
    /// High-level flow:
    /// 1. Determine the selected `tip` at `level` (either the pruning point itself, or its approximate
    ///    selected parent at that level).
    /// 2. Traverse *backward* from the selected `tip` while populating a temporary relations store.
    ///    Traversal is performed in reverse-topological order so that all derived data
    ///    (e.g. future-size tracking, sahyadri_consensus inputs) is observed consistently.
    /// 3. Whenever the current block is a viable root candidate (sufficient base-level depth,
    ///    sufficient future size, and inclusion constraints), populate a temporary sahyadri_consensus store
    ///    for the region `future(root) ∩ past(tip)` and test whether it satisfies the
    ///    proof-level requirements.
    /// 4. If a candidate fails due to insufficient realized blue depth (due to reds),
    ///    increase the future-size threshold and continue searching further into the past.
    ///
    /// If `required_block` is provided, the chosen root must lie in its past.
    /// Typically, this block is the one at depth `M` from the *next* level, as mandated by the
    /// MLS (mining-in-log-space) protocol. Since level proofs are computed from higher levels
    /// to lower ones, the caller already has this block available and supplies it here to
    /// constrain root selection and ensure inter-level consistency.

    fn calc_level_proof_context(
        &self,
        pruning_point_header: &HeaderWithBlockLevel,
        level: BlockLevel,
        required_block: Option<Hash>,
        previous_tip: Option<Hash>,
        previous_root: Option<Hash>,
        db: Arc<DB>,
    ) -> ProofInternalResult<LevelProofContext> {
        let tip = if pruning_point_header.block_level >= level {
            pruning_point_header.header.hash
        } else {
            let candidates = self
                .reachable_parents_at_level(level, &pruning_point_header.header)
                .filter(|parent| previous_tip.is_none_or(|previous| self.reachability_service.is_dag_ancestor_of(previous, *parent)))
                .collect_vec();

            self.select_ashwa_tip(&candidates)?
        };

        let tip_dag_score = self.ashwa_dag_score(tip)?;

        let mut required_future_size = 2 * self.pruning_proof_m;

        let required_base_level_depth = (self.pruning_proof_m as f64 * 2.1) as u64;

        let required = required_block.unwrap_or(tip);

        let mut queue = BinaryHeap::<(u64, Hash)>::new();
        let mut visited = BlockHashSet::new();

        queue.push((tip_dag_score, tip));

        let cache_policy = CachePolicy::Count(2 * self.pruning_proof_m as usize);

        let mut relations_store = DbRelationsStore::new_temp(db.clone(), level, 0, cache_policy, cache_policy);

        let mut future_sizes_map = BlockHashMap::<u64>::new();

        let mut best_future_roots = TopK::<(u64, Hash), 8>::new();

        let try_root =
            |relations: &DbRelationsStore, root: Hash, future_size: u64| -> ProofInternalResult<Option<LevelProofContext>> {
                let Some((context, has_required_block)) =
                    self.populate_level_proof_ashwa_data(relations, root, tip, required, level)?
                else {
                    return Ok(None);
                };

                let realized_score = context.dag_scores.get(&tip).copied().ok_or_else(|| {
                    ProofInternalError::NotEnoughHeadersToBuildProof(format!("Ashwa score for proof tip {tip} is missing"))
                })?;

                if tip != self.genesis_hash {
                    debug!(
                        "Ashwa proof level: {}, future size: {}, DAG score: {}, blocks: {}",
                        level, future_size, realized_score, context.count,
                    );
                }

                let required_score = self.pruning_proof_m.checked_mul(2).ok_or_else(|| {
                    ProofInternalError::NotEnoughHeadersToBuildProof("pruning proof DAG-score threshold overflow".to_string())
                })?;

                if has_required_block && (root == self.genesis_hash || realized_score >= required_score) {
                    Ok(Some(context))
                } else {
                    Ok(None)
                }
            };

        while let Some((current_score, current)) = queue.pop() {
            if !visited.insert(current) {
                continue;
            }

            if let Some(previous_root) = previous_root {
                if !self.reachability_service.is_dag_ancestor_of(previous_root, current) {
                    continue;
                }
            }

            let header = self.headers_store.get_header(current).unwrap();

            let parents: BlockHashes = self.reachable_parents_at_level(level, &header).collect::<Vec<_>>().into();

            relations_store.insert(current, parents.clone()).unwrap();

            let future_size = self.count_future_size(&relations_store, current, &future_sizes_map);

            future_sizes_map.insert(current, future_size);

            let base_level_depth = tip_dag_score.saturating_sub(current_score);

            if self.reachability_service.is_dag_ancestor_of(current, required) {
                if current == self.genesis_hash
                    || (future_size >= required_future_size && base_level_depth >= required_base_level_depth)
                {
                    if let Some(context) = try_root(&relations_store, current, future_size)? {
                        return Ok(context);
                    }

                    required_future_size = ((required_future_size as f64 * 1.1) as u64).max(required_future_size.saturating_add(1));
                } else if future_size >= 2 * self.pruning_proof_m {
                    best_future_roots.push((future_size, current));
                }
            }

            for parent in parents.iter().copied() {
                if parent == ORIGIN {
                    continue;
                }

                let parent_score = self.ashwa_dag_score(parent)?;

                if parent_score >= current_score {
                    return Err(ProofInternalError::NotEnoughHeadersToBuildProof(format!(
                        "Ashwa DAG score is not increasing from parent {parent} to block {current}",
                    )));
                }

                queue.push((parent_score, parent));
            }
        }

        if let Some(previous_root) = previous_root {
            if let Some(future_size) = future_sizes_map.get(&previous_root).copied() {
                if let Some(context) = try_root(&relations_store, previous_root, future_size)? {
                    return Ok(context);
                }
            }
        }

        for (future_size, root) in best_future_roots.into_sorted_iter_ascending().collect_vec().into_iter().rev() {
            if let Some(context) = try_root(&relations_store, root, future_size)? {
                return Ok(context);
            }
        }

        Err(ProofInternalError::NotEnoughHeadersToBuildProof(format!(
            "no Ashwa proof root satisfies the MLS requirements at level {level}",
        )))
    }

    /// Given a current hash, count the blocks in its future.
    ///
    /// The algorithm works as follows:
    /// 1. Identify the dominant child (the one with the largest future) to minimize traversal,
    ///    since most of the future is expected to be covered by it.
    /// 2. Perform a BFS over all other children and their futures, skipping blocks that are
    ///    already in the future of the dominant child.
    ///
    /// This is conceptually similar to mergeset calculation logic
    /// (effectively a traversal over the reversed mergeset).
    ///
    /// Assumes `future_sizes` is populated for all children of `current` (caller is expected to be doing a topological BFS).
    fn count_future_size(&self, relations: &DbRelationsStore, current: Hash, future_sizes: &BlockHashMap<u64>) -> u64 {
        // Seed the BFS queue with all children of the current hash
        let mut queue: VecDeque<_> = relations.get_children(current).unwrap().read().iter().copied().collect();
        let mut visited = BlockHashSet::new();

        struct Entry {
            child: Hash,
            fut_size: u64,
        }

        // Future sizes are guaranteed to exist due to the topological BFS invariant
        let dominant_entry = queue
            .iter()
            .copied()
            .map(|child| Entry { child, fut_size: *future_sizes.get(&child).expect("topological bfs") })
            .max_by_key(|e| e.fut_size);

        let mut count = 0;

        if let Some(Entry { child: dominant_child, fut_size }) = dominant_entry {
            // Fully account for the dominant child future (+1 for itself) and exclude it from the traversal
            count += fut_size + 1;
            visited.insert(dominant_child);

            while let Some(hash) = queue.pop_front() {
                if !visited.insert(hash) {
                    continue;
                }

                // Skip blocks that are already in the future of the dominant child
                if self.reachability_service.is_dag_ancestor_of(dominant_child, hash) {
                    continue;
                }

                count += 1;
                for &child in relations.get_children(hash).unwrap().read().iter() {
                    queue.push_back(child);
                }
            }
        }

        trace!("Counted future size of {} as {}", current, count);
        count
    }

    fn populate_level_proof_ashwa_data(
        &self,
        relations_store: &DbRelationsStore,
        root: Hash,
        tip: Hash,
        required_block: Hash,
        level: BlockLevel,
    ) -> ProofInternalResult<Option<(LevelProofContext, bool)>> {
        if root != tip && !self.reachability_service.is_dag_ancestor_of(root, tip) {
            return Ok(None);
        }

        // Collect the exact root-relative subgraph that lies in the
        // past of the selected tip.
        let mut included = BTreeSet::new();
        let mut queue = VecDeque::from([root]);

        while let Some(current) = queue.pop_front() {
            if included.contains(&current) {
                continue;
            }

            if current != root && current != tip && !self.reachability_service.is_dag_ancestor_of(current, tip) {
                continue;
            }

            included.insert(current);

            let children = relations_store.get_children(current).unwrap();

            let children = children.read().iter().copied().collect_vec();

            queue.extend(children);
        }

        if !included.contains(&tip) {
            return Ok(None);
        }

        // Every block in the local graph must have a complete parent
        // record. The proof root becomes the local context genesis.
        let (_db_lifetime, ashwa_db) = sahyadri_database::create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let cache_policy = CachePolicy::Count(2 * self.pruning_proof_m as usize);

        let ashwa_relations = DbAshwaRelationsStore::new(ashwa_db, cache_policy);

        ashwa_relations.insert(ORIGIN, BlockHashes::new(Vec::new())).map_err(|error| {
            ProofInternalError::NotEnoughHeadersToBuildProof(format!("cannot initialise local Ashwa origin: {error:?}"))
        })?;

        ashwa_relations.insert(root, BlockHashes::new(vec![ORIGIN])).map_err(|error| {
            ProofInternalError::NotEnoughHeadersToBuildProof(format!("cannot initialise local Ashwa root: {error:?}"))
        })?;

        for block in included.iter().copied() {
            if block == root {
                continue;
            }

            let parents = relations_store.get_parents(block).map_err(|error| {
                ProofInternalError::NotEnoughHeadersToBuildProof(format!("missing level parents for {block}: {error:?}"))
            })?;

            let local_parents = parents.iter().copied().filter(|parent| included.contains(parent)).collect::<Vec<_>>();

            if local_parents.is_empty() {
                return Err(ProofInternalError::NotEnoughHeadersToBuildProof(format!(
                    "block {block} has no parent inside the Ashwa proof context",
                )));
            }

            ashwa_relations.insert(block, BlockHashes::new(local_parents)).map_err(|error| {
                ProofInternalError::NotEnoughHeadersToBuildProof(format!("cannot store Ashwa parents for {block}: {error:?}"))
            })?;
        }

        let max_blocks =
            std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS").ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(20_000);

        let max_parent_edges = std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100_000);

        let runner = AshwaShadowRunner::new(ORIGIN, max_blocks, max_parent_edges);

        let original_parents = AshwaOriginalParentsReader::new(&ashwa_relations);

        // Only the chain-parent path is needed for MLS depth. Query each
        // block in its own inclusive-past context because DAGKnight ranks
        // are contextual and must not be copied from a different tip.
        let mut path = Vec::<(Hash, Hash, u64)>::new();
        let mut visited = HashSet::new();
        let mut current = tip;

        while current != root {
            if !visited.insert(current) {
                return Err(ProofInternalError::NotEnoughHeadersToBuildProof(format!(
                    "cycle in Ashwa proof chain-parent path at {current}",
                )));
            }

            let results = runner.run_with_block_consensus(&original_parents, [tip], [current]).map_err(|error| {
                ProofInternalError::NotEnoughHeadersToBuildProof(
                    format!("DAGKnight could not order proof block {current}: {error:?}",),
                )
            })?;

            let result = results.get(&current).ok_or_else(|| {
                ProofInternalError::NotEnoughHeadersToBuildProof(format!("DAGKnight result for proof block {current} is missing",))
            })?;

            let chain_parent = match result.chain_parent {
                Some(parent) if parent != ORIGIN => parent,
                _ => return Ok(None),
            };

            if !included.contains(&chain_parent) {
                return Ok(None);
            }

            let mut merge_blocks = BTreeSet::new();

            for merge in result.ordered_mergeset.iter().copied() {
                if merge == current || merge == chain_parent || !included.contains(&merge) || !merge_blocks.insert(merge) {
                    return Err(ProofInternalError::NotEnoughHeadersToBuildProof(format!(
                        "invalid canonical ORDER-DAG mergeset for {current}",
                    )));
                }
            }

            let merge_count = u64::try_from(merge_blocks.len()).map_err(|_| {
                ProofInternalError::NotEnoughHeadersToBuildProof("Ashwa mergeset size does not fit in u64".to_string())
            })?;

            path.push((current, chain_parent, merge_count));
            current = chain_parent;
        }

        // The root is the zero-score boundary of this proof context.
        // Descendant scores are derived from the canonical chain parent
        // and the size of each block's ORDER-DAG mergeset.
        let mut chain_parents = BTreeMap::new();
        let mut dag_scores = BTreeMap::new();

        chain_parents.insert(root, None);
        dag_scores.insert(root, 0u64);

        for (block, parent, merge_count) in path.into_iter().rev() {
            let parent_score = dag_scores.get(&parent).copied().ok_or_else(|| {
                ProofInternalError::NotEnoughHeadersToBuildProof(format!("Ashwa score for chain parent {parent} is missing",))
            })?;

            let increment = merge_count
                .checked_add(1)
                .ok_or_else(|| ProofInternalError::NotEnoughHeadersToBuildProof("Ashwa DAG score increment overflow".to_string()))?;

            let score = parent_score
                .checked_add(increment)
                .ok_or_else(|| ProofInternalError::NotEnoughHeadersToBuildProof("Ashwa DAG score overflow".to_string()))?;

            chain_parents.insert(block, Some(parent));
            dag_scores.insert(block, score);
        }

        if !dag_scores.contains_key(&tip) {
            return Ok(None);
        }

        let count = u64::try_from(included.len())
            .map_err(|_| ProofInternalError::NotEnoughHeadersToBuildProof("proof context size does not fit in u64".to_string()))?;

        let has_required_block = included.contains(&required_block);

        debug!(
            "Built Ashwa proof context at level {}: root {}, tip {}, blocks {}, DAG score {}",
            level, root, tip, count, dag_scores[&tip],
        );

        Ok(Some((LevelProofContext { chain_parents, dag_scores, tip, root, count }, has_required_block)))
    }

    /// Returns the header's parents at `level` that are reachable according to the reachability service,
    /// i.e., parents for which reachability data exists in the database.
    ///
    /// This function enforces the reachability / storage invariants described in the
    /// [crate-level documentation](crate): only parents with reachability data are returned.
    /// By convention, the returned hashes are therefore also guaranteed to have a header
    /// entry in the database.
    fn reachable_parents_at_level<'a>(&'a self, level: u8, header: &'a Header) -> impl Iterator<Item = Hash> + 'a {
        // `parents_at_level` may include candidates that are not currently in the database.
        // This is fine here: we only need *some* sufficiently-deep reachable root for a proof at this level,
        // not necessarily the "best" / most complete set of candidates.
        self.parents_manager
            .parents_at_level(header, level)
            .iter()
            .copied()
            // Filtering by header existence alone is not enough: we may store headers of past pruning points,
            // but those are not part of the reachable DAG for proof purposes.
            .filter(|&p| self.reachability_service.has_reachability_data(p))
    }
}

#[cfg(test)]
mod ashwa_level_context_tests {
    use super::*;

    fn hash(value: u64) -> Hash {
        Hash::from(value)
    }

    #[test]
    fn proof_depth_follows_chain_parent_scores() {
        let root = hash(1);
        let first = hash(2);
        let second = hash(3);
        let tip = hash(4);

        let context = LevelProofContext {
            chain_parents: BTreeMap::from([(root, None), (first, Some(root)), (second, Some(first)), (tip, Some(second))]),
            dag_scores: BTreeMap::from([(root, 0), (first, 1), (second, 3), (tip, 5)]),
            tip,
            root,
            count: 4,
        };

        assert_eq!(context.block_at_depth(0), Some(tip));
        assert_eq!(context.block_at_depth(2), Some(second));
        assert_eq!(context.block_at_depth(5), Some(root));
        assert_eq!(context.block_at_depth(20), Some(root));
    }

    #[test]
    fn proof_depth_does_not_follow_a_parallel_branch() {
        let root = hash(11);
        let selected_parent = hash(12);
        let parallel_block = hash(13);
        let tip = hash(14);

        let context = LevelProofContext {
            chain_parents: BTreeMap::from([
                (root, None),
                (selected_parent, Some(root)),
                (parallel_block, Some(root)),
                (tip, Some(selected_parent)),
            ]),
            dag_scores: BTreeMap::from([(root, 0), (selected_parent, 1), (parallel_block, 1), (tip, 4)]),
            tip,
            root,
            count: 4,
        };

        assert_eq!(context.block_at_depth(3), Some(selected_parent),);
    }
}
