use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ops::ControlFlow,
    sync::atomic::Ordering,
};

use sahyadri_consensus_core::{
    BlockLevel, BlueWorkType,
    blockhash::{BlockHashes, ORIGIN},
    errors::pruning::{ProofWeakness, PruningImportError, PruningImportResult},
    header::Header,
    pruning::{PruningPointProof, PruningProofMetadata},
};
use sahyadri_core::info;
use sahyadri_database::prelude::{CachePolicy, ConnBuilder};
use sahyadri_hashes::Hash;
use sahyadri_pow::{calc_block_level, calc_block_level_check_pow};

use crate::{
    model::{
        ashwa_metrics::AshwaMetricsData,
        stores::{
            ashwa_consensus::AshwaConsensusStoreReader, ashwa_metrics::AshwaMetricsStoreReader,
            ashwa_relations::DbAshwaRelationsStore, headers_selected_tip::HeadersSelectedTipStoreReader,
        },
    },
    processes::{
        ashwa::{AshwaOriginalParentsReader, AshwaShadowRunner},
        pow_work::{calc_work, level_work},
    },
};

use super::PruningProofManager;

struct ProofLevelContext {
    root: Hash,
    selected_tip: Hash,
    chain_parents: BTreeMap<Hash, Option<Hash>>,
    metrics: BTreeMap<Hash, AshwaMetricsData>,
}

impl ProofLevelContext {
    fn dag_score(&self) -> Option<u64> {
        self.metrics.get(&self.selected_tip).map(|metrics| metrics.dag_score)
    }

    fn total_work(&self, hash: Hash) -> Option<BlueWorkType> {
        self.metrics.get(&hash)?.total_work_including_self().ok()
    }

    fn work_after(&self, ancestor: Hash) -> Option<BlueWorkType> {
        let tip_work = self.total_work(self.selected_tip)?;
        let ancestor_work = self.total_work(ancestor)?;

        if tip_work < ancestor_work {
            return None;
        }

        Some(tip_work.saturating_sub(ancestor_work))
    }

    fn parent_of(&self, hash: Hash) -> Option<Hash> {
        self.chain_parents.get(&hash).copied().flatten().filter(|parent| *parent != ORIGIN)
    }

    fn find_common_ancestor(challenger: &Self, defender: &Self) -> Option<Hash> {
        let mut challenger_ancestors = HashSet::new();
        let mut current = Some(challenger.selected_tip);

        while let Some(hash) = current {
            if !challenger_ancestors.insert(hash) {
                return None;
            }

            current = challenger.parent_of(hash);
        }

        let mut visited = HashSet::new();
        let mut current = Some(defender.selected_tip);

        while let Some(hash) = current {
            if challenger_ancestors.contains(&hash) {
                return Some(hash);
            }

            if !visited.insert(hash) {
                return None;
            }

            current = defender.parent_of(hash);
        }

        None
    }

    fn block_at_depth(&self, depth: u64) -> Option<Hash> {
        let tip_score = self.dag_score()?;
        let target_score = tip_score.saturating_sub(depth);

        let mut current = self.selected_tip;
        let mut visited = HashSet::new();

        loop {
            if !visited.insert(current) {
                return None;
            }

            let current_score = self.metrics.get(&current)?.dag_score;

            if current_score <= target_score {
                return Some(current);
            }

            match self.parent_of(current) {
                Some(parent) => current = parent,
                None => return Some(self.root),
            }
        }
    }
}

struct ProofContext {
    pp_header: std::sync::Arc<Header>,
    levels: Vec<ProofLevelContext>,
}

impl ProofContext {
    fn effective_block_work(header: &Header, max_block_level: BlockLevel, genesis_hash: Hash) -> BlueWorkType {
        if header.hash == genesis_hash {
            return BlueWorkType::ZERO;
        }

        let block_level = calc_block_level(header, max_block_level);

        calc_work(header.bits).max(level_work(block_level, max_block_level))
    }

    fn reconstruct_level(
        ppm: &PruningProofManager,
        level: BlockLevel,
        level_headers: &[std::sync::Arc<Header>],
        minimum_dag_score: u64,
    ) -> Result<ProofLevelContext, PruningImportError> {
        let root = level_headers.first().ok_or(PruningImportError::PruningProofNotEnoughHeaders)?.hash;

        let mut all_hashes = BTreeSet::new();

        for header in level_headers {
            if !all_hashes.insert(header.hash) {
                return Err(PruningImportError::PruningProofDuplicateHeaderAtLevel(header.hash, level));
            }
        }

        let (_db_lifetime, temporary_db) = sahyadri_database::create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let cache_policy = CachePolicy::Count(2 * ppm.pruning_proof_m as usize);

        let relations_store = DbAshwaRelationsStore::new(temporary_db, cache_policy);

        relations_store
            .insert(ORIGIN, BlockHashes::new(Vec::new()))
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(ORIGIN))?;

        let mut processed = BTreeSet::new();
        let mut referenced_parents = BTreeSet::new();
        let mut headers_by_hash = BTreeMap::new();

        for (position, header) in level_headers.iter().enumerate() {
            let declared_parents = ppm.parents_manager.parents_at_level(header, level);

            let mut parents = Vec::new();

            for parent in declared_parents.iter().copied() {
                if !all_hashes.contains(&parent) {
                    continue;
                }

                if !processed.contains(&parent) {
                    return Err(PruningImportError::AshwaConsensusMismatch(header.hash));
                }

                parents.push(parent);
            }

            if position == 0 {
                if !parents.is_empty() {
                    return Err(PruningImportError::AshwaConsensusMismatch(header.hash));
                }
            } else if parents.is_empty() {
                return Err(PruningImportError::PruningProofHeaderWithNoKnownParents(header.hash, level));
            }

            referenced_parents.extend(parents.iter().copied());

            let stored_parents = if position == 0 { BlockHashes::new(vec![ORIGIN]) } else { BlockHashes::new(parents) };

            relations_store
                .insert(header.hash, stored_parents)
                .map_err(|_| PruningImportError::AshwaConsensusMismatch(header.hash))?;

            processed.insert(header.hash);
            headers_by_hash.insert(header.hash, header.clone());
        }

        // The ordering engine requires the exact maximal tip set.
        let tips = all_hashes.iter().copied().filter(|hash| !referenced_parents.contains(hash)).collect::<Vec<_>>();

        if tips.is_empty() {
            return Err(PruningImportError::AshwaConsensusMismatch(root));
        }

        let original_parents = AshwaOriginalParentsReader::new(&relations_store);

        let max_blocks =
            std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS").ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(20_000);

        let max_parent_edges = std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100_000);

        let runner = AshwaShadowRunner::new(ORIGIN, max_blocks, max_parent_edges);

        let ordering =
            runner.run(&original_parents, tips.iter().copied()).map_err(|_| PruningImportError::AshwaConsensusMismatch(root))?;

        let selected_tip = ordering.ordering.selected_tip;

        if !all_hashes.contains(&selected_tip) {
            return Err(PruningImportError::AshwaConsensusMismatch(selected_tip));
        }

        let block_results = runner
            .run_with_block_consensus(&original_parents, tips.iter().copied(), all_hashes.iter().copied())
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(root))?;

        if block_results.len() != all_hashes.len() {
            return Err(PruningImportError::AshwaConsensusMismatch(root));
        }

        // Build a dependency graph from the locally derived chain parents
        // and canonical ORDER-DAG mergesets.
        let mut dependencies = BTreeMap::<Hash, BTreeSet<Hash>>::new();

        let mut dependents = BTreeMap::<Hash, Vec<Hash>>::new();

        for (&hash, result) in &block_results {
            let mut block_dependencies = BTreeSet::new();

            if hash == root {
                if result.chain_parent.is_some_and(|parent| parent != ORIGIN) || !result.ordered_mergeset.is_empty() {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }
            } else {
                let chain_parent =
                    result.chain_parent.filter(|parent| *parent != ORIGIN).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

                block_dependencies.insert(chain_parent);

                for merge in result.ordered_mergeset.iter().copied() {
                    if merge == ORIGIN || merge == hash || !block_dependencies.insert(merge) {
                        return Err(PruningImportError::AshwaConsensusMismatch(hash));
                    }
                }
            }

            for dependency in block_dependencies.iter().copied() {
                if !block_results.contains_key(&dependency) {
                    return Err(PruningImportError::AshwaConsensusMismatch(dependency));
                }

                dependents.entry(dependency).or_default().push(hash);
            }

            dependencies.insert(hash, block_dependencies);
        }

        let mut remaining = dependencies.iter().map(|(&hash, values)| (hash, values.len())).collect::<BTreeMap<_, _>>();

        let mut ready = remaining.iter().filter_map(|(&hash, &count)| (count == 0).then_some(hash)).collect::<BTreeSet<_>>();

        let root_header = headers_by_hash.get(&root).ok_or(PruningImportError::AshwaConsensusMismatch(root))?;

        // The proof-level root is a relative baseline. Its own work remains
        // available to descendants, while its earlier history is omitted.
        let root_metrics = AshwaMetricsData {
            dag_score: 0,
            cumulative_work: BlueWorkType::ZERO,
            block_work: Self::effective_block_work(root_header, ppm.max_block_level, ppm.genesis_hash),
        };

        let mut metrics_by_hash = BTreeMap::<Hash, AshwaMetricsData>::new();

        metrics_by_hash.insert(ORIGIN, AshwaMetricsData::origin());

        let mut processed_count = 0usize;

        while let Some(hash) = ready.iter().next().copied() {
            ready.remove(&hash);

            let result = block_results.get(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            let header = headers_by_hash.get(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            let block_metrics = if hash == root {
                root_metrics
            } else {
                let chain_parent =
                    result.chain_parent.filter(|parent| *parent != ORIGIN).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

                let parent_metrics =
                    metrics_by_hash.get(&chain_parent).copied().ok_or(PruningImportError::AshwaConsensusMismatch(chain_parent))?;

                let mut merge_works = Vec::with_capacity(result.ordered_mergeset.len());

                for merge in result.ordered_mergeset.iter().copied() {
                    let merge_metrics =
                        metrics_by_hash.get(&merge).copied().ok_or(PruningImportError::AshwaConsensusMismatch(merge))?;

                    merge_works.push(merge_metrics.block_work);
                }

                let own_work = Self::effective_block_work(header, ppm.max_block_level, ppm.genesis_hash);

                AshwaMetricsData::derive_child(parent_metrics, merge_works, own_work)
                    .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?
            };

            metrics_by_hash.insert(hash, block_metrics);
            processed_count += 1;

            if let Some(children) = dependents.get(&hash) {
                for child in children {
                    let pending = remaining.get_mut(child).ok_or(PruningImportError::AshwaConsensusMismatch(*child))?;

                    if *pending == 0 {
                        return Err(PruningImportError::AshwaConsensusMismatch(*child));
                    }

                    *pending -= 1;

                    if *pending == 0 {
                        ready.insert(*child);
                    }
                }
            }
        }

        if processed_count != all_hashes.len() {
            return Err(PruningImportError::AshwaConsensusMismatch(root));
        }

        let mut chain_parents = BTreeMap::new();

        for (&hash, result) in &block_results {
            if hash == root {
                chain_parents.insert(hash, None);
            } else {
                let parent =
                    result.chain_parent.filter(|parent| *parent != ORIGIN).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

                chain_parents.insert(hash, Some(parent));
            }
        }

        let selected_metrics = metrics_by_hash.get(&selected_tip).ok_or(PruningImportError::AshwaConsensusMismatch(selected_tip))?;

        if root != ppm.genesis_hash && selected_metrics.dag_score < minimum_dag_score {
            return Err(PruningImportError::PruningProofSelectedTipNotEnoughDagScore(selected_tip, level, selected_metrics.dag_score));
        }

        Ok(ProofLevelContext { root, selected_tip, chain_parents, metrics: metrics_by_hash })
    }

    fn from_proof(
        ppm: &PruningProofManager,
        proof: &PruningPointProof,
        log_validating: bool,
    ) -> Result<ControlFlow<(), Self>, PruningImportError> {
        if proof.len() != ppm.max_block_level as usize + 1 {
            return Err(PruningImportError::ProofNotEnoughLevels(ppm.max_block_level as usize + 1));
        }

        if proof.iter().any(|level| level.is_empty()) {
            return Err(PruningImportError::PruningProofNotEnoughHeaders);
        }

        let pp_header = proof[0].last().expect("every proof level was checked").clone();

        let pp_level = calc_block_level(&pp_header, ppm.max_block_level);

        let minimum_dag_score =
            ppm.pruning_proof_m.checked_mul(2).ok_or(PruningImportError::AshwaConsensusMismatch(pp_header.hash))?;

        let mut levels = Vec::with_capacity(proof.len());

        for (level_index, level_headers) in proof.iter().enumerate() {
            if ppm.is_consensus_exiting.load(Ordering::Relaxed) {
                return Ok(ControlFlow::Break(()));
            }

            let level = level_index as BlockLevel;

            if log_validating {
                info!("Validating proof level {} with {} headers using Ashwa", level, level_headers.len());
            }

            for header in level_headers {
                let (header_level, pow_passes) = calc_block_level_check_pow(header, ppm.max_block_level);

                if header_level < level {
                    return Err(PruningImportError::PruningProofWrongBlockLevel(header.hash, header_level, level));
                }

                if !ppm.skip_proof_of_work && !pow_passes {
                    return Err(PruningImportError::ProofOfWorkFailed(header.hash, level));
                }
            }

            let level_context = Self::reconstruct_level(ppm, level, level_headers, minimum_dag_score)?;

            levels.push(level_context);
        }

        // Preserve the MLS relation between adjacent proof levels.
        // The required ancestor is measured in Ashwa DAG-score units.
        for level_index in 0..ppm.max_block_level as usize {
            let upper = &levels[level_index + 1];

            let required_block =
                upper.block_at_depth(ppm.pruning_proof_m).ok_or(PruningImportError::AshwaConsensusMismatch(upper.selected_tip))?;

            if !levels[level_index].metrics.contains_key(&required_block) {
                return Err(PruningImportError::PruningProofMissingBlockAtDepthMFromNextLevel(
                    level_index as BlockLevel,
                    (level_index + 1) as BlockLevel,
                ));
            }
        }

        for (level_index, level_context) in levels.iter().enumerate() {
            let level = level_index as BlockLevel;

            if level <= pp_level {
                if level_context.selected_tip != pp_header.hash {
                    return Err(PruningImportError::PruningProofSelectedTipIsNotThePruningPoint(level_context.selected_tip, level));
                }
            } else if !ppm.parents_manager.parents_at_level(&pp_header, level).contains(&level_context.selected_tip) {
                return Err(PruningImportError::PruningProofSelectedTipNotParentOfPruningPoint(level_context.selected_tip, level));
            }
        }

        Ok(ControlFlow::Continue(Self { pp_header, levels }))
    }

    fn level(&self, level: BlockLevel) -> &ProofLevelContext {
        &self.levels[level as usize]
    }
}

fn add_work(left: BlueWorkType, right: BlueWorkType) -> Option<BlueWorkType> {
    let (sum, overflow) = left.overflowing_add(right);
    (!overflow).then_some(sum)
}

impl PruningProofManager {
    fn pruning_period_work(&self, pruning_point: Hash, relay_block: Hash) -> PruningImportResult<BlueWorkType> {
        let is_ancestor = crate::processes::ashwa::depth::is_chain_ancestor(pruning_point, relay_block, |hash| {
            self.ashwa_consensus_store.get_data(hash).map(|data| data.chain_parent()).map_err(|error| format!("{error:?}"))
        })
        .map_err(|_| PruningImportError::AshwaConsensusMismatch(relay_block))?;

        if !is_ancestor {
            return Err(PruningImportError::AshwaConsensusMismatch(relay_block));
        }

        let pruning_metrics = self
            .ashwa_metrics_store
            .get_metrics(pruning_point)
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(pruning_point))?;

        let relay_metrics =
            self.ashwa_metrics_store.get_metrics(relay_block).map_err(|_| PruningImportError::AshwaConsensusMismatch(relay_block))?;

        let pruning_work =
            pruning_metrics.total_work_including_self().map_err(|_| PruningImportError::AshwaConsensusMismatch(pruning_point))?;

        let relay_work =
            relay_metrics.total_work_including_self().map_err(|_| PruningImportError::AshwaConsensusMismatch(relay_block))?;

        if relay_work < pruning_work {
            return Err(PruningImportError::AshwaConsensusMismatch(relay_block));
        }

        Ok(relay_work.saturating_sub(pruning_work))
    }

    pub fn validate_pruning_point_proof(
        &self,
        proof: &PruningPointProof,
        proof_metadata: &PruningProofMetadata,
    ) -> PruningImportResult<()> {
        let challenger =
            ProofContext::from_proof(self, proof, true)?.continue_value().ok_or(PruningImportError::PruningValidationInterrupted)?;

        let defender_proof = self.get_pruning_point_proof();

        let defender = ProofContext::from_proof(self, &defender_proof, false)?
            .continue_value()
            .ok_or(PruningImportError::PruningValidationInterrupted)?;

        let defender_relay_hash = self.headers_selected_tip_store.read().get().unwrap().hash;

        let defender_period_work = self.pruning_period_work(defender.pp_header.hash, defender_relay_hash)?;

        let challenger_period_work = self.pruning_period_work(challenger.pp_header.hash, proof_metadata.relay_block_hash)?;

        self.compare_proofs_inner(defender, challenger, defender_period_work, challenger_period_work)?;

        Ok(())
    }

    fn compare_proofs_inner(
        &self,
        defender: ProofContext,
        challenger: ProofContext,
        defender_period_work: BlueWorkType,
        challenger_period_work: BlueWorkType,
    ) -> Result<(), ProofWeakness> {
        let minimum_dag_score = self.pruning_proof_m.checked_mul(2).ok_or(ProofWeakness::InsufficientAshwaWork)?;

        for level in 0..=self.max_block_level {
            let challenger_level = challenger.level(level);
            let defender_level = defender.level(level);

            if challenger_level.dag_score().unwrap_or(0) < minimum_dag_score {
                continue;
            }

            if let Some(common_ancestor) = ProofLevelContext::find_common_ancestor(challenger_level, defender_level) {
                let challenger_work = challenger_level.work_after(common_ancestor).ok_or(ProofWeakness::InsufficientAshwaWork)?;

                let defender_work = defender_level.work_after(common_ancestor).ok_or(ProofWeakness::InsufficientAshwaWork)?;

                let challenger_total =
                    add_work(challenger_work, challenger_period_work).ok_or(ProofWeakness::InsufficientAshwaWork)?;

                let defender_total = add_work(defender_work, defender_period_work).ok_or(ProofWeakness::InsufficientAshwaWork)?;

                if defender_total >= challenger_total {
                    return Err(ProofWeakness::InsufficientAshwaWork);
                }

                return Ok(());
            }
        }

        if defender.pp_header.hash == self.genesis_hash {
            return Ok(());
        }

        for level in (0..=self.max_block_level).rev() {
            let challenger_score = challenger.level(level).dag_score().unwrap_or(0);

            let defender_score = defender.level(level).dag_score().unwrap_or(0);

            if challenger_score >= minimum_dag_score && defender_score < minimum_dag_score {
                return Ok(());
            }
        }

        Err(ProofWeakness::NotEnoughHeaders)
    }

    pub(crate) fn _compare_proofs(
        &self,
        defender_proof: &PruningPointProof,
        challenger_proof: &PruningPointProof,
        defender_relay_hash: Hash,
        challenger_relay_hash: Hash,
    ) -> ControlFlow<(), Result<(), ProofWeakness>> {
        let defender = match ProofContext::from_proof(self, defender_proof, false) {
            Ok(ControlFlow::Continue(context)) => context,
            Ok(ControlFlow::Break(())) => return ControlFlow::Break(()),
            Err(_) => {
                return ControlFlow::Continue(Err(ProofWeakness::NotEnoughHeaders));
            }
        };

        let challenger = match ProofContext::from_proof(self, challenger_proof, false) {
            Ok(ControlFlow::Continue(context)) => context,
            Ok(ControlFlow::Break(())) => return ControlFlow::Break(()),
            Err(_) => {
                return ControlFlow::Continue(Err(ProofWeakness::NotEnoughHeaders));
            }
        };

        let defender_period = match self.pruning_period_work(defender.pp_header.hash, defender_relay_hash) {
            Ok(work) => work,
            Err(_) => {
                return ControlFlow::Continue(Err(ProofWeakness::InsufficientAshwaWork));
            }
        };

        let challenger_period = match self.pruning_period_work(challenger.pp_header.hash, challenger_relay_hash) {
            Ok(work) => work,
            Err(_) => {
                return ControlFlow::Continue(Err(ProofWeakness::InsufficientAshwaWork));
            }
        };

        ControlFlow::Continue(self.compare_proofs_inner(defender, challenger, defender_period, challenger_period))
    }
}
