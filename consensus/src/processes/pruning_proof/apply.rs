use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry::Vacant},
    sync::Arc,
};

use itertools::Itertools;
use rocksdb::WriteBatch;
use sahyadri_consensus_core::{
    BlockHashMap, BlockHashSet, HashMapCustomHasher,
    blockhash::{BlockHashes, ORIGIN},
    errors::pruning::{PruningImportError, PruningImportResult},
    header::Header,
    pruning::PruningPointProof,
    trusted::TrustedBlock,
};
use sahyadri_core::{debug, trace};
use sahyadri_hashes::Hash;
use sahyadri_pow::calc_block_level;
use sahyadri_utils::vec::VecExtensions;

use crate::{
    model::{
        ashwa_consensus::AshwaConsensusData,
        ashwa_metrics::AshwaMetricsData,
        services::reachability::ReachabilityService,
        stores::{
            ashwa_consensus::AshwaConsensusStoreReader,
            ashwa_metrics::AshwaMetricsStoreReader,
            ashwa_ordered_mergeset::AshwaOrderedMergesetStoreReader,
            ashwa_relations::AshwaRelationsStoreReader,
            headers::{HeaderStore, HeaderStoreReader},
            pruning::PruningProofDescriptor,
            reachability::StagingReachabilityStore,
            relations::StagingRelationsStore,
            selected_chain::SelectedChainStore,
            virtual_state::{AshwaVirtualStateData, VirtualState, VirtualStateStore},
        },
    },
    processes::{
        ashwa::{AshwaBlockConsensusResult, AshwaOriginalParentsReader, AshwaShadowRunner},
        pow_work::{calc_work, level_work},
        reachability::inquirer as reachability,
        relations::{RelationsStoreExtensions, unordered_mergeset_without_selected_parent},
        sortable_block::SortableBlock,
    },
};

use super::PruningProofManager;

/// Validates peer-provided Ashwa chain-parent claims against locally
/// calculated DAGKnight results and verifies any previously stored
/// ordered mergeset.
///
/// The peer sends only the chain-parent claim. The ordered mergeset is
/// always derived locally from the complete original-parent DAG context.
///
/// Returns:
/// - `Ok(Some(entries))` when the complete context was available and every
///   claim and existing local record matches.
/// - `Ok(None)` when the context is unavailable; nothing may be persisted.
/// - `Err(AshwaConsensusMismatch)` when a claim or existing entry conflicts.
fn validate_trusted_ashwa_metadata(
    claims: &[(Hash, Option<Hash>)],
    calculated_block_consensus: Option<&BTreeMap<Hash, AshwaBlockConsensusResult<Hash>>>,
    existing: &BlockHashMap<AshwaConsensusData>,
    existing_ordered_mergesets: &BlockHashMap<BlockHashes>,
) -> Result<Option<Vec<(Hash, AshwaConsensusData, BlockHashes)>>, PruningImportError> {
    let Some(block_results) = calculated_block_consensus else {
        return Ok(None);
    };

    let mut verified = Vec::with_capacity(claims.len());
    let mut seen = HashSet::new();

    for &(hash, claimed_parent) in claims {
        if !seen.insert(hash) {
            continue;
        }

        let Some(calculated) = block_results.get(&hash) else {
            return Ok(None);
        };

        let calculated_parent = calculated.chain_parent;

        if claimed_parent != calculated_parent || (calculated_parent.is_none() && hash != ORIGIN) {
            return Err(PruningImportError::AshwaConsensusMismatch(hash));
        }

        let calculated_data = match calculated_parent {
            Some(parent) => AshwaConsensusData::from_chain_parent(parent),
            None if hash == ORIGIN => AshwaConsensusData::genesis(),
            None => return Err(PruningImportError::AshwaConsensusMismatch(hash)),
        };

        let calculated_mergeset: BlockHashes = Arc::new(calculated.ordered_mergeset.clone());

        if let Some(stored) = existing.get(&hash) {
            if *stored != calculated_data {
                return Err(PruningImportError::AshwaConsensusMismatch(hash));
            }
        }

        if let Some(stored) = existing_ordered_mergesets.get(&hash) {
            if stored.as_ref() != calculated_mergeset.as_ref() {
                return Err(PruningImportError::AshwaConsensusMismatch(hash));
            }
        }

        verified.push((hash, calculated_data, calculated_mergeset));
    }

    Ok(Some(verified))
}

/// Orders one pruning-proof level by its original direct-parent edges.
///
/// This is a deterministic topological storage order only. It does not
/// select a chain parent or replace Ashwa's canonical ORDER-DAG order.
fn sort_proof_level_by_parent_edges(level: &mut Vec<Arc<Header>>) -> PruningImportResult<()> {
    let mut headers = HashMap::with_capacity(level.len());

    for header in level.iter() {
        if headers.insert(header.hash, header.clone()).is_some() {
            return Err(PruningImportError::AshwaConsensusMismatch(header.hash));
        }
    }

    let mut indegree: HashMap<Hash, usize> = headers.keys().copied().map(|hash| (hash, 0)).collect();

    let mut children: HashMap<Hash, Vec<Hash>> = HashMap::new();

    for header in level.iter() {
        let child = header.hash;
        let mut seen_parents = HashSet::new();

        for parent in header.direct_parents().iter().copied() {
            if !headers.contains_key(&parent) || !seen_parents.insert(parent) {
                continue;
            }

            let count = indegree.get_mut(&child).ok_or(PruningImportError::AshwaConsensusMismatch(child))?;

            *count = count.checked_add(1).ok_or(PruningImportError::AshwaConsensusMismatch(child))?;

            children.entry(parent).or_default().push(child);
        }
    }

    let mut ready = BTreeSet::new();

    for (&hash, &count) in &indegree {
        if count == 0 {
            ready.insert(hash);
        }
    }

    let mut ordered = Vec::with_capacity(level.len());

    while let Some(hash) = ready.iter().next().copied() {
        ready.remove(&hash);

        let header = headers.remove(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

        ordered.push(header);

        if let Some(descendants) = children.get(&hash) {
            for child in descendants {
                let count = indegree.get_mut(child).ok_or(PruningImportError::AshwaConsensusMismatch(*child))?;

                if *count == 0 {
                    return Err(PruningImportError::AshwaConsensusMismatch(*child));
                }

                *count -= 1;

                if *count == 0 {
                    ready.insert(*child);
                }
            }
        }
    }

    if ordered.len() != level.len() {
        let unresolved = indegree.iter().find(|(_, count)| **count != 0).map(|(hash, _)| *hash).unwrap_or_default();

        return Err(PruningImportError::AshwaConsensusMismatch(unresolved));
    }

    *level = ordered;
    Ok(())
}

impl PruningProofManager {
    pub fn apply_proof(&self, proof: PruningPointProof, trusted_set: &[TrustedBlock]) -> PruningImportResult<()> {
        // Following validation of a pruning proof, various consensus storages must be updated

        let pruning_point_header = proof[0].last().unwrap().clone();
        let pruning_point = pruning_point_header.hash;

        // Build the descriptor based on the new proof before modifying it
        let descriptor = PruningProofDescriptor::from_proof(&proof, pruning_point, true);

        // Create a copy of the proof, since we're going to be mutating the proof passed to us
        let proof_sets = (0..=self.max_block_level)
            .map(|level| BlockHashSet::from_iter(proof[level as usize].iter().map(|header| header.hash)))
            .collect_vec();

        let mut expanded_proof = proof;
        // This loop expands the proof with the headers of the trusted set
        // and creates a hash to sahyadri_consensus data map of the trusted set
        for tb in trusted_set.iter() {
            let tb_block_level = calc_block_level(&tb.block.header, self.max_block_level);

            (0..=tb_block_level).for_each(|current_proof_level| {
                // If this block was in the original proof, ignore it
                if proof_sets[current_proof_level as usize].contains(&tb.block.hash()) {
                    return;
                }
                // otherwise, add this block to the proof data
                expanded_proof[current_proof_level as usize].push(tb.block.header.clone());
            });
        }
        // topologically sort every level in the proof
        for level_proof in expanded_proof.iter_mut() {
            sort_proof_level_by_parent_edges(level_proof)?;
        }

        self.populate_reachability_and_headers(&expanded_proof);
        self.verify_and_store_trusted_ashwa_metadata(&expanded_proof, trusted_set)?;

        // sanity check
        {
            let reachability_read = self.reachability_store.read();
            for tb in trusted_set.iter() {
                // A trusted block not in the past of the pruning point is in its anticone and thus must have a body
                if tb.block.is_header_only() && !reachability_read.is_dag_ancestor_of(tb.block.hash(), pruning_point) {
                    return Err(PruningImportError::PruningPointAnticoneMissingBody(tb.block.hash()));
                }

                // Trusted blocks are expected to be in the pruning point anti-future.
                if tb.block.hash() != pruning_point && reachability_read.is_dag_ancestor_of(pruning_point, tb.block.hash()) {
                    return Err(PruningImportError::TrustedBlockInPruningPointFuture(tb.block.hash(), pruning_point));
                }
            }
        }
        // Populate relation data for every block in the proof
        trace!("Applying level 0 from the pruning point proof");
        // We are only interested in those ancestors that belong to the pruning proof,
        // so other parents are filtered out.
        // Since the dag is topologically sorted, we can construct the ancestors
        // on the fly rather than constructing it ahead of time
        let mut ancestors: HashSet<Hash> = HashSet::new();
        ancestors.insert(ORIGIN);

        for header in expanded_proof[0].iter() {
            let parents = Arc::new(
                self.parents_manager
                    .parents_at_level(header, 0)
                    .iter()
                    .copied()
                    .filter(|parent| ancestors.contains(parent))
                    .collect_vec()
                    .push_if_empty(ORIGIN),
            );

            self.relations_store.write().insert(header.hash, parents.clone()).unwrap();
            ancestors.insert(header.hash);
        }

        // Once applied, store the descriptor
        self.pruning_point_store.write().set_pruning_proof_descriptor(descriptor).unwrap();

        // Update virtual state based on proof derived pruning point.
        // updating of the registry_unitset is done separately as it requires downloading the new registry_unitset in its entirety.
        let virtual_parents = vec![pruning_point];
        let pruning_point_metrics = self
            .ashwa_metrics_store
            .get_metrics(pruning_point)
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(pruning_point))?;
        let virtual_state = Arc::new(VirtualState {
            parents: virtual_parents.clone(),
            ashwa_consensus_data: AshwaVirtualStateData::from_ashwa(
                pruning_point_metrics.dag_score.checked_add(1).ok_or(PruningImportError::AshwaConsensusMismatch(pruning_point))?,
                pruning_point_metrics.cumulative_work,
                pruning_point,
                Vec::new(),
            ),
            ..VirtualState::default()
        });
        self.virtual_stores.write().state.set(virtual_state).unwrap();

        let mut batch = WriteBatch::default();
        self.body_tips_store.write().init_batch(&mut batch, &virtual_parents).unwrap();
        self.headers_selected_tip_store
            .write()
            .set_batch(&mut batch, SortableBlock { hash: pruning_point, blue_work: pruning_point_header.blue_work })
            .unwrap();
        self.selected_chain_store.write().init_with_pruning_point(&mut batch, pruning_point).unwrap();
        self.depth_store.insert_batch(&mut batch, pruning_point, ORIGIN, ORIGIN).unwrap();
        self.db.write(batch).unwrap();

        Ok(())
    }

    /// Independently verifies peer-supplied Ashwa metadata against the
    /// imported original-parent DAG before persisting it locally.
    ///
    /// Incomplete or over-limit contexts are not treated as verified.
    fn verify_and_store_trusted_ashwa_metadata(
        &self,
        proof: &PruningPointProof,
        trusted_set: &[TrustedBlock],
    ) -> PruningImportResult<()> {
        // Build the complete set of real imported headers.
        let imported_hashes: HashSet<Hash> = proof.iter().flatten().map(|header| header.hash).filter(|hash| *hash != ORIGIN).collect();

        let fallback_hash = imported_hashes.iter().next().copied().unwrap_or(self.genesis_hash);

        if imported_hashes.is_empty() {
            return Err(PruningImportError::AshwaConsensusMismatch(fallback_hash));
        }

        // Any Ashwa claim supplied by a trusted block must be checked
        // against locally reconstructed original-parent topology.
        let mut metadata_claims = Vec::with_capacity(trusted_set.len());

        for trusted in trusted_set {
            let hash = trusted.block.hash();

            let metadata = trusted.ashwa_consensus.as_ref().ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            metadata_claims.push((hash, metadata.chain_parent));
        }

        // Find maximal imported tips from immutable original-parent data.
        let mut imported_parents = HashSet::<Hash>::new();

        for &hash in &imported_hashes {
            let parents =
                self.ashwa_relations_store.get_parents(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

            imported_parents.extend(parents.iter().copied().filter(|parent| imported_hashes.contains(parent)));
        }

        let tips: Vec<Hash> = imported_hashes.iter().copied().filter(|hash| !imported_parents.contains(hash)).collect();

        if tips.is_empty() {
            return Err(PruningImportError::AshwaConsensusMismatch(fallback_hash));
        }

        let max_blocks =
            std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS").ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(20_000);

        let max_parent_edges = std::env::var("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(100_000);

        let runner = AshwaShadowRunner::new(ORIGIN, max_blocks, max_parent_edges);
        let original_parents = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        // Recalculate every imported proof header, not only trusted-set
        // headers. Missing or over-limit DAG context is an import failure.
        let block_results = runner
            .run_with_block_consensus(&original_parents, tips, imported_hashes.iter().copied())
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(fallback_hash))?;

        for &hash in &imported_hashes {
            if !block_results.contains_key(&hash) {
                return Err(PruningImportError::AshwaConsensusMismatch(hash));
            }
        }

        // Load existing records for conflict detection.
        let mut existing = BlockHashMap::<AshwaConsensusData>::new();
        let mut existing_ordered_mergesets = BlockHashMap::<BlockHashes>::new();

        for &hash in &imported_hashes {
            if self.ashwa_consensus_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                existing.insert(
                    hash,
                    self.ashwa_consensus_store.get_data(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?,
                );
            }

            if self.ashwa_ordered_mergeset_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                existing_ordered_mergesets.insert(
                    hash,
                    self.ashwa_ordered_mergeset_store
                        .get_ordered_mergeset(hash)
                        .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?,
                );
            }
        }

        // Every peer-supplied chain-parent claim must match the local
        // DAGKnight result. Incomplete context is no longer silently skipped.
        let claims_verified =
            validate_trusted_ashwa_metadata(&metadata_claims, Some(&block_results), &existing, &existing_ordered_mergesets)?;

        if claims_verified.is_none() {
            return Err(PruningImportError::AshwaConsensusMismatch(fallback_hash));
        }

        // Derive metrics in dependency order. Every block depends on its
        // Ashwa chain parent and each member of its canonical ordered mergeset.
        let mut metrics_by_hash = HashMap::<Hash, AshwaMetricsData>::new();
        metrics_by_hash.insert(ORIGIN, AshwaMetricsData::origin());

        let mut dependencies_by_hash = HashMap::<Hash, Vec<Hash>>::new();
        let mut remaining_dependencies = HashMap::<Hash, usize>::new();
        let mut dependents = HashMap::<Hash, Vec<Hash>>::new();

        for &hash in &imported_hashes {
            let calculated = block_results.get(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            let mut dependencies = Vec::new();
            let mut seen_dependencies = HashSet::new();

            if let Some(parent) = calculated.chain_parent {
                if parent != ORIGIN {
                    if parent == hash || !seen_dependencies.insert(parent) {
                        return Err(PruningImportError::AshwaConsensusMismatch(hash));
                    }
                    dependencies.push(parent);
                }
            } else if hash != ORIGIN {
                return Err(PruningImportError::AshwaConsensusMismatch(hash));
            }

            for merge in calculated.ordered_mergeset.iter().copied() {
                if merge == ORIGIN || merge == hash || !seen_dependencies.insert(merge) {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }

                dependencies.push(merge);
            }

            let mut pending = 0usize;

            for dependency in dependencies.iter().copied() {
                if imported_hashes.contains(&dependency) {
                    pending = pending.checked_add(1).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

                    dependents.entry(dependency).or_default().push(hash);
                } else if !metrics_by_hash.contains_key(&dependency) {
                    let metrics = self
                        .ashwa_metrics_store
                        .get_metrics(dependency)
                        .map_err(|_| PruningImportError::AshwaConsensusMismatch(dependency))?;

                    metrics_by_hash.insert(dependency, metrics);
                }
            }

            dependencies_by_hash.insert(hash, dependencies);
            remaining_dependencies.insert(hash, pending);
        }

        // A BTreeSet provides deterministic processing when multiple
        // independent DAG blocks become ready at the same time.
        let mut ready = BTreeSet::new();

        for (&hash, &pending) in &remaining_dependencies {
            if pending == 0 {
                ready.insert(hash);
            }
        }

        let mut calculated_metrics = HashMap::<Hash, AshwaMetricsData>::new();
        let mut processed = 0usize;

        while let Some(hash) = ready.iter().next().copied() {
            ready.remove(&hash);

            let calculated = block_results.get(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            let metrics = if hash == self.genesis_hash {
                if calculated.chain_parent != Some(ORIGIN) || !calculated.ordered_mergeset.is_empty() {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }

                AshwaMetricsData::genesis()
            } else {
                let chain_parent = calculated
                    .chain_parent
                    .filter(|parent| *parent != ORIGIN)
                    .ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

                let parent_metrics =
                    metrics_by_hash.get(&chain_parent).copied().ok_or(PruningImportError::AshwaConsensusMismatch(chain_parent))?;

                let mut merge_works = Vec::with_capacity(calculated.ordered_mergeset.len());

                for merge in calculated.ordered_mergeset.iter().copied() {
                    let merge_metrics =
                        metrics_by_hash.get(&merge).copied().ok_or(PruningImportError::AshwaConsensusMismatch(merge))?;

                    merge_works.push(merge_metrics.block_work);
                }

                let header = self.headers_store.get_header(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                let block_level = calc_block_level(&header, self.max_block_level);
                let effective_block_work = calc_work(header.bits).max(level_work(block_level, self.max_block_level));

                AshwaMetricsData::derive_child(parent_metrics, merge_works, effective_block_work)
                    .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?
            };

            // Recompute even when a local metric exists; it must match the
            // independently reconstructed proof result.
            if self.ashwa_metrics_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                let stored =
                    self.ashwa_metrics_store.get_metrics(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                if stored != metrics {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }
            }

            metrics_by_hash.insert(hash, metrics);
            calculated_metrics.insert(hash, metrics);

            processed = processed.checked_add(1).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            if let Some(children) = dependents.get(&hash) {
                for child in children {
                    let pending = remaining_dependencies.get_mut(child).ok_or(PruningImportError::AshwaConsensusMismatch(*child))?;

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

        if processed != imported_hashes.len() {
            let unresolved =
                remaining_dependencies.iter().find(|(_, pending)| **pending != 0).map(|(hash, _)| *hash).unwrap_or(fallback_hash);

            return Err(PruningImportError::AshwaConsensusMismatch(unresolved));
        }

        // Prepare all Ashwa records only after every imported block has
        // passed DAGKnight and metrics reconstruction.
        let mut pending_records = Vec::with_capacity(imported_hashes.len());

        for &hash in &imported_hashes {
            let calculated = block_results.get(&hash).ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            let chain_parent = match calculated.chain_parent {
                Some(parent) => parent,
                None if hash == ORIGIN => ORIGIN,
                None => return Err(PruningImportError::AshwaConsensusMismatch(hash)),
            };

            let consensus_data =
                if hash == ORIGIN { AshwaConsensusData::genesis() } else { AshwaConsensusData::from_chain_parent(chain_parent) };

            let ordered_mergeset = BlockHashes::new(calculated.ordered_mergeset.clone());

            let metrics = calculated_metrics.get(&hash).copied().ok_or(PruningImportError::AshwaConsensusMismatch(hash))?;

            if let Some(stored) = existing.get(&hash) {
                if *stored != consensus_data {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }
            }

            if let Some(stored) = existing_ordered_mergesets.get(&hash) {
                if stored.as_ref() != ordered_mergeset.as_ref() {
                    return Err(PruningImportError::AshwaConsensusMismatch(hash));
                }
            }

            pending_records.push((hash, consensus_data, ordered_mergeset, metrics));
        }

        // Persist chain-parent, canonical mergeset and metrics together.
        let mut batch = WriteBatch::default();
        let mut has_writes = false;

        for (hash, consensus_data, ordered_mergeset, metrics) in pending_records {
            if !self.ashwa_consensus_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                self.ashwa_consensus_store
                    .insert_batch(&mut batch, hash, consensus_data)
                    .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                has_writes = true;
            }

            if !self.ashwa_ordered_mergeset_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                self.ashwa_ordered_mergeset_store
                    .insert_batch(&mut batch, hash, ordered_mergeset)
                    .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                has_writes = true;
            }

            if !self.ashwa_metrics_store.has(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))? {
                self.ashwa_metrics_store
                    .insert_batch(&mut batch, hash, metrics)
                    .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                has_writes = true;
            }
        }

        if has_writes {
            self.db.write(batch).unwrap();
        }

        Ok(())
    }

    pub fn populate_reachability_and_headers(&self, proof: &PruningPointProof) {
        let capacity_estimate = self.estimate_proof_unique_size(proof);
        let mut dag = BlockHashMap::with_capacity(capacity_estimate);
        let mut up_order: Vec<(u64, Hash)> = Vec::with_capacity(capacity_estimate);
        for header in proof.iter().flatten().cloned() {
            // Preserve the original direct-parent topology independently
            // from the filtered relations reconstructed for legacy consensus.
            // The actual genesis header is connected to the synthetic ORIGIN.
            let original_parents = if header.hash == self.genesis_hash {
                BlockHashes::new(vec![ORIGIN])
            } else {
                BlockHashes::new(header.direct_parents().to_vec())
            };

            if self.ashwa_relations_store.has(header.hash).unwrap() {
                let stored = self.ashwa_relations_store.get_parents(header.hash).unwrap();

                assert_eq!(
                    stored, original_parents,
                    "Ashwa original-parent topology conflicts with imported proof header {}",
                    header.hash
                );
            } else {
                self.ashwa_relations_store.insert(header.hash, original_parents.clone()).unwrap();
            }

            // Reachability reconstruction must use verified Ashwa metadata.
            // Do not fall back to legacy BlueWork ordering when context is missing.
            assert!(
                self.ashwa_consensus_store.has(header.hash).unwrap(),
                "Missing Ashwa consensus metadata for imported proof block {}",
                header.hash
            );

            let ashwa_consensus = self.ashwa_consensus_store.get_data(header.hash).unwrap();

            let chain_parent = match ashwa_consensus.chain_parent() {
                Some(parent) => parent,
                None => {
                    assert_eq!(header.hash, ORIGIN, "Only synthetic ORIGIN may have no Ashwa chain-parent");
                    ORIGIN
                }
            };

            assert!(
                original_parents.contains(&chain_parent),
                "Stored Ashwa chain-parent is not an original direct parent of {}",
                header.hash
            );

            assert!(
                self.ashwa_metrics_store.has(header.hash).unwrap(),
                "Missing Ashwa DAG metrics for imported proof block {}",
                header.hash
            );

            let ashwa_dag_score = self.ashwa_metrics_store.get_metrics(header.hash).unwrap().dag_score;

            if let Vacant(e) = dag.entry(header.hash) {
                // pow passing has already been checked during validation
                let block_level = calc_block_level(&header, self.max_block_level);
                self.headers_store.insert(header.hash, header.clone(), block_level).unwrap();

                let mut parents = BlockHashSet::with_capacity(header.direct_parents().len() * 2);
                // We collect all available parent relations in order to maximize reachability information.
                // By taking into account parents from all levels we ensure that the induced DAG has valid
                // reachability information for each level-specific sub-DAG -- hence a single reachability
                // oracle can serve them all
                for level in 0..=self.max_block_level {
                    for parent in self.parents_manager.parents_at_level(&header, level) {
                        parents.insert(*parent);
                    }
                }

                // Include the canonical Ashwa chain-parent even when a
                // level projection does not independently expose that edge.
                if chain_parent != ORIGIN {
                    parents.insert(chain_parent);
                }

                struct DagEntry {
                    parents: Arc<BlockHashSet>,
                    chain_parent: Hash,
                    dag_score: u64,
                }

                up_order.push((ashwa_dag_score, header.hash));

                e.insert(DagEntry { parents: Arc::new(parents), chain_parent, dag_score: ashwa_dag_score });
            }
        }

        debug!("Estimated proof size: {}, actual size: {}", capacity_estimate, dag.len());

        // Every ancestor has a strictly lower Ashwa DAG score.
        // Hash is the deterministic tie-break for unrelated blocks.
        up_order.sort_unstable();

        for (_, hash) in up_order {
            let dag_entry = dag.get(&hash).unwrap();

            // Filter only existing parents
            let mut parents_in_dag: Vec<(u64, Hash)> = dag_entry
                .parents
                .iter()
                .copied()
                .filter(|parent| dag.contains_key(parent))
                .map(|parent| {
                    let parent_score = self.ashwa_metrics_store.get_metrics(parent).unwrap().dag_score;

                    assert!(
                        parent_score < dag_entry.dag_score,
                        "Ashwa DAG score must increase from parent {} to child {}",
                        parent,
                        hash
                    );

                    (parent_score, parent)
                })
                .collect();

            // Descendants first, so an ancestor is discarded when a
            // descendant already represents it in the maximal antichain.
            parents_in_dag.sort_unstable_by_key(|(score, parent)| (Reverse(*score), *parent));

            let reachability_read = self.reachability_store.upgradable_read();

            // Find the maximal parent antichain from the possibly redundant set of existing parents
            let mut reachability_parents: Vec<Hash> = Vec::new();

            for (_, parent) in parents_in_dag {
                if reachability_read.is_dag_ancestor_of_any(parent, &mut reachability_parents.iter().copied()) {
                    continue;
                }

                reachability_parents.push(parent);
            }

            let reachability_parents_hashes = BlockHashes::new(reachability_parents.clone().push_if_empty(ORIGIN));

            // The Ashwa chain-parent is preferred whenever it belongs to
            // the maximal parent antichain. If it is outside this proof's
            // represented frontier, use the highest DAG-score frontier
            // parent solely as the reachability-tree anchor.
            let selected_parent = if reachability_parents.contains(&dag_entry.chain_parent) {
                dag_entry.chain_parent
            } else {
                reachability_parents.first().copied().unwrap_or(ORIGIN)
            };

            // Prepare batch
            let mut batch = WriteBatch::default();
            let mut reachability_relations_write = self.reachability_relations_store.write();
            let mut staging_reachability = StagingReachabilityStore::new(reachability_read);
            let mut staging_reachability_relations = StagingRelationsStore::new(&mut reachability_relations_write);

            // Stage
            staging_reachability_relations.insert(hash, reachability_parents_hashes.clone()).unwrap();
            let mergeset = unordered_mergeset_without_selected_parent(
                &staging_reachability_relations,
                &staging_reachability,
                selected_parent,
                &reachability_parents_hashes,
            );
            reachability::add_block(&mut staging_reachability, hash, selected_parent, &mut mergeset.iter().copied()).unwrap();

            // Commit
            let reachability_write = staging_reachability.commit(&mut batch).unwrap();
            staging_reachability_relations.commit(&mut batch).unwrap();

            // Write
            self.db.write(batch).unwrap();

            // Drop
            drop(reachability_write);
            drop(reachability_relations_write);
        }
    }
}

#[cfg(test)]
mod trusted_ashwa_metadata_tests {
    use super::*;

    fn hash(value: u64) -> Hash {
        Hash::from(value)
    }

    #[test]
    fn accepts_valid_peer_metadata() {
        let block = hash(10);
        let parent = hash(9);

        let claims = vec![(block, Some(parent))];
        let calculated =
            BTreeMap::from([(block, AshwaBlockConsensusResult { chain_parent: Some(parent), ordered_mergeset: vec![hash(8)] })]);
        let existing = BlockHashMap::<AshwaConsensusData>::new();
        let existing_mergesets = BlockHashMap::<BlockHashes>::new();

        let verified = validate_trusted_ashwa_metadata(&claims, Some(&calculated), &existing, &existing_mergesets)
            .expect("valid metadata should pass")
            .expect("complete context should produce verified metadata");

        assert_eq!(verified, vec![(block, AshwaConsensusData::from_chain_parent(parent), Arc::new(vec![hash(8)]),)]);
    }

    #[test]
    fn rejects_wrong_peer_chain_parent() {
        let block = hash(20);
        let correct_parent = hash(19);
        let wrong_parent = hash(18);

        let claims = vec![(block, Some(wrong_parent))];
        let calculated =
            BTreeMap::from([(block, AshwaBlockConsensusResult { chain_parent: Some(correct_parent), ordered_mergeset: vec![] })]);
        let existing = BlockHashMap::<AshwaConsensusData>::new();
        let existing_mergesets = BlockHashMap::<BlockHashes>::new();

        assert!(matches!(
            validate_trusted_ashwa_metadata(
                &claims,
                Some(&calculated),
                &existing,
                &existing_mergesets,
            ),
            Err(PruningImportError::AshwaConsensusMismatch(hash))
                if hash == block
        ));
    }

    #[test]
    fn leaves_metadata_unverified_when_context_is_incomplete() {
        let block = hash(30);
        let parent = hash(29);

        let claims = vec![(block, Some(parent))];
        let existing = BlockHashMap::<AshwaConsensusData>::new();
        let existing_mergesets = BlockHashMap::<BlockHashes>::new();

        let result = validate_trusted_ashwa_metadata(&claims, None, &existing, &existing_mergesets)
            .expect("unavailable context is not a metadata mismatch");

        assert!(result.is_none(), "incomplete context must not produce entries for persistence");
    }

    #[test]
    fn rejects_conflicting_existing_metadata() {
        let block = hash(40);
        let calculated_parent = hash(39);
        let existing_parent = hash(38);

        let claims = vec![(block, Some(calculated_parent))];
        let calculated =
            BTreeMap::from([(block, AshwaBlockConsensusResult { chain_parent: Some(calculated_parent), ordered_mergeset: vec![] })]);

        let mut existing = BlockHashMap::<AshwaConsensusData>::new();
        existing.insert(block, AshwaConsensusData::from_chain_parent(existing_parent));
        let existing_mergesets = BlockHashMap::<BlockHashes>::new();

        assert!(matches!(
            validate_trusted_ashwa_metadata(
                &claims,
                Some(&calculated),
                &existing,
                &existing_mergesets,
            ),
            Err(PruningImportError::AshwaConsensusMismatch(hash))
                if hash == block
        ));
    }

    #[test]
    fn rejects_conflicting_existing_ordered_mergeset() {
        let block = hash(60);
        let parent = hash(59);

        let claims = vec![(block, Some(parent))];
        let calculated =
            BTreeMap::from([(block, AshwaBlockConsensusResult { chain_parent: Some(parent), ordered_mergeset: vec![hash(58)] })]);

        let mut existing = BlockHashMap::<AshwaConsensusData>::new();
        existing.insert(block, AshwaConsensusData::from_chain_parent(parent));

        let mut existing_mergesets = BlockHashMap::<BlockHashes>::new();
        existing_mergesets.insert(block, Arc::new(vec![hash(57)]));

        assert!(matches!(
            validate_trusted_ashwa_metadata(
                &claims,
                Some(&calculated),
                &existing,
                &existing_mergesets,
            ),
            Err(PruningImportError::AshwaConsensusMismatch(hash))
                if hash == block
        ));
    }

    #[test]
    fn accepts_synthetic_origin_without_a_chain_parent() {
        let claims = vec![(ORIGIN, None)];
        let calculated = BTreeMap::from([(ORIGIN, AshwaBlockConsensusResult { chain_parent: None, ordered_mergeset: vec![] })]);
        let existing = BlockHashMap::<AshwaConsensusData>::new();
        let existing_mergesets = BlockHashMap::<BlockHashes>::new();

        let verified = validate_trusted_ashwa_metadata(&claims, Some(&calculated), &existing, &existing_mergesets)
            .expect("synthetic origin metadata should pass")
            .expect("complete context should be available");

        assert_eq!(verified, vec![(ORIGIN, AshwaConsensusData::genesis(), Arc::new(Vec::new()))]);
    }
}
