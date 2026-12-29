mod apply;
mod build;
mod validate;

use std::{
    collections::{
        VecDeque,
        hash_map::Entry::{self},
    },
    sync::{Arc, atomic::AtomicBool},
};

use itertools::Itertools;
use parking_lot::{Mutex, RwLock};
use rocksdb::WriteBatch;

use sahyadri_consensus_core::{
    BlockHashMap, BlockHashSet, BlockLevel, HashMapCustomHasher, blockhash,
    errors::{
        consensus::{ConsensusError, ConsensusResult},
        pruning::{PruningImportError, PruningImportResult},
    },
    header::Header,
    pruning::{PruningPointProof, PruningPointTrustedData},
    trusted::{ExternalAshwaConsensusData, ExternalSahyadriConsensusData, TrustedHeader},
};
use sahyadri_core::info;
use sahyadri_database::prelude::StoreResultExt;
use sahyadri_hashes::Hash;
use sahyadri_pow::calc_block_level;
use thiserror::Error;

use crate::{
    consensus::{
        services::{DbDagTraversalManager, DbParentsManager},
        storage::ConsensusStorage,
    },
    model::{
        services::reachability::MTReachabilityService,
        stores::{
            DB,
            ashwa_consensus::{AshwaConsensusStoreReader, DbAshwaConsensusStore},
            ashwa_metrics::AshwaMetricsStoreReader,
            ashwa_ordered_mergeset::DbAshwaOrderedMergesetStore,
            ashwa_relations::DbAshwaRelationsStore,
            depth::DbDepthStore,
            headers::{DbHeadersStore, HeaderStore, HeaderStoreReader},
            headers_selected_tip::DbHeadersSelectedTipStore,
            past_pruning_points::{DbPastPruningPointsStore, PastPruningPointsStoreReader},
            pruning::{DbPruningStore, PruningStoreReader},
            pruning_meta::PruningMetaStores,
            pruning_samples::{DbPruningSamplesStore, PruningSamplesStoreReader},
            reachability::DbReachabilityStore,
            relations::{DbRelationsStore, RelationsStoreReader},
            selected_chain::DbSelectedChainStore,
            tips::DbTipsStore,
            virtual_state::{VirtualStateStoreReader, VirtualStores},
        },
    },
};

/// Pruning proof manager internal errors
#[derive(Error, Debug)]
enum ProofInternalError {
    #[error("missing headers to build proof: {0}")]
    NotEnoughHeadersToBuildProof(String),
}

/// Pruning proof manager internal result
type ProofInternalResult<T> = std::result::Result<T, ProofInternalError>;

struct CachedPruningPointData<T: ?Sized> {
    pruning_point: Hash,
    data: Arc<T>,
}

impl<T> Clone for CachedPruningPointData<T> {
    fn clone(&self) -> Self {
        Self { pruning_point: self.pruning_point, data: self.data.clone() }
    }
}

pub struct PruningProofManager {
    db: Arc<DB>,

    headers_store: Arc<DbHeadersStore>,
    reachability_store: Arc<RwLock<DbReachabilityStore>>,
    reachability_relations_store: Arc<RwLock<DbRelationsStore>>,
    reachability_service: MTReachabilityService<DbReachabilityStore>,
    ashwa_consensus_store: Arc<DbAshwaConsensusStore>,
    ashwa_ordered_mergeset_store: Arc<DbAshwaOrderedMergesetStore>,
    ashwa_metrics_store: Arc<crate::model::stores::ashwa_metrics::DbAshwaMetricsStore>,
    ashwa_relations_store: Arc<DbAshwaRelationsStore>,
    relations_store: Arc<RwLock<DbRelationsStore>>,
    pruning_point_store: Arc<RwLock<DbPruningStore>>,
    past_pruning_points_store: Arc<DbPastPruningPointsStore>,
    virtual_stores: Arc<RwLock<VirtualStores>>,
    body_tips_store: Arc<RwLock<DbTipsStore>>,
    headers_selected_tip_store: Arc<RwLock<DbHeadersSelectedTipStore>>,
    depth_store: Arc<DbDepthStore>,
    selected_chain_store: Arc<RwLock<DbSelectedChainStore>>,
    pruning_samples_store: Arc<DbPruningSamplesStore>,
    _pruning_meta_stores: Arc<RwLock<PruningMetaStores>>,

    traversal_manager: DbDagTraversalManager,
    // ASHWA_PRUNING_COVER_SHADOW_V3: diagnostic-only comparison.
    ashwa_daa_engine: crate::processes::ashwa::daa::AshwaDaaEngine,
    ashwa_daa_params: crate::processes::ashwa::daa::AshwaDaaParams,
    parents_manager: DbParentsManager,

    cached_proof: Mutex<Option<CachedPruningPointData<PruningPointProof>>>,
    cached_anticone: Mutex<Option<CachedPruningPointData<PruningPointTrustedData>>>,

    max_block_level: BlockLevel,
    genesis_hash: Hash,
    pruning_proof_m: u64,
    anticone_finalization_depth: u64,
    ashwa_chain_context_depth: usize,
    skip_proof_of_work: bool,

    is_consensus_exiting: Arc<AtomicBool>,
}

impl PruningProofManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Arc<DB>,
        storage: &Arc<ConsensusStorage>,
        parents_manager: DbParentsManager,
        reachability_service: MTReachabilityService<DbReachabilityStore>,
        traversal_manager: DbDagTraversalManager,
        ashwa_daa_engine: crate::processes::ashwa::daa::AshwaDaaEngine,
        ashwa_daa_params: crate::processes::ashwa::daa::AshwaDaaParams,
        max_block_level: BlockLevel,
        genesis_hash: Hash,
        pruning_proof_m: u64,
        anticone_finalization_depth: u64,
        ashwa_chain_context_depth: usize,
        skip_proof_of_work: bool,
        is_consensus_exiting: Arc<AtomicBool>,
    ) -> Self {
        Self {
            db,
            headers_store: storage.headers_store.clone(),
            reachability_store: storage.reachability_store.clone(),
            reachability_relations_store: storage.reachability_relations_store.clone(),
            reachability_service,
            ashwa_consensus_store: storage.ashwa_consensus_store.clone(),
            ashwa_ordered_mergeset_store: storage.ashwa_ordered_mergeset_store.clone(),
            ashwa_metrics_store: storage.ashwa_metrics_store.clone(),
            ashwa_relations_store: storage.ashwa_relations_store.clone(),
            relations_store: storage.relations_store.clone(),
            pruning_point_store: storage.pruning_point_store.clone(),
            _pruning_meta_stores: storage.pruning_meta_stores.clone(),
            past_pruning_points_store: storage.past_pruning_points_store.clone(),
            virtual_stores: storage.virtual_stores.clone(),
            body_tips_store: storage.body_tips_store.clone(),
            headers_selected_tip_store: storage.headers_selected_tip_store.clone(),
            selected_chain_store: storage.selected_chain_store.clone(),
            depth_store: storage.depth_store.clone(),
            pruning_samples_store: storage.pruning_samples_store.clone(),

            traversal_manager,
            ashwa_daa_engine,
            ashwa_daa_params,
            parents_manager,

            cached_proof: Mutex::new(None),
            cached_anticone: Mutex::new(None),

            max_block_level,
            genesis_hash,
            pruning_proof_m,
            anticone_finalization_depth,
            ashwa_chain_context_depth,
            skip_proof_of_work,

            is_consensus_exiting,
        }
    }

    pub fn import_pruning_points(&self, pruning_points: &[Arc<Header>]) -> PruningImportResult<()> {
        if pruning_points.is_empty() {
            return Err(PruningImportError::PruningProofNotEnoughHeaders);
        }

        let unique_count = pruning_points.iter().map(|header| header.hash).collect::<std::collections::HashSet<_>>().len();

        if unique_count != pruning_points.len() {
            return Err(PruningImportError::DuplicatedPastPruningPoints(pruning_points.len() - unique_count));
        }

        if pruning_points[0].hash != self.genesis_hash {
            return Err(PruningImportError::WrongPointedPruningPoint);
        }

        let genesis = pruning_points[0].hash;

        let genesis_consensus =
            self.ashwa_consensus_store.get_data(genesis).map_err(|_| PruningImportError::AshwaConsensusMismatch(genesis))?;

        let genesis_metrics =
            self.ashwa_metrics_store.get_metrics(genesis).map_err(|_| PruningImportError::AshwaConsensusMismatch(genesis))?;

        if genesis_consensus.chain_parent().is_some() || genesis_metrics.dag_score != 0 {
            return Err(PruningImportError::AshwaConsensusMismatch(genesis));
        }

        let mut scores = Vec::with_capacity(pruning_points.len());
        let mut missing_points = Vec::new();
        let mut missing_samples = Vec::new();
        let mut missing_headers = Vec::new();
        let mut history_has_gap = false;

        for (index, header) in pruning_points.iter().enumerate() {
            let hash = header.hash;

            let consensus_data =
                self.ashwa_consensus_store.get_data(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

            let metrics = self.ashwa_metrics_store.get_metrics(hash).map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

            if index > 0 {
                let previous_hash = pruning_points[index - 1].hash;
                let previous_score = scores[index - 1];

                if metrics.dag_score <= previous_score {
                    return Err(PruningImportError::InconsistentPastPruningPointDagScore(
                        index - 1,
                        index,
                        previous_score,
                        metrics.dag_score,
                    ));
                }

                let is_ancestor = crate::processes::ashwa::depth::is_chain_ancestor(previous_hash, hash, |block| {
                    self.ashwa_consensus_store.get_data(block).map(|data| data.chain_parent()).map_err(|error| format!("{error:?}"))
                })
                .map_err(|_| PruningImportError::AshwaConsensusMismatch(hash))?;

                if !is_ancestor {
                    return Err(PruningImportError::PastPruningPointsNotOnAshwaChain(index - 1, index));
                }

                match self.pruning_samples_store.pruning_sample_from_pov(hash).optional().unwrap() {
                    Some(existing) if existing != previous_hash => {
                        return Err(PruningImportError::WrongPointedPruningPoint);
                    }
                    Some(_) => {}
                    None => missing_samples.push((hash, previous_hash)),
                }
            }

            if index > 0 && consensus_data.chain_parent().is_none() {
                return Err(PruningImportError::AshwaConsensusMismatch(hash));
            }

            scores.push(metrics.dag_score);

            match self.past_pruning_points_store.get(index as u64).optional().unwrap() {
                Some(existing) if existing == hash && !history_has_gap => {}
                Some(_) => {
                    return Err(PruningImportError::WrongPointedPruningPoint);
                }
                None => {
                    history_has_gap = true;
                    missing_points.push((index as u64, hash));
                }
            }

            if !self.headers_store.has(hash).unwrap() {
                missing_headers.push(header.clone());
            }
        }

        // The imported list must extend the existing history, not truncate it.
        if self.past_pruning_points_store.get(pruning_points.len() as u64).optional().unwrap().is_some() {
            return Err(PruningImportError::WrongPointedPruningPoint);
        }

        // Header records are installed only after the complete history has
        // passed its Ashwa ancestry and DAG-score checks.
        for header in missing_headers {
            let block_level = calc_block_level(&header, self.max_block_level);

            self.headers_store.insert(header.hash, header, block_level).unwrap();
        }

        let new_pruning_point = pruning_points.last().unwrap().hash;

        let mut batch = WriteBatch::default();

        for (index, hash) in missing_points {
            self.past_pruning_points_store.insert_batch(&mut batch, index, hash).unwrap();
        }

        for (hash, sample) in missing_samples {
            self.pruning_samples_store.insert_batch(&mut batch, hash, sample).unwrap();
        }

        info!("Setting {} as the staging pruning point", new_pruning_point);

        let mut pruning_point_write = self.pruning_point_store.write();

        pruning_point_write.set_batch(&mut batch, new_pruning_point, (pruning_points.len() - 1) as u64).unwrap();

        pruning_point_write.set_retention_checkpoint(&mut batch, new_pruning_point).unwrap();

        pruning_point_write.set_retention_period_root(&mut batch, new_pruning_point).unwrap();

        self.db.write(batch).unwrap();
        drop(pruning_point_write);

        Ok(())
    }

    // Used in apply and validate
    fn estimate_proof_unique_size(&self, proof: &PruningPointProof) -> usize {
        let approx_history_size = proof[0][0].daa_score;
        let approx_unique_full_levels = f64::log2(approx_history_size as f64 / self.pruning_proof_m as f64).max(0f64) as usize;
        proof.iter().map(|l| l.len()).sum::<usize>().min((approx_unique_full_levels + 1) * self.pruning_proof_m as usize)
    }

    /// Returns a bounded Ashwa chain-parent context (inclusive). If data is missing
    /// the search is halted and a partial chain is returned.
    ///
    /// The returned hashes are guaranteed to have Ashwa consensus metadata
    pub(crate) fn get_ashwa_chain_parent_context(&self, hash: Hash, depth: usize) -> Vec<Hash> {
        let mut hashes = Vec::with_capacity(depth as usize + 1);
        let mut current = hash;

        for _ in 0..=depth {
            hashes.push(current);

            let consensus = self.ashwa_consensus_store.get_data(current).unwrap();

            let Some(parent) = consensus.chain_parent() else {
                break;
            };

            if parent == self.genesis_hash || parent == blockhash::ORIGIN {
                break;
            }

            current = parent;
        }

        hashes
    }

    fn make_trusted_header(&self, header: Arc<Header>) -> TrustedHeader {
        let hash = header.hash;

        // Deprecated trusted legacy ordering payload: keep the wire slot empty.
        // Ashwa chain-parent metadata below is the authoritative claim.
        let sahyadri_consensus = ExternalSahyadriConsensusData::default();

        let ashwa_consensus = self
            .ashwa_consensus_store
            .get_data(hash)
            .optional()
            .unwrap()
            .map(|data| ExternalAshwaConsensusData::new(data.chain_parent()));

        TrustedHeader::new_with_ashwa(header, sahyadri_consensus, ashwa_consensus)
    }

    pub(crate) fn calculate_pruning_point_anticone_and_trusted_data(
        &self,
        pruning_point: Hash,
        virtual_parents: impl Iterator<Item = Hash>,
    ) -> PruningPointTrustedData {
        let mut anticone = self
            .traversal_manager
            .anticone(pruning_point, virtual_parents, None)
            .expect("no error is expected when max_traversal_allowed is None");

        // DAG score is strictly increasing along ancestry. Hash provides
        // a deterministic tie-break between unrelated blocks.
        anticone.sort_by_key(|hash| {
            let metrics = self.ashwa_metrics_store.get_metrics(*hash).unwrap();
            (metrics.dag_score, *hash)
        });

        anticone.insert(0, pruning_point);

        let mut daa_window_blocks = BlockHashMap::new();
        let ashwa_chain_context_depth = self.ashwa_chain_context_depth;

        // PRUNE SAFETY: this method runs under the pruning guard, so the
        // underlying DAG and its Ashwa metadata cannot be pruned in parallel.

        for anticone_block in anticone.iter().copied() {
            // Generate the trusted DAA cover from Ashwa, not the legacy
            // legacy ordering difficulty window.
            let ashwa_window = self
                .ashwa_daa_engine
                .build_window(anticone_block, self.ashwa_daa_params)
                .unwrap_or_else(|error| panic!("cannot build Ashwa DAA window for pruning block {}: {:?}", anticone_block, error));

            let ashwa_cover = self
                .ashwa_daa_engine
                .consecutive_cover_for_window(anticone_block, ashwa_window.as_ref(), self.ashwa_daa_params.genesis_hash)
                .unwrap_or_else(|error| {
                    panic!("cannot build Ashwa consecutive cover for pruning block {}: {:?}", anticone_block, error)
                });

            for hash in ashwa_cover {
                if let Entry::Vacant(entry) = daa_window_blocks.entry(hash) {
                    entry.insert(self.make_trusted_header(self.headers_store.get_header(hash).unwrap()));
                }
            }

            // Preserve the bounded Ashwa chain-parent header context needed by
            // trusted-proof verification, but do not attach legacy ordering data.
            let chain = self.get_ashwa_chain_parent_context(anticone_block, ashwa_chain_context_depth);

            for hash in chain {
                if let Entry::Vacant(entry) = daa_window_blocks.entry(hash) {
                    entry.insert(self.make_trusted_header(self.headers_store.get_header(hash).unwrap()));
                }
            }
        }

        // Complete the trusted sub-DAG between the anticone and the Ashwa
        // DAA cover. DAG score is monotonic along every ancestor edge, so
        // ancestors below the minimum trusted score cannot lead back into
        // the trusted cover.
        let minimum_dag_score = daa_window_blocks
            .keys()
            .map(|hash| self.ashwa_metrics_store.get_metrics(*hash).unwrap().dag_score)
            .min()
            .expect("Ashwa trusted DAA cover must not be empty");

        let mut queue = VecDeque::from_iter(anticone.iter().copied());

        let mut visited = BlockHashSet::from_iter(queue.iter().copied().chain(std::iter::once(blockhash::ORIGIN)));

        while let Some(current) = queue.pop_front() {
            if let Entry::Vacant(entry) = daa_window_blocks.entry(current) {
                let metrics = self.ashwa_metrics_store.get_metrics(current).unwrap();

                if metrics.dag_score < minimum_dag_score {
                    continue;
                }

                let header = self.headers_store.get_header(current).unwrap();
                entry.insert(self.make_trusted_header(header));
            }

            // Follow the stored contiguous DAG relations. A parent omitted
            // from this segment is not part of this reachability traversal.
            let known_parents = self.relations_store.read().get_parents(current).unwrap();

            for parent in known_parents.iter().copied() {
                if visited.insert(parent) {
                    queue.push_back(parent);
                }
            }
        }

        PruningPointTrustedData {
            anticone,
            daa_window_blocks: daa_window_blocks.into_values().collect_vec(),
            sahyadri_consensus_blocks: Vec::new(),
        }
    }

    pub fn get_pruning_point_proof(&self) -> Arc<PruningPointProof> {
        let pp = self.pruning_point_store.read().pruning_point().unwrap();
        let mut cache_lock = self.cached_proof.lock();
        if let Some(cache) = cache_lock.clone()
            && cache.pruning_point == pp
        {
            return cache.data;
        }
        let proof = Arc::new(self.build_pruning_point_proof(pp));
        info!(
            "Built headers proof with overall {} headers ({} unique)",
            proof.iter().map(|l| l.len()).sum::<usize>(),
            proof.iter().flatten().unique_by(|h| h.hash).count()
        );
        cache_lock.replace(CachedPruningPointData { pruning_point: pp, data: proof.clone() });
        proof
    }

    pub fn get_pruning_point_anticone_and_trusted_data(&self) -> ConsensusResult<Arc<PruningPointTrustedData>> {
        let pp = self.pruning_point_store.read().pruning_point().unwrap();
        let mut cache_lock = self.cached_anticone.lock();
        if let Some(cache) = cache_lock.clone()
            && cache.pruning_point == pp
        {
            return Ok(cache.data);
        }

        let virtual_state = self.virtual_stores.read().state.get().unwrap();
        let pp_dag_score = self.ashwa_metrics_store.get_metrics(pp).unwrap().dag_score;

        // The anticone is considered final only if the pruning point is at sufficient depth from virtual
        if pp_dag_score
            .checked_add(self.anticone_finalization_depth)
            .is_some_and(|required| virtual_state.ashwa_consensus_data.dag_score >= required)
        {
            let anticone = Arc::new(self.calculate_pruning_point_anticone_and_trusted_data(pp, virtual_state.parents.iter().copied()));
            cache_lock.replace(CachedPruningPointData { pruning_point: pp, data: anticone.clone() });
            Ok(anticone)
        } else {
            Err(ConsensusError::PruningPointInsufficientDepth)
        }
    }
}
