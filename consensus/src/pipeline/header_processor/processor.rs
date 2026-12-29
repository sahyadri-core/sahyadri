use crate::model::stores::reachability::ReachabilityStoreReader;
use crate::processes::ashwa::daa::{AshwaDaaCandidate, AshwaDaaEngine, AshwaDaaParams, AshwaDifficultyParams};
use crate::{
    consensus::{
        services::{ConsensusServices, DbBlockDepthManager, DbDagTraversalManager, DbParentsManager, DbPruningPointManager},
        storage::ConsensusStorage,
    },
    errors::{BlockProcessResult, RuleError},
    model::{
        ashwa_consensus::AshwaConsensusData,
        ashwa_metrics::AshwaMetricsData,
        services::reachability::MTReachabilityService,
        stores::{
            DB,
            ashwa_consensus::{AshwaConsensusStoreReader, DbAshwaConsensusStore},
            ashwa_metrics::{AshwaMetricsStoreReader, DbAshwaMetricsStore},
            ashwa_ordered_mergeset::{AshwaOrderedMergesetStoreReader, DbAshwaOrderedMergesetStore},
            ashwa_relations::{AshwaRelationsStoreReader, DbAshwaRelationsStore},
            daa::DbDaaStore,
            depth::DbDepthStore,
            headers::DbHeadersStore,
            headers_selected_tip::{DbHeadersSelectedTipStore, HeadersSelectedTipStoreReader},
            pruning::{DbPruningStore, PruningStoreReader},
            reachability::{DbReachabilityStore, StagingReachabilityStore},
            relations::{DbRelationsStore, RelationsStoreReader},
            statuses::{DbStatusesStore, StatusesStore, StatusesStoreBatchExtensions, StatusesStoreReader},
        },
    },
    params::Params,
    pipeline::deps_manager::{BlockProcessingMessage, BlockTask, BlockTaskDependencyManager, TaskId},
    processes::{
        ashwa::{AshwaOriginalParentsReader, AshwaShadowRunner},
        pow_work::{calc_work, level_work},
        reachability::inquirer as reachability,
        relations::RelationsStoreExtensions,
        sortable_block::SortableBlock,
    },
};
use crossbeam_channel::{Receiver, Sender};
use itertools::Itertools;
use parking_lot::RwLock;
use rayon::ThreadPool;
use rocksdb::WriteBatch;
use sahyadri_consensus_core::{
    BlockHashSet, BlockLevel,
    blockhash::{BlockHashes, ORIGIN},
    blockstatus::BlockStatus::{self, StatusHeaderOnly, StatusInvalid},
    config::genesis::GenesisBlock,
    header::Header,
};
use sahyadri_consensusmanager::SessionLock;
use sahyadri_database::prelude::{StoreResultExt, StoreResultUnitExt};
use sahyadri_hashes::Hash;
use sahyadri_utils::vec::VecExtensions;
use std::sync::{Arc, atomic::Ordering};

use super::super::ProcessingCounters;

pub struct HeaderProcessingContext {
    pub hash: Hash,
    pub header: Arc<Header>,
    pub pruning_point: Hash,
    pub block_level: BlockLevel,
    pub known_direct_parents: BlockHashes,

    // Validated Ashwa metadata, staged independently of legacy consensus.
    pub ashwa_consensus_data: Option<AshwaConsensusData>,
    // Canonical mergeset derived from the same validated ORDER-DAG result.
    pub ashwa_ordered_mergeset: Option<BlockHashes>,
    // Deterministic DAG score and cumulative/effective work derived from Ashwa.
    pub ashwa_metrics: Option<AshwaMetricsData>,

    // Staging data
    pub mergeset_non_daa: Option<BlockHashSet>,
    pub merge_depth_root: Option<Hash>,
    pub finality_point: Option<Hash>,
}

impl HeaderProcessingContext {
    pub fn new(
        hash: Hash,
        header: Arc<Header>,
        block_level: BlockLevel,
        pruning_point: Hash,
        known_direct_parents: BlockHashes,
    ) -> Self {
        Self {
            hash,
            header,
            block_level,
            pruning_point,
            known_direct_parents,
            ashwa_consensus_data: None,
            ashwa_ordered_mergeset: None,
            ashwa_metrics: None,
            mergeset_non_daa: None,
            merge_depth_root: None,
            finality_point: None,
        }
    }
}

pub struct HeaderProcessor {
    // Channels
    receiver: Receiver<BlockProcessingMessage>,
    body_sender: Sender<BlockProcessingMessage>,

    // Thread pool
    pub(super) thread_pool: Arc<ThreadPool>,

    // Config
    pub(super) genesis: GenesisBlock,
    pub(super) timestamp_deviation_tolerance: u64,
    pub(super) max_block_parents: u8,
    pub(super) mergeset_size_limit: u64,
    pub(super) skip_proof_of_work: bool,
    pub(super) max_block_level: BlockLevel,

    // DB
    db: Arc<DB>,

    // Stores
    pub(super) relations_store: Arc<RwLock<DbRelationsStore>>,
    pub(super) reachability_store: Arc<RwLock<DbReachabilityStore>>,
    pub(super) reachability_relations_store: Arc<RwLock<DbRelationsStore>>,
    pub(super) ashwa_consensus_store: Arc<DbAshwaConsensusStore>,
    pub(super) ashwa_ordered_mergeset_store: Arc<DbAshwaOrderedMergesetStore>,
    pub(super) ashwa_metrics_store: Arc<DbAshwaMetricsStore>,
    pub(super) ashwa_relations_store: Arc<DbAshwaRelationsStore>,
    ashwa_shadow_runner: AshwaShadowRunner,
    pub(super) statuses_store: Arc<RwLock<DbStatusesStore>>,
    pub(super) pruning_point_store: Arc<RwLock<DbPruningStore>>,
    pub(super) daa_excluded_store: Arc<DbDaaStore>,
    pub(super) headers_store: Arc<DbHeadersStore>,
    pub(super) headers_selected_tip_store: Arc<RwLock<DbHeadersSelectedTipStore>>,
    pub(super) depth_store: Arc<DbDepthStore>,

    // Managers and services
    pub(super) _dag_traversal_manager: DbDagTraversalManager,
    // Real-network Ashwa DAA differential engine. Shadow-only until
    // differential equivalence and activation criteria are satisfied.
    pub(super) ashwa_daa_engine: AshwaDaaEngine,
    pub(super) ashwa_daa_params: AshwaDaaParams,
    pub(super) ashwa_difficulty_params: AshwaDifficultyParams,
    pub(super) ashwa_pmt_params: AshwaDaaParams,
    pub(super) depth_manager: DbBlockDepthManager,
    pub(super) reachability_service: MTReachabilityService<DbReachabilityStore>,
    pub(super) _pruning_point_manager: DbPruningPointManager,
    pub(super) parents_manager: DbParentsManager,

    // Pruning lock
    pruning_lock: SessionLock,

    // Dependency manager
    task_manager: BlockTaskDependencyManager,

    // Counters
    counters: Arc<ProcessingCounters>,
}

impl HeaderProcessor {
    pub fn new(
        receiver: Receiver<BlockProcessingMessage>,
        body_sender: Sender<BlockProcessingMessage>,
        thread_pool: Arc<ThreadPool>,
        params: &Params,
        db: Arc<DB>,
        storage: &Arc<ConsensusStorage>,
        services: &Arc<ConsensusServices>,
        pruning_lock: SessionLock,
        counters: Arc<ProcessingCounters>,
    ) -> Self {
        Self {
            receiver,
            body_sender,
            thread_pool,
            genesis: params.genesis.clone(),
            db,

            relations_store: storage.relations_store.clone(),
            reachability_store: storage.reachability_store.clone(),
            reachability_relations_store: storage.reachability_relations_store.clone(),
            ashwa_consensus_store: storage.ashwa_consensus_store.clone(),
            ashwa_ordered_mergeset_store: storage.ashwa_ordered_mergeset_store.clone(),
            ashwa_metrics_store: storage.ashwa_metrics_store.clone(),
            ashwa_relations_store: storage.ashwa_relations_store.clone(),
            ashwa_shadow_runner: AshwaShadowRunner::new_with_cache_budget(
                ORIGIN,
                crate::processes::ashwa::relations_loader::ASHWA_MAX_WINDOW_BLOCKS,
                crate::processes::ashwa::relations_loader::ASHWA_MAX_WINDOW_PARENT_EDGES,
                crate::processes::ashwa::relations_loader::ASHWA_ORDER_CACHE_BYTES,
            ),
            statuses_store: storage.statuses_store.clone(),
            pruning_point_store: storage.pruning_point_store.clone(),
            daa_excluded_store: storage.daa_excluded_store.clone(),
            headers_store: storage.headers_store.clone(),
            depth_store: storage.depth_store.clone(),
            headers_selected_tip_store: storage.headers_selected_tip_store.clone(),
            _dag_traversal_manager: services.dag_traversal_manager.clone(),
            ashwa_daa_engine: services.ashwa_daa_engine.clone(),
            ashwa_daa_params: AshwaDaaParams {
                genesis_hash: params.genesis.hash,
                window_size: params.difficulty_window_size,
                sample_rate: params.difficulty_sample_rate,
            },
            ashwa_difficulty_params: AshwaDifficultyParams {
                genesis_hash: params.genesis.hash,
                genesis_bits: params.genesis.bits,
                anchor_timestamp: params.genesis.timestamp,
                anchor_daa_score: params.genesis.daa_score,
                max_difficulty_target: params.max_difficulty_target,
                min_window_size: crate::processes::ashwa::daa::ASHWA_DAA_MIN_ACTIVATION_SAMPLES,
                target_time_per_block: params.target_time_per_block(),
                sample_rate: params.difficulty_sample_rate,
                network_type: params.net.network_type(),
            },
            ashwa_pmt_params: AshwaDaaParams {
                genesis_hash: params.genesis.hash,
                window_size: params.past_median_time_window_size,
                sample_rate: params.past_median_time_sample_rate,
            },
            reachability_service: services.reachability_service.clone(),
            depth_manager: services.depth_manager.clone(),
            _pruning_point_manager: services.pruning_point_manager.clone(),
            parents_manager: services.parents_manager.clone(),

            task_manager: BlockTaskDependencyManager::new(),
            pruning_lock,
            counters,

            timestamp_deviation_tolerance: params.timestamp_deviation_tolerance,
            max_block_parents: params.max_block_parents(),
            mergeset_size_limit: params.mergeset_size_limit(),
            skip_proof_of_work: params.skip_proof_of_work,
            max_block_level: params.max_block_level,
        }
    }

    /// Derive the protocol block level and immutable original-parent list
    /// for an externally authenticated SyncWave checkpoint header.
    ///
    /// This does not perform ordinary PoW or parent validation. Trust in the
    /// header must already have been established by the bootstrap checkpoint.
    pub(crate) fn sync_wave_checkpoint_metadata(&self, header: &Header) -> (BlockLevel, BlockHashes) {
        let block_level = sahyadri_pow::calc_block_level(header, self.max_block_level);

        let original_parents = if header.hash == self.genesis.hash {
            BlockHashes::new(vec![ORIGIN])
        } else {
            BlockHashes::new(header.direct_parents().to_vec())
        };

        (block_level, original_parents)
    }

    pub fn worker(self: &Arc<HeaderProcessor>) {
        while let Ok(msg) = self.receiver.recv() {
            match msg {
                BlockProcessingMessage::Exit => {
                    break;
                }
                BlockProcessingMessage::Process(task, block_result_transmitter, virtual_state_result_transmitter) => {
                    if let Some(task_id) = self.task_manager.register(task, block_result_transmitter, virtual_state_result_transmitter)
                    {
                        let processor = self.clone();
                        self.thread_pool.spawn(move || {
                            processor.queue_block(task_id);
                        });
                    }
                }
            };
        }

        // Wait until all workers are idle before exiting
        self.task_manager.wait_for_idle();

        // Pass the exit signal on to the following processor
        self.body_sender.send(BlockProcessingMessage::Exit).unwrap();
    }

    fn queue_block(self: &Arc<HeaderProcessor>, task_id: TaskId) {
        if let Some(task) = self.task_manager.try_begin(task_id) {
            let res = self.process_header(&task);

            let dependent_tasks = self.task_manager.end(
                task,
                |task,
                 block_result_transmitter: tokio::sync::oneshot::Sender<Result<BlockStatus, RuleError>>,
                 virtual_state_result_transmitter| {
                    if res.is_err() || task.block().is_header_only() {
                        // We don't care if receivers were dropped
                        let _ = block_result_transmitter.send(res.clone());
                        let _ = virtual_state_result_transmitter.send(res.clone());
                    } else {
                        self.body_sender
                            .send(BlockProcessingMessage::Process(task, block_result_transmitter, virtual_state_result_transmitter))
                            .unwrap();
                    }
                },
            );

            for dep in dependent_tasks {
                let processor = self.clone();
                self.thread_pool.spawn(move || processor.queue_block(dep));
            }
        }
    }

    fn process_header(&self, task: &BlockTask) -> BlockProcessResult<BlockStatus> {
        let _prune_guard = self.pruning_lock.blocking_read();
        let header = &task.block().header;
        let status_option = self.statuses_store.read().get(header.hash).optional().unwrap();

        match status_option {
            Some(StatusInvalid) => return Err(RuleError::KnownInvalid),
            Some(StatusHeaderOnly) if !self.reachability_store.read().has(header.hash).unwrap() => {
                // Pre-staged SyncWave checkpoint header not yet in reachability tree:
                // continue through full header validation & commit to populate reachability/Ashwa stores.
            }
            Some(status) => return Ok(status),
            None => {}
        }

        // Validate the header depending on task type
        match task {
            BlockTask::Ordinary { .. } => {
                let ctx = self.validate_header(header)?;
                self.commit_header(ctx, header);
            }
            BlockTask::Trusted { .. } => {
                let ctx = self.validate_trusted_header(header)?;
                self.commit_trusted_header(ctx, header);
            }
        }

        // Report counters
        self.counters.header_counts.fetch_add(1, Ordering::Relaxed);
        self.counters.dep_counts.fetch_add(header.direct_parents().len() as u64, Ordering::Relaxed);

        Ok(StatusHeaderOnly)
    }

    /// Runs full ordinary header validation
    /// Construct the staged candidate used by the Ashwa DAA shadow engine.
    ///
    /// None means the Ashwa pipeline did not stage all mandatory metadata.
    /// Shadow calculation must never silently invent missing consensus data.
    pub(super) fn ashwa_daa_candidate(&self, ctx: &HeaderProcessingContext, header: &Header) -> Option<AshwaDaaCandidate> {
        let ashwa_data = ctx.ashwa_consensus_data.as_ref()?;
        let ordered_mergeset = ctx.ashwa_ordered_mergeset.as_ref()?;
        let metrics = ctx.ashwa_metrics.as_ref()?;

        Some(AshwaDaaCandidate {
            hash: ctx.hash,
            chain_parent: ashwa_data.chain_parent,
            ordered_mergeset: ordered_mergeset.as_ref().clone(),
            metrics: metrics.clone(),
            timestamp: header.timestamp,
            bits: header.bits,
            persisted_daa_score: None,
        })
    }

    fn validate_header(&self, header: &Arc<Header>) -> BlockProcessResult<HeaderProcessingContext> {
        let block_level = self.validate_header_in_isolation(header)?;
        self.validate_parent_relations(header)?;
        let mut ctx = self.build_processing_context(header, block_level);
        self.ashwa_consensus(&mut ctx, false)?;
        self.pre_pow_validation(&mut ctx, header)?;
        if let Err(e) = self.post_pow_validation(&mut ctx, header) {
            self.statuses_store.write().set(ctx.hash, StatusInvalid).unwrap();
            return Err(e);
        }
        Ok(ctx)
    }

    /// Runs partial header validation for trusted blocks.
    ///
    /// Trusted headers arrive exclusively from pruning proofs. They are
    /// accepted without parent-relation validation, pre-PoW validation, or
    /// post-PoW validation because the pruning proof itself is the trust
    /// anchor. Once a PoW-mined descendant chains on top of a trusted
    /// header, the ancestor is indirectly validated; trusted headers that
    /// never receive such a descendant remain unspent state and are pruned
    /// normally.
    ///
    /// Because this path skips the primary security check, every trusted
    /// header is counted. The first acceptance after startup and every
    /// ten-thousandth acceptance are logged at warn level so that accidental
    /// or excessive use of this path is visible to operators even when
    /// debug logging is disabled.
    fn validate_trusted_header(&self, header: &Arc<Header>) -> BlockProcessResult<HeaderProcessingContext> {
        use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
        static TRUSTED_HEADER_COUNT: AtomicU64 = AtomicU64::new(0);

        let count = TRUSTED_HEADER_COUNT.fetch_add(1, AtomicOrdering::Relaxed) + 1;
        if count == 1 || count % 10_000 == 0 {
            log::warn!(
                "trusted header accepted without PoW validation: hash={} daa_score={} cumulative={}",
                header.hash,
                header.daa_score,
                count
            );
        } else {
            log::trace!("trusted header accepted: hash={} cumulative={}", header.hash, count);
        }

        let block_level = self.validate_header_in_isolation(header)?;
        let mut ctx = self.build_processing_context(header, block_level);
        self.ashwa_consensus(&mut ctx, true)?;
        Ok(ctx)
    }

    fn build_processing_context(&self, header: &Arc<Header>, block_level: u8) -> HeaderProcessingContext {
        HeaderProcessingContext::new(
            header.hash,
            header.clone(),
            block_level,
            self.pruning_point_store.read().pruning_point().unwrap(),
            self.collect_known_direct_parents(header),
        )
    }

    fn collect_known_direct_parents(&self, header: &Header) -> BlockHashes {
        let relations_read = self.relations_store.read();
        Arc::new(
            header
                .direct_parents()
                .iter()
                .copied()
                // filter out parents not part of the kept contiguous Dag - which is representd by the stored relations 
                .filter(|&parent| relations_read.has(parent).unwrap())
                .collect_vec()
                // This kicks-in only for trusted blocks. If an ordinary block is 
                // missing direct parents it will fail validation.
                .push_if_empty(ORIGIN),
        )
    }

    /// Derives mandatory Ashwa consensus metadata for every accepted header.
    ///
    /// Ashwa/DAGKnight is authoritative for chain-parent selection and the
    /// canonical ordered mergeset. legacy ordering data is still computed below only
    /// for legacy consumers that have not yet been migrated in this cutover.
    /// Any Ashwa ordering/metrics error rejects the header; there is no shadow
    /// sampling and no fallback to legacy ordering consensus.
    fn ashwa_consensus(&self, ctx: &mut HeaderProcessingContext, trusted: bool) -> BlockProcessResult<()> {
        let started = std::time::Instant::now();
        let runner = &self.ashwa_shadow_runner;
        let original_parents = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        let block_consensus = if trusted {
            // A trusted header is already part of the immutable topology supplied
            // by its pruning proof. Verify its stored parent vector before deriving
            // its per-block result from its own inclusive-past DAG.
            let stored_parents = self
                .ashwa_relations_store
                .get_parents(ctx.hash)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("trusted Ashwa parent read: {error:?}")))?;
            let expected_original_parents = if ctx.hash == self.genesis.hash {
                BlockHashes::new(vec![ORIGIN])
            } else {
                BlockHashes::new(ctx.header.direct_parents().to_vec())
            };
            if stored_parents != expected_original_parents {
                return Err(RuleError::AshwaConsensusFailed(format!("trusted original-parent mismatch for {}", ctx.hash)));
            }

            // ASHWA_TRUSTED_SINGLE_PARENT_FASTPATH_V1
            //
            // stored_parents has already been checked against the block header.
            // A non-genesis block with exactly one existing original parent has
            // that parent as its exact chain parent and an empty canonical mergeset.
            let trusted_single_parent = if ctx.hash != self.genesis.hash {
                match stored_parents.as_ref().as_slice() {
                    [parent] if *parent != ORIGIN => Some(*parent),
                    _ => None,
                }
            } else {
                None
            };

            if let Some(chain_parent) = trusted_single_parent {
                let parent_exists = self
                    .ashwa_relations_store
                    .has(chain_parent)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("trusted Ashwa chain-parent lookup: {error:?}")))?;

                if !parent_exists {
                    return Err(RuleError::AshwaConsensusFailed(format!("trusted Ashwa chain parent {} is missing", chain_parent)));
                }

                crate::processes::ashwa::AshwaBlockConsensusResult { chain_parent: Some(chain_parent), ordered_mergeset: Vec::new() }
            } else {
                let mut results = runner
                    .run_with_block_consensus(&original_parents, [ctx.hash], [ctx.hash])
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("trusted ORDER-DAG: {error:?}")))?;

                results
                    .remove(&ctx.hash)
                    .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("trusted ORDER-DAG omitted block {}", ctx.hash)))?
            }
        } else {
            // ASHWA_SINGLE_PARENT_HEADER_FASTPATH_V1
            //
            // A non-genesis candidate with one accepted parent has no
            // competing parent past. Its exact chain parent is that parent,
            // and its canonical mergeset is empty.
            let direct_parents = ctx.header.direct_parents();
            let candidate_exists =
                <_ as crate::processes::ashwa::relations_loader::DagParentReader>::has(&original_parents, ctx.hash)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate DAG membership lookup: {error:?}")))?;
            let is_prestaged_sync_wave = candidate_exists
                && !self
                    .reachability_store
                    .read()
                    .has(ctx.hash)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate reachability lookup: {error:?}")))?;

            if is_prestaged_sync_wave {
                let expected_parents = if ctx.hash == self.genesis.hash {
                    BlockHashes::new(vec![ORIGIN])
                } else {
                    BlockHashes::new(direct_parents.to_vec())
                };
                let stored_parents = self
                    .ashwa_relations_store
                    .get_parents(ctx.hash)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("pre-staged Ashwa parents read: {error:?}")))?;
                if stored_parents != expected_parents {
                    return Err(RuleError::AshwaConsensusFailed(format!(
                        "pre-staged Ashwa original parents mismatch for {}",
                        ctx.hash
                    )));
                }

                if ctx.hash != self.genesis.hash && direct_parents.len() == 1 && direct_parents[0] != ORIGIN {
                    let chain_parent = direct_parents[0];
                    let parent_exists =
                        <_ as crate::processes::ashwa::relations_loader::DagParentReader>::has(&original_parents, chain_parent)
                            .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate parent lookup: {error:?}")))?;
                    if !parent_exists {
                        return Err(RuleError::AshwaConsensusFailed(format!("candidate direct parent {} is missing", chain_parent)));
                    }
                    crate::processes::ashwa::AshwaBlockConsensusResult {
                        chain_parent: Some(chain_parent),
                        ordered_mergeset: Vec::new(),
                    }
                } else {
                    let mut results = runner
                        .run_with_block_consensus(&original_parents, [ctx.hash], [ctx.hash])
                        .map_err(|error| RuleError::AshwaConsensusFailed(format!("pre-staged ORDER-DAG: {error:?}")))?;

                    results
                        .remove(&ctx.hash)
                        .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("pre-staged ORDER-DAG omitted block {}", ctx.hash)))?
                }
            } else if ctx.hash != self.genesis.hash && direct_parents.len() == 1 && direct_parents[0] != ORIGIN {
                let chain_parent = direct_parents[0];

                if candidate_exists {
                    return Err(RuleError::AshwaConsensusFailed(format!("candidate {} is already stored", ctx.hash)));
                }

                let parent_exists =
                    <_ as crate::processes::ashwa::relations_loader::DagParentReader>::has(&original_parents, chain_parent)
                        .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate parent lookup: {error:?}")))?;

                if !parent_exists {
                    return Err(RuleError::AshwaConsensusFailed(format!("candidate direct parent {} is missing", chain_parent)));
                }

                crate::processes::ashwa::AshwaBlockConsensusResult { chain_parent: Some(chain_parent), ordered_mergeset: Vec::new() }
            } else {
                // Multi-parent and genesis candidates use a deterministic dominator-anchored window.
                let t_prep = std::time::Instant::now();
                let window_anchor = if ctx.hash == self.genesis.hash {
                    ORIGIN
                } else {
                    crate::processes::ashwa::relations_loader::find_common_dominator_anchor(
                        &original_parents,
                        &*self.ashwa_metrics_store,
                        ORIGIN,
                        direct_parents.iter().copied(),
                        crate::processes::ashwa::relations_loader::ASHWA_MAX_WINDOW_BLOCKS,
                    )
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate dominator anchor: {error:?}")))?
                };
                let (prepared, use_window_runner) = if window_anchor == ORIGIN {
                    (
                        runner
                            .prepare_candidate_with_cache(&original_parents, ctx.hash, direct_parents.iter().copied())
                            .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate DAG context: {error:?}")))?,
                        None,
                    )
                } else {
                    let window_runner = AshwaShadowRunner::new_with_cache_budget(
                        window_anchor,
                        crate::processes::ashwa::relations_loader::ASHWA_MAX_WINDOW_BLOCKS,
                        crate::processes::ashwa::relations_loader::ASHWA_MAX_WINDOW_PARENT_EDGES,
                        0,
                    );
                    let prep = window_runner
                        .prepare_candidate(&original_parents, ctx.hash, direct_parents.iter().copied())
                        .map_err(|error| RuleError::AshwaConsensusFailed(format!("windowed candidate DAG context: {error:?}")))?;
                    (prep, Some(window_runner))
                };
                let prep_ms = t_prep.elapsed().as_secs_f64() * 1000.0;

                let t_ord = std::time::Instant::now();
                let ordered = match use_window_runner {
                    Some(window_runner) => window_runner.order_prepared_candidate(prepared),
                    None => runner.order_prepared_candidate(prepared),
                }
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("candidate ORDER-DAG: {error:?}")))?;
                let ord_ms = t_ord.elapsed().as_secs_f64() * 1000.0;

                log::info!(
                    "ASHWA_HDR_TIMING hash={} parents={} mergeset={} context_blocks={} prep={:.1}ms order={:.1}ms",
                    ctx.hash,
                    direct_parents.len(),
                    ordered.block_consensus.ordered_mergeset.len(),
                    ordered.context_block_count,
                    prep_ms,
                    ord_ms,
                );

                ordered.block_consensus
            }
        };

        let chain_parent = block_consensus
            .chain_parent
            .ok_or_else(|| RuleError::AshwaConsensusFailed(format!("non-root block {} has no Ashwa chain parent", ctx.hash)))?;
        if chain_parent == ORIGIN && ctx.hash != self.genesis.hash {
            return Err(RuleError::AshwaConsensusFailed(format!(
                "only the configured genesis may use ORIGIN as chain parent: {}",
                ctx.hash
            )));
        }

        // Parent and canonical mergeset metrics must already exist. A missing
        // record is treated as a bootstrap/import error, never approximated from
        // legacy ordering blue score/work.
        let chain_parent_metrics = self
            .ashwa_metrics_store
            .get_metrics(chain_parent)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("missing chain-parent metrics {chain_parent}: {error:?}")))?;

        let mut mergeset_block_works = Vec::with_capacity(block_consensus.ordered_mergeset.len());
        for merge_block in block_consensus.ordered_mergeset.iter().copied() {
            let metrics = self
                .ashwa_metrics_store
                .get_metrics(merge_block)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("missing mergeset metrics {merge_block}: {error:?}")))?;
            mergeset_block_works.push(metrics.block_work);
        }

        // Match the existing block-level work lower-bound convention. The work
        // for this block is stored separately; descendants add it exactly once.
        let metrics = if ctx.hash == self.genesis.hash {
            AshwaMetricsData::genesis()
        } else {
            let effective_block_work = calc_work(ctx.header.bits).max(level_work(ctx.block_level, self.max_block_level));
            AshwaMetricsData::derive_child(chain_parent_metrics, mergeset_block_works, effective_block_work)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa metrics overflow: {error:?}")))?
        };

        let ashwa_data = AshwaConsensusData::from_chain_parent(chain_parent);
        let ordered_mergeset = BlockHashes::new(block_consensus.ordered_mergeset);

        // Trusted/pruning-proof imports may have already populated some or all
        // of these stores. Existing values must be byte-semantically identical.
        if self
            .ashwa_consensus_store
            .has(ctx.hash)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa metadata lookup: {error:?}")))?
        {
            let stored = self
                .ashwa_consensus_store
                .get_data(ctx.hash)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa metadata read: {error:?}")))?;
            if stored != ashwa_data {
                return Err(RuleError::AshwaConsensusFailed(format!("Ashwa chain-parent mismatch for {}", ctx.hash)));
            }
        }
        if self
            .ashwa_ordered_mergeset_store
            .has(ctx.hash)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa mergeset lookup: {error:?}")))?
        {
            let stored = self
                .ashwa_ordered_mergeset_store
                .get_ordered_mergeset(ctx.hash)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa mergeset read: {error:?}")))?;
            if stored != ordered_mergeset {
                return Err(RuleError::AshwaConsensusFailed(format!("Ashwa ordered mergeset mismatch for {}", ctx.hash)));
            }
        }
        if self
            .ashwa_metrics_store
            .has(ctx.hash)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa metrics lookup: {error:?}")))?
        {
            let stored = self
                .ashwa_metrics_store
                .get_metrics(ctx.hash)
                .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa metrics read: {error:?}")))?;
            if stored != metrics {
                return Err(RuleError::AshwaConsensusFailed(format!("Ashwa metrics mismatch for {}", ctx.hash)));
            }
        }

        ctx.ashwa_consensus_data = Some(ashwa_data);
        ctx.ashwa_ordered_mergeset = Some(ordered_mergeset);
        ctx.ashwa_metrics = Some(metrics);

        log::debug!(
            "ASHWA_AUTHORITY block={} trusted={} chain_parent={} mergeset_size={} dag_score={} cumulative_work={} block_work={} elapsed_ms={}",
            ctx.hash,
            trusted,
            chain_parent,
            ctx.ashwa_ordered_mergeset.as_ref().unwrap().len(),
            metrics.dag_score,
            metrics.cumulative_work,
            metrics.block_work,
            started.elapsed().as_millis(),
        );

        let ashwa_mergeset_size = ctx.ashwa_ordered_mergeset.as_ref().map_or(0, |mergeset| mergeset.len() as u64);
        self.counters.mergeset_counts.fetch_add(ashwa_mergeset_size, Ordering::Relaxed);
        Ok(())
    }

    fn commit_header(&self, ctx: HeaderProcessingContext, _header: &Header) {
        // Create a DB batch writer
        let mut batch = WriteBatch::default();

        //
        // Append-only stores: these require no lock and hence done first in order to reduce locking time
        //

        // Persist Ashwa chain-parent, canonical ORDER-DAG mergeset and metrics
        // in the same RocksDB batch as the header and its legacy compatibility data.
        let ashwa_data = ctx.ashwa_consensus_data.expect("validated Ashwa metadata");
        let ashwa_ordered_mergeset = ctx.ashwa_ordered_mergeset.expect("validated Ashwa ordered mergeset");
        let ashwa_metrics = ctx.ashwa_metrics.expect("validated Ashwa metrics");

        // ASHWA_REACHABILITY_AUTHORITY_V2
        // Reachability's tree parent is the canonical Ashwa chain parent.
        // Genesis is attached to the synthetic ORIGIN root.
        let reachability_selected_parent = match ashwa_data.chain_parent {
            Some(parent) => parent,
            None if ctx.hash == self.genesis.hash => ORIGIN,
            None => panic!("non-genesis block {} has no Ashwa chain parent", ctx.hash),
        };

        // Reachability consumes the canonical Ashwa ORDER-DAG mergeset,
        // not legacy ordering blue/red mergeset data.
        let ashwa_reachability_mergeset = ashwa_ordered_mergeset.clone();

        // Ashwa cumulative work includes this block's own work.
        let ashwa_total_work = ashwa_metrics.total_work_including_self().expect("Ashwa total work overflow for newly accepted block");
        self.ashwa_consensus_store.insert_batch(&mut batch, ctx.hash, ashwa_data).unwrap();
        self.ashwa_ordered_mergeset_store.insert_batch(&mut batch, ctx.hash, ashwa_ordered_mergeset).unwrap();
        self.ashwa_metrics_store.insert_batch(&mut batch, ctx.hash, ashwa_metrics).unwrap();

        // Preserve the original direct-parent topology before pruning can mutate relations.
        let ashwa_original_parents = if ctx.hash == self.genesis.hash {
            BlockHashes::new(vec![ORIGIN])
        } else {
            BlockHashes::new(ctx.header.direct_parents().to_vec())
        };
        if self.ashwa_relations_store.has(ctx.hash).unwrap() {
            assert_eq!(
                self.ashwa_relations_store.get_parents(ctx.hash).unwrap(),
                ashwa_original_parents,
                "Pre-staged Ashwa original parents mismatch for {}",
                ctx.hash
            );
        } else {
            self.ashwa_relations_store.insert_batch(&mut batch, ctx.hash, ashwa_original_parents).unwrap();
        }

        self.daa_excluded_store.insert_batch(&mut batch, ctx.hash, Arc::new(ctx.mergeset_non_daa.unwrap())).unwrap();
        if !self.headers_store.has(ctx.hash).unwrap() {
            self.headers_store.insert_batch(&mut batch, ctx.hash, ctx.header, ctx.block_level).unwrap();
        }
        self.depth_store.insert_batch(&mut batch, ctx.hash, ctx.merge_depth_root.unwrap(), ctx.finality_point.unwrap()).unwrap();

        //
        // Reachability and header chain stores
        //

        // Create staging reachability store. We use an upgradable read here to avoid concurrent
        // staging reachability operations. PERF: we assume that reachability processing time << header processing
        // time, and thus serializing this part will do no harm. However this should be benchmarked. The
        // alternative is to create a separate ReachabilityProcessor and to manage things more tightly.
        let mut staging = StagingReachabilityStore::new(self.reachability_store.upgradable_read());

        // ASHWA_REACHABILITY_AUTHORITY_V2
        // Insert this block under the Ashwa chain parent and include its
        // canonical ORDER-DAG mergeset in the reachability tree.
        let mut reachability_mergeset = ashwa_reachability_mergeset.iter().copied();

        reachability::add_block(&mut staging, ctx.hash, reachability_selected_parent, &mut reachability_mergeset).unwrap();

        // Non-append only stores need to use write locks.
        // Note we need to keep the lock write guards until the batch is written.
        let mut hst_write = self.headers_selected_tip_store.write();
        let prev_hst = hst_write.get().unwrap();

        // The previous selected-tip record stores the sortable work value.
        // Re-read its actual Ashwa total work so old blue-work values are
        // never compared against new Ashwa work values.
        let prev_ashwa_total_work = self
            .ashwa_metrics_store
            .get_metrics(prev_hst.hash)
            .expect("Ashwa metrics missing for previous header selected tip")
            .total_work_including_self()
            .expect("Ashwa total work overflow for previous header selected tip");

        let current_ashwa_sortable = SortableBlock::new(ctx.hash, ashwa_total_work);
        let previous_ashwa_sortable = SortableBlock::new(prev_hst.hash, prev_ashwa_total_work);

        if current_ashwa_sortable > previous_ashwa_sortable
            && reachability::is_chain_ancestor_of(&staging, ctx.pruning_point, ctx.hash).unwrap()
        {
            // Hint reachability about the Ashwa-work selected tip.
            reachability::hint_virtual_selected_parent(&mut staging, ctx.hash).unwrap();
            hst_write.set_batch(&mut batch, current_ashwa_sortable).unwrap();
        }

        //
        // Relations and statuses
        //

        let mut relations_write = self.relations_store.write();
        relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents.clone()).unwrap();

        // Write reachability relations. These relations are only needed during header pruning
        let mut reachability_relations_write = self.reachability_relations_store.write();
        reachability_relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents).unwrap();

        let statuses_write = self.statuses_store.set_batch(&mut batch, ctx.hash, StatusHeaderOnly).unwrap();

        // Write reachability data. Only at this brief moment the reachability store is locked for reads.
        // We take special care for this since reachability read queries are used throughout the system frequently.
        // Note we hold the lock until the batch is written
        let reachability_write = staging.commit(&mut batch).unwrap();

        // Flush the batch to the DB
        self.db.write(batch).unwrap();

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(reachability_write);
        drop(statuses_write);
        drop(reachability_relations_write);
        drop(relations_write);
        drop(hst_write);
    }

    fn commit_trusted_header(&self, ctx: HeaderProcessingContext, _header: &Header) {
        // Create a DB batch writer
        let mut batch = WriteBatch::default();

        // This data might have been already written when applying the pruning proof.

        // Trusted headers may already have been imported by a pruning proof.
        // Preserve original parents and reject inconsistent duplicate records.
        let original_parents = if ctx.hash == self.genesis.hash {
            BlockHashes::new(vec![ORIGIN])
        } else {
            BlockHashes::new(ctx.header.direct_parents().to_vec())
        };
        if self.ashwa_relations_store.has(ctx.hash).unwrap() {
            let stored = self.ashwa_relations_store.get_parents(ctx.hash).unwrap();
            assert_eq!(stored, original_parents, "Trusted Ashwa parent record mismatch");
        } else {
            self.ashwa_relations_store.insert_batch(&mut batch, ctx.hash, original_parents).unwrap();
        }

        let ashwa_data = ctx.ashwa_consensus_data.expect("validated trusted Ashwa metadata");
        let ordered_mergeset = ctx.ashwa_ordered_mergeset.expect("validated trusted Ashwa ordered mergeset");
        let metrics = ctx.ashwa_metrics.expect("validated trusted Ashwa metrics");

        if self.ashwa_consensus_store.has(ctx.hash).unwrap() {
            assert_eq!(self.ashwa_consensus_store.get_data(ctx.hash).unwrap(), ashwa_data, "Trusted Ashwa metadata mismatch");
        } else {
            self.ashwa_consensus_store.insert_batch(&mut batch, ctx.hash, ashwa_data).unwrap();
        }

        if self.ashwa_ordered_mergeset_store.has(ctx.hash).unwrap() {
            assert_eq!(
                self.ashwa_ordered_mergeset_store.get_ordered_mergeset(ctx.hash).unwrap(),
                ordered_mergeset,
                "Trusted Ashwa ordered mergeset mismatch"
            );
        } else {
            self.ashwa_ordered_mergeset_store.insert_batch(&mut batch, ctx.hash, ordered_mergeset).unwrap();
        }

        if self.ashwa_metrics_store.has(ctx.hash).unwrap() {
            assert_eq!(self.ashwa_metrics_store.get_metrics(ctx.hash).unwrap(), metrics, "Trusted Ashwa metrics mismatch");
        } else {
            self.ashwa_metrics_store.insert_batch(&mut batch, ctx.hash, metrics).unwrap();
        }

        let mut relations_write = self.relations_store.write();
        relations_write.insert_batch(&mut batch, ctx.hash, ctx.known_direct_parents).idempotent().unwrap();

        let statuses_write = self.statuses_store.set_batch(&mut batch, ctx.hash, StatusHeaderOnly).unwrap();

        // Flush the batch to the DB
        self.db.write(batch).unwrap();

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(statuses_write);
        drop(relations_write);
    }

    pub fn process_genesis(&self) {
        // Init headers selected tip and selected chain stores
        let mut batch = WriteBatch::default();
        let mut hst_write = self.headers_selected_tip_store.write();
        hst_write.set_batch(&mut batch, SortableBlock::new(self.genesis.hash, 0.into())).unwrap();
        self.db.write(batch).unwrap();
        drop(hst_write);

        // Write the genesis header
        let mut genesis_header: Header = (&self.genesis).into();
        // Force the provided genesis hash. Important for some tests which manually modify the genesis hash.
        // Note that for official nets (mainnet, testnet etc) they are guaranteed to be equal as enforced by a test in genesis.rs
        genesis_header.hash = self.genesis.hash;
        let genesis_header = Arc::new(genesis_header);

        let mut ctx = HeaderProcessingContext::new(
            self.genesis.hash,
            genesis_header.clone(),
            self.max_block_level,
            self.genesis.hash,
            BlockHashes::new(vec![ORIGIN]),
        );
        // The actual genesis header is a child of the synthetic ORIGIN root.
        ctx.ashwa_consensus_data = Some(AshwaConsensusData::from_chain_parent(ORIGIN));
        ctx.ashwa_ordered_mergeset = Some(BlockHashes::new(vec![]));
        ctx.ashwa_metrics = Some(AshwaMetricsData::genesis());
        ctx.mergeset_non_daa = Some(Default::default());
        ctx.merge_depth_root = Some(ORIGIN);
        ctx.finality_point = Some(ORIGIN);

        self.commit_header(ctx, &genesis_header);
    }

    pub fn init(&self) {
        let mut batch = WriteBatch::default();
        let mut has_writes = false;

        // Preserve the existing legacy ORIGIN initialization.
        let mut relations_write = self.relations_store.write();
        let legacy_origin_exists = relations_write.has(ORIGIN).unwrap();

        if !legacy_origin_exists {
            relations_write.insert_batch(&mut batch, ORIGIN, BlockHashes::new(vec![])).unwrap();
            has_writes = true;
        }

        // Initialize Ashwa's immutable original-parent topology.
        // An existing ORIGIN record must always have an empty parent list.
        if self.ashwa_relations_store.has(ORIGIN).unwrap() {
            let origin_parents = self.ashwa_relations_store.get_parents(ORIGIN).unwrap();

            assert!(origin_parents.is_empty(), "Ashwa ORIGIN must not have original parents");
        } else {
            self.ashwa_relations_store.insert_batch(&mut batch, ORIGIN, BlockHashes::new(vec![])).unwrap();

            has_writes = true;
        }

        // Initialize Ashwa's canonical root metadata.
        let ashwa_origin_data = AshwaConsensusData::genesis();

        if self.ashwa_consensus_store.has(ORIGIN).unwrap() {
            let stored = self.ashwa_consensus_store.get_data(ORIGIN).unwrap();

            assert_eq!(stored, ashwa_origin_data, "Stored Ashwa ORIGIN metadata is inconsistent");
        } else {
            self.ashwa_consensus_store.insert_batch(&mut batch, ORIGIN, ashwa_origin_data).unwrap();

            has_writes = true;
        }

        // ORIGIN is the unique Ashwa root and therefore has no mergeset.
        let origin_ordered_mergeset = BlockHashes::new(vec![]);

        if self.ashwa_ordered_mergeset_store.has(ORIGIN).unwrap() {
            let stored = self.ashwa_ordered_mergeset_store.get_ordered_mergeset(ORIGIN).unwrap();

            assert_eq!(stored, origin_ordered_mergeset, "Stored Ashwa ORIGIN ordered mergeset must be empty");
        } else {
            self.ashwa_ordered_mergeset_store.insert_batch(&mut batch, ORIGIN, origin_ordered_mergeset).unwrap();

            has_writes = true;
        }

        // Ashwa ORIGIN has no real blocks in its past and contributes zero work.
        let ashwa_origin_metrics = AshwaMetricsData::origin();
        if self.ashwa_metrics_store.has(ORIGIN).unwrap() {
            let stored = self.ashwa_metrics_store.get_metrics(ORIGIN).unwrap();
            assert_eq!(stored, ashwa_origin_metrics, "Stored Ashwa ORIGIN metrics are inconsistent");
        } else {
            self.ashwa_metrics_store.insert_batch(&mut batch, ORIGIN, ashwa_origin_metrics).unwrap();
            has_writes = true;
        }

        // Only initialize the selected tip on a genuinely fresh legacy database.
        // Never reset an existing node's selected tip during Ashwa bootstrap.
        let mut hst_write = if !legacy_origin_exists { Some(self.headers_selected_tip_store.write()) } else { None };

        if let Some(ref mut hst) = hst_write {
            hst.set_batch(&mut batch, SortableBlock::new(ORIGIN, 0.into())).unwrap();
            has_writes = true;
        }

        // All missing ORIGIN records are committed atomically.
        if has_writes {
            self.db.write(batch).unwrap();
        }

        drop(hst_write);
        drop(relations_write);
    }
}
