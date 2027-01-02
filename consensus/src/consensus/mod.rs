use crate::model::stores::ashwa_consensus::AshwaConsensusStoreReader as _;
use crate::model::stores::ashwa_metrics::AshwaMetricsStoreReader as _;
pub mod cache_policy_builder;
pub mod ctl;
pub mod factory;
pub mod services;
pub mod storage;
pub mod test_consensus;
use crate::model::stores::account_store::AccountStoreReader;
use crate::model::stores::did_states::DidStatesStoreReader;
use crate::model::stores::smt_nodes::DbSmtNodeStoreBase;
use crate::pipeline::virtual_processor::did_changes::did_key_hash;
use sahyadri_consensus_core::api::BlockProof;
use sahyadri_smt;

use crate::model::stores::ashwa_ordered_mergeset::AshwaOrderedMergesetStoreReader as _;
use crate::{
    config::Config,
    errors::{BlockProcessResult, RuleError},
    model::{
        services::reachability::ReachabilityService,
        stores::{
            DB,
            acceptance_data::AcceptanceDataStoreReader,
            block_transactions::BlockTransactionsStoreReader,
            headers::{CompactHeaderData, HeaderStoreReader},
            headers_selected_tip::HeadersSelectedTipStoreReader,
            past_pruning_points::PastPruningPointsStoreReader,
            pruning::PruningStoreReader,
            relations::RelationsStoreReader,
            selected_chain::SelectedChainStore,
            statuses::StatusesStoreReader,
            tips::{TipsStore, TipsStoreReader},
            virtual_state::{AshwaVirtualStateData, VirtualState},
        },
    },
    pipeline::{
        ProcessingCounters,
        body_processor::BlockBodyProcessor,
        deps_manager::{BlockProcessingMessage, BlockResultSender, BlockTask, VirtualStateProcessingMessage},
        header_processor::HeaderProcessor,
        pruning_processor::processor::{PruningProcessingMessage, PruningProcessor},
        virtual_processor::{VirtualStateProcessor, errors::PruningImportResult},
    },
};
use sahyadri_consensus_core::{
    BlockHashSet, BlueWorkType, ChainPath,
    acceptance_data::{AcceptanceData, MergesetBlockAcceptanceData},
    api::{
        BlockValidationFutures, ConsensusApi, ConsensusStats,
        args::{TransactionValidationArgs, TransactionValidationBatchArgs},
        stats::BlockCount,
    },
    block::{Block, BlockTemplate, TemplateBuildMode, TemplateTransactionSelector, VirtualStateApproxId},
    blockhash::{BlockHashExtensions, ORIGIN},
    blockstatus::BlockStatus,
    coinbase::MinerData,
    daa_score_timestamp::DaaScoreTimestamp,
    errors::{
        coinbase::CoinbaseResult,
        consensus::{ConsensusError, ConsensusResult},
        difficulty::DifficultyError,
        pruning::PruningImportError,
        tx::TxResult,
    },
    header::Header,
    mass::{ContextualMasses, NonContextualMasses},
    merkle::calc_hash_merkle_root,
    mining_rules::MiningRules,
    pruning::{PruningPointProof, PruningPointTrustedData, PruningPointsList, PruningProofMetadata},
    trusted::{ExternalSahyadriConsensusData, TrustedBlock},
    tx::{
        MutableTransaction, RegistryRef, RegistryUnit, Transaction, TransactionId, TransactionIndexType, TransactionQueryResult,
        TransactionType,
    },
};
use sahyadri_consensus_notify::root::ConsensusNotificationRoot;

use crossbeam_channel::{
    Receiver as CrossbeamReceiver, Sender as CrossbeamSender, bounded as bounded_crossbeam, unbounded as unbounded_crossbeam,
};
use itertools::Itertools;
use sahyadri_consensusmanager::{SessionLock, SessionReadGuard};

use rocksdb::WriteBatch;
use sahyadri_core::info;
use sahyadri_database::prelude::StoreResultExt;
use sahyadri_hashes::Hash;
use sahyadri_muhash::MuHash;
use sahyadri_txscript::caches::TxScriptCacheCounters;
use sahyadri_utils::arc::ArcExtensions;

use std::{
    cmp,
    collections::{HashSet, VecDeque},
    future::Future,
    iter::once,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
};

use crate::model::stores::account_roots::AccountRootsStoreReader;
use sahyadri_consensus_core::model::proof::AccountProof;
use sahyadri_consensus_core::tx::ScriptPublicKey;
use sahyadri_smt::H256;

use tokio::sync::oneshot;

use self::{services::ConsensusServices, storage::ConsensusStorage};

use crate::model::stores::selected_chain::SelectedChainStoreReader;

pub struct Consensus {
    // DB
    db: Arc<DB>,

    // Channels
    block_sender: CrossbeamSender<BlockProcessingMessage>,

    // Processors
    pub(super) header_processor: Arc<HeaderProcessor>,
    pub(super) body_processor: Arc<BlockBodyProcessor>,
    pub(super) virtual_processor: Arc<VirtualStateProcessor>,
    pub(super) pruning_processor: Arc<PruningProcessor>,

    // Storage
    pub(super) storage: Arc<ConsensusStorage>,

    // Services and managers
    pub(super) services: Arc<ConsensusServices>,

    // Pruning lock
    pruning_lock: SessionLock,

    // Notification management
    notification_root: Arc<ConsensusNotificationRoot>,

    // Counters
    counters: Arc<ProcessingCounters>,

    // Config
    config: Arc<Config>,

    // Other
    creation_timestamp: u64,

    // Signals
    is_consensus_exiting: Arc<AtomicBool>,
}

impl Deref for Consensus {
    type Target = ConsensusStorage;

    fn deref(&self) -> &Self::Target {
        &self.storage
    }
}

impl Consensus {
    pub fn new(
        db: Arc<DB>,
        config: Arc<Config>,
        pruning_lock: SessionLock,
        notification_root: Arc<ConsensusNotificationRoot>,
        counters: Arc<ProcessingCounters>,
        tx_script_cache_counters: Arc<TxScriptCacheCounters>,
        creation_timestamp: u64,
        mining_rules: Arc<MiningRules>,
    ) -> Self {
        let params = &config.params;
        let perf_params = &config.perf;
        let is_consensus_exiting: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));

        //
        // Storage layer
        //

        let storage = ConsensusStorage::new(db.clone(), config.clone());

        //
        // Services and managers
        //

        let services = ConsensusServices::new(
            db.clone(),
            storage.clone(),
            config.clone(),
            tx_script_cache_counters,
            is_consensus_exiting.clone(),
        );

        //
        // Processor channels
        //

        let (sender, receiver): (CrossbeamSender<BlockProcessingMessage>, CrossbeamReceiver<BlockProcessingMessage>) =
            unbounded_crossbeam();
        let (body_sender, body_receiver): (CrossbeamSender<BlockProcessingMessage>, CrossbeamReceiver<BlockProcessingMessage>) =
            unbounded_crossbeam();
        let (virtual_sender, virtual_receiver): (
            CrossbeamSender<VirtualStateProcessingMessage>,
            CrossbeamReceiver<VirtualStateProcessingMessage>,
        ) = unbounded_crossbeam();
        let (pruning_sender, pruning_receiver): (
            CrossbeamSender<PruningProcessingMessage>,
            CrossbeamReceiver<PruningProcessingMessage>,
        ) = bounded_crossbeam(2);

        //
        // Thread-pools
        //

        // Pool for header and body processors
        let block_processors_pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(perf_params.block_processors_num_threads)
                .thread_name(|i| format!("block-pool-{i}"))
                .build()
                .unwrap(),
        );
        // We need a dedicated thread-pool for the virtual processor to avoid possible deadlocks probably caused by the
        // combined usage of `par_iter` (in virtual processor) and `rayon::spawn` (in header/body processors).
        // See for instance https://github.com/rayon-rs/rayon/issues/690
        let virtual_pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(perf_params.virtual_processor_num_threads)
                .thread_name(|i| format!("virtual-pool-{i}"))
                .build()
                .unwrap(),
        );

        //
        // Pipeline processors
        //

        let header_processor = Arc::new(HeaderProcessor::new(
            receiver,
            body_sender,
            block_processors_pool.clone(),
            params,
            db.clone(),
            &storage,
            &services,
            pruning_lock.clone(),
            counters.clone(),
        ));

        let body_processor = Arc::new(BlockBodyProcessor::new(
            body_receiver,
            virtual_sender,
            block_processors_pool,
            params,
            db.clone(),
            &storage,
            &services,
            pruning_lock.clone(),
            notification_root.clone(),
            counters.clone(),
        ));

        let virtual_processor = Arc::new(VirtualStateProcessor::new(
            virtual_receiver,
            pruning_sender,
            pruning_receiver.clone(),
            virtual_pool,
            params,
            db.clone(),
            &storage,
            &services,
            pruning_lock.clone(),
            notification_root.clone(),
            counters.clone(),
            mining_rules,
            config.enable_saras_tx,
        ));

        let pruning_processor = Arc::new(PruningProcessor::new(
            pruning_receiver,
            db.clone(),
            &storage,
            &services,
            pruning_lock.clone(),
            config.clone(),
            is_consensus_exiting.clone(),
        ));

        // Initialize legacy and Ashwa relation roots before migrating
        // persisted virtual metadata. In particular, Ashwa ORIGIN
        // topology and metrics must exist before candidate ordering.
        header_processor.init();

        // Rewrite the persisted virtual consensus slot from canonical
        // Ashwa metadata before virtual initialization or worker startup.
        virtual_processor.migrate_persisted_virtual_state_metadata();

        // Ensure that some pruning point is registered.
        virtual_processor.init();

        // Ensure that genesis was processed
        if config.process_genesis {
            header_processor.process_genesis();
            body_processor.process_genesis();
            virtual_processor.process_genesis();
        }

        let this = Self {
            db,
            block_sender: sender,
            header_processor,
            body_processor,
            virtual_processor,
            pruning_processor,
            storage,
            services,
            pruning_lock,
            notification_root,
            counters,
            config,
            creation_timestamp,
            is_consensus_exiting,
        };

        // Run database upgrades if any
        this.run_database_upgrades();

        this
    }

    /// A procedure for calling database upgrades which are self-contained (i.e., do not require knowing the DB version)
    fn run_database_upgrades(&self) {
        // Upgrade to initialize the new retention root field correctly
        self.retention_root_database_upgrade();
        self.consensus_transitional_flags_upgrade();
    }

    fn retention_root_database_upgrade(&self) {
        let mut pruning_point_store = self.pruning_point_store.write();
        if pruning_point_store.retention_period_root().optional().unwrap().is_none() {
            let mut batch = rocksdb::WriteBatch::default();
            if self.config.is_archival {
                // The retention checkpoint is what was previously known as history root
                let retention_checkpoint = pruning_point_store.retention_checkpoint().unwrap();
                pruning_point_store.set_retention_period_root(&mut batch, retention_checkpoint).unwrap();
            } else {
                // For non-archival nodes the retention root was the pruning point
                let pruning_point = pruning_point_store.pruning_point().unwrap();
                pruning_point_store.set_retention_period_root(&mut batch, pruning_point).unwrap();
            }
            self.db.write(batch).unwrap();
        }
    }

    fn consensus_transitional_flags_upgrade(&self) {
        // Write the defaults to the internal storage so they will remain in cache
        // *For a new staging consensus these flags will be updated again explicitly*
        let mut batch = rocksdb::WriteBatch::default();
        let mut pruning_meta_write = self.storage.pruning_meta_stores.write();
        if pruning_meta_write.is_anticone_fully_synced() {
            pruning_meta_write.set_body_missing_anticone(&mut batch, vec![]).unwrap();
        }
        if pruning_meta_write.pruning_registry_unitset_stable_flag() {
            pruning_meta_write.set_pruning_registry_stable_flag(&mut batch, true).unwrap();
        }
        self.db.write(batch).unwrap();
    }

    pub fn run_processors(&self) -> Vec<JoinHandle<()>> {
        // Spawn the asynchronous processors.
        let header_processor = self.header_processor.clone();
        let body_processor = self.body_processor.clone();
        let virtual_processor = self.virtual_processor.clone();
        let pruning_processor = self.pruning_processor.clone();

        vec![
            thread::Builder::new().name("header-processor".to_string()).spawn(move || header_processor.worker()).unwrap(),
            thread::Builder::new().name("body-processor".to_string()).spawn(move || body_processor.worker()).unwrap(),
            thread::Builder::new().name("virtual-processor".to_string()).spawn(move || virtual_processor.worker()).unwrap(),
            thread::Builder::new().name("pruning-processor".to_string()).spawn(move || pruning_processor.worker()).unwrap(),
        ]
    }

    /// Acquires a consensus session, blocking data-pruning from occurring until released
    pub fn acquire_session(&self) -> SessionReadGuard<'_> {
        self.pruning_lock.blocking_read()
    }

    fn validate_and_insert_block_impl(
        &self,
        task: BlockTask,
    ) -> (
        impl Future<Output = BlockProcessResult<BlockStatus>> + 'static,
        impl Future<Output = BlockProcessResult<BlockStatus>> + 'static,
    ) {
        let (btx, brx): (BlockResultSender, _) = oneshot::channel();
        let (vtx, vrx): (BlockResultSender, _) = oneshot::channel();
        self.block_sender.send(BlockProcessingMessage::Process(task, btx, vtx)).unwrap();
        self.counters.blocks_submitted.fetch_add(1, Ordering::Relaxed);
        (async { brx.await.unwrap() }, async { vrx.await.unwrap() })
    }

    pub fn body_tips(&self) -> BlockHashSet {
        self.body_tips_store.read().get().unwrap().read().clone()
    }

    pub fn block_status(&self, hash: Hash) -> BlockStatus {
        self.statuses_store.read().get(hash).unwrap()
    }

    pub fn session_lock(&self) -> SessionLock {
        self.pruning_lock.clone()
    }

    pub fn notification_root(&self) -> Arc<ConsensusNotificationRoot> {
        self.notification_root.clone()
    }

    pub fn processing_counters(&self) -> &Arc<ProcessingCounters> {
        &self.counters
    }

    pub fn signal_exit(&self) {
        self.is_consensus_exiting.store(true, Ordering::Relaxed);
        self.block_sender.send(BlockProcessingMessage::Exit).unwrap();
    }

    pub fn shutdown(&self, wait_handles: Vec<JoinHandle<()>>) {
        self.signal_exit();
        // Wait for async consensus processors to exit
        for handle in wait_handles {
            handle.join().unwrap();
        }
    }

    /// Validates that a valid block *header* exists for `hash`
    fn validate_block_exists(&self, hash: Hash) -> Result<(), ConsensusError> {
        if match self.statuses_store.read().get(hash).optional().unwrap() {
            Some(status) => status.is_valid(),
            None => false,
        } {
            Ok(())
        } else {
            Err(ConsensusError::HeaderNotFound(hash))
        }
    }

    fn estimate_network_hashes_per_second_impl(&self, start_hash: Hash, window_size: usize) -> ConsensusResult<u64> {
        // ASHWA_CHAIN_HASHRATE_V1: chain work / time over the last `window_size` selected-chain blocks.
        let genesis_hash = self.services.depth_manager.genesis_hash();
        self.services.ashwa_daa_engine.estimate_network_hashes_per_second_from_chain(start_hash, window_size, genesis_hash).map_err(
            |error| match error {
                crate::processes::ashwa::daa::AshwaDaaError::InsufficientDaaWindowSize(size)
                | crate::processes::ashwa::daa::AshwaDaaError::HashrateWindowTooSmall(size) => {
                    ConsensusError::DifficultyError(DifficultyError::InsufficientWindowData(size))
                }
                other => panic!("unexpected Ashwa hashrate error: {other}"),
            },
        )
    }

    fn pruning_point_compact_headers(&self) -> Vec<(Hash, CompactHeaderData)> {
        // PRUNE SAFETY: index is monotonic and past pruning point headers are expected permanently
        let (pruning_point, pruning_index) = self.pruning_point_store.read().pruning_point_and_index().unwrap();
        (0..pruning_index)
            .map(|index| self.past_pruning_points_store.get(index).unwrap())
            .chain(once(pruning_point))
            .map(|hash| (hash, self.headers_store.get_compact_header_data(hash).unwrap()))
            .collect_vec()
    }

    /// See: intrusive_pruning_point_update implementation below for details
    pub fn intrusive_pruning_point_store_writes(
        &self,
        new_pruning_point: Hash,
        syncer_sink: Hash,
        pruning_points_to_add: VecDeque<Hash>,
    ) -> ConsensusResult<()> {
        let mut batch = WriteBatch::default();
        let mut pruning_point_write = self.pruning_point_store.write();
        let old_pp_index = pruning_point_write.pruning_point_index().unwrap();
        let retention_period_root = pruning_point_write.retention_period_root().unwrap();

        let new_pp_index = old_pp_index + pruning_points_to_add.len() as u64;
        pruning_point_write.set_batch(&mut batch, new_pruning_point, new_pp_index).unwrap();
        for (i, &past_pp) in pruning_points_to_add.iter().rev().enumerate() {
            self.past_pruning_points_store.insert_batch(&mut batch, old_pp_index + i as u64 + 1, past_pp).unwrap();
        }

        // For archival nodes, keep the retention root in place
        if !self.config.is_archival {
            let adjusted_retention_period_root =
                self.pruning_processor.advance_retention_period_root(retention_period_root, new_pruning_point);
            pruning_point_write.set_retention_period_root(&mut batch, adjusted_retention_period_root).unwrap();
        }

        // Update virtual state based to the new pruning point
        // Updating of the registry_unitset is done separately as it requires downloading the new registry_unitset in its entirety.
        let virtual_parents = vec![new_pruning_point];
        let virtual_metrics = self.ashwa_metrics_store.get_metrics(new_pruning_point).unwrap();
        let virtual_state = Arc::new(VirtualState {
            parents: virtual_parents.clone(),
            ashwa_consensus_data: AshwaVirtualStateData::from_ashwa(
                virtual_metrics.dag_score.checked_add(1).expect("Ashwa virtual DAG score overflow during IBD bootstrap"),
                virtual_metrics.cumulative_work,
                new_pruning_point,
                Vec::new(),
            ),
            ..VirtualState::default()
        });
        self.virtual_stores.write().state.set_batch(&mut batch, virtual_state).unwrap();
        // Remove old body tips and insert pruning point as the current tip
        self.body_tips_store.write().delete_all_tips(&mut batch).unwrap();
        self.body_tips_store.write().init_batch(&mut batch, &virtual_parents).unwrap();
        // Update selected_chain
        self.selected_chain_store.write().init_with_pruning_point(&mut batch, new_pruning_point).unwrap();
        // It is important to set this flag to false together with writing the batch, in case the node crashes suddenly before syncing of new registry_unit starts
        self.pruning_meta_stores.write().set_pruning_registry_stable_flag(&mut batch, false).unwrap();
        // Store the currently bodyless anticone from the POV of the syncer, for trusted body validation at a later stage.
        let mut anticone = self.services.dag_traversal_manager.anticone(new_pruning_point, [syncer_sink].into_iter(), None)?;
        // Add the pruning point itself which is also missing a body
        anticone.push(new_pruning_point);
        self.pruning_meta_stores.write().set_body_missing_anticone(&mut batch, anticone).unwrap();
        self.db.write(batch).unwrap();
        drop(pruning_point_write);
        Ok(())
    }

    /// Verify that the new pruning point can be safely imported
    /// and return all new pruning point on path to it that needs to be updated in consensus
    fn get_and_verify_path_to_new_pruning_point(&self, new_pruning_point: Hash, syncer_sink: Hash) -> ConsensusResult<VecDeque<Hash>> {
        // Let B.sp denote the selected parent of a block B, let f be the finality depth, and let p be the pruning depth.
        // The new pruning point P can be "finalized" into consensus if:
        // 1) P satisfies P.blue_score>Nf and selected_parent(P).blue_score<=NF
        // where N is some integer (i.e. it is a valid pruning point based on score)
        if !self
            .services
            .pruning_point_manager
            .is_pruning_sample(new_pruning_point)
            .map_err(|error| ConsensusError::GeneralOwned(format!("Ashwa pruning-sample validation failed: {error}")))?
        {
            return Err(ConsensusError::General("the alleged pruning point is not an Ashwa pruning sample"));
        }

        // The candidate must be at pruning depth and lie on the syncer's
        // canonical Ashwa chain-parent path.
        if !self.services.pruning_point_manager.is_valid_pruning_point(new_pruning_point, syncer_sink) {
            return Err(ConsensusError::General("declared pruning point fails Ashwa ancestry or depth validation"));
        }

        info!("Setting {new_pruning_point} as the pruning point");
        // 4) The pruning points declared on headers on that path must be consistent with those already known by the node:
        let pruning_point_read = self.pruning_point_store.read();
        let old_pruning_point = pruning_point_read.pruning_point().unwrap();

        // Note that the function below also updates the pruning samples,
        // and implicitly confirms any pruning point pointed at en route to virtual is a pruning sample.
        // it is emphasized that updating pruning samples for individual blocks is not harmful
        // even if the verification ultimately does not succeed.
        let mut pruning_points_to_add =
            self.services.pruning_point_manager.pruning_points_on_path_to_syncer_sink(old_pruning_point, syncer_sink).map_err(
                |e: PruningImportError| {
                    ConsensusError::GeneralOwned(format!("pruning points en route to syncer sink do not form a valid chain: {}", e))
                },
            )?;
        // next we filter the returned list so it contains only the pruning point that must be introduced to consensus

        // Remove the excess pruning points before the old pruning point
        while let Some(past_pp) = pruning_points_to_add.pop_back() {
            if past_pp == old_pruning_point {
                break;
            }
        }
        if pruning_points_to_add.is_empty() {
            return Err(ConsensusError::General("old pruning points is inconsistent with synced headers"));
        }
        // Remove the excess pruning points beyond the new pruning_point
        while let Some(&future_pp) = pruning_points_to_add.front() {
            if future_pp == new_pruning_point {
                break;
            }
            // Here we only pop_front after checking as we want the new pruning_point to stay in the list
            pruning_points_to_add.pop_front();
        }
        if pruning_points_to_add.is_empty() {
            return Err(ConsensusError::General("new pruning point is inconsistent with synced headers"));
        }
        Ok(pruning_points_to_add)
    }
}

impl Consensus {
    pub fn export_sync_wave(
        &self,
        block_hash: Hash,
    ) -> Result<sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot, sahyadri_consensus_core::model::sync_wave::SyncWaveError>
    {
        use crate::model::sync_wave::SyncWaveExporter;

        let exporter = SyncWaveExporter::new(
            self.storage.smt_nodes_store.clone(),
            self.storage.account_states_store.clone(),
            self.storage.account_store.clone(),
            self.storage.did_states_store.clone(),
            self.storage.account_roots_store.clone(),
            self.storage.headers_store.clone(),
        );
        let cp = self
            .virtual_processor
            .dhara_pose_sync_wave_checkpoint_for_block(block_hash)
            .ok_or_else(|| {
                sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                    "DHARA PoF checkpoint missing or pruned for block {block_hash}"
                ))
            })?;
        let mut snapshot = exporter.export(cp.block_hash)?;
        let wire = bincode::serialize(&cp).map_err(|e| {
            sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                "failed to serialize DHARA PoF checkpoint for block {block_hash}: {e}"
            ))
        })?;
        snapshot.metadata.chain_proof_wire = Some(wire);
        Ok(snapshot)
    }

    /// Load a SyncWave snapshot into local stores.
    ///
    /// Assumes the caller has already verified the snapshot
    /// (`SyncWaveExporter::verify`). Idempotent content-addressed writes.
    pub fn load_sync_wave(
        &self,
        snapshot: &sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot,
    ) -> Result<(), sahyadri_consensus_core::model::sync_wave::SyncWaveError> {
        use crate::model::stores::headers::HeaderStoreReader;
        use crate::model::sync_wave::SyncWaveExporter;
        // Defense-in-depth: always verify SMT, accounts, DIDs, and DHARA PoF wire before writing to disk.
        SyncWaveExporter::verify(snapshot)?;

        let exporter = SyncWaveExporter::new(
            self.storage.smt_nodes_store.clone(),
            self.storage.account_states_store.clone(),
            self.storage.account_store.clone(),
            self.storage.did_states_store.clone(),
            self.storage.account_roots_store.clone(),
            self.storage.headers_store.clone(),
        );

        // If the PoW-verified header is already present locally, bind snapshot root & height to it.
        let local_header = self.storage.headers_store.get_header(snapshot.metadata.block_hash).ok();
        if let Some(ref header) = local_header {
            if header.account_commitment != snapshot.metadata.account_root {
                return Err(sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                    "snapshot account_root {} != PoW header account_commitment {}",
                    snapshot.metadata.account_root, header.account_commitment
                )));
            }
            if header.blue_score != snapshot.metadata.block_height {
                return Err(sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                    "snapshot block_height {} != PoW header blue_score {}",
                    snapshot.metadata.block_height, header.blue_score
                )));
            }
        }

        // Validate DHARA PoF checkpoint binding BEFORE writing any snapshot state to disk.
        let verified_cp = if let Some(ref wire) = snapshot.metadata.chain_proof_wire {
            let cp: crate::pipeline::virtual_processor::pof_bridge::SyncWavePoseCheckpoint =
                bincode::deserialize(wire).map_err(|e| {
                    sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                        "invalid DHARA PoF checkpoint wire: {e}"
                    ))
                })?;
            if let Some(ref header) = local_header {
                if cp.daa_score != header.daa_score {
                    return Err(sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot(format!(
                        "DHARA PoF checkpoint daa_score {} != PoW header daa_score {}",
                        cp.daa_score, header.daa_score
                    )));
                }
            }
            Some(cp)
        } else {
            None
        };

        exporter.load(snapshot)?;

        if let Some(cp) = verified_cp {
            self.virtual_processor
                .import_dhara_pose_sync_wave_checkpoint(&cp)
                .map_err(sahyadri_consensus_core::model::sync_wave::SyncWaveError::InvalidSnapshot)?;
        }
        Ok(())
    }
}

impl ConsensusApi for Consensus {
    fn build_block_template(
        &self,
        miner_data: MinerData,
        tx_selector: Box<dyn TemplateTransactionSelector>,
        build_mode: TemplateBuildMode,
    ) -> Result<BlockTemplate, RuleError> {
        self.virtual_processor.build_block_template(miner_data, tx_selector, build_mode)
    }

    fn get_account_balance(&self, address: &sahyadri_addresses::Address) -> Option<u64> {
        let script_public_key = sahyadri_txscript::pay_to_address_script(address);
        let daa_score = self.get_virtual_daa_score();
        self.storage.account_store.get(&script_public_key).ok().map(|state| state.spendable_balance(daa_score))
    }

    fn export_sync_wave(
        &self,
        block_hash: Hash,
    ) -> Result<sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot, sahyadri_consensus_core::model::sync_wave::SyncWaveError>
    {
        Consensus::export_sync_wave(self, block_hash)
    }

    fn load_sync_wave(
        &self,
        snapshot: &sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot,
    ) -> Result<(), sahyadri_consensus_core::model::sync_wave::SyncWaveError> {
        Consensus::load_sync_wave(self, snapshot)
    }

    fn persist_sync_wave_checkpoint(
        &self,
        checkpoint_header: sahyadri_consensus_core::header::Header,
    ) -> Result<(), sahyadri_consensus_core::model::sync_wave::SyncWaveError> {
        use crate::model::stores::account_roots::AccountRootsStoreReader as _;
        use crate::model::stores::ashwa_relations::AshwaRelationsStoreReader as _;
        use crate::model::stores::headers::HeaderStoreReader as _;
        use crate::model::stores::statuses::{StatusesStoreBatchExtensions as _, StatusesStoreReader as _};
        use rocksdb::WriteBatch;
        use sahyadri_consensus_core::blockstatus::BlockStatus::{StatusDisqualifiedFromChain, StatusHeaderOnly, StatusInvalid};

        use sahyadri_consensus_core::model::sync_wave::SyncWaveError;

        // Recompute the header hash at the persistence boundary. The
        // bootstrap caller has already authenticated this exact header
        // against its configured trusted checkpoint hash.
        let block_hash = checkpoint_header.hash;
        let calculated_hash = sahyadri_consensus_core::hashing::header::hash(&checkpoint_header);

        if calculated_hash != block_hash {
            return Err(SyncWaveError::Store(format!(
                "checkpoint header hash mismatch: declared={}, calculated={}",
                block_hash, calculated_hash
            )));
        }

        let account_root = checkpoint_header.account_commitment;
        let block_height = checkpoint_header.blue_score;

        // The verified snapshot must already have installed this exact
        // account root. Do not activate a marker for missing/different state.
        let stored_root = self
            .storage
            .account_roots_store
            .get(block_hash)
            .map_err(|error| SyncWaveError::Store(format!("SyncWave checkpoint account root is not loaded: {error:?}")))?;

        let expected_root = crate::model::stores::smt_nodes::hash_to_h256(account_root);

        if stored_root != expected_root {
            return Err(SyncWaveError::Store(format!(
                "loaded checkpoint root mismatch: header={}, stored={}",
                account_root,
                sahyadri_hashes::Hash::from_bytes(stored_root)
            )));
        }

        let (block_level, original_parents) = self.header_processor.sync_wave_checkpoint_metadata(&checkpoint_header);

        let mut batch = WriteBatch::default();

        // 1. Install the full authenticated header, or verify the local one.
        if self
            .storage
            .headers_store
            .has(block_hash)
            .map_err(|error| SyncWaveError::Store(format!("checkpoint header lookup: {error:?}")))?
        {
            let stored = self
                .storage
                .headers_store
                .get_header_with_block_level(block_hash)
                .map_err(|error| SyncWaveError::Store(format!("read existing checkpoint header: {error:?}")))?;

            let stored_hash = sahyadri_consensus_core::hashing::header::hash(&stored.header);

            if stored_hash != block_hash
                || stored.header.account_commitment != account_root
                || stored.header.blue_score != block_height
                || stored.block_level != block_level
            {
                return Err(SyncWaveError::Store(format!(
                    "existing local checkpoint header conflicts with authenticated checkpoint {}",
                    block_hash
                )));
            }
        } else {
            self.storage
                .headers_store
                .insert_batch(&mut batch, block_hash, std::sync::Arc::new(checkpoint_header.clone()), block_level)
                .map_err(|error| SyncWaveError::Store(format!("stage authenticated checkpoint header: {error:?}")))?;
        }

        // 2. Preserve the header's original direct-parent topology.
        //    Existing append-only records must match exactly.
        if self
            .storage
            .ashwa_relations_store
            .has(block_hash)
            .map_err(|error| SyncWaveError::Store(format!("checkpoint Ashwa parent lookup: {error:?}")))?
        {
            let stored_parents = self
                .storage
                .ashwa_relations_store
                .get_parents(block_hash)
                .map_err(|error| SyncWaveError::Store(format!("read checkpoint Ashwa parents: {error:?}")))?;

            if stored_parents != original_parents {
                return Err(SyncWaveError::Store(format!(
                    "existing Ashwa original-parent record conflicts with checkpoint {}",
                    block_hash
                )));
            }
        } else {
            self.storage
                .ashwa_relations_store
                .insert_batch(&mut batch, block_hash, original_parents)
                .map_err(|error| SyncWaveError::Store(format!("stage checkpoint Ashwa original-parent anchor: {error:?}")))?;
        }

        // 3. Never reactivate an invalid or disqualified local header.
        //    Preserve any existing non-invalid status, including StateValid.
        let existing_status = {
            let statuses = self.storage.statuses_store.read();

            match statuses.get(block_hash) {
                Ok(status) => Some(status),
                Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => None,
                Err(error) => {
                    return Err(SyncWaveError::Store(format!("checkpoint status lookup: {error:?}")));
                }
            }
        };

        if existing_status.as_ref().is_some_and(|status| *status == StatusInvalid || *status == StatusDisqualifiedFromChain) {
            return Err(SyncWaveError::Store(format!("local checkpoint header {} is invalid or disqualified", block_hash)));
        }

        // The guard must remain alive until the batch is committed.
        let status_write_guard = if existing_status.is_none() {
            Some(
                self.storage
                    .statuses_store
                    .set_batch(&mut batch, block_hash, StatusHeaderOnly)
                    .map_err(|error| SyncWaveError::Store(format!("stage checkpoint header status: {error:?}")))?,
            )
        } else {
            None
        };

        // 3b. Seed pruning_samples_store for the checkpoint block so Ashwa
        //     pruning-point calculations on top of the checkpoint never fail
        //     with KeyNotFound (the checkpoint body itself is not replayed).
        let checkpoint_pruning_sample = if checkpoint_header.pruning_point != sahyadri_consensus_core::blockhash::ORIGIN
            && checkpoint_header.pruning_point != Hash::default()
            && <_ as crate::model::stores::ashwa_metrics::AshwaMetricsStoreReader>::has(&*self.storage.ashwa_metrics_store, checkpoint_header.pruning_point).unwrap_or(false)
        {
            checkpoint_header.pruning_point
        } else {
            self.config.params.genesis.hash
        };
        match self.storage.pruning_samples_store.insert_batch(
            &mut batch,
            block_hash,
            checkpoint_pruning_sample,
        ) {
            Ok(()) | Err(sahyadri_database::prelude::StoreError::KeyAlreadyExists(_)) => {}
            Err(error) => {
                return Err(SyncWaveError::Store(format!("stage checkpoint pruning sample: {error:?}")));
            }
        }

        // 4. Activate the trust marker in the SAME batch as the header
        //    and parent anchor. A crash cannot expose a marker without them.
        let checkpoint = crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint { block_hash, account_root, block_height };

        self.storage
            .sync_wave_checkpoint_store
            .set_active_checkpoint_batch(&mut batch, checkpoint)
            .map_err(|error| SyncWaveError::Store(format!("stage active SyncWave checkpoint marker: {error:?}")))?;

        self.db
            .write(batch)
            .map_err(|error| SyncWaveError::Store(format!("commit authenticated SyncWave checkpoint activation: {error:?}")))?;

        drop(status_write_guard);

        log::info!(
            "SyncWave: authenticated checkpoint header and Ashwa parent anchor activated (block={}, height={}, level={})",
            block_hash,
            block_height,
            block_level
        );

        Ok(())
    }

    fn has_trusted_sync_wave_checkpoint(&self) -> bool {
        match self.storage.sync_wave_checkpoint_store.get_active_checkpoint() {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(error) => {
                // Fail closed: an unreadable marker must never authorize
                // skipping the legacy synchronization path.
                log::error!("SyncWave: checkpoint marker read failed: {:?}", error);
                false
            }
        }
    }

    fn get_account_proof(&self, spk: &ScriptPublicKey, block_hash: Hash) -> ConsensusResult<AccountProof> {
        // 1. Resolve the account root for the block
        let root_hash = self.account_roots_store.get(block_hash).map_err(|_| ConsensusError::General("account root not found"))?;
        let root: H256 = root_hash;

        // 2. Build SMT store base (scoped)
        let smt_base = DbSmtNodeStoreBase::new(&*self.smt_nodes_store);

        // 3. Generate proof
        let mut proof =
            crate::pipeline::virtual_processor::account_changes::prove_account(&smt_base, &*self.account_states_store, root, spk)
                .map_err(|_| ConsensusError::General("prove_account failed"))?;

        proof.block_hash = block_hash;
        Ok(proof)
    }

    fn get_chain_proof(&self, _block_hash: Hash) -> ConsensusResult<Option<sahyadri_consensus_core::api::ChainProofDto>> {
        // Legacy RPC compatibility method. Chain proofs are no longer produced.
        Ok(None)
    }

    fn get_block_proof(&self, _block_hash: Hash) -> ConsensusResult<Option<BlockProof>> {
        // Legacy root proofs are no longer generated or served.
        Ok(None)
    }

    fn verify_and_insert_block_proof(
        &self,
        _block_hash: Hash,
        _blue_score: u64,
        _aggregated_count: u32,
        _proof_bytes: Vec<u8>,
    ) -> ConsensusResult<()> {
        // Reject old peer-supplied STARK batches. Native transaction authorization
        // continues through the normal consensus transaction validator.
        Err(ConsensusError::General("legacy block-proof verification is disabled"))
    }

    // ============= SAHYADRI DID IMPLEMENTATIONS =============
    fn get_did_document(&self, did: &str) -> Option<sahyadri_consensus_core::api::DidDocumentDto> {
        let doc = self.resolve_did_from_smt(did)?;
        Some(sahyadri_consensus_core::api::DidDocumentDto {
            did: doc.did,
            csm_address: doc.csm_address,
            public_key: doc.public_key,
            document: doc.document,
            active: doc.active,
            version: doc.version,
            created_at: doc.created_at,
            updated_at: doc.updated_at,
        })
    }

    fn get_did_by_address(&self, address: &str) -> Option<sahyadri_consensus_core::api::DidDocumentDto> {
        // DID format is deterministic from the CSM address.
        let did = format!("did:sahyadri:{}", address);
        self.get_did_document(&did)
    }

    fn validate_and_insert_block(&self, block: Block) -> BlockValidationFutures {
        let (block_task, virtual_state_task) = self.validate_and_insert_block_impl(BlockTask::Ordinary { block });
        BlockValidationFutures { block_task: Box::pin(block_task), virtual_state_task: Box::pin(virtual_state_task) }
    }

    fn validate_and_insert_trusted_block(&self, tb: TrustedBlock) -> BlockValidationFutures {
        let (block_task, virtual_state_task) = self.validate_and_insert_block_impl(BlockTask::Trusted { block: tb.block });
        BlockValidationFutures { block_task: Box::pin(block_task), virtual_state_task: Box::pin(virtual_state_task) }
    }

    fn validate_mempool_transaction(&self, transaction: &mut MutableTransaction, args: &TransactionValidationArgs) -> TxResult<()> {
        self.virtual_processor.validate_mempool_transaction(transaction, args)?;
        Ok(())
    }

    fn validate_mempool_transactions_in_parallel(
        &self,
        transactions: &mut [MutableTransaction],
        args: &TransactionValidationBatchArgs,
    ) -> Vec<TxResult<()>> {
        self.virtual_processor.validate_mempool_transactions_in_parallel(transactions, args)
    }

    fn populate_mempool_transaction(&self, transaction: &mut MutableTransaction) -> TxResult<()> {
        self.virtual_processor.populate_mempool_transaction(transaction)?;
        Ok(())
    }

    // Sahyadri Account Model: Bypass parallel mempool population
    fn populate_mempool_transactions_in_parallel(&self, transactions: &mut [MutableTransaction]) -> Vec<TxResult<()>> {
        // Return Ok for all transactions without doing REGISTRY_UNIT population
        transactions.iter().map(|_| Ok(())).collect()
    }

    fn calculate_transaction_non_contextual_masses(&self, transaction: &Transaction) -> NonContextualMasses {
        self.services.mass_calculator.calc_non_contextual_masses(transaction)
    }

    fn calculate_transaction_contextual_masses(&self, transaction: &MutableTransaction) -> Option<ContextualMasses> {
        self.services.mass_calculator.calc_contextual_masses(&transaction.as_verifiable())
    }

    fn get_stats(&self) -> ConsensusStats {
        // This method is designed to return stats asap and not depend on locks which
        // might take time to acquire
        ConsensusStats {
            block_counts: self.estimate_block_count(),
            // This call acquires the tips store read lock which is expected to be fast. If this
            // turns out to be not fast enough then we should maintain an atomic integer holding this value
            num_tips: self.get_tips_len() as u64,
            virtual_stats: self.lkg_virtual_state.load().as_ref().into(),
        }
    }

    fn get_virtual_daa_score(&self) -> u64 {
        self.lkg_virtual_state.load().daa_score
    }

    fn get_virtual_bits(&self) -> u32 {
        self.lkg_virtual_state.load().bits
    }

    fn get_virtual_past_median_time(&self) -> u64 {
        self.lkg_virtual_state.load().past_median_time
    }

    fn get_virtual_merge_depth_root(&self) -> Option<Hash> {
        // ASHWA_VIRTUAL_MERGE_DEPTH_API_V2
        // The selected-chain tip is maintained from the Ashwa ChainPath.
        let sink = self.get_sink();

        let sink_data =
            self.storage.ashwa_consensus_store.get_data(sink).expect("Ashwa consensus metadata missing for selected virtual sink");

        let sink_metrics =
            self.storage.ashwa_metrics_store.get_metrics(sink).expect("Ashwa metrics missing for selected virtual sink");

        let root = crate::processes::ashwa::depth::calculate_depth_point(
            sink_data.chain_parent,
            sink_metrics.dag_score,
            self.pruning_point_store.read().pruning_point().unwrap(),
            self.services.depth_manager.merge_depth(),
            self.services.depth_manager.genesis_hash(),
            |block| {
                self.storage
                    .ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.storage
                    .ashwa_metrics_store
                    .get_metrics(block)
                    .map(|metrics| metrics.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        )
        .expect("Ashwa virtual merge-depth calculation failed");

        if root.is_origin() { None } else { Some(root) }
    }

    fn get_virtual_merge_depth_blue_work_threshold(&self) -> BlueWorkType {
        // ASHWA_MERGE_DEPTH_CUMULATIVE_WORK_V3
        // Match the historical threshold semantics: work in the root's
        // past, excluding the root block's own block_work.
        self.get_virtual_merge_depth_root().map_or(BlueWorkType::ZERO, |root| {
            self.storage
                .ashwa_metrics_store
                .get_metrics(root)
                .expect("Ashwa metrics missing for virtual merge-depth root")
                .cumulative_work
        })
    }

    fn get_sink(&self) -> Hash {
        // The selected-chain store is updated from the Ashwa ChainPath
        // during virtual-state commit. Do not use the legacy
        // AshwaVirtualStateData.chain_parent compatibility field.
        self.storage.selected_chain_store.read().get_tip().unwrap().1
    }

    fn get_sink_timestamp(&self) -> u64 {
        self.headers_store.get_timestamp(self.get_sink()).unwrap()
    }

    fn get_sink_blue_score(&self) -> u64 {
        self.headers_store.get_blue_score(self.get_sink()).unwrap()
    }

    fn get_sink_daa_score_timestamp(&self) -> DaaScoreTimestamp {
        let sink = self.get_sink();
        let compact = self.headers_store.get_compact_header_data(sink).unwrap();
        DaaScoreTimestamp { daa_score: compact.daa_score, timestamp: compact.timestamp }
    }

    fn get_current_block_color(&self, hash: Hash) -> Option<bool> {
        let _guard = self.pruning_lock.blocking_read();

        self.validate_block_exists(hash).ok()?;

        let retention_root = self.get_retention_period_root();
        if !self.services.reachability_service.is_dag_ancestor_of(retention_root, hash) {
            return None;
        }

        let sink = self.get_sink();
        if !self.services.reachability_service.is_dag_ancestor_of(hash, sink) {
            return None;
        }

        // Compatibility mapping only: true means the block is an Ashwa chain-parent;
        // false means it appears in an ORDER-DAG mergeset. These are not legacy ordering colors.
        let mut current = sink;
        let mut visited = std::collections::HashSet::new();

        loop {
            if !visited.insert(current) {
                return None;
            }

            let data = self.storage.ashwa_consensus_store.get_data(current).ok()?;
            if data.chain_parent == Some(hash) {
                return Some(true);
            }

            let ordered_mergeset = self.storage.ashwa_ordered_mergeset_store.get_ordered_mergeset(current).ok()?;
            if ordered_mergeset.contains(&hash) {
                return Some(false);
            }

            if current == retention_root {
                break;
            }

            current = data.chain_parent?;
        }

        None
    }
    fn get_virtual_state_approx_id(&self) -> VirtualStateApproxId {
        self.lkg_virtual_state.load().to_virtual_state_approx_id()
    }

    fn get_retention_period_root(&self) -> Hash {
        self.pruning_point_store.read().retention_period_root().unwrap()
    }

    /// Estimates the number of blocks and headers stored in the node database.
    ///
    /// This is an estimation based on the DAA score difference between the node's `retention root` and `virtual`'s DAA score,
    /// as such, it does not include non-daa blocks, and does not include headers stored as part of the pruning proof.
    fn estimate_block_count(&self) -> BlockCount {
        // PRUNE SAFETY: retention root is always a current or past pruning point which its header is kept permanently
        let retention_period_root_score = self.headers_store.get_daa_score(self.get_retention_period_root()).unwrap();
        let virtual_score = self.get_virtual_daa_score();
        // TODO(relaxed): change virtual's 0 daa initialization, and revert to normal subtraction
        let header_count = self
            .headers_store
            .get_daa_score(self.get_headers_selected_tip())
            .optional()
            .unwrap()
            .unwrap_or(virtual_score)
            .max(virtual_score)
            .saturating_sub(retention_period_root_score);
        let block_count = virtual_score.saturating_sub(retention_period_root_score);
        BlockCount { header_count, block_count }
    }

    fn get_virtual_chain_from_block(&self, low: Hash, chain_path_added_limit: Option<usize>) -> ConsensusResult<ChainPath> {
        // Calculate chain changes between the given `low` and the current sink hash (up to `limit` amount of block hashes).
        // Note:
        // 1) that we explicitly don't
        // do the calculation against the virtual itself so that we
        // won't later need to remove it from the result.
        // 2) supplying `None` as `chain_path_added_limit` will result in the full chain path, with optimized performance.
        let _guard = self.pruning_lock.blocking_read();

        // Verify that the block exists
        self.validate_block_exists(low)?;

        // Verify that retention root is on chain(block)
        self.services
            .reachability_service
            .is_chain_ancestor_of(self.get_retention_period_root(), low)
            .then_some(())
            .ok_or(ConsensusError::General("the queried hash does not have retention root on its chain"))?;

        Ok(self.services.dag_traversal_manager.calculate_chain_path(low, self.get_sink(), chain_path_added_limit))
    }

    /// Returns a Vec of header samples since genesis
    /// ordered by ascending daa_score, first entry is genesis
    fn get_chain_block_samples(&self) -> Vec<DaaScoreTimestamp> {
        // We need consistency between the past pruning points, selected chain and header store reads
        let _guard = self.pruning_lock.blocking_read();

        // Sorted from genesis to latest pruning_point_headers
        let pp_headers = self.pruning_point_compact_headers();
        let step_divisor: usize = 3; // The number of extra samples we'll get from blocks after last pp header
        let prealloc_len = pp_headers.len() + step_divisor + 1;

        let mut sample_headers = Vec::<DaaScoreTimestamp>::with_capacity(prealloc_len);

        for header in pp_headers.iter() {
            sample_headers.push(DaaScoreTimestamp { daa_score: header.1.daa_score, timestamp: header.1.timestamp });
        }

        // Part 2: Add samples from recent chain blocks
        let sc_read = self.storage.selected_chain_store.read();
        let high_index = sc_read.get_tip().unwrap().0;
        // The last pruning point is always expected in the selected chain store. However if due to some reason
        // this is not the case, we prefer not crashing but rather avoid sampling (hence set low index to high index)
        let low_index = sc_read.get_by_hash(pp_headers.last().unwrap().0).optional().unwrap().unwrap_or(high_index);
        let step_size = cmp::max((high_index - low_index) / (step_divisor as u64), 1);

        // We chain `high_index` to make sure we sample sink, and dedup to avoid sampling it twice
        for index in (low_index + step_size..=high_index).step_by(step_size as usize).chain(once(high_index)).dedup() {
            let compact = self
                .storage
                .headers_store
                .get_compact_header_data(sc_read.get_by_index(index).expect("store lock is acquired"))
                .unwrap();
            sample_headers.push(DaaScoreTimestamp { daa_score: compact.daa_score, timestamp: compact.timestamp });
        }

        sample_headers
    }
    fn get_transactions_by_accepting_daa_score(
        &self,
        accepting_daa_score: u64,
        tx_ids: Option<Vec<TransactionId>>,
        tx_type: TransactionType,
    ) -> ConsensusResult<TransactionQueryResult> {
        // We need consistency between the acceptance store and the block transaction store,
        let _guard = self.pruning_lock.blocking_read();
        let accepting_block = self
            .virtual_processor
            .find_accepting_chain_block_hash_at_daa_score(accepting_daa_score, self.get_retention_period_root())?;
        self.get_transactions_by_accepting_block(accepting_block, tx_ids, tx_type)
    }

    fn get_transactions_by_block_acceptance_data(
        &self,
        _accepting_block: Hash,
        block_acceptance_data: MergesetBlockAcceptanceData,
        tx_ids: Option<Vec<TransactionId>>,
        tx_type: TransactionType,
    ) -> ConsensusResult<TransactionQueryResult> {
        // Need consistency between the acceptance store and the block transaction store.
        let _guard = self.pruning_lock.blocking_read();

        match tx_type {
            TransactionType::Transaction => {
                if let Some(tx_ids) = tx_ids {
                    let mut tx_ids_filter = HashSet::with_capacity(tx_ids.len());
                    tx_ids_filter.extend(tx_ids);

                    Ok(TransactionQueryResult::Transaction(Arc::new(
                        self.get_block_transactions(
                            block_acceptance_data.block_hash,
                            Some(
                                block_acceptance_data
                                    .accepted_transactions
                                    .into_iter()
                                    .filter_map(|atx| {
                                        if tx_ids_filter.contains(&atx.transaction_id) { Some(atx.index_within_block) } else { None }
                                    })
                                    .collect(),
                            ),
                        )?,
                    )))
                } else {
                    Ok(TransactionQueryResult::Transaction(Arc::new(self.get_block_transactions(
                        block_acceptance_data.block_hash,
                        Some(block_acceptance_data.accepted_transactions.iter().map(|atx| atx.index_within_block).collect()),
                    )?)))
                }
            }
            TransactionType::SignableTransaction => {
                Err(ConsensusError::UnsupportedInAccountModel("SignableTransaction queries are not supported in account model".into()))
            }
        }
    }

    fn get_transactions_by_accepting_block(
        &self,
        accepting_block: Hash,
        tx_ids: Option<Vec<TransactionId>>,
        tx_type: TransactionType,
    ) -> ConsensusResult<TransactionQueryResult> {
        // need consistency between the acceptance store and the block transaction store,
        let _guard = self.pruning_lock.blocking_read();

        match tx_type {
            TransactionType::Transaction => {
                let accepting_block_mergeset_acceptance_data_iter = self
                    .acceptance_data_store
                    .get(accepting_block)
                    .map_err(|_| ConsensusError::MissingData(accepting_block))?
                    .unwrap_or_clone()
                    .into_iter();

                if let Some(tx_ids) = tx_ids {
                    let mut tx_ids_filter = HashSet::with_capacity(tx_ids.len());
                    tx_ids_filter.extend(tx_ids);

                    Ok(TransactionQueryResult::Transaction(Arc::new(
                        accepting_block_mergeset_acceptance_data_iter
                            .flat_map(|mbad| {
                                self.get_block_transactions(
                                    mbad.block_hash,
                                    Some(
                                        mbad.accepted_transactions
                                            .into_iter()
                                            .filter_map(|atx| {
                                                if tx_ids_filter.contains(&atx.transaction_id) {
                                                    Some(atx.index_within_block)
                                                } else {
                                                    None
                                                }
                                            })
                                            .collect(),
                                    ),
                                )
                            })
                            .flatten()
                            .collect::<Vec<_>>(),
                    )))
                } else {
                    Ok(TransactionQueryResult::Transaction(Arc::new(
                        accepting_block_mergeset_acceptance_data_iter
                            .flat_map(|mbad| {
                                self.get_block_transactions(
                                    mbad.block_hash,
                                    Some(mbad.accepted_transactions.iter().map(|atx| atx.index_within_block).collect()),
                                )
                            })
                            .flatten()
                            .collect::<Vec<_>>(),
                    )))
                }
            }
            TransactionType::SignableTransaction => {
                Err(ConsensusError::UnsupportedInAccountModel("SignableTransaction queries are not supported in account model".into()))
            }
        }
    }

    fn get_virtual_parents(&self) -> BlockHashSet {
        self.lkg_virtual_state.load().parents.iter().copied().collect()
    }

    fn get_virtual_parents_len(&self) -> usize {
        self.lkg_virtual_state.load().parents.len()
    }

    fn get_virtual_registry(
        &self,
        _from_outpoint: Option<RegistryRef>, // '_' lagane se Rust warning nahi dega
        _chunk_size: usize,
        _skip_first: bool,
    ) -> Vec<(RegistryRef, RegistryUnit)> {
        // Sahyadri Account Model: REGISTRY_UNIT iterator is disabled.
        // We return an empty vector to keep the compiler happy.
        Vec::new()
    }

    fn get_tips(&self) -> Vec<Hash> {
        self.body_tips_store.read().get().unwrap().read().iter().copied().collect_vec()
    }

    fn get_tips_len(&self) -> usize {
        self.body_tips_store.read().get().unwrap().read().len()
    }

    fn get_pruning_point_registry(
        &self,
        _expected_pruning_point: Hash,
        _from_outpoint: Option<RegistryRef>,
        _chunk_size: usize,
        _skip_first: bool,
    ) -> ConsensusResult<Vec<(RegistryRef, RegistryUnit)>> {
        // SAHYADRI: REGISTRY_UNIT set removed. Pruning-point sync will rely on
        // SMT state proofs; stub until that path is wired.
        Ok(Vec::new())
    }

    fn modify_coinbase_payload(&self, payload: Vec<u8>, miner_data: &MinerData) -> CoinbaseResult<Vec<u8>> {
        self.services.coinbase_manager.modify_coinbase_payload(payload, miner_data)
    }

    fn calc_transaction_hash_merkle_root(&self, txs: &[Transaction]) -> Hash {
        calc_hash_merkle_root(txs.iter())
    }

    fn validate_pruning_proof(
        &self,
        proof: &PruningPointProof,
        proof_metadata: &PruningProofMetadata,
    ) -> Result<(), PruningImportError> {
        self.services.pruning_proof_manager.validate_pruning_point_proof(proof, proof_metadata)
    }

    fn apply_pruning_proof(&self, proof: PruningPointProof, trusted_set: &[TrustedBlock]) -> PruningImportResult<()> {
        self.services.pruning_proof_manager.apply_proof(proof, trusted_set)
    }

    fn import_pruning_points(&self, pruning_points: PruningPointsList) -> PruningImportResult<()> {
        self.services.pruning_proof_manager.import_pruning_points(&pruning_points)
    }

    fn append_imported_pruning_point_registry_units(
        &self,
        _registry_unitset_chunk: &[(RegistryRef, RegistryUnit)],
        _current_multiset: &mut MuHash,
    ) {
        // SAHYADRI: REGISTRY_UNIT import removed.
    }

    fn import_pruning_point_registry_unit_set(
        &self,
        _new_pruning_point: Hash,
        _imported_registry_unit_multiset: MuHash,
    ) -> PruningImportResult<()> {
        // SAHYADRI: REGISTRY_UNIT import removed.
        Ok(())
    }

    fn validate_pruning_points(&self, syncer_virtual_selected_parent: Hash) -> ConsensusResult<()> {
        let hst = self.storage.headers_selected_tip_store.read().get().unwrap().hash;
        let (synced_pruning_point, synced_pp_index) = self.pruning_point_store.read().pruning_point_and_index().unwrap();
        if !self.services.pruning_point_manager.is_valid_pruning_point(synced_pruning_point, hst) {
            return Err(ConsensusError::General("pruning point does not coincide with the synced header selected tip"));
        }
        if !self.services.pruning_point_manager.is_valid_pruning_point(synced_pruning_point, syncer_virtual_selected_parent) {
            return Err(ConsensusError::General("pruning point does not coincide with the syncer's sink (virtual selected parent)"));
        }
        self.services
            .pruning_point_manager
            .are_pruning_points_in_valid_chain(synced_pruning_point, synced_pp_index, syncer_virtual_selected_parent)
            .map_err(|e| ConsensusError::GeneralOwned(format!("past pruning points do not form a valid chain: {}", e)))
    }

    fn is_chain_ancestor_of(&self, low: Hash, high: Hash) -> ConsensusResult<bool> {
        let _guard = self.pruning_lock.blocking_read();
        self.validate_block_exists(low)?;
        self.validate_block_exists(high)?;
        self.services
            .reachability_service
            .try_is_chain_ancestor_of(low, high)
            .map_err(|e| ConsensusError::GeneralOwned(format!("reachability query failed for ({low}, {high}): {e}")))
    }

    // max_blocks has to be greater than the merge set size limit
    fn get_hashes_between(&self, low: Hash, high: Hash, max_blocks: usize) -> ConsensusResult<(Vec<Hash>, Hash)> {
        let _guard = self.pruning_lock.blocking_read();
        assert!(max_blocks as u64 > self.config.mergeset_size_limit());
        self.validate_block_exists(low)?;
        self.validate_block_exists(high)?;

        Ok(self.services.sync_manager.antipast_hashes_between(low, high, Some(max_blocks)))
    }

    fn get_header(&self, hash: Hash) -> ConsensusResult<Arc<Header>> {
        self.headers_store.get_header(hash).optional().unwrap().ok_or(ConsensusError::HeaderNotFound(hash))
    }

    fn get_headers_selected_tip(&self) -> Hash {
        self.headers_selected_tip_store.read().get().unwrap().hash
    }

    fn get_antipast_from_pov(&self, hash: Hash, context: Hash, max_traversal_allowed: Option<u64>) -> ConsensusResult<Vec<Hash>> {
        let _guard = self.pruning_lock.blocking_read();
        self.validate_block_exists(hash)?;
        self.validate_block_exists(context)?;
        Ok(self.services.dag_traversal_manager.antipast(hash, std::iter::once(context), max_traversal_allowed)?)
    }

    fn get_anticone(&self, hash: Hash) -> ConsensusResult<Vec<Hash>> {
        let _guard = self.pruning_lock.blocking_read();
        self.validate_block_exists(hash)?;
        let virtual_state = self.lkg_virtual_state.load();
        Ok(self.services.dag_traversal_manager.anticone(hash, virtual_state.parents.iter().copied(), None)?)
    }

    fn get_pruning_point_proof(&self) -> Arc<PruningPointProof> {
        // PRUNE SAFETY: proof is cached before the prune op begins and the
        // pruning point cannot move during the prune so the cache remains valid
        self.services.pruning_proof_manager.get_pruning_point_proof()
    }

    fn create_virtual_selected_chain_block_locator(&self, low: Option<Hash>, high: Option<Hash>) -> ConsensusResult<Vec<Hash>> {
        let _guard = self.pruning_lock.blocking_read();
        if let Some(low) = low {
            self.validate_block_exists(low)?;
        }

        if let Some(high) = high {
            self.validate_block_exists(high)?;
        }

        Ok(self.services.sync_manager.create_virtual_selected_chain_block_locator(low, high)?)
    }

    fn pruning_point_headers(&self) -> Vec<Arc<Header>> {
        // PRUNE SAFETY: index is monotonic and past pruning point headers are expected permanently
        let (pruning_point, pruning_index) = self.pruning_point_store.read().pruning_point_and_index().unwrap();
        (0..pruning_index)
            .map(|index| self.past_pruning_points_store.get(index).unwrap())
            .chain(once(pruning_point))
            .map(|hash| self.headers_store.get_header(hash).unwrap())
            .collect_vec()
    }

    fn get_pruning_point_anticone_and_trusted_data(&self) -> ConsensusResult<Arc<PruningPointTrustedData>> {
        // PRUNE SAFETY: anticone and trusted data are cached before the prune op begins and the
        // pruning point cannot move during the prune so the cache remains valid
        self.services.pruning_proof_manager.get_pruning_point_anticone_and_trusted_data()
    }

    fn get_block(&self, hash: Hash) -> ConsensusResult<Block> {
        if match self.statuses_store.read().get(hash).optional().unwrap() {
            Some(status) => !status.has_block_body(),
            None => true,
        } {
            return Err(ConsensusError::BlockNotFound(hash));
        }

        Ok(Block {
            header: self.headers_store.get_header(hash).optional().unwrap().ok_or(ConsensusError::BlockNotFound(hash))?,
            transactions: self.block_transactions_store.get(hash).optional().unwrap().ok_or(ConsensusError::BlockNotFound(hash))?,
        })
    }

    fn get_pose_receipt(&self, hash: Hash) -> Option<Vec<u8>> {
        self.virtual_processor.get_dhara_pose_receipt(hash)
    }

    fn verify_peer_pose_receipt(&self, hash: Hash, receipt_bytes: &[u8]) -> Result<(), String> {
        self.virtual_processor.verify_peer_pose_receipt(hash, receipt_bytes)
    }

    fn get_latest_dhara_epoch_terminal(&self) -> Option<Vec<u8>> {
        self.virtual_processor.get_latest_dhara_epoch_terminal()
    }

    fn verify_peer_dhara_epoch_terminal(&self, dhet_bytes: &[u8]) -> Result<u64, String> {
        self.virtual_processor.verify_peer_dhara_epoch_terminal(dhet_bytes)
    }

    fn get_block_transactions(&self, hash: Hash, indices: Option<Vec<TransactionIndexType>>) -> ConsensusResult<Vec<Transaction>> {
        let transactions = self.block_transactions_store.get(hash).optional().unwrap().ok_or(ConsensusError::BlockNotFound(hash))?;
        let tx_len = transactions.len();

        if let Some(indices) = indices {
            if tx_len < indices.len() {
                return Err(ConsensusError::TransactionQueryTooLarge(indices.len(), hash, transactions.len()));
            }

            let res = transactions
                .unwrap_or_clone()
                .into_iter()
                .enumerate()
                .filter(|(index, _tx)| indices.contains(&(*index as TransactionIndexType)))
                .map(|(_, tx)| tx)
                .collect::<Vec<_>>();

            if res.len() != indices.len() {
                Err(ConsensusError::TransactionIndexOutOfBounds(*indices.iter().max().unwrap(), tx_len, hash))
            } else {
                Ok(res)
            }
        } else {
            Ok(transactions.unwrap_or_clone())
        }
    }

    fn get_block_body(&self, hash: Hash) -> ConsensusResult<Arc<Vec<Transaction>>> {
        if match self.statuses_store.read().get(hash).optional().unwrap() {
            Some(status) => !status.has_block_body(),
            None => true,
        } {
            return Err(ConsensusError::BlockNotFound(hash));
        }

        self.block_transactions_store.get(hash).optional().unwrap().ok_or(ConsensusError::BlockNotFound(hash))
    }

    fn get_block_even_if_header_only(&self, hash: Hash) -> ConsensusResult<Block> {
        let Some(status) = self.statuses_store.read().get(hash).optional().unwrap().filter(|&status| status.has_block_header()) else {
            return Err(ConsensusError::HeaderNotFound(hash));
        };
        Ok(Block {
            header: self.headers_store.get_header(hash).optional().unwrap().ok_or(ConsensusError::HeaderNotFound(hash))?,
            transactions: if status.is_header_only() {
                Default::default()
            } else {
                self.block_transactions_store.get(hash).optional().unwrap().unwrap_or_default()
            },
        })
    }

    fn get_sahyadri_consensus_data(&self, hash: Hash) -> ConsensusResult<ExternalSahyadriConsensusData> {
        match self.get_block_status(hash) {
            None => return Err(ConsensusError::HeaderNotFound(hash)),
            Some(BlockStatus::StatusInvalid) => return Err(ConsensusError::InvalidBlock(hash)),
            _ => {}
        };
        let ashwa = self.ashwa_consensus_store.get_data(hash).optional().unwrap().ok_or(ConsensusError::MissingData(hash))?;
        let metrics = self.ashwa_metrics_store.get_metrics(hash).optional().unwrap().ok_or(ConsensusError::MissingData(hash))?;
        Ok(ExternalSahyadriConsensusData {
            blue_score: metrics.dag_score,
            blue_work: metrics.cumulative_work,
            selected_parent: ashwa.chain_parent().unwrap_or(ORIGIN),
            mergeset_blues: Vec::new(),
            mergeset_reds: Vec::new(),
            blues_anticone_sizes: Default::default(),
        })
    }

    fn get_block_children(&self, hash: Hash) -> Option<Vec<Hash>> {
        self.services
            .relations_service
            .get_children(hash)
            .optional()
            .unwrap()
            .map(|children| children.read().iter().copied().collect_vec())
    }

    fn get_block_parents(&self, hash: Hash) -> Option<Arc<Vec<Hash>>> {
        self.services.relations_service.get_parents(hash).optional().unwrap()
    }

    fn get_block_status(&self, hash: Hash) -> Option<BlockStatus> {
        self.statuses_store.read().get(hash).optional().unwrap()
    }

    fn get_block_acceptance_data(&self, hash: Hash) -> ConsensusResult<Arc<AcceptanceData>> {
        self.acceptance_data_store.get(hash).optional().unwrap().ok_or(ConsensusError::MissingData(hash))
    }

    fn get_blocks_acceptance_data(
        &self,
        hashes: &[Hash],
        merged_blocks_limit: Option<usize>,
    ) -> ConsensusResult<Vec<Arc<AcceptanceData>>> {
        // Note: merged_blocks_limit will limit after the sum of merged blocks is breached along the supplied hash's acceptance data
        // and not limit the acceptance data within a queried hash. i.e. It has mergeset_size_limit granularity, this is to guarantee full acceptance data coverage.
        if merged_blocks_limit.is_none() {
            return hashes
                .iter()
                .copied()
                .map(|hash| self.acceptance_data_store.get(hash).optional().unwrap().ok_or(ConsensusError::MissingData(hash)))
                .collect::<ConsensusResult<Vec<_>>>();
        }
        let merged_blocks_limit = merged_blocks_limit.unwrap(); // we handle `is_none`, so may unwrap.
        let mut num_of_merged_blocks = 0usize;

        hashes
            .iter()
            .copied()
            .map_while(|hash| {
                let entry = self.acceptance_data_store.get(hash).optional().unwrap().ok_or(ConsensusError::MissingData(hash));
                num_of_merged_blocks += entry.as_ref().map_or(0, |entry| entry.len());
                if num_of_merged_blocks > merged_blocks_limit { None } else { Some(entry) }
            })
            .collect::<ConsensusResult<Vec<_>>>()
    }

    fn is_chain_block(&self, hash: Hash) -> ConsensusResult<bool> {
        self.is_chain_ancestor_of(hash, self.get_sink())
    }

    fn get_missing_block_body_hashes(&self, high: Hash) -> ConsensusResult<Vec<Hash>> {
        let _guard = self.pruning_lock.blocking_read();
        self.validate_block_exists(high)?;
        Ok(self.services.sync_manager.get_missing_block_body_hashes(high)?)
    }
    /// Returns the set of blocks in the anticone of the current pruning point
    /// which (may) lack a block body due to being in a transitional state
    /// If not in a transitional state this list is supposed to be empty
    fn get_body_missing_anticone(&self) -> Vec<Hash> {
        self.pruning_meta_stores.read().get_body_missing_anticone()
    }

    fn clear_body_missing_anticone_set(&self) {
        let mut pruning_meta_write = self.pruning_meta_stores.write();
        let mut batch = rocksdb::WriteBatch::default();
        pruning_meta_write.set_body_missing_anticone(&mut batch, vec![]).unwrap();
        self.db.write(batch).unwrap();
    }

    fn pruning_point(&self) -> Hash {
        self.pruning_point_store.read().pruning_point().unwrap()
    }

    fn create_block_locator_from_pruning_point(&self, high: Hash, limit: usize) -> ConsensusResult<Vec<Hash>> {
        let _guard = self.pruning_lock.blocking_read();
        self.validate_block_exists(high)?;
        // Keep the pruning point read guard throughout building the locator
        let pruning_point_read = self.pruning_point_store.read();
        let pruning_point = pruning_point_read.pruning_point().unwrap();
        Ok(self.services.sync_manager.create_block_locator_from_pruning_point(high, pruning_point, Some(limit))?)
    }

    fn estimate_network_hashes_per_second(&self, start_hash: Option<Hash>, window_size: usize) -> ConsensusResult<u64> {
        let _guard = self.pruning_lock.blocking_read();
        match start_hash {
            Some(hash) => {
                self.validate_block_exists(hash)?;
                let ashwa = self.ashwa_consensus_store.get_data(hash).map_err(|_| ConsensusError::MissingData(hash))?;
                let chain_parent = ashwa.chain_parent().unwrap_or(self.config.params.genesis.hash);
                if !self.headers_store.has(chain_parent).unwrap_or(false) {
                    return Err(ConsensusError::DifficultyError(DifficultyError::InsufficientWindowData(0)));
                }
                self.estimate_network_hashes_per_second_impl(chain_parent, window_size)
            }
            None => {
                let virtual_state = self.lkg_virtual_state.load();
                self.estimate_network_hashes_per_second_impl(virtual_state.ashwa_consensus_data.chain_parent, window_size)
            }
        }
    }

    fn are_pruning_points_violating_finality(&self, pp_list: PruningPointsList) -> bool {
        self.virtual_processor.are_pruning_points_violating_finality(pp_list)
    }

    fn creation_timestamp(&self) -> u64 {
        self.creation_timestamp
    }

    fn finality_point(&self) -> Hash {
        self.virtual_processor
            .virtual_finality_point(&self.lkg_virtual_state.load().parents, self.pruning_point())
            .expect("Ashwa virtual finality calculation failed")
    }

    /// The registry_unitset is an additive structure,
    /// to make room for the gradual aggregation of a new registry_unitset,
    /// first the old one must be cleared.
    /// Likewise, clearing the old registry_unitset is also a gradual process.
    /// The registry_unit stable flag guarantees that a full registry_unitset is never mistaken for
    /// an incomplete or partially deleted one.
    fn clear_pruning_registry_set(&self) {
        let mut pruning_meta_write = self.pruning_meta_stores.write();
        let mut batch = rocksdb::WriteBatch::default();
        // Currently under the conditions in which this function is called, this flag should already be false.
        // We lower it down regardless as it is conceptually true to do so.
        pruning_meta_write.set_pruning_registry_stable_flag(&mut batch, false).unwrap();
        self.db.write(batch).unwrap();
    }

    /// The usual flow consists of the pruning point naturally updating during pruning, and hence maintains consistency by default
    /// During pruning catchup, we need to manually update the pruning point and
    /// make sure that consensus looks "as if" it has just moved to a new pruning point.
    fn intrusive_pruning_point_update(&self, new_pruning_point: Hash, syncer_sink: Hash) -> ConsensusResult<()> {
        let pruning_points_to_add = self.get_and_verify_path_to_new_pruning_point(new_pruning_point, syncer_sink)?;

        // If all has gone well, we can finally update pruning point and other stores.
        self.intrusive_pruning_point_store_writes(new_pruning_point, syncer_sink, pruning_points_to_add)
    }

    fn set_pruning_registry_stable_flag(&self, val: bool) {
        let mut pruning_meta_write = self.pruning_meta_stores.write();
        let mut batch = rocksdb::WriteBatch::default();

        pruning_meta_write.set_pruning_registry_stable_flag(&mut batch, val).unwrap();
        self.db.write(batch).unwrap();
    }

    fn is_pruning_registry_stable(&self) -> bool {
        let pruning_meta_read = self.pruning_meta_stores.read();
        pruning_meta_read.pruning_registry_unitset_stable_flag()
    }

    fn is_pruning_point_anticone_fully_synced(&self) -> bool {
        let pruning_meta_read = self.pruning_meta_stores.read();
        pruning_meta_read.is_anticone_fully_synced()
    }

    fn is_consensus_in_transitional_ibd_state(&self) -> bool {
        let pruning_meta_read = self.pruning_meta_stores.read();
        pruning_meta_read.is_in_transitional_ibd_state()
    }

    fn get_n_last_pruning_points(&self, n: usize) -> Vec<Hash> {
        let (_pruning_point, pruning_index) = self.pruning_point_store.read().pruning_point_and_index().unwrap();
        (0..=pruning_index).rev().take(n).map(|ind| self.past_pruning_points_store.get(ind).unwrap()).collect_vec()
    }
}

// ═══════════════════════════════════════════════════════════════
// Private helpers on Consensus (non-trait methods)
// ═══════════════════════════════════════════════════════════════

impl Consensus {
    /// Resolve a DID document by reading its SMT leaf at the current virtual root
    /// and fetching the content-addressed document from the DID states store.
    ///
    /// Returns `None` if the DID is not present in SMT (never created or deactivated-removed).
    fn resolve_did_from_smt(&self, did: &str) -> Option<crate::model::stores::did_store::DidDocument> {
        // 1. Get the current virtual account root.
        // Get current sink (tip) and read its account root from account_roots_store
        let root = {
            let sink_hash = sahyadri_consensus_core::api::ConsensusApi::get_sink(self);
            if let Ok(r) = self.account_roots_store.get(sink_hash) {
                r
            } else {
                let sink_block = self.headers_selected_tip_store.read().get().ok()?;
                self.account_roots_store.get(sink_block.hash).ok()?
            }
        };

        // 2. Compute SMT leaf key: H("DID1" || did)
        let leaf_key = did_key_hash(did);

        // 3. Read the leaf value (content hash of the DID document).
        let smt_base = DbSmtNodeStoreBase::new(&*self.storage.smt_nodes_store);
        let doc_hash_bytes = match sahyadri_smt::get(&smt_base, root, &leaf_key) {
            Ok(Some(h)) => h,
            Ok(None) => return None,
            Err(e) => {
                log::debug!("DID resolve SMT read failed for {}: {:?}", did, e);
                return None;
            }
        };
        let doc_hash = sahyadri_hashes::Hash::from_bytes(doc_hash_bytes);

        // 4. Fetch the content-addressed document.
        match self.storage.did_states_store.get(doc_hash) {
            Ok(doc) => Some(doc),
            Err(e) => {
                log::debug!("DID resolve content fetch failed for {}: {:?}", did, e);
                None
            }
        }
    }
}
