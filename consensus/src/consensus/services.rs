use super::storage::ConsensusStorage;
use crate::{
    config::Config,
    model::{
        services::{reachability::MTReachabilityService, relations::MTRelationsService, statuses::MTStatusesService},
        stores::{
            DB, headers::DbHeadersStore, headers_selected_tip::DbHeadersSelectedTipStore,
            past_pruning_points::DbPastPruningPointsStore, pruning::DbPruningStore, pruning_samples::DbPruningSamplesStore,
            reachability::DbReachabilityStore, relations::DbRelationsStore, selected_chain::DbSelectedChainStore,
            statuses::DbStatusesStore,
        },
    },
    processes::{
        ashwa::daa::{AshwaDaaEngine, AshwaDaaParams, DbAshwaDaaReader},
        block_depth::BlockDepthManager,
        coinbase::CoinbaseManager,
        parents_builder::ParentsManager,
        pruning::PruningPointManager,
        pruning_proof::PruningProofManager,
        sync::SyncManager,
        transaction_validator::TransactionValidator,
        traversal_manager::DagTraversalManager,
    },
};
use sahyadri_consensus_core::mass::MassCalculator;
use sahyadri_txscript::caches::TxScriptCacheCounters;
use std::sync::{Arc, atomic::AtomicBool};

pub type DbDagTraversalManager = DagTraversalManager<DbReachabilityStore, MTRelationsService<DbRelationsStore>>;

pub type DbSyncManager = SyncManager<
    DbReachabilityStore,
    crate::model::stores::ashwa_consensus::DbAshwaConsensusStore,
    crate::model::stores::ashwa_ordered_mergeset::DbAshwaOrderedMergesetStore,
    crate::model::stores::ashwa_metrics::DbAshwaMetricsStore,
    DbSelectedChainStore,
    DbHeadersSelectedTipStore,
    DbPruningStore,
    DbStatusesStore,
>;

pub type DbPruningPointManager = PruningPointManager<
    crate::model::stores::ashwa_consensus::DbAshwaConsensusStore,
    crate::model::stores::ashwa_metrics::DbAshwaMetricsStore,
    DbHeadersStore,
    DbPastPruningPointsStore,
    DbHeadersSelectedTipStore,
    DbPruningSamplesStore,
>;
pub type DbBlockDepthManager = BlockDepthManager;
pub type DbParentsManager = ParentsManager<DbHeadersStore, DbReachabilityStore, MTRelationsService<DbRelationsStore>>;

pub struct ConsensusServices {
    // Underlying storage
    _storage: Arc<ConsensusStorage>,

    // Services and managers
    pub statuses_service: MTStatusesService<DbStatusesStore>,
    pub relations_service: MTRelationsService<DbRelationsStore>,
    pub reachability_service: MTReachabilityService<DbReachabilityStore>,
    /// Ashwa DAA engine used by production DAA, difficulty, PMT and hashrate paths.
    pub ashwa_daa_engine: AshwaDaaEngine,
    pub dag_traversal_manager: DbDagTraversalManager,
    pub coinbase_manager: CoinbaseManager,
    pub pruning_point_manager: DbPruningPointManager,
    pub pruning_proof_manager: Arc<PruningProofManager>,
    pub parents_manager: DbParentsManager,
    pub sync_manager: DbSyncManager,
    pub depth_manager: DbBlockDepthManager,
    pub mass_calculator: MassCalculator,
    pub transaction_validator: TransactionValidator,
}

impl ConsensusServices {
    pub fn new(
        db: Arc<DB>,
        storage: Arc<ConsensusStorage>,
        config: Arc<Config>,
        tx_script_cache_counters: Arc<TxScriptCacheCounters>,
        is_consensus_exiting: Arc<AtomicBool>,
    ) -> Arc<Self> {
        let params = &config.params;

        let statuses_service = MTStatusesService::new(storage.statuses_store.clone());
        let relations_service = MTRelationsService::new(storage.relations_store.clone());
        let reachability_service = MTReachabilityService::new(storage.reachability_store.clone());
        let dag_traversal_manager = DagTraversalManager::new(relations_service.clone(), reachability_service.clone());
        let ashwa_daa_reader = Arc::new(DbAshwaDaaReader::new(
            storage.ashwa_consensus_store.clone(),
            storage.ashwa_ordered_mergeset_store.clone(),
            storage.ashwa_metrics_store.clone(),
            storage.headers_store.clone(),
        ));

        // Bounded shadow cache. 256 distinct (block, genesis, window, rate)
        // combinations are retained; entries are immutable per block.
        let ashwa_daa_engine = AshwaDaaEngine::new(ashwa_daa_reader, 256);

        let depth_manager = BlockDepthManager::new(params.merge_depth(), params.finality_depth(), params.genesis.hash);
        let coinbase_manager = CoinbaseManager::new(
            params.coinbase_payload_script_public_key_max_len,
            params.max_coinbase_payload_len,
            params.deflationary_phase_daa_score,
            params.pre_deflationary_phase_base_subsidy,
            params.bps_history(),
        );

        let mass_calculator = MassCalculator::new(
            params.mass_per_tx_byte,
            params.mass_per_script_pub_key_byte,
            params.mass_per_sig_op,
            params.storage_mass_parameter,
        );

        let transaction_validator = TransactionValidator::new(
            params.max_tx_inputs,
            params.max_tx_outputs,
            params.max_signature_script_len,
            params.max_script_public_key_len,
            params.coinbase_payload_script_public_key_max_len,
            params.coinbase_maturity(),
            tx_script_cache_counters,
            storage.account_store.clone(),
            params.net.to_prefixed(),
        );

        let pruning_point_manager = PruningPointManager::new(
            params.pruning_depth(),
            params.finality_depth(),
            params.genesis.hash,
            storage.ashwa_consensus_store.clone(),
            storage.ashwa_metrics_store.clone(),
            storage.headers_store.clone(),
            storage.past_pruning_points_store.clone(),
            storage.headers_selected_tip_store.clone(),
            storage.pruning_samples_store.clone(),
        );

        let parents_manager = ParentsManager::new(
            params.max_block_level,
            params.genesis.hash,
            storage.headers_store.clone(),
            reachability_service.clone(),
            relations_service.clone(),
        );

        let pruning_proof_manager = Arc::new(PruningProofManager::new(
            db,
            &storage,
            parents_manager.clone(),
            reachability_service.clone(),
            dag_traversal_manager.clone(),
            ashwa_daa_engine.clone(),
            AshwaDaaParams {
                genesis_hash: params.genesis.hash,
                window_size: params.difficulty_window_size,
                sample_rate: params.difficulty_sample_rate,
            },
            params.max_block_level,
            params.genesis.hash,
            params.pruning_proof_m,
            params.anticone_finalization_depth(),
            params.sahyadri_consensus_k() as usize, // bounded Ashwa chain-parent context depth
            params.skip_proof_of_work,
            is_consensus_exiting,
        ));

        let sync_manager = SyncManager::new(
            params.mergeset_size_limit(),
            reachability_service.clone(),
            storage.ashwa_consensus_store.clone(),
            storage.ashwa_ordered_mergeset_store.clone(),
            storage.ashwa_metrics_store.clone(),
            storage.selected_chain_store.clone(),
            storage.headers_selected_tip_store.clone(),
            storage.pruning_point_store.clone(),
            storage.statuses_store.clone(),
        );

        Arc::new(Self {
            _storage: storage,
            statuses_service,
            relations_service,
            reachability_service,
            ashwa_daa_engine,
            dag_traversal_manager,
            coinbase_manager,
            pruning_point_manager,
            pruning_proof_manager,
            parents_manager,
            sync_manager,
            depth_manager,
            mass_calculator,
            transaction_validator,
        })
    }
}
