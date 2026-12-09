use crate::{
    config::Config,
    model::stores::{
        DB,
        acceptance_data::DbAcceptanceDataStore,
        account_roots::DbAccountRootsStore,
        account_states::DbAccountStatesStore,
        account_store::DbAccountStore, // <--- 1. IMPORT SAHYADRI BANK
        ashwa_consensus::DbAshwaConsensusStore,
        ashwa_metrics::DbAshwaMetricsStore,
        ashwa_ordered_mergeset::DbAshwaOrderedMergesetStore,
        ashwa_relations::DbAshwaRelationsStore,
        ashwa_state_context::DbAshwaStateContextStore,
        block_transactions::DbBlockTransactionsStore,
        daa::DbDaaStore,
        depth::DbDepthStore,
        did_states::DbDidStatesStore,
        did_store::DbDidStore,
        headers::{CompactHeaderData, DbHeadersStore},
        headers_selected_tip::DbHeadersSelectedTipStore,
        past_pruning_points::DbPastPruningPointsStore,
        proof_roots::DbProofRootsStore,
        pruning::DbPruningStore,
        pruning_meta::PruningMetaStores,
        pruning_samples::DbPruningSamplesStore,
        reachability::{DbReachabilityStore, ReachabilityData},
        relations::DbRelationsStore,
        selected_chain::DbSelectedChainStore,
        smt_nodes::DbSmtNodeStore,
        statuses::DbStatusesStore,
        sync_wave_checkpoint::DbSyncWaveCheckpointStore,
        tips::DbTipsStore,
        virtual_state::{LkgVirtualState, VirtualStores},
    },
    processes::{reachability::inquirer as reachability, relations},
};

use super::cache_policy_builder::CachePolicyBuilder as PolicyBuilder;
use parking_lot::RwLock;
use sahyadri_consensus_core::{BlockHashSet, blockstatus::BlockStatus};
use sahyadri_database::prelude::CachePolicy;
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;
use std::{ops::DerefMut, sync::Arc};

pub struct ConsensusStorage {
    // DB
    _db: Arc<DB>,

    // Locked stores
    pub statuses_store: Arc<RwLock<DbStatusesStore>>,
    pub relations_store: Arc<RwLock<DbRelationsStore>>,
    pub reachability_store: Arc<RwLock<DbReachabilityStore>>,
    pub reachability_relations_store: Arc<RwLock<DbRelationsStore>>,
    pub pruning_point_store: Arc<RwLock<DbPruningStore>>,
    pub headers_selected_tip_store: Arc<RwLock<DbHeadersSelectedTipStore>>,
    pub body_tips_store: Arc<RwLock<DbTipsStore>>,
    pub pruning_meta_stores: Arc<RwLock<PruningMetaStores>>,
    pub virtual_stores: Arc<RwLock<VirtualStores>>,
    pub selected_chain_store: Arc<RwLock<DbSelectedChainStore>>,

    // Append-only stores
    pub ashwa_consensus_store: Arc<DbAshwaConsensusStore>,
    pub ashwa_metrics_store: Arc<DbAshwaMetricsStore>,
    pub ashwa_ordered_mergeset_store: Arc<DbAshwaOrderedMergesetStore>,
    pub ashwa_state_context_store: Arc<DbAshwaStateContextStore>,
    pub sync_wave_checkpoint_store: Arc<DbSyncWaveCheckpointStore>,
    pub ashwa_relations_store: Arc<DbAshwaRelationsStore>,
    pub headers_store: Arc<DbHeadersStore>,
    pub block_transactions_store: Arc<DbBlockTransactionsStore>,
    pub past_pruning_points_store: Arc<DbPastPruningPointsStore>,
    pub daa_excluded_store: Arc<DbDaaStore>,
    pub depth_store: Arc<DbDepthStore>,
    pub pruning_samples_store: Arc<DbPruningSamplesStore>,

    // Stores
    pub acceptance_data_store: Arc<DbAcceptanceDataStore>,

    // Account Store (Sahyadri Bank)
    pub account_store: Arc<DbAccountStore>, // <--- 2. DECLARE BANK IN STRUCT
    pub did_store: Arc<DbDidStore>,         // SAHYADRI: DID Store

    // Account state commitment (SMT)
    pub smt_nodes_store: Arc<DbSmtNodeStore>,
    pub proof_roots_store: Arc<DbProofRootsStore>,
    pub account_roots_store: Arc<DbAccountRootsStore>,
    pub account_states_store: Arc<DbAccountStatesStore>,
    pub did_states_store: Arc<DbDidStatesStore>,

    // "Last Known Good" caches
    pub lkg_virtual_state: LkgVirtualState,
}

impl ConsensusStorage {
    pub fn new(db: Arc<DB>, config: Arc<Config>) -> Arc<Self> {
        let scale_factor = config.ram_scale;
        let scaled = |s| (s as f64 * scale_factor) as usize;

        let params = &config.params;
        let perf_params = &config.perf;

        // Lower and upper bounds
        let pruning_depth = params.pruning_depth() as usize;
        let pruning_size_for_caches = pruning_depth + params.finality_depth() as usize;
        let level_lower_bound = 2 * params.pruning_proof_m as usize;

        // Budgets in bytes
        let daa_excluded_budget = scaled(30_000_000);
        let statuses_budget = scaled(30_000_000);
        let reachability_data_budget = scaled(100_000_000);
        let reachability_sets_budget = scaled(100_000_000);
        let headers_compact_budget = scaled(5_000_000);
        let parents_budget = scaled(80_000_000);
        let children_budget = scaled(20_000_000);
        let headers_budget = scaled(80_000_000);
        let transactions_budget = scaled(40_000_000);
        let acceptance_data_budget = scaled(40_000_000);

        // Unit sizes in bytes
        let daa_excluded_bytes = size_of::<Hash>() + size_of::<BlockHashSet>();
        let status_bytes = size_of::<Hash>() + size_of::<BlockStatus>();
        let reachability_data_bytes = size_of::<Hash>() + size_of::<ReachabilityData>();
        let headers_compact_bytes = size_of::<Hash>() + size_of::<CompactHeaderData>();

        // Cache policy builders
        let daa_excluded_builder =
            PolicyBuilder::new().max_items(pruning_depth).bytes_budget(daa_excluded_budget).unit_bytes(daa_excluded_bytes).untracked();
        let statuses_builder =
            PolicyBuilder::new().max_items(pruning_size_for_caches).bytes_budget(statuses_budget).unit_bytes(status_bytes).untracked();
        let reachability_data_builder = PolicyBuilder::new()
            .max_items(pruning_size_for_caches)
            .bytes_budget(reachability_data_budget)
            .unit_bytes(reachability_data_bytes)
            .untracked();
        let headers_compact_builder = PolicyBuilder::new()
            .max_items(pruning_size_for_caches)
            .bytes_budget(headers_compact_budget)
            .unit_bytes(headers_compact_bytes)
            .untracked();
        let parents_builder = PolicyBuilder::new()
            .bytes_budget(parents_budget)
            .unit_bytes(size_of::<Hash>())
            .min_items(level_lower_bound)
            .tracked_units();
        let children_builder = PolicyBuilder::new()
            .bytes_budget(children_budget)
            .unit_bytes(size_of::<Hash>())
            .min_items(level_lower_bound)
            .tracked_units();
        let reachability_sets_builder =
            PolicyBuilder::new().bytes_budget(reachability_sets_budget).unit_bytes(size_of::<Hash>()).tracked_units();
        let headers_builder = PolicyBuilder::new().bytes_budget(headers_budget).tracked_bytes();
        let header_data_builder = PolicyBuilder::new().max_items(perf_params.header_data_cache_size).untracked();
        let registry_unit_set_builder = PolicyBuilder::new().max_items(perf_params.registry_unit_set_cache_size).untracked();
        let transactions_builder = PolicyBuilder::new().bytes_budget(transactions_budget).tracked_bytes();
        let acceptance_data_builder = PolicyBuilder::new().bytes_budget(acceptance_data_budget).tracked_bytes();
        let past_pruning_points_builder = PolicyBuilder::new().max_items(1024).untracked();

        // Headers
        let statuses_store = Arc::new(RwLock::new(DbStatusesStore::new(db.clone(), statuses_builder.build())));
        let relations_store = Arc::new(RwLock::new(DbRelationsStore::new(
            db.clone(),
            0,
            parents_builder.downscale(0).build(),
            children_builder.downscale(0).build(),
        )));
        let reachability_store = Arc::new(RwLock::new(DbReachabilityStore::new(
            db.clone(),
            reachability_data_builder.build(),
            reachability_sets_builder.build(),
        )));

        let reachability_relations_store = Arc::new(RwLock::new(DbRelationsStore::with_prefix(
            db.clone(),
            DatabaseStorePrefixes::ReachabilityRelations.as_ref(),
            parents_builder.build(),
            children_builder.build(),
        )));

        // Ashwa metadata has its own independent RocksDB namespace.
        let ashwa_consensus_store =
            Arc::new(DbAshwaConsensusStore::new(db.clone(), CachePolicy::Count(perf_params.header_data_cache_size)));

        // DAG score and cumulative work use a separate prefix so the existing
        // Ashwa chain-parent bincode format remains unchanged.
        let ashwa_metrics_store =
            Arc::new(DbAshwaMetricsStore::new(db.clone(), CachePolicy::Count(perf_params.header_data_cache_size)));

        // Canonical ORDER-DAG mergesets are stored independently from
        // the legacy GHOSTDAG mergeset representation.
        let ashwa_ordered_mergeset_store =
            Arc::new(DbAshwaOrderedMergesetStore::new(db.clone(), CachePolicy::Count(perf_params.header_data_cache_size)));

        // Separate namespace for state-valid projection parent/mergeset metadata.
        let ashwa_state_context_store =
            Arc::new(DbAshwaStateContextStore::new(db.clone(), CachePolicy::Count(perf_params.header_data_cache_size)));

        // Independent persistence for the currently trusted SyncWave checkpoint.
        let sync_wave_checkpoint_store = Arc::new(DbSyncWaveCheckpointStore::new(db.clone(), CachePolicy::Empty));

        // Original Ashwa parent topology is stored independently from
        // the mutable level-0 relations used by legacy consensus/pruning.
        let ashwa_relations_store =
            Arc::new(DbAshwaRelationsStore::new(db.clone(), CachePolicy::Count(perf_params.header_data_cache_size)));
        let daa_excluded_store = Arc::new(DbDaaStore::new(db.clone(), daa_excluded_builder.build()));
        let headers_store = Arc::new(DbHeadersStore::new(db.clone(), headers_builder.build(), headers_compact_builder.build()));
        let depth_store = Arc::new(DbDepthStore::new(db.clone(), header_data_builder.build()));
        let selected_chain_store = Arc::new(RwLock::new(DbSelectedChainStore::new(db.clone(), header_data_builder.build())));

        // Pruning
        let pruning_point_store = Arc::new(RwLock::new(DbPruningStore::new(db.clone())));
        let past_pruning_points_store = Arc::new(DbPastPruningPointsStore::new(db.clone(), past_pruning_points_builder.build()));
        let pruning_meta_stores = Arc::new(RwLock::new(PruningMetaStores::new(db.clone())));
        let pruning_samples_store = Arc::new(DbPruningSamplesStore::new(db.clone(), header_data_builder.build()));

        // Txs
        let block_transactions_store = Arc::new(DbBlockTransactionsStore::new(db.clone(), transactions_builder.build()));
        let acceptance_data_store = Arc::new(DbAcceptanceDataStore::new(db.clone(), acceptance_data_builder.build()));

        // Initialize the Account Store (Sahyadri Bank) using the registry_unit_set_cache_size for cache allocation
        let account_store = Arc::new(DbAccountStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));

        // Complete the legacy account reverse-index migration before any
        // consensus service or processor can rely on reverse-index lookups.
        let migration_stats = account_store
            .backfill_key_index_once()
            .unwrap_or_else(|error| panic!("CONSENSUS STARTUP ABORTED: account key-index migration failed: {error}"));

        log::info!(
            "Account key-index migration check complete: scanned={}, inserted={}, already_indexed={}",
            migration_stats.scanned_records,
            migration_stats.inserted_entries,
            migration_stats.already_indexed_entries,
        ); // <--- 3. INIT BANK

        let smt_nodes_store = Arc::new(DbSmtNodeStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));
        let account_roots_store = Arc::new(DbAccountRootsStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));
        let account_states_store = Arc::new(DbAccountStatesStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));
        let did_states_store = Arc::new(DbDidStatesStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));

        let proof_roots_store = Arc::new(DbProofRootsStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64));

        // Tips
        let headers_selected_tip_store = Arc::new(RwLock::new(DbHeadersSelectedTipStore::new(db.clone())));
        let body_tips_store = Arc::new(RwLock::new(DbTipsStore::new(db.clone())));

        // Virtual stores
        let lkg_virtual_state = LkgVirtualState::default();
        let virtual_stores =
            Arc::new(RwLock::new(VirtualStores::new(db.clone(), lkg_virtual_state.clone(), registry_unit_set_builder.build())));

        // Ensure that reachability stores are initialized
        reachability::init(reachability_store.write().deref_mut()).unwrap();
        relations::init(reachability_relations_store.write().deref_mut());

        Arc::new(Self {
            _db: db.clone(),
            statuses_store,
            relations_store,
            reachability_relations_store,
            reachability_store,
            ashwa_consensus_store,
            ashwa_metrics_store,
            ashwa_ordered_mergeset_store,
            ashwa_state_context_store,
            sync_wave_checkpoint_store,
            ashwa_relations_store,
            pruning_point_store,
            headers_selected_tip_store,
            body_tips_store,
            headers_store,
            block_transactions_store,
            pruning_meta_stores,
            virtual_stores,
            selected_chain_store,
            acceptance_data_store,
            past_pruning_points_store,
            daa_excluded_store,
            depth_store,
            pruning_samples_store,
            account_store, // <--- 4. PLUG IN BANK
            lkg_virtual_state,
            smt_nodes_store,
            account_roots_store,
            account_states_store,
            did_states_store,
            proof_roots_store,
            did_store: Arc::new(DbDidStore::new(db.clone(), perf_params.registry_unit_set_cache_size as u64)),
        })
    }
}
