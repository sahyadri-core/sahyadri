use async_channel::Sender;
use parking_lot::RwLock;
use sahyadri_consensus_core::coinbase::MinerData;
use sahyadri_consensus_core::mining_rules::MiningRules;
use sahyadri_consensus_core::tx::ScriptPublicKey;
use sahyadri_consensus_core::{
    api::ConsensusApi, block::MutableBlock, blockstatus::BlockStatus, header::Header, merkle::calc_hash_merkle_root,
    subnets::SUBNETWORK_ID_COINBASE, tx::Transaction,
};
use sahyadri_consensus_notify::{notification::Notification, root::ConsensusNotificationRoot};
use sahyadri_consensusmanager::{ConsensusFactory, ConsensusInstance, DynConsensusCtl};
use sahyadri_core::{core::Core, service::Service};
use sahyadri_database::utils::DbLifetime;
use sahyadri_hashes::Hash;
use sahyadri_notify::subscription::context::SubscriptionContext;

use super::Consensus;
use super::services::DbDagTraversalManager;
use crate::pipeline::virtual_processor::test_block_builder::TestBlockBuilder;
use crate::{
    config::Config,
    constants::TX_VERSION,
    errors::BlockProcessResult,
    model::{
        services::reachability::MTReachabilityService,
        stores::{DB, headers::HeaderStoreReader, reachability::DbReachabilityStore, virtual_state::VirtualStores},
    },
    params::Params,
    pipeline::{ProcessingCounters, body_processor::BlockBodyProcessor, virtual_processor::VirtualStateProcessor},
    test_helpers::header_from_precomputed_hash,
};
use sahyadri_database::create_temp_db;
use sahyadri_database::prelude::ConnBuilder;
use std::future::Future;
use std::{sync::Arc, thread::JoinHandle};

pub struct TestConsensus {
    params: Params,
    consensus: Arc<Consensus>,
    block_builder: TestBlockBuilder,
    _db_lifetime: DbLifetime,
}

impl TestConsensus {
    /// Creates a test consensus instance based on `config` with the provided `db` and `notification_sender`
    pub fn with_db(db: Arc<DB>, config: &Config, notification_sender: Sender<Notification>) -> Self {
        let notification_root = Arc::new(ConsensusNotificationRoot::new(notification_sender));
        let counters = Default::default();
        let tx_script_cache_counters = Default::default();
        let consensus = Arc::new(Consensus::new(
            db,
            Arc::new(config.clone()),
            Default::default(),
            notification_root,
            counters,
            tx_script_cache_counters,
            0,
            Arc::new(MiningRules::default()),
        ));
        let block_builder = TestBlockBuilder::new(consensus.virtual_processor.clone());

        Self { params: config.params.clone(), consensus, block_builder, _db_lifetime: Default::default() }
    }

    /// Creates a test consensus instance based on `config` with a temp DB and the provided `notification_sender`
    pub fn with_notifier(config: &Config, notification_sender: Sender<Notification>, context: SubscriptionContext) -> Self {
        let (db_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let notification_root = Arc::new(ConsensusNotificationRoot::with_context(notification_sender, context));
        let counters = Default::default();
        let tx_script_cache_counters = Default::default();
        let consensus = Arc::new(Consensus::new(
            db,
            Arc::new(config.clone()),
            Default::default(),
            notification_root,
            counters,
            tx_script_cache_counters,
            0,
            Arc::new(MiningRules::default()),
        ));
        let block_builder = TestBlockBuilder::new(consensus.virtual_processor.clone());

        Self { consensus, block_builder, params: config.params.clone(), _db_lifetime: db_lifetime }
    }

    /// Creates a test consensus instance based on `config` with a temp DB and no notifier
    pub fn new(config: &Config) -> Self {
        let (db_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let (dummy_notification_sender, _) = async_channel::unbounded();
        let notification_root = Arc::new(ConsensusNotificationRoot::new(dummy_notification_sender));
        let counters = Default::default();
        let tx_script_cache_counters = Default::default();
        let consensus = Arc::new(Consensus::new(
            db,
            Arc::new(config.clone()),
            Default::default(),
            notification_root,
            counters,
            tx_script_cache_counters,
            0,
            Arc::new(MiningRules::default()),
        ));
        let block_builder = TestBlockBuilder::new(consensus.virtual_processor.clone());

        Self { consensus, block_builder, params: config.params.clone(), _db_lifetime: db_lifetime }
    }

    /// Clone the inner consensus Arc. For general usage of the underlying consensus simply deref
    pub fn consensus_clone(&self) -> Arc<Consensus> {
        self.consensus.clone()
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    pub fn build_header_with_parents(&self, hash: Hash, parents: Vec<Hash>) -> Header {
        let mut header = header_from_precomputed_hash(hash, parents.clone());
        let parents_by_level = self.consensus.services.parents_manager.calc_block_parents(self.pruning_point(), &parents);
        header.parents_by_level = parents_by_level;

        // Use the exact direct-parent set serialized in the header.
        // Validation reconstructs Ashwa candidate metadata from this set.
        let canonical_direct_parents = header.direct_parents().iter().copied().collect::<Vec<_>>();

        let (ashwa_chain_parent, ordered_mergeset, metrics) =
            self.consensus.virtual_processor.ashwa_candidate_context(&canonical_direct_parents).unwrap();

        let candidate = crate::processes::ashwa::daa::AshwaDaaCandidate {
            hash,
            chain_parent: (ashwa_chain_parent != sahyadri_consensus_core::blockhash::ORIGIN).then_some(ashwa_chain_parent),
            ordered_mergeset,
            metrics,
            timestamp: self.params.genesis.timestamp,
            bits: self.params.genesis.bits,
            persisted_daa_score: None,
        };

        let engine = &self.consensus.services.ashwa_daa_engine;

        let difficulty_window_params = crate::processes::ashwa::daa::AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.difficulty_window_size,
            sample_rate: self.params.difficulty_sample_rate,
        };

        let difficulty_window = engine.build_candidate_window_uncached(&candidate, difficulty_window_params).unwrap();

        let difficulty_params = crate::processes::ashwa::daa::AshwaDifficultyParams {
            genesis_hash: self.params.genesis.hash,
            genesis_bits: self.params.genesis.bits,
            anchor_timestamp: self.params.genesis.timestamp,
            anchor_daa_score: self.params.genesis.daa_score,
            max_difficulty_target: self.params.max_difficulty_target,
            min_window_size: crate::processes::ashwa::daa::ASHWA_DAA_MIN_ACTIVATION_SAMPLES,
            target_time_per_block: self.params.target_time_per_block(),
            sample_rate: self.params.difficulty_sample_rate,
            network_type: self.params.net.network_type(),
        };

        header.bits = engine.calculate_candidate_difficulty_bits(&candidate, &difficulty_window, difficulty_params).unwrap();

        header.daa_score = difficulty_window.daa_score;

        let pmt_window_params = crate::processes::ashwa::daa::AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.past_median_time_window_size,
            sample_rate: self.params.past_median_time_sample_rate,
        };

        let pmt_window = engine.build_candidate_window_uncached(&candidate, pmt_window_params).unwrap();

        header.timestamp = engine.calculate_candidate_past_median_time(&candidate, &pmt_window).unwrap() + 1;

        header.blue_score = candidate.metrics.dag_score;
        header.blue_work = candidate.metrics.cumulative_work;
        header
    }

    pub fn add_header_only_block_with_parents(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
    ) -> impl Future<Output = BlockProcessResult<BlockStatus>> {
        self.validate_and_insert_block(self.build_header_only_block_with_parents(hash, parents).to_immutable()).virtual_state_task
    }

    /// Adds a valid block with the given transactions and parents to the consensus.
    ///
    /// # Panics
    ///
    /// Panics if block builder validation rules are violated.
    /// See `sahyadri_consensus_core::errors::block::RuleError` for the complete list of possible validation rules.
    pub fn add_registry_unit_valid_block_with_parents(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
        txs: Vec<Transaction>,
    ) -> impl Future<Output = BlockProcessResult<BlockStatus>> {
        let miner_data = MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]);
        self.validate_and_insert_block(
            self.build_registry_unit_valid_block_with_parents(hash, parents, miner_data, txs).to_immutable(),
        )
        .virtual_state_task
    }

    pub fn add_empty_registry_unit_valid_block_with_parents(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
    ) -> impl Future<Output = BlockProcessResult<BlockStatus>> {
        self.add_registry_unit_valid_block_with_parents(hash, parents, vec![])
    }

    /// Builds a valid block with the given transactions, parents, and miner data.
    ///
    /// # Panics
    ///
    /// Panics if block builder validation rules are violated.
    /// See `sahyadri_consensus_core::errors::block::RuleError` for the complete list of possible validation rules.
    pub fn build_registry_unit_valid_block_with_parents(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
    ) -> MutableBlock {
        let mut template = self.block_builder.build_block_template_with_parents(parents, miner_data, txs).unwrap();
        template.block.header.hash = hash;
        template.block
    }

    /// Builds a direct-parent block using an explicitly supplied
    /// state-valid projected context. Intended for consensus regression tests.
    pub fn build_registry_unit_valid_block_with_state_context(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
        state_context: crate::model::ashwa_state_context::AshwaStateContextData,
    ) -> MutableBlock {
        let mut template =
            self.block_builder.build_block_template_with_parents_and_state_context(parents, miner_data, txs, state_context).unwrap();

        template.block.header.hash = hash;
        template.block
    }

    pub fn build_block_with_parents_and_transactions(
        &self,
        hash: Hash,
        parents: Vec<Hash>,
        mut txs: Vec<Transaction>,
    ) -> MutableBlock {
        let mut header = self.build_header_with_parents(hash, parents);

        // blue_score comes from the same canonical Ashwa candidate context
        // used to construct the header's DAA metadata.
        let ashwa_dag_score = header.blue_score;

        let cb_payload: Vec<u8> = header.blue_score.to_le_bytes().iter().copied() // legacy header blue score
            .chain(self.consensus.services.coinbase_manager.calc_block_subsidy(ashwa_dag_score).to_le_bytes().iter().copied()) // Ashwa subsidy
            .chain((0_u16).to_le_bytes().iter().copied()) // Script public key version
            .chain((0_u8).to_le_bytes().iter().copied()) // Script public key length
            .collect();

        let cb = Transaction::new(TX_VERSION, vec![], vec![], 0, SUBNETWORK_ID_COINBASE, 0, cb_payload);
        txs.insert(0, cb);
        header.hash_merkle_root = calc_hash_merkle_root(txs.iter());
        MutableBlock::new(header, txs)
    }

    pub fn build_header_only_block_with_parents(&self, hash: Hash, parents: Vec<Hash>) -> MutableBlock {
        MutableBlock::from_header(self.build_header_with_parents(hash, parents))
    }

    pub fn init(&self) -> Vec<JoinHandle<()>> {
        self.consensus.run_processors()
    }

    pub fn shutdown(&self, wait_handles: Vec<JoinHandle<()>>) {
        self.consensus.shutdown(wait_handles)
    }

    pub fn ashwa_past_median_time_for_hash(&self, hash: Hash) -> u64 {
        let params = crate::processes::ashwa::daa::AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.past_median_time_window_size,
            sample_rate: self.params.past_median_time_sample_rate,
        };

        let engine = &self.consensus.services.ashwa_daa_engine;
        let window = engine.build_window(hash, params).unwrap();

        engine.calculate_past_median_time(hash, &window).unwrap()
    }

    /// Return the authoritative Ashwa chain parent for a candidate parent set.
    pub fn ashwa_chain_parent_for_parents(&self, parents: &[Hash]) -> Hash {
        self.consensus.virtual_processor.ashwa_candidate_context(parents).unwrap().0
    }

    /// Assert that a persisted block contains the canonical Ashwa candidate
    /// ordering and metrics derived from its original direct-parent set.
    pub fn assert_ashwa_metadata_matches_candidate(&self, hash: Hash, parents: &[Hash]) {
        use crate::model::stores::{
            ashwa_consensus::AshwaConsensusStoreReader, ashwa_metrics::AshwaMetricsStoreReader,
            ashwa_ordered_mergeset::AshwaOrderedMergesetStoreReader,
        };

        let (expected_chain_parent, expected_ordered_mergeset, _) =
            self.consensus.virtual_processor.ashwa_candidate_context(parents).unwrap();

        let stored_consensus = self
            .consensus
            .storage
            .ashwa_consensus_store
            .get_data(hash)
            .unwrap_or_else(|error| panic!("Missing Ashwa consensus metadata for {hash}: {error:?}"));

        assert_eq!(
            stored_consensus.chain_parent().unwrap_or(sahyadri_consensus_core::blockhash::ORIGIN),
            expected_chain_parent,
            "Persisted Ashwa chain-parent differs from canonical candidate result for {hash}"
        );

        let stored_ordered_mergeset = self
            .consensus
            .storage
            .ashwa_ordered_mergeset_store
            .get_ordered_mergeset(hash)
            .unwrap_or_else(|error| panic!("Missing Ashwa ORDER-DAG mergeset for {hash}: {error:?}"));

        assert_eq!(
            stored_ordered_mergeset,
            expected_ordered_mergeset.into(),
            "Persisted Ashwa ORDER-DAG mergeset differs from canonical candidate result for {hash}"
        );

        let stored_metrics = self
            .consensus
            .storage
            .ashwa_metrics_store
            .get_metrics(hash)
            .unwrap_or_else(|error| panic!("Missing Ashwa metrics for {hash}: {error:?}"));

        let header = self
            .consensus
            .storage
            .headers_store
            .get_header(hash)
            .unwrap_or_else(|error| panic!("Missing header while checking Ashwa metrics for {hash}: {error:?}"));

        assert_eq!(
            stored_metrics.dag_score, header.blue_score,
            "Persisted Ashwa DAG score does not match header blue_score for {hash}"
        );

        assert_eq!(
            stored_metrics.cumulative_work, header.blue_work,
            "Persisted Ashwa cumulative work does not match header blue_work for {hash}"
        );
    }

    /// Calculate candidate PMT before the candidate is persisted.
    pub fn ashwa_past_median_time_for_parents(&self, parents: &[Hash]) -> u64 {
        use crate::processes::ashwa::daa::{AshwaDaaCandidate, AshwaDaaParams};

        let (chain_parent, ordered_mergeset, metrics) = self.consensus.virtual_processor.ashwa_candidate_context(parents).unwrap();

        let candidate = AshwaDaaCandidate {
            hash: sahyadri_consensus_core::blockhash::new_unique(),
            chain_parent: (chain_parent != sahyadri_consensus_core::blockhash::ORIGIN).then_some(chain_parent),
            ordered_mergeset,
            metrics,
            timestamp: self.params.genesis.timestamp,
            bits: self.params.genesis.bits,
            persisted_daa_score: None,
        };

        let params = AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.past_median_time_window_size,
            sample_rate: self.params.past_median_time_sample_rate,
        };

        let engine = &self.consensus.services.ashwa_daa_engine;
        let window = engine.build_candidate_window(&candidate, params).unwrap();

        engine.calculate_candidate_past_median_time(&candidate, &window).unwrap()
    }

    /// Calculate Ashwa difficulty bits for a persisted block.
    pub fn ashwa_difficulty_bits_for_hash(&self, hash: Hash) -> u32 {
        use crate::processes::ashwa::daa::{AshwaDaaParams, AshwaDifficultyParams};

        let daa_params = AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.difficulty_window_size,
            sample_rate: self.params.difficulty_sample_rate(),
        };

        let difficulty_params = AshwaDifficultyParams {
            genesis_hash: self.params.genesis.hash,
            genesis_bits: self.params.genesis.bits,
            anchor_timestamp: self.params.genesis.timestamp,
            anchor_daa_score: self.params.genesis.daa_score,
            max_difficulty_target: self.params.max_difficulty_target,
            min_window_size: crate::processes::ashwa::daa::ASHWA_DAA_MIN_ACTIVATION_SAMPLES,
            target_time_per_block: self.params.target_time_per_block(),
            sample_rate: self.params.difficulty_sample_rate(),
            network_type: self.params.net.network_type(),
        };

        let engine = &self.consensus.services.ashwa_daa_engine;
        let window = engine.build_window(hash, daa_params).unwrap();

        engine.calculate_difficulty_bits(hash, window.as_ref(), difficulty_params).unwrap()
    }

    /// Return sample hashes selected by the Ashwa DAA window.
    pub fn ashwa_daa_window_sample_hashes_for_hash(&self, hash: Hash) -> Vec<Hash> {
        let params = crate::processes::ashwa::daa::AshwaDaaParams {
            genesis_hash: self.params.genesis.hash,
            window_size: self.params.difficulty_window_size,
            sample_rate: self.params.difficulty_sample_rate(),
        };

        let engine = &self.consensus.services.ashwa_daa_engine;
        let window = engine.build_window(hash, params).unwrap();

        window.samples.iter().map(|sample| sample.hash).collect()
    }

    pub fn dag_traversal_manager(&self) -> &DbDagTraversalManager {
        &self.consensus.services.dag_traversal_manager
    }

    pub fn reachability_store(&self) -> &Arc<RwLock<DbReachabilityStore>> {
        &self.consensus.reachability_store
    }

    pub fn reachability_service(&self) -> &MTReachabilityService<DbReachabilityStore> {
        &self.consensus.services.reachability_service
    }

    pub fn headers_store(&self) -> Arc<impl HeaderStoreReader> {
        self.consensus.headers_store.clone()
    }

    pub fn virtual_stores(&self) -> Arc<RwLock<VirtualStores>> {
        self.consensus.virtual_stores.clone()
    }

    pub fn processing_counters(&self) -> &Arc<ProcessingCounters> {
        self.consensus.processing_counters()
    }

    pub fn block_body_processor(&self) -> &Arc<BlockBodyProcessor> {
        &self.consensus.body_processor
    }

    pub fn virtual_processor(&self) -> &Arc<VirtualStateProcessor> {
        &self.consensus.virtual_processor
    }
}

impl std::ops::Deref for TestConsensus {
    type Target = Arc<Consensus>;

    fn deref(&self) -> &Self::Target {
        &self.consensus
    }
}

impl Service for TestConsensus {
    fn ident(self: Arc<TestConsensus>) -> &'static str {
        "test-consensus"
    }

    fn start(self: Arc<TestConsensus>, _core: Arc<Core>) -> Vec<JoinHandle<()>> {
        self.init()
    }

    fn stop(self: Arc<TestConsensus>) {
        self.consensus.signal_exit()
    }
}

/// A factory which always returns the same consensus instance. Does not support the staging API.
pub struct TestConsensusFactory {
    tc: Arc<TestConsensus>,
}

impl TestConsensusFactory {
    pub fn new(tc: Arc<TestConsensus>) -> Self {
        Self { tc }
    }
}

impl ConsensusFactory for TestConsensusFactory {
    fn new_active_consensus(&self) -> (ConsensusInstance, DynConsensusCtl) {
        let ci = ConsensusInstance::new(self.tc.session_lock(), self.tc.consensus_clone());
        (ci, self.tc.consensus_clone() as DynConsensusCtl)
    }

    fn new_staging_consensus(&self) -> (ConsensusInstance, DynConsensusCtl) {
        unimplemented!()
    }

    fn close(&self) {
        self.tc.notification_root().close();
    }

    fn delete_inactive_consensus_entries(&self) {
        unimplemented!()
    }

    fn delete_staging_entry(&self) {
        unimplemented!()
    }
}
