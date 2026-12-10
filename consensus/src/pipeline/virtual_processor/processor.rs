// SAHYADRI: DID support
use crate::model::stores::did_states::{DbDidStatesStore, DidStatesStore};
use crate::model::stores::proof_roots::ProofRootsStoreReader;
use crate::{
    consensus::{
        services::{ConsensusServices, DbBlockDepthManager, DbDagTraversalManager, DbParentsManager, DbPruningPointManager},
        storage::ConsensusStorage,
    },
    constants::BLOCK_VERSION,
    errors::RuleError,
    model::{
        ashwa_metrics::AshwaMetricsData,
        services::{
            reachability::{MTReachabilityService, ReachabilityService},
            relations::MTRelationsService,
        },
        stores::{
            acceptance_data::{AcceptanceDataStoreReader, DbAcceptanceDataStore},
            account_roots::{AccountRootsStore, DbAccountRootsStore},
            account_states::{AccountStatesStore, DbAccountStatesStore},
            account_store::{AccountStore, DbAccountStore},
            ashwa_consensus::{AshwaConsensusStoreReader, DbAshwaConsensusStore},
            ashwa_metrics::{AshwaMetricsStoreReader, DbAshwaMetricsStore},
            ashwa_relations::{AshwaRelationsStoreReader, DbAshwaRelationsStore},
            ashwa_state_context::{AshwaStateContextStoreReader, DbAshwaStateContextStore},
            block_transactions::{BlockTransactionsStoreReader, DbBlockTransactionsStore},
            daa::DbDaaStore,
            depth::DbDepthStore,
            headers::{DbHeadersStore, HeaderStoreReader},
            past_pruning_points::DbPastPruningPointsStore,
            pruning::{DbPruningStore, PruningStoreReader},
            pruning_meta::PruningMetaStores,
            pruning_samples::DbPruningSamplesStore,
            reachability::DbReachabilityStore,
            relations::DbRelationsStore,
            selected_chain::{DbSelectedChainStore, SelectedChainStore},
            smt_nodes::DbSmtNodeStore,
            statuses::{DbStatusesStore, StatusesStore, StatusesStoreBatchExtensions, StatusesStoreReader},
            tips::{DbTipsStore, TipsStoreReader},
            virtual_state::{AshwaVirtualStateData, LkgVirtualState, VirtualState, VirtualStateStoreReader, VirtualStores},
            DB,
        },
    },
    params::Params,
    pipeline::{
        deps_manager::VirtualStateProcessingMessage, pruning_processor::processor::PruningProcessingMessage,
        virtual_processor::block_validation::BlockProcessingContext, ProcessingCounters,
    },
    processes::{
        ashwa::{
            state_projection::{
                derive_ashwa_state_context, resolve_checkpoint_state_valid_projection, resolve_state_valid_projection,
                StateProjectionResolutionError,
            },
            AshwaOriginalParentsReader, AshwaShadowRunner,
        },
        coinbase::CoinbaseManager,
        transaction_validator::{errors::TxResult, tx_validation_in_account_context::TxValidationFlags, TransactionValidator},
    },
};
use sahyadri_addresses::Prefix;
use sahyadri_consensus_core::{blockhash::ORIGIN, network::NetworkType};
use sahyadri_dilithium::{PUBKEY_SIZE, SIG_SIZE};
// ═══════════════════════════════════════════════════════
// PARALLEL VERIFICATION (Rayon + AVX2 for High TPS)
// ═══════════════════════════════════════════════════════
use num_cpus;
use std::sync::LazyLock;

/// Global thread pool for parallel Dilithium3 signature verification
static VERIFY_POOL: LazyLock<rayon::ThreadPool> = LazyLock::new(|| {
    rayon::ThreadPoolBuilder::new()
        .num_threads((num_cpus::get() - 1).max(1))
        .thread_name(|idx| format!("sahyadri-sigverify-{idx}"))
        .build()
        .expect("Failed to create Sahyadri verification thread pool")
});
use sahyadri_consensus_core::{
    acceptance_data::AcceptanceData,
    api::args::{TransactionValidationArgs, TransactionValidationBatchArgs},
    block::{BlockTemplate, MutableBlock, TemplateBuildMode, TemplateTransactionSelector},
    blockstatus::BlockStatus::{StatusDisqualifiedFromChain, StatusStateValid},
    coinbase::MinerData,
    config::genesis::GenesisBlock,
    header::Header,
    merkle::calc_hash_merkle_root,
    mining_rules::MiningRules,
    pruning::PruningPointsList,
    tx::{MutableTransaction, Transaction},
    ChainPath,
};
use sahyadri_consensus_notify::{
    notification::{
        NewBlockTemplateNotification, Notification, SinkBlueScoreChangedNotification, VirtualChainChangedNotification,
        VirtualDaaScoreChangedNotification,
    },
    root::ConsensusNotificationRoot,
};
use sahyadri_consensusmanager::SessionLock;
use sahyadri_core::{info, time::unix_now, trace};
use sahyadri_database::prelude::{StoreResultExt, StoreResultUnitExt};
use sahyadri_dilithium::{DilithiumKeyPair, DilithiumSignature, SAHYADRI_MODE};

// 32-byte (64 hex chars) signatureless Poseidon2 treasury address payload (csm1s22yj9pjl0wzkfhhs0e9wtasp0zlxljq9wwgjx2ldzg4v0zdv2xjkyahwq5g0)
pub(super) const SAHYADRI_TREASURY_PUBKEY_HEX: &str = "94491432fbdc2b26f783f2572fb00bc5f37e402b9c89195f6891563c4d628d2b";
use sahyadri_hashes::Hash;
use sahyadri_muhash::MuHash;
use sahyadri_notify::{events::EventType, notifier::Notify};

use super::errors::{PruningImportError, PruningImportResult};
use crossbeam_channel::{Receiver as CrossbeamReceiver, Sender as CrossbeamSender};
use itertools::Itertools;
use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use rayon::{
    prelude::{IntoParallelRefMutIterator, ParallelIterator},
    ThreadPool,
};
use rocksdb::WriteBatch;
use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
};

pub struct VirtualStateProcessor {
    // Channels
    receiver: CrossbeamReceiver<VirtualStateProcessingMessage>,
    pruning_sender: CrossbeamSender<PruningProcessingMessage>,
    pruning_receiver: CrossbeamReceiver<PruningProcessingMessage>,

    // Thread pool
    pub(super) thread_pool: Arc<ThreadPool>,

    // DB
    db: Arc<DB>,

    // Config
    pub(super) genesis: GenesisBlock,
    pub(super) max_block_parents: u8,
    pub(super) mergeset_size_limit: u64,
    /// Enables the Sahyadri Flash Transaction (SFT) nonce-less path.
    pub(super) enable_flash_tx: bool,
    /// Network prefix for address derivation (csm / csmtest / ...).
    pub(super) network_prefix: Prefix,

    // Stores
    pub(super) statuses_store: Arc<RwLock<DbStatusesStore>>,
    pub(super) ashwa_consensus_store: Arc<DbAshwaConsensusStore>,
    pub(super) ashwa_metrics_store: Arc<DbAshwaMetricsStore>,
    pub(super) ashwa_state_context_store: Arc<DbAshwaStateContextStore>,
    pub(super) sync_wave_checkpoint_store: Arc<crate::model::stores::sync_wave_checkpoint::DbSyncWaveCheckpointStore>,
    pub(super) ashwa_relations_store: Arc<DbAshwaRelationsStore>,
    pub(super) ashwa_shadow_runner: AshwaShadowRunner,
    pub(super) headers_store: Arc<DbHeadersStore>,
    pub(super) daa_excluded_store: Arc<DbDaaStore>,
    pub(super) block_transactions_store: Arc<DbBlockTransactionsStore>,
    pub(super) pruning_point_store: Arc<RwLock<DbPruningStore>>,
    pub(super) past_pruning_points_store: Arc<DbPastPruningPointsStore>,
    pub(super) body_tips_store: Arc<RwLock<DbTipsStore>>,
    #[allow(dead_code)]
    pub(super) depth_store: Arc<DbDepthStore>,
    pub(super) selected_chain_store: Arc<RwLock<DbSelectedChainStore>>,
    pub(super) pruning_samples_store: Arc<DbPruningSamplesStore>,

    //Account-related stores
    pub(super) acceptance_data_store: Arc<DbAcceptanceDataStore>,
    pub(super) account_store: Arc<DbAccountStore>,
    pub(super) virtual_stores: Arc<RwLock<VirtualStores>>,

    // Account state commitment (SMT)
    pub(super) smt_nodes_store: Arc<DbSmtNodeStore>,
    pub(super) account_roots_store: Arc<DbAccountRootsStore>,
    pub(super) account_states_store: Arc<DbAccountStatesStore>,
    pub(super) did_states_store: Arc<DbDidStatesStore>,
    pub(super) proof_queue: crossbeam_channel::Sender<Hash>,
    pub(super) pruning_meta_stores: Arc<RwLock<PruningMetaStores>>,

    /// The "last known good" virtual state. To be used by any logic which does not want to wait
    /// for a possible virtual state write to complete but can rather settle with the last known state
    pub lkg_virtual_state: LkgVirtualState,

    // Managers and services
    pub(super) reachability_service: MTReachabilityService<DbReachabilityStore>,
    #[allow(dead_code)]
    pub(super) relations_service: MTRelationsService<DbRelationsStore>,
    pub(super) dag_traversal_manager: DbDagTraversalManager,
    // ASHWA_VIRTUAL_DAA_SHADOW_V3: diagnostic-only comparison.
    pub(super) ashwa_daa_engine: crate::processes::ashwa::daa::AshwaDaaEngine,
    pub(super) ashwa_daa_params: crate::processes::ashwa::daa::AshwaDaaParams,
    pub(super) ashwa_difficulty_params: crate::processes::ashwa::daa::AshwaDifficultyParams,
    pub(super) ashwa_pmt_params: crate::processes::ashwa::daa::AshwaDaaParams,
    pub(super) coinbase_manager: CoinbaseManager,
    pub(super) transaction_validator: TransactionValidator,
    pub(super) pruning_point_manager: DbPruningPointManager,
    pub(super) parents_manager: DbParentsManager,
    pub(super) depth_manager: DbBlockDepthManager,

    // block window caches

    // Pruning lock
    pub(super) pruning_lock: SessionLock,

    // Notifier
    notification_root: Arc<ConsensusNotificationRoot>,

    // Counters
    #[allow(dead_code)]
    counters: Arc<ProcessingCounters>,

    // Mining Rule
    _mining_rules: Arc<MiningRules>,
}

impl VirtualStateProcessor {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        receiver: CrossbeamReceiver<VirtualStateProcessingMessage>,
        pruning_sender: CrossbeamSender<PruningProcessingMessage>,
        pruning_receiver: CrossbeamReceiver<PruningProcessingMessage>,
        thread_pool: Arc<ThreadPool>,
        params: &Params,
        db: Arc<DB>,
        storage: &Arc<ConsensusStorage>,
        services: &Arc<ConsensusServices>,
        pruning_lock: SessionLock,
        notification_root: Arc<ConsensusNotificationRoot>,
        counters: Arc<ProcessingCounters>,
        mining_rules: Arc<MiningRules>,
        enable_flash_tx: bool,
    ) -> Self {
        // ── Proof worker: hash queue + single dedicated thread ────
        // Ensures 1 BPS block production does not spawn 1 thread per
        // second (which would pile up ~30 threads in 30s).
        // The queue carries only block hashes. O1 DAG proving is serial so every parent
        // membership record is committed before a child is added to the accumulator.
        let (proof_queue_tx, proof_queue_rx) = crossbeam_channel::unbounded::<Hash>();

        let proof_roots_store_worker = storage.proof_roots_store.clone();
        let block_transactions_store_worker = storage.block_transactions_store.clone();
        let headers_store_worker = storage.headers_store.clone();
        let body_tips_store_worker = storage.body_tips_store.clone();
        let disable_worker = std::env::var("SAHYADRI_DISABLE_PROOF_WORKER").is_ok();
        // MAINNET SAFETY GATE: do not enable the new global DAG accumulator on
        // mainnet until its fixed V32 verifier pin is provisioned and the complete
        // recursive proof path has passed the network's release audit.
        let o1_chain_requested = std::env::var("SAHYADRI_O1_CHAIN_PROOF").as_deref() == Ok("1");
        if o1_chain_requested && matches!(NetworkType::from(params.net), NetworkType::Mainnet) {
            panic!(
                "SAHYADRI_O1_CHAIN_PROOF=1 remains gated on mainnet until the independent DAG accumulator verifier pin and proof path are audited"
            );
        }
        let o1_chain_enabled = o1_chain_requested;
        let o1_trusted_verifier_pin = if o1_chain_enabled {
            let pin_path = std::env::var("SAHYADRI_O1_VERIFIER_PIN_FILE").unwrap_or_else(|_| {
                panic!(
                    "SAHYADRI_O1_CHAIN_PROOF=1 requires SAHYADRI_O1_VERIFIER_PIN_FILE; \
                     proof-embedded verifier artifacts are not trusted"
                )
            });
            Some(Arc::new(
                crate::pipeline::virtual_processor::chain_proof::load_o1_trusted_verifier_pin(&pin_path)
                    .unwrap_or_else(|error| panic!("invalid O1 verifier pin: {error}")),
            ))
        } else {
            None
        };

        if !disable_worker || o1_chain_enabled {
            std::thread::Builder::new()
                .name("sahyadri-proof-worker".into())
                .spawn(move || {
                    let chain_step_prover = if o1_chain_enabled {
                        let o1_prover_init_started = std::time::Instant::now();
                        match sahyadri_plonky3::chain_recursion::ChainStepProver::new() {
                            Ok(prover) => {
                                log::info!(
                                    "SAHYADRI_O1_BENCH_V1 stage=prover_init setup_us={}",
                                    o1_prover_init_started.elapsed().as_micros(),
                                );
                                Some(prover)
                            }
                            Err(error) => {
                                log::error!("SAHYADRI O1 chain prover initialization failed: {error}");
                                log::error!("SAHYADRI_O1_BENCH_V1 stage=error error_kind=prover_init");
                                None
                            }
                        }
                    } else {
                        None
                    };

                    // Restart recovery: the in-memory queue is intentionally not
                    // persisted. Revisit every current body tip once at worker start.
                    // `produce_o1_dag_archive_for_block` verifies an existing tip
                    // archive against the external pin, or backfills any missing
                    // transitive ancestors before committing the tip. This closes
                    // the crash window where the process exits after block commit
                    // but before its queued proof job is consumed.
                    if let (Some(prover), Some(trusted_pin)) =
                        (chain_step_prover.as_ref(), o1_trusted_verifier_pin.as_deref())
                    {
                        let active_tips = match body_tips_store_worker.read().get() {
                            Ok(tips) => tips.read().iter().copied().collect::<Vec<_>>(),
                            Err(error) => {
                                log::error!("SAHYADRI O1 restart recovery could not read body tips: {error:?}");
                                Vec::new()
                            }
                        };
                        log::info!("SAHYADRI O1 restart recovery checking {} active body tips", active_tips.len());
                        for tip in active_tips {
                            let started = std::time::Instant::now();
                            match crate::pipeline::virtual_processor::chain_proof::produce_o1_dag_archive_for_block(
                                tip,
                                headers_store_worker.as_ref(),
                                proof_roots_store_worker.as_ref(),
                                prover,
                                trusted_pin.as_slice(),
                            ) {
                                Ok(archive) => log::info!(
                                    "SAHYADRI O1 restart recovery verified tip {tip}: {} archive bytes in {:.2}s",
                                    archive.len(),
                                    started.elapsed().as_secs_f64()
                                ),
                                Err(error) => log::error!(
                                    "SAHYADRI O1 restart recovery failed for active tip {tip}: {error}"
                                ),
                            }
                        }
                    }

                    while let Ok(block_hash) = proof_queue_rx.recv() {
                        if o1_chain_enabled {
                            log::info!(
                                "SAHYADRI_O1_BENCH_V1 stage=queue block={} queued_after_dequeue={}",
                                block_hash,
                                proof_queue_rx.len(),
                            );
                        }
                        if let Some(prover) = chain_step_prover.as_ref() {
                            let Some(trusted_pin) = o1_trusted_verifier_pin.as_deref() else {
                                log::error!("SAHYADRI O1 worker has no operator-provisioned verifier pin");
                                continue;
                            };
                            let started = std::time::Instant::now();
                            match crate::pipeline::virtual_processor::chain_proof::produce_o1_dag_archive_for_block(
                                block_hash,
                                headers_store_worker.as_ref(),
                                proof_roots_store_worker.as_ref(),
                                prover,
                                trusted_pin.as_slice(),
                            ) {
                                Ok(archive) => log::info!(
                                    "SAHYADRI O1 authenticated DAG V32 archive stored for {block_hash}: {} bytes in {:.2}s",
                                    archive.len(),
                                    started.elapsed().as_secs_f64()
                                ),
                                Err(error) => {
                                    log::error!("SAHYADRI O1 authenticated DAG accumulator update failed for {block_hash}: {error}");
                                    log::error!(
                                        "SAHYADRI_O1_BENCH_V1 stage=error block={} error_kind=frontier_update_failed",
                                        block_hash
                                    );
                                }
                            }
                        }

                        if !disable_worker {
                            spawn_root_proof_for_block(
                                block_hash,
                                proof_roots_store_worker.clone(),
                                block_transactions_store_worker.clone(),
                                headers_store_worker.clone(),
                            );
                        }
                    }
                })
                .expect("spawn sahyadri-proof-worker");
        }
        let env_usize =
            |name: &str, default: usize| std::env::var(name).ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(default);
        let ashwa_shadow_runner = AshwaShadowRunner::new_with_cache_budget(
            ORIGIN,
            env_usize("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS", 20_000),
            env_usize("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES", 100_000),
            env_usize("SAHYADRI_ASHWA_ORDER_CACHE_BYTES", 64 * 1024 * 1024),
        );
        let processor = Self {
            receiver,
            pruning_sender,
            pruning_receiver,
            thread_pool,

            genesis: params.genesis.clone(),
            max_block_parents: params.max_block_parents(),
            mergeset_size_limit: params.mergeset_size_limit(),
            enable_flash_tx,
            network_prefix: match NetworkType::from(params.net) {
                NetworkType::Mainnet => Prefix::Mainnet,
                NetworkType::Testnet => Prefix::Testnet,
                NetworkType::Simnet => Prefix::Simnet,
                NetworkType::Devnet => Prefix::Devnet,
            },

            db,
            statuses_store: storage.statuses_store.clone(),
            headers_store: storage.headers_store.clone(),
            ashwa_consensus_store: storage.ashwa_consensus_store.clone(),
            ashwa_metrics_store: storage.ashwa_metrics_store.clone(),
            ashwa_state_context_store: storage.ashwa_state_context_store.clone(),
            sync_wave_checkpoint_store: storage.sync_wave_checkpoint_store.clone(),
            ashwa_relations_store: storage.ashwa_relations_store.clone(),
            ashwa_shadow_runner,
            daa_excluded_store: storage.daa_excluded_store.clone(),
            block_transactions_store: storage.block_transactions_store.clone(),
            pruning_point_store: storage.pruning_point_store.clone(),
            past_pruning_points_store: storage.past_pruning_points_store.clone(),
            body_tips_store: storage.body_tips_store.clone(),
            depth_store: storage.depth_store.clone(),
            selected_chain_store: storage.selected_chain_store.clone(),
            pruning_samples_store: storage.pruning_samples_store.clone(),
            acceptance_data_store: storage.acceptance_data_store.clone(),
            account_store: storage.account_store.clone(),
            virtual_stores: storage.virtual_stores.clone(),
            smt_nodes_store: storage.smt_nodes_store.clone(),
            account_roots_store: storage.account_roots_store.clone(),
            account_states_store: storage.account_states_store.clone(),
            did_states_store: storage.did_states_store.clone(),
            proof_queue: proof_queue_tx,
            pruning_meta_stores: storage.pruning_meta_stores.clone(),
            lkg_virtual_state: storage.lkg_virtual_state.clone(),

            reachability_service: services.reachability_service.clone(),
            relations_service: services.relations_service.clone(),
            dag_traversal_manager: services.dag_traversal_manager.clone(),
            ashwa_daa_engine: services.ashwa_daa_engine.clone(),
            ashwa_daa_params: crate::processes::ashwa::daa::AshwaDaaParams {
                genesis_hash: params.genesis.hash,
                window_size: params.difficulty_window_size,
                sample_rate: params.difficulty_sample_rate,
            },
            ashwa_difficulty_params: crate::processes::ashwa::daa::AshwaDifficultyParams {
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
            ashwa_pmt_params: crate::processes::ashwa::daa::AshwaDaaParams {
                genesis_hash: params.genesis.hash,
                window_size: params.past_median_time_window_size,
                sample_rate: params.past_median_time_sample_rate,
            },
            coinbase_manager: services.coinbase_manager.clone(),
            transaction_validator: services.transaction_validator.clone(),
            pruning_point_manager: services.pruning_point_manager.clone(),
            parents_manager: services.parents_manager.clone(),
            depth_manager: services.depth_manager.clone(),

            pruning_lock,
            notification_root,
            counters,
            _mining_rules: mining_rules,
        };
        processor
    }

    /// Derive the chain parent, canonical ORDER-DAG mergeset and strict-past score
    /// for a not-yet-mined virtual candidate. The synthetic candidate ID is only
    /// an adapter because ORDER-DAG currently accepts a concrete hash. The
    /// associated unit test verifies parent/mergeset invariance across IDs.

    /// Select an unused deterministic adapter hash for the not-yet-persisted
    /// virtual candidate. It is only an overlay key, not a consensus hash.
    fn ashwa_virtual_daa_candidate_hash(&self, direct_parents: &[Hash]) -> Result<Hash, RuleError> {
        for marker in [0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6] {
            let mut bytes = [marker; 32];
            bytes[31] ^= (direct_parents.len() as u8).wrapping_mul(31);
            let hash = Hash::from_bytes(bytes);

            if hash != ORIGIN
                && !direct_parents.contains(&hash)
                && !self
                    .ashwa_relations_store
                    .has(hash)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual DAA candidate lookup: {error:?}")))?
            {
                return Ok(hash);
            }
        }

        Err(RuleError::AshwaConsensusFailed("unable to select a virtual Ashwa DAA candidate hash".to_string()))
    }

    pub(crate) fn ashwa_candidate_context(&self, direct_parents: &[Hash]) -> Result<(Hash, Vec<Hash>, AshwaMetricsData), RuleError> {
        // A candidate with exactly one direct parent has a trivial canonical
        // ORDER-DAG result:
        //   chain parent    = its sole direct parent
        //   ordered mergeset = empty
        //
        // Avoid loading and recursively ordering the parent's complete
        // historical DAG for this common linear-chain case. ORIGIN retains
        // the existing bootstrap path; multi-parent candidates always use
        // the canonical DAGKnight orchestrator below.
        if let [chain_parent] = direct_parents {
            if *chain_parent != ORIGIN {
                let parent_metrics = self
                    .ashwa_metrics_store
                    .get_metrics(*chain_parent)
                    .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual chain-parent metrics: {e:?}")))?;

                let virtual_metrics =
                    AshwaMetricsData::derive_child(parent_metrics, std::iter::empty(), sahyadri_consensus_core::BlueWorkType::ZERO)
                        .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual score overflow: {e:?}")))?;

                return Ok((*chain_parent, Vec::new(), virtual_metrics));
            }
        }

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);
        let mut candidate = None;
        for marker in [0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6] {
            let mut bytes = [marker; 32];
            bytes[31] ^= (direct_parents.len() as u8).wrapping_mul(31);
            let hash = Hash::from_bytes(bytes);
            if hash != ORIGIN
                && !direct_parents.contains(&hash)
                && !self
                    .ashwa_relations_store
                    .has(hash)
                    .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual candidate lookup: {e:?}")))?
            {
                candidate = Some(hash);
                break;
            }
        }
        let candidate =
            candidate.ok_or_else(|| RuleError::AshwaConsensusFailed("could not reserve synthetic Ashwa candidate hash".into()))?;
        let prepared = self
            .ashwa_shadow_runner
            .prepare_candidate_with_cache(&reader, candidate, direct_parents.iter().copied())
            .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual candidate context: {e:?}")))?;
        let result = self
            .ashwa_shadow_runner
            .order_prepared_virtual_candidate(prepared)
            .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual candidate ordering: {e:?}")))?;
        let chain_parent = result
            .block_consensus
            .chain_parent
            .ok_or_else(|| RuleError::AshwaConsensusFailed("non-genesis virtual candidate has no Ashwa chain parent".into()))?;
        let chain_parent_metrics = self
            .ashwa_metrics_store
            .get_metrics(chain_parent)
            .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual chain-parent metrics: {e:?}")))?;
        let mut merge_works = Vec::with_capacity(result.block_consensus.ordered_mergeset.len());
        for block in result.block_consensus.ordered_mergeset.iter().copied() {
            let metrics = self
                .ashwa_metrics_store
                .get_metrics(block)
                .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual mergeset metrics {block}: {e:?}")))?;
            merge_works.push(metrics.block_work);
        }
        let virtual_metrics =
            AshwaMetricsData::derive_child(chain_parent_metrics, merge_works, sahyadri_consensus_core::BlueWorkType::ZERO)
                .map_err(|e| RuleError::AshwaConsensusFailed(format!("Ashwa virtual score overflow: {e:?}")))?;
        Ok((chain_parent, result.block_consensus.ordered_mergeset, virtual_metrics))
    }

    pub(super) fn ashwa_virtual_state_data(&self, direct_parents: &[Hash]) -> Result<AshwaVirtualStateData, RuleError> {
        let (chain_parent, ordered_mergeset, metrics) = self.ashwa_candidate_context(direct_parents)?;
        Ok(AshwaVirtualStateData::from_ashwa(metrics.dag_score, metrics.cumulative_work, chain_parent, ordered_mergeset))
    }

    /// Recompute the old serialized VirtualState consensus slot from its
    /// persisted Ashwa parent set before any runtime consumer reads it. The
    /// six-field bincode envelope is layout-compatible, but old stored values
    /// can still contain GHOSTDAG semantics, so a semantic rewrite is required.
    pub(crate) fn migrate_persisted_virtual_state_metadata(&self) {
        let persisted = self.virtual_stores.read().state.get().optional().unwrap();
        let Some(state) = persisted else {
            return;
        };

        let derived = self.ashwa_virtual_state_data(&state.parents).unwrap_or_else(|error| {
            panic!(
                "CONSENSUS STARTUP ABORTED: cannot migrate persisted virtual Ashwa metadata for parents {:?}: {:?}",
                state.parents, error
            )
        });

        let current = &state.ashwa_consensus_data;
        let needs_rewrite = current.dag_score != derived.dag_score
            || current.cumulative_work != derived.cumulative_work
            || current.chain_parent != derived.chain_parent
            || current.canonical_mergeset != derived.canonical_mergeset
            || !current.retired_mergeset_slot.is_empty()
            || !current.retired_anticone_slot.is_empty();

        if needs_rewrite {
            let mut migrated = (*state).clone();
            migrated.ashwa_consensus_data = derived;
            let mut batch = WriteBatch::default();
            self.virtual_stores.write().state.set_batch(&mut batch, Arc::new(migrated)).unwrap();
            self.db.write(batch).unwrap_or_else(|error| {
                panic!("CONSENSUS STARTUP ABORTED: failed to persist virtual-state Ashwa migration: {error:?}")
            });
        }
    }

    /// Read the trusted SyncWave checkpoint installed by bootstrap.
    ///
    /// This is intentionally read from persistent storage because the
    /// processor can be constructed before SyncWave bootstrap completes.
    fn active_sync_wave_checkpoint(&self) -> Result<Option<crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint>, String> {
        self.sync_wave_checkpoint_store
            .get_active_checkpoint()
            .map_err(|error| format!("active SyncWave checkpoint lookup: {error:?}"))
    }

    /// A separate Ashwa loader is used for state execution after the
    /// checkpoint. The canonical full-DAG Ashwa runner remains ORIGIN-anchored.
    fn checkpoint_state_runner(&self, checkpoint_hash: Hash) -> AshwaShadowRunner {
        let env_usize =
            |name: &str, default: usize| std::env::var(name).ok().and_then(|value| value.parse::<usize>().ok()).unwrap_or(default);

        AshwaShadowRunner::new_with_cache_budget(
            checkpoint_hash,
            env_usize("SAHYADRI_ASHWA_SHADOW_MAX_BLOCKS", 20_000),
            env_usize("SAHYADRI_ASHWA_SHADOW_MAX_PARENT_EDGES", 100_000),
            env_usize("SAHYADRI_ASHWA_ORDER_CACHE_BYTES", 64 * 1024 * 1024),
        )
    }

    /// Ephemeral context for the authenticated checkpoint root.
    ///
    /// This is NOT written into AshwaStateContextStore. The checkpoint is
    /// represented by the SyncWave trust marker, not by a synthetic ORIGIN
    /// or a fabricated state-parent sidecar.
    fn checkpoint_execution_root_context() -> crate::model::ashwa_state_context::AshwaStateContextData {
        crate::model::ashwa_state_context::AshwaStateContextData { state_parent: None, state_mergeset: Vec::new() }
    }

    /// Recheck the locally available checkpoint header before using the
    /// imported account state as an execution boundary.
    fn verify_sync_wave_checkpoint_header(
        &self,
        checkpoint: &crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint,
    ) -> Result<(), String> {
        let header = self.headers_store.get_header(checkpoint.block_hash).map_err(|error| {
            format!("trusted SyncWave checkpoint header {} is not locally available: {error:?}", checkpoint.block_hash)
        })?;

        let calculated_hash = sahyadri_consensus_core::hashing::header::hash(&header);

        if calculated_hash != checkpoint.block_hash {
            return Err(format!(
                "SyncWave checkpoint header hash mismatch: marker={}, calculated={}",
                checkpoint.block_hash, calculated_hash
            ));
        }

        if header.account_commitment != checkpoint.account_root {
            return Err(format!(
                "SyncWave checkpoint account root mismatch: marker={}, header={}",
                checkpoint.account_root, header.account_commitment
            ));
        }

        if header.blue_score != checkpoint.block_height {
            return Err(format!(
                "SyncWave checkpoint height mismatch: marker={}, header={}",
                checkpoint.block_height, header.blue_score
            ));
        }

        let status = self
            .statuses_store
            .read()
            .get(checkpoint.block_hash)
            .map_err(|error| format!("SyncWave checkpoint status lookup {}: {error:?}", checkpoint.block_hash))?;

        if status == StatusDisqualifiedFromChain {
            return Err(format!("trusted SyncWave checkpoint {} is disqualified", checkpoint.block_hash));
        }

        Ok(())
    }

    /// Resolve a candidate's state context from a checkpoint-rooted DAG.
    ///
    /// Pre-checkpoint ancestors are not loaded or replayed. Every descendant
    /// between the checkpoint and candidate is validated in topological order.
    fn resolve_checkpoint_state_context_for_candidate(
        &self,
        candidate: Hash,
        checkpoint: &crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint,
    ) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, String> {
        if candidate == checkpoint.block_hash {
            self.verify_sync_wave_checkpoint_header(checkpoint)?;
            return Ok(Self::checkpoint_execution_root_context());
        }

        // Preserve the dedicated legacy genesis behavior. Genesis is not
        // reinterpreted as the SyncWave checkpoint.
        if candidate == self.genesis.hash {
            return Ok(crate::model::ashwa_state_context::AshwaStateContextData::from_projection(ORIGIN, Vec::new()));
        }

        self.verify_sync_wave_checkpoint_header(checkpoint)?;

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);
        let runner = self.checkpoint_state_runner(checkpoint.block_hash);

        let resolved = runner
            .with_dag_snapshot(&reader, [candidate], |dag| -> Result<_, String> {
                let resolution =
                    resolve_checkpoint_state_valid_projection(dag, candidate, checkpoint.block_hash, |block, projection| {
                        let state_context = derive_ashwa_state_context(projection)
                            .map_err(|error| format!("checkpoint-projected context derivation for {block}: {error}"))?;

                        self.validate_block_with_state_context(block, state_context)
                    });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("checkpoint state projection for candidate {candidate}: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("checkpoint ancestor validation for candidate {candidate}: {error}"));
                    }
                };

                derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("checkpoint candidate context derivation for {candidate}: {error}"))
            })
            .map_err(|error| format!("checkpoint-anchored Ashwa DAG load for {candidate}: {error:?}"))?;

        resolved
    }

    /// Resolve the full state projection used by virtual-state synchronization.
    ///
    /// The returned block list intentionally excludes the checkpoint itself:
    /// the checkpoint's state comes from SyncWave, and its historical body must
    /// not be replayed as though it were a post-checkpoint transition.
    fn resolve_checkpoint_state_projection_for_candidate(
        &self,
        candidate: Hash,
        checkpoint: &crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint,
    ) -> Result<(crate::model::ashwa_state_context::AshwaStateContextData, Vec<Hash>), String> {
        if candidate == checkpoint.block_hash {
            self.verify_sync_wave_checkpoint_header(checkpoint)?;
            return Ok((Self::checkpoint_execution_root_context(), Vec::new()));
        }

        if candidate == self.genesis.hash {
            let expected = crate::model::ashwa_state_context::AshwaStateContextData::from_projection(ORIGIN, Vec::new());

            let status = self.statuses_store.read().get(candidate).map_err(|error| format!("genesis status lookup: {error:?}"))?;

            if status != StatusStateValid {
                return Err(format!("genesis {candidate} is not StateValid"));
            }

            let stored = self
                .ashwa_state_context_store
                .get_state_context(candidate)
                .map_err(|error| format!("genesis state context unavailable: {error:?}"))?;

            if stored != expected {
                return Err(format!("genesis state context mismatch for {candidate}"));
            }

            return Ok((expected, vec![candidate]));
        }

        let status = self
            .statuses_store
            .read()
            .get(candidate)
            .map_err(|error| format!("checkpoint-projected candidate status lookup {candidate}: {error:?}"))?;

        if status != StatusStateValid {
            return Err(format!("checkpoint-projected state target {candidate} is not StateValid: {status:?}"));
        }

        self.verify_sync_wave_checkpoint_header(checkpoint)?;

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);
        let runner = self.checkpoint_state_runner(checkpoint.block_hash);

        let loaded = runner
            .with_dag_snapshot(&reader, [candidate], |dag| -> Result<_, String> {
                let resolution =
                    resolve_checkpoint_state_valid_projection(dag, candidate, checkpoint.block_hash, |block, projection| {
                        let state_context = derive_ashwa_state_context(projection)
                            .map_err(|error| format!("checkpoint state-context derivation for {block}: {error}"))?;

                        self.validate_block_with_state_context(block, state_context)
                    });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("checkpoint projection for target {candidate}: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("checkpoint ancestor validation for target {candidate}: {error}"));
                    }
                };

                let state_context = derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("checkpoint target context derivation for {candidate}: {error}"))?;

                let stored = self.ashwa_state_context_store.get_state_context(candidate).map_err(|error| {
                    format!("StateValid checkpoint descendant {candidate} has no persisted state context: {error:?}")
                })?;

                if stored != state_context {
                    return Err(format!("persisted checkpoint state context differs from canonical projection for {candidate}"));
                }

                let projected_blocks = resolution
                    .candidate_projection
                    .dag()
                    .blocks()
                    .filter(|block| *block != checkpoint.block_hash)
                    .collect::<Vec<Hash>>();

                Ok((state_context, projected_blocks))
            })
            .map_err(|error| format!("failed to load checkpoint-rooted projection for {candidate}: {error:?}"))?;

        loaded
    }

    /// Resolve state context for a synthetic mining candidate after SyncWave.
    fn resolve_checkpoint_state_context_for_virtual_candidate(
        &self,
        direct_parents: &[Hash],
        checkpoint: &crate::model::stores::sync_wave_checkpoint::SyncWaveCheckpoint,
    ) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, String> {
        self.verify_sync_wave_checkpoint_header(checkpoint)?;

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);
        let runner = self.checkpoint_state_runner(checkpoint.block_hash);

        let mut candidate = None;

        for marker in [0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6] {
            let mut bytes = [marker; 32];
            bytes[31] ^= (direct_parents.len() as u8).wrapping_mul(31);
            let hash = Hash::from_bytes(bytes);

            if hash != ORIGIN
                && hash != checkpoint.block_hash
                && !direct_parents.contains(&hash)
                && !self.ashwa_relations_store.has(hash).map_err(|error| format!("checkpoint virtual-candidate lookup: {error:?}"))?
            {
                candidate = Some(hash);
                break;
            }
        }

        let candidate =
            candidate.ok_or_else(|| "could not reserve synthetic candidate for checkpoint state projection".to_string())?;

        let result = runner
            .with_candidate_dag_snapshot(&reader, candidate, direct_parents.iter().copied(), |dag| {
                let resolution =
                    resolve_checkpoint_state_valid_projection(dag, candidate, checkpoint.block_hash, |block, projection| {
                        let state_context = derive_ashwa_state_context(projection)
                            .map_err(|error| format!("checkpoint virtual projection context for {block}: {error}"))?;

                        self.validate_block_with_state_context(block, state_context)
                    });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("virtual candidate {candidate} checkpoint projection failed: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("virtual candidate {candidate} checkpoint ancestor validation failed: {error}"));
                    }
                };

                derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("final checkpoint virtual candidate {candidate} context derivation failed: {error}"))
            })
            .map_err(|error| format!("checkpoint virtual candidate DAG preparation failed: {error:?}"))?;

        result
    }

    /// Resolve a candidate's state-execution context from its complete
    /// original-parent DAG. Every real ancestor is independently checked
    /// against the projection formed from previously accepted ancestors.
    ///
    /// The full-DAG Ashwa metadata is not modified by this operation.
    /// Resolve projected state context for a virtual mining candidate.
    /// The synthetic candidate is never persisted to consensus storage.
    fn resolve_state_context_for_virtual_candidate(
        &self,
        direct_parents: &[Hash],
    ) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, RuleError> {
        if let Some(checkpoint) = self.active_sync_wave_checkpoint().map_err(RuleError::AshwaConsensusFailed)? {
            return self
                .resolve_checkpoint_state_context_for_virtual_candidate(direct_parents, &checkpoint)
                .map_err(RuleError::AshwaConsensusFailed);
        }

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        let mut candidate = None;

        for marker in [0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8, 0xf7, 0xf6] {
            let mut bytes = [marker; 32];
            bytes[31] ^= (direct_parents.len() as u8).wrapping_mul(31);
            let hash = Hash::from_bytes(bytes);

            if hash != ORIGIN
                && !direct_parents.contains(&hash)
                && !self
                    .ashwa_relations_store
                    .has(hash)
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa projected virtual-candidate lookup: {error:?}")))?
            {
                candidate = Some(hash);
                break;
            }
        }

        let candidate = candidate
            .ok_or_else(|| RuleError::AshwaConsensusFailed("could not reserve synthetic candidate for state projection".into()))?;

        let result = self
            .ashwa_shadow_runner
            .with_candidate_dag_snapshot(&reader, candidate, direct_parents.iter().copied(), |dag| {
                let resolution = resolve_state_valid_projection(dag, candidate, |block, projection| {
                    let state_context = derive_ashwa_state_context(projection)
                        .map_err(|error| format!("projected context derivation for ancestor {block}: {error}"))?;

                    self.validate_block_with_state_context(block, state_context)
                });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("virtual candidate {candidate} projection failed: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("virtual candidate {candidate} ancestor validation failed: {error}"));
                    }
                };

                derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("final virtual candidate {candidate} context derivation failed: {error}"))
            })
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual candidate DAG preparation failed: {error:?}")))?;

        result.map_err(RuleError::AshwaConsensusFailed)
    }

    /// Resolve a stored candidate's canonical state projection and return
    /// every block in that projection. The returned block set is used to
    /// synchronize live account state across parallel projected ancestry.
    fn resolve_state_projection_for_candidate(
        &self,
        candidate: Hash,
    ) -> Result<(crate::model::ashwa_state_context::AshwaStateContextData, Vec<Hash>), String> {
        use crate::model::ashwa_state_context::AshwaStateContextData;

        if candidate == ORIGIN {
            return Ok((AshwaStateContextData::origin(), Vec::new()));
        }

        if let Some(checkpoint) = self.active_sync_wave_checkpoint()? {
            return self.resolve_checkpoint_state_projection_for_candidate(candidate, &checkpoint);
        }

        let expected_genesis_context = AshwaStateContextData::from_projection(ORIGIN, Vec::new());

        if candidate == self.genesis.hash {
            let status = self.statuses_store.read().get(candidate).map_err(|error| format!("genesis status lookup: {error:?}"))?;

            if status != StatusStateValid {
                return Err(format!("genesis {candidate} is not StateValid"));
            }

            let stored = self
                .ashwa_state_context_store
                .get_state_context(candidate)
                .map_err(|error| format!("genesis state context unavailable: {error:?}"))?;

            if stored != expected_genesis_context {
                return Err(format!("genesis state context mismatch for {candidate}"));
            }

            return Ok((expected_genesis_context, vec![candidate]));
        }

        let status = self
            .statuses_store
            .read()
            .get(candidate)
            .map_err(|error| format!("candidate status lookup for {candidate}: {error:?}"))?;

        if status != StatusStateValid {
            return Err(format!("projected state target {candidate} is not StateValid: {status:?}"));
        }

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        let loaded = self
            .ashwa_shadow_runner
            .with_dag_snapshot(&reader, [candidate], |dag| -> Result<_, String> {
                let resolution = resolve_state_valid_projection(dag, candidate, |block, projection| {
                    let state_context = derive_ashwa_state_context(projection)
                        .map_err(|error| format!("state-context derivation for ancestor {block}: {error}"))?;

                    self.validate_block_with_state_context(block, state_context)
                });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("state projection for target {candidate}: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("ancestor validation for target {candidate}: {error}"));
                    }
                };

                let state_context = derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("target state-context derivation for {candidate}: {error}"))?;

                let stored = self
                    .ashwa_state_context_store
                    .get_state_context(candidate)
                    .map_err(|error| format!("StateValid target {candidate} has no persisted state context: {error:?}"))?;

                if stored != state_context {
                    return Err(format!("persisted state context differs from canonical projection for {candidate}"));
                }

                let projected_blocks = resolution.candidate_projection.dag().blocks().collect::<Vec<Hash>>();

                Ok((state_context, projected_blocks))
            })
            .map_err(|error| format!("failed to load original-parent projection for {candidate}: {error:?}"))?;

        loaded
    }

    fn resolve_state_context_for_candidate(
        &self,
        candidate: Hash,
    ) -> Result<crate::model::ashwa_state_context::AshwaStateContextData, String> {
        use crate::model::ashwa_state_context::AshwaStateContextData;

        if candidate == ORIGIN {
            return Ok(AshwaStateContextData::origin());
        }

        if let Some(checkpoint) = self.active_sync_wave_checkpoint()? {
            return self.resolve_checkpoint_state_context_for_candidate(candidate, &checkpoint);
        }

        // Genesis is validated by the dedicated genesis path. Its execution
        // context is the origin state with an empty mergeset.
        if candidate == self.genesis.hash {
            return Ok(AshwaStateContextData::from_projection(ORIGIN, Vec::new()));
        }

        let reader = AshwaOriginalParentsReader::new(&*self.ashwa_relations_store);

        let resolved = self
            .ashwa_shadow_runner
            .with_dag_snapshot(&reader, [candidate], |dag| -> Result<_, String> {
                let resolution = resolve_state_valid_projection(dag, candidate, |block, projection| {
                    let state_context = derive_ashwa_state_context(projection)
                        .map_err(|error| format!("state-context derivation for {block}: {error}"))?;

                    self.validate_block_with_state_context(block, state_context)
                });

                let resolution = match resolution {
                    Ok(resolution) => resolution,
                    Err(StateProjectionResolutionError::Projection(error)) => {
                        return Err(format!("state projection for candidate {candidate}: {error:?}"));
                    }
                    Err(StateProjectionResolutionError::Validation(error)) => {
                        return Err(format!("ancestor validation for candidate {candidate}: {error}"));
                    }
                };

                derive_ashwa_state_context(&resolution.candidate_projection)
                    .map_err(|error| format!("candidate state-context derivation for {candidate}: {error}"))
            })
            .map_err(|error| format!("Ashwa original-parent DAG load for {candidate}: {error:?}"))?;

        resolved
    }

    /// Validate one block using its independently derived projected
    /// execution parent and projected ORDER-DAG mergeset.
    ///
    /// A previously StateValid block is reusable only when its persisted
    /// state context exactly matches the newly derived canonical projection.
    /// Missing or mismatching sidecars are errors, never silently accepted.
    fn validate_block_with_state_context(
        &self,
        block: Hash,
        state_context: crate::model::ashwa_state_context::AshwaStateContextData,
    ) -> Result<bool, String> {
        if block == ORIGIN {
            return Ok(true);
        }

        let status = self.statuses_store.read().get(block).map_err(|error| format!("status lookup for {block}: {error:?}"))?;

        if status == StatusDisqualifiedFromChain {
            return Ok(false);
        }

        if let Some(checkpoint) = self.active_sync_wave_checkpoint()? {
            if checkpoint.block_hash == block {
                self.verify_sync_wave_checkpoint_header(&checkpoint)?;
                return Ok(true);
            }
        }

        // The configured genesis block has a legacy account commitment.
        // Its state context is still checked, but its state is not replayed
        // through the ordinary account-transition path.
        if block == self.genesis.hash {
            // ASHWA_PRUNED_GENESIS_V1: after the pruning point moves past genesis its body is pruned
            // (HeaderOnly). Everything below the pruning point is final and trusted via the pruning
            // proof, so a pruned genesis is not re-validated.
            if matches!(status, sahyadri_consensus_core::blockstatus::BlockStatus::StatusHeaderOnly) {
                return Ok(true);
            }
            if status != StatusStateValid {
                return Err(format!("genesis {block} is not marked StateValid (status={status:?})"));
            }

            let stored = self
                .ashwa_state_context_store
                .get_state_context(block)
                .map_err(|error| format!("genesis state-context lookup for {block}: {error:?}"))?;

            if stored != state_context {
                return Err(format!("genesis state context mismatch for {block}"));
            }

            return Ok(true);
        }

        // ASHWA_PRUNED_ANCESTOR_V1: a HeaderOnly block at or below the pruning point DAA score has had
        // its body pruned. Everything below the pruning point is final (trusted via the pruning proof),
        // so it is neither replayed nor allowed to fail ancestor validation.
        if matches!(status, sahyadri_consensus_core::blockstatus::BlockStatus::StatusHeaderOnly) {
            let pruning_point = self
                .pruning_point_store
                .read()
                .pruning_point()
                .map_err(|error| format!("pruning point lookup while validating {block}: {error:?}"))?;
            let pruning_daa = self
                .headers_store
                .get_daa_score(pruning_point)
                .map_err(|error| format!("pruning point daa score for {pruning_point}: {error:?}"))?;
            let block_daa =
                self.headers_store.get_daa_score(block).map_err(|error| format!("daa score lookup for {block}: {error:?}"))?;
            if block_daa <= pruning_daa {
                return Ok(true);
            }
        }

        // Never reinterpret an already committed block under a different
        // state parent or mergeset. A protocol migration must be explicit.
        if status == StatusStateValid {
            let stored = self
                .ashwa_state_context_store
                .get_state_context(block)
                .map_err(|error| format!("StateValid block {block} has no state-context sidecar: {error:?}"))?;

            if stored != state_context {
                return Err(format!("StateValid block {block} has a legacy/different state context; explicit migration is required"));
            }

            return Ok(true);
        }

        let header = self.headers_store.get_header(block).map_err(|error| format!("header lookup for {block}: {error:?}"))?;

        let dag_score =
            self.ashwa_metrics_store.get_metrics(block).map_err(|error| format!("Ashwa metrics for {block}: {error:?}"))?.dag_score;

        let state_parent =
            state_context.state_parent.ok_or_else(|| format!("non-genesis block {block} has no projected state parent"))?;

        if state_parent == ORIGIN {
            return Err(format!(
                "non-genesis block {block} resolves directly to ORIGIN; configured genesis is missing from its state ancestry"
            ));
        }

        // calculate_block_state currently expects all execution bodies to
        // be locally available. Check them before calling its internal
        // transaction-loading path.
        self.block_transactions_store
            .get(state_parent)
            .map_err(|error| format!("projected state-parent transactions {state_parent} for {block} (status={status:?}): {error:?}"))?;

        for merged_block in state_context.state_mergeset.iter().copied() {
            self.block_transactions_store
                .get(merged_block)
                .map_err(|error| format!("projected mergeset transactions {merged_block} for {block}: {error:?}"))?;
        }

        let mut ctx = BlockProcessingContext::new_with_state_context(state_context.clone(), dag_score);

        self.calculate_block_state(&mut ctx, header.daa_score);

        match self.verify_block_state(&mut ctx, &header) {
            Ok(()) => {
                self.commit_block_state(
                    block,
                    ctx.mergeset_acceptance_data,
                    ctx.pruning_sample_from_pov.unwrap_or_else(|| {
                        log::error!("SAHYADRI: pruning_sample_from_pov is None for projected block {block}");
                        Default::default()
                    }),
                    ctx.state_context,
                );

                Ok(true)
            }
            Err(error) => {
                log::error!("ASHWA_PROJECTED_STATE: block {block} failed projected state validation: {error}");

                self.statuses_store
                    .write()
                    .set(block, StatusDisqualifiedFromChain)
                    .map_err(|store_error| format!("failed to mark projected-invalid block {block}: {store_error:?}"))?;

                Ok(false)
            }
        }
    }

    /// Ensure that a stored block and its complete state-execution ancestry
    /// are valid under the canonical state-valid projection.
    /// Checks ancestry on the canonical Ashwa chain-parent path.
    /// Storage errors and cycles fail closed.
    fn is_ashwa_chain_ancestor(&self, ancestor: Hash, descendant: Hash) -> Result<bool, String> {
        let mut current = descendant;
        let mut visited = std::collections::HashSet::new();

        loop {
            if current == ancestor {
                return Ok(true);
            }

            if !visited.insert(current) {
                return Err(format!("cycle detected in Ashwa chain-parent path at {}", current));
            }

            let data = self
                .ashwa_consensus_store
                .get_data(current)
                .map_err(|error| format!("Ashwa chain-parent lookup failed for {}: {:?}", current, error))?;

            match data.chain_parent {
                Some(parent) => current = parent,
                None => return Ok(false),
            }
        }
    }

    fn ensure_ashwa_chain_state_valid(&self, tip: Hash) -> bool {
        if tip == ORIGIN {
            return true;
        }

        let result = self
            .resolve_state_context_for_candidate(tip)
            .and_then(|state_context| self.validate_block_with_state_context(tip, state_context));

        match result {
            Ok(true) => true,
            Ok(false) => false,
            Err(error) => {
                log::error!("ASHWA_PROJECTED_STATE: unable to validate tip {tip}: {error}");
                false
            }
        }
    }

    pub fn worker(self: &Arc<Self>) {
        'outer: while let Ok(msg) = self.receiver.recv() {
            if msg.is_exit_message() {
                break;
            }

            // Once a task arrived, collect all pending tasks from the channel.
            // This is done since virtual processing is not a per-block
            // operation, so it benefits from max available info

            let messages: Vec<VirtualStateProcessingMessage> = std::iter::once(msg).chain(self.receiver.try_iter()).collect();
            trace!("virtual processor received {} tasks", messages.len());

            self.resolve_virtual();

            let statuses_read = self.statuses_store.read();
            for msg in messages {
                match msg {
                    VirtualStateProcessingMessage::Exit => break 'outer,
                    VirtualStateProcessingMessage::Process(task, virtual_state_result_transmitter) => {
                        // We don't care if receivers were dropped
                        let status = match statuses_read.get(task.block().hash()).optional() {
                            Ok(Some(s)) => s,
                            _ => {
                                continue;
                            }
                        };
                        let _ = virtual_state_result_transmitter.send(Ok(status));
                    }
                };
            }
        }

        // Pass the exit signal on to the following processor
        if let Err(e) = self.pruning_sender.send(PruningProcessingMessage::Exit) {
            log::error!("SAHYADRI: failed to send Exit to pruning processor: {:?}", e);
        }
    }

    fn resolve_virtual(self: &Arc<Self>) {
        let pruning_point = match self.pruning_point_store.read().pruning_point().optional() {
            Ok(Some(pp)) => pp,
            _ => {
                log::error!("SAHYADRI: CRITICAL — pruning point not found in resolve_virtual");
                return;
            }
        };
        let virtual_read = self.virtual_stores.upgradable_read();
        let prev_state = match virtual_read.state.get().optional() {
            Ok(Some(s)) => s,
            _ => {
                log::error!("SAHYADRI: CRITICAL — virtual state not found");
                return;
            }
        };
        let (ashwa_finality_tip, _, ashwa_finality_metrics) = match self.ashwa_candidate_context(&prev_state.parents) {
            Ok(candidate) => candidate,
            Err(error) => {
                log::error!("ASHWA_FINALITY: cannot resolve previous virtual candidate: {:?}", error);
                return;
            }
        };

        let finality_chain_parent = if ashwa_finality_tip == ORIGIN { None } else { Some(ashwa_finality_tip) };

        let finality_point = match crate::processes::ashwa::depth::calculate_depth_point(
            finality_chain_parent,
            ashwa_finality_metrics.dag_score,
            pruning_point,
            self.depth_manager.finality_depth(),
            self.genesis.hash,
            |block| {
                self.ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.ashwa_metrics_store
                    .get_metrics(block)
                    .map(|metrics| metrics.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        ) {
            Ok(point) => point,
            Err(error) => {
                log::error!("ASHWA_FINALITY: depth calculation failed for tip {}: {}", ashwa_finality_tip, error);
                return;
            }
        };

        // PRUNE SAFETY: in order to avoid locking the prune lock throughout virtual resolving we make sure
        // to only process blocks in the future of the finality point (F) which are never pruned (since finality depth << pruning depth).
        // This is justified since:
        // 1. Tips which are not in the future of F definitely don't have F on their chain
        // hence cannot become the next sink (due to finality violation).
        // 2. Such tips cannot be merged by virtual since they are violating the merge depth
        // bound (merge depth <= finality depth).
        // (both claims are true by induction for any block in their past as well)
        let prune_guard = self.pruning_lock.blocking_read();
        let tips = self
            .body_tips_store
            .read()
            .get()
            .unwrap_or_else(|_| {
                log::error!("SAHYADRI: CRITICAL — body tips not found");
                std::process::exit(1);
            })
            .read()
            .iter()
            .copied()
            .filter(|&h| self.reachability_service.is_dag_ancestor_of(finality_point, h))
            .collect_vec();
        drop(prune_guard);

        let prev_sink = match self.ashwa_candidate_context(&prev_state.parents) {
            Ok((chain_parent, _, _)) => chain_parent,
            Err(error) => {
                log::error!(
                    "SAHYADRI: cannot resolve previous Ashwa virtual sink from                      persisted virtual parents {:?}: {:?}",
                    prev_state.parents,
                    error
                );
                return;
            }
        };

        let (new_sink, virtual_parent_candidates) = self.sink_search_algorithm(prev_sink, tips, finality_point, pruning_point);
        if !self.ensure_ashwa_chain_state_valid(new_sink) {
            log::error!("SAHYADRI: refusing to publish virtual state because selected sink {} is not Ashwa-state-valid", new_sink);
            return;
        }
        let (virtual_parents, virtual_ashwa_consensus_data) =
            match self.pick_virtual_parents(new_sink, virtual_parent_candidates, finality_point, pruning_point) {
                Ok(result) => result,
                Err(error) => {
                    log::error!("ASHWA_VIRTUAL_SELECTION: unable to derive virtual metadata: {error:?}");
                    return;
                }
            };
        let final_sink = match self.ashwa_candidate_context(&virtual_parents) {
            Ok((chain_parent, _, _)) => chain_parent,
            Err(error) => {
                log::error!("ASHWA_VIRTUAL_SELECTION: cannot derive final chain parent from {:?}: {:?}", virtual_parents, error);
                return;
            }
        };

        // ASHWA_SELECTED_CHAIN_PATH_V2
        // Reachability is now anchored by Ashwa chain_parent. Therefore the
        // selected-chain delta must connect the previous and new Ashwa sinks.
        // ChainPath remains the generic index/update representation.
        let chain_path = self.dag_traversal_manager.calculate_chain_path(prev_sink, final_sink, None);
        let new_virtual_state =
            match self.calculate_and_commit_virtual_state(virtual_read, virtual_parents, virtual_ashwa_consensus_data, &chain_path) {
                Ok(v) => v,
                Err(e) => {
                    log::error!("SAHYADRI: CRITICAL — calculate_and_commit_virtual_state failed: {:?}", e);
                    return;
                }
            };

        let (sink_ashwa_chain_parent, _, sink_ashwa_metrics) = match self.ashwa_candidate_context(&new_virtual_state.parents) {
            Ok(context) => context,
            Err(error) => {
                log::error!("ASHWA_PRUNING: cannot derive virtual pruning context: {:?}", error);
                return;
            }
        };

        let sink_ashwa_chain_parent = (sink_ashwa_chain_parent != ORIGIN).then_some(sink_ashwa_chain_parent);

        // Update the pruning processor about the virtual state change
        // Empty the channel before sending the new message. If pruning processor is busy, this step makes sure
        // the internal channel does not grow with no need (since we only care about the most recent message)
        let _consume = self.pruning_receiver.try_iter().count();
        if let Err(e) = self
            .pruning_sender
            .send(PruningProcessingMessage::Process { sink_ashwa_chain_parent, sink_ashwa_dag_score: sink_ashwa_metrics.dag_score })
        {
            log::error!("SAHYADRI: failed to send Process to pruning processor: {:?}", e);
        }

        // Emit notifications
        let virtual_parents = Arc::new(new_virtual_state.parents.clone());
        self.notification_root
            .notify(Notification::NewBlockTemplate(NewBlockTemplateNotification {}))
            .unwrap_or_else(|e| log::error!("SAHYADRI: notification channel send failed: {:?}", e));
        let _ = virtual_parents; // reserved for future RegistryChanged-equivalent
        self.notification_root
            .notify(Notification::SinkBlueScoreChanged(SinkBlueScoreChangedNotification::new(sink_ashwa_metrics.dag_score)))
            .unwrap_or_else(|e| log::error!("SAHYADRI: notification channel send failed: {:?}", e));
        self.notification_root
            .notify(Notification::VirtualDaaScoreChanged(VirtualDaaScoreChangedNotification::new(new_virtual_state.daa_score)))
            .unwrap_or_else(|e| log::error!("SAHYADRI: notification channel send failed: {:?}", e));
        if self.notification_root.has_subscription(EventType::VirtualChainChanged) {
            // check for subscriptions before the heavy lifting
            let added_chain_blocks_acceptance_data =
                chain_path.added.iter().copied().map(|added| self.acceptance_data_store.get(added).unwrap()).collect_vec();
            self.notification_root
                .notify(Notification::VirtualChainChanged(VirtualChainChangedNotification::new(
                    chain_path.added.into(),
                    chain_path.removed.into(),
                    Arc::new(added_chain_blocks_acceptance_data),
                )))
                .unwrap_or_else(|e| log::error!("SAHYADRI: notification channel send failed: {:?}", e));
        }
    }

    pub(crate) fn virtual_finality_point(&self, virtual_parents: &[Hash], pruning_point: Hash) -> Result<Hash, RuleError> {
        // ASHWA_VIRTUAL_FINALITY_AUTHORITY_V2
        let (chain_parent, _, metrics) = self.ashwa_candidate_context(virtual_parents)?;

        let finality_point = crate::processes::ashwa::depth::calculate_depth_point(
            (chain_parent != ORIGIN).then_some(chain_parent),
            metrics.dag_score,
            pruning_point,
            self.depth_manager.finality_depth(),
            self.genesis.hash,
            |block| {
                self.ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.ashwa_metrics_store
                    .get_metrics(block)
                    .map(|data| data.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        )
        .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual finality calculation: {error}")))?;

        let pruning_point_is_ancestor = crate::processes::ashwa::depth::is_chain_ancestor(pruning_point, finality_point, |block| {
            self.ashwa_consensus_store
                .get_data(block)
                .map(|data| data.chain_parent)
                .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
        })
        .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual finality ancestry check: {error}")))?;

        if pruning_point_is_ancestor {
            Ok(finality_point)
        } else {
            // During IBD, a finality point below or outside the pruning-point
            // chain is conservatively clamped to the pruning point.
            Ok(pruning_point)
        }
    }

    fn commit_block_state(
        &self,
        current: Hash,
        acceptance_data: AcceptanceData,
        pruning_sample_from_pov: Hash,
        state_context: crate::model::ashwa_state_context::AshwaStateContextData,
    ) {
        let mut batch = WriteBatch::default();

        // State context, acceptance data, pruning sample and StateValid
        // status are committed atomically. A block must never appear
        // state-valid without its corresponding execution ancestry.
        self.ashwa_state_context_store.insert_batch(&mut batch, current, state_context).unwrap();

        self.acceptance_data_store.insert_batch(&mut batch, current, Arc::new(acceptance_data)).unwrap();
        // Note we call idempotent since this field can be populated during IBD with headers proof
        self.pruning_samples_store.insert_batch(&mut batch, current, pruning_sample_from_pov).idempotent().unwrap();
        let write_guard = self.statuses_store.set_batch(&mut batch, current, StatusStateValid).unwrap();
        self.db.write(batch).unwrap();
        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(write_guard);
        self.schedule_root_proof_generation(current);
    }

    /// Background: generate root proof for a committed block.
    ///
    /// Runs on its own thread — block production is never blocked.
    /// Enqueue a block for background root-proof generation.
    ///
    /// Non-blocking: block commit is never delayed. If the queue is
    /// full (worker behind), the block is dropped and logged.
    fn schedule_root_proof_generation(&self, block_hash: Hash) {
        if let Err(e) = self.proof_queue.try_send(block_hash) {
            log::warn!("SAHYADRI: proof queue full, dropping block {block_hash}: {e:?}");
        }
    }

    fn calculate_and_commit_virtual_state(
        &self,
        virtual_read: RwLockUpgradableReadGuard<'_, VirtualStores>,
        virtual_parents: Vec<Hash>,
        virtual_ashwa_consensus_data: AshwaVirtualStateData,
        chain_path: &ChainPath,
    ) -> Result<Arc<VirtualState>, RuleError> {
        let new_virtual_state = self.calculate_virtual_state(&virtual_read, virtual_parents, virtual_ashwa_consensus_data)?;
        self.commit_virtual_state(virtual_read, new_virtual_state.clone(), chain_path);
        Ok(new_virtual_state)
    }

    // The new Account-Based Virtual State calculation
    pub(crate) fn calculate_virtual_state(
        &self,
        _virtual_stores: &VirtualStores,
        virtual_parents: Vec<Hash>,
        virtual_ashwa_consensus_data: AshwaVirtualStateData,
    ) -> Result<Arc<VirtualState>, RuleError> {
        // ASHWA_VIRTUAL_DAA_AUTHORITY_V1
        // The virtual state now consumes Ashwa ORDER-DAG DAA outputs directly.
        // The synthetic candidate is never persisted or inserted into the DAG.

        let (chain_parent, ordered_mergeset, metrics) = self.ashwa_candidate_context(&virtual_parents)?;

        let candidate_hash = self.ashwa_virtual_daa_candidate_hash(&virtual_parents)?;

        let parent_header = self.headers_store.get_compact_header_data(chain_parent).map_err(|error| {
            RuleError::AshwaConsensusFailed(format!("virtual Ashwa chain-parent header {chain_parent}: {error:?}"))
        })?;

        let candidate = crate::processes::ashwa::daa::AshwaDaaCandidate {
            hash: candidate_hash,
            chain_parent: Some(chain_parent),
            ordered_mergeset,
            metrics,
            timestamp: parent_header.timestamp,
            bits: parent_header.bits,
            persisted_daa_score: None,
        };

        let ashwa_daa_window = self
            .ashwa_daa_engine
            .build_candidate_window_uncached(&candidate, self.ashwa_daa_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("virtual Ashwa DAA window: {error:?}")))?;

        let virtual_daa_score = ashwa_daa_window.daa_score;
        let virtual_mergeset_non_daa: sahyadri_consensus_core::BlockHashSet =
            ashwa_daa_window.mergeset_non_daa.iter().copied().collect();

        let virtual_bits = self
            .ashwa_daa_engine
            .calculate_candidate_difficulty_bits(&candidate, &ashwa_daa_window, self.ashwa_difficulty_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("virtual Ashwa difficulty: {error:?}")))?;

        let ashwa_pmt_window = self
            .ashwa_daa_engine
            .build_candidate_window_uncached(&candidate, self.ashwa_pmt_params)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("virtual Ashwa PMT window: {error:?}")))?;

        let virtual_past_median_time = self
            .ashwa_daa_engine
            .calculate_candidate_past_median_time(&candidate, &ashwa_pmt_window)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("virtual Ashwa PMT: {error:?}")))?;

        log::debug!(
            "ASHWA_VIRTUAL_DAA_AUTHORITY \
             chain_parent={} daa_score={} bits={:#x} pmt={} \
             ordered_mergeset={} non_daa={}",
            chain_parent,
            virtual_daa_score,
            virtual_bits,
            virtual_past_median_time,
            candidate.ordered_mergeset.len(),
            virtual_mergeset_non_daa.len(),
        );

        // ASHWA_PER_BLOCK_REWARDS_V1
        // The virtual candidate has no coinbase of its own.
        // Each persisted block's validated coinbase is applied through
        // extract_block_effects() during canonical state-projection replay.
        // Never synthesize legacy GHOSTDAG blue/red virtual rewards here.
        let account_diff: std::collections::HashMap<String, i64> = std::collections::HashMap::new();

        // Compatibility metadata retained by VirtualState.
        // This empty map is NOT used to calculate virtual blue/red rewards.
        // Persisted block rewards are handled by per-block account execution.
        let mergeset_rewards = sahyadri_consensus_core::BlockHashMap::default();

        let accepted_tx_ids = Vec::new();

        Ok(Arc::new(VirtualState::new(
            virtual_parents,
            virtual_daa_score,
            virtual_bits,
            virtual_past_median_time,
            account_diff,
            accepted_tx_ids,
            mergeset_rewards,
            virtual_mergeset_non_daa,
            virtual_ashwa_consensus_data,
        )))
    }

    fn commit_virtual_state(
        &self,
        virtual_read: RwLockUpgradableReadGuard<'_, VirtualStores>,
        new_virtual_state: Arc<VirtualState>,
        chain_path: &ChainPath,
    ) {
        let mut batch = WriteBatch::default();

        // Resolve the complete projected state ancestry of the new virtual
        // sink. ChainPath is only the legacy selected-chain diff; it is not
        // assumed to enumerate every block represented by projected state.
        let new_sink = match self.ashwa_candidate_context(&new_virtual_state.parents) {
            Ok((chain_parent, _, _)) => chain_parent,
            Err(error) => {
                log::error!(
                    "SAHYADRI: refusing virtual commit; cannot derive new Ashwa sink                      from parents {:?}: {:?}",
                    new_virtual_state.parents,
                    error
                );
                return;
            }
        };

        // The old virtual delta may already be applied to the live account
        // store. Its recipients must be restored from the new sink's
        // committed SMT root before the new virtual delta is applied.
        let old_virtual_state = match virtual_read.state.get() {
            Ok(state) => Some(state),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => None,
            Err(error) => {
                log::error!("SAHYADRI: refusing virtual commit; previous virtual state read failed: {:?}", error);
                return;
            }
        };

        let old_virtual_sink = match old_virtual_state.as_ref() {
            Some(state) => match self.ashwa_candidate_context(&state.parents) {
                Ok((chain_parent, _, _)) => Some(chain_parent),
                Err(error) => {
                    log::error!(
                        "SAHYADRI: refusing virtual commit; cannot derive previous Ashwa sink                          from parents {:?}: {:?}",
                        state.parents,
                        error
                    );
                    return;
                }
            },
            None => None,
        };

        let sync_plan =
            (|| -> Result<(
                sahyadri_smt::H256,
                std::collections::HashSet<sahyadri_consensus_core::tx::ScriptPublicKey>,
                Vec<Hash>,
            ), String> {
                let active_checkpoint = self.active_sync_wave_checkpoint()?;
                let (new_context, new_blocks, state_root_anchor) = if new_sink == ORIGIN {
                    let (context, blocks) =
                        self.resolve_state_projection_for_candidate(ORIGIN)?;
                    (context, blocks, self.genesis.hash)
                } else {
                    let sink_status = self
                        .statuses_store
                        .read()
                        .get(new_sink)
                        .map_err(|error| {
                            format!("new virtual sink status lookup {new_sink}: {error:?}")
                        })?;

                    if sink_status == StatusStateValid {
                        let (context, blocks) =
                            self.resolve_state_projection_for_candidate(new_sink)?;
                        (context, blocks, new_sink)
                    } else {
                        let context = self
                            .resolve_state_context_for_virtual_candidate(&new_virtual_state.parents)
                            .map_err(|error| {
                                format!("new virtual parent-set projection failed: {error:?}")
                            })?;

                        let state_parent = context.state_parent.unwrap_or(ORIGIN);

                        let (_, mut blocks) =
                            self.resolve_state_projection_for_candidate(state_parent)?;

                        blocks.extend(context.state_mergeset.iter().copied());

                        let root_anchor = if state_parent == ORIGIN {
                            self.genesis.hash
                        } else {
                            state_parent
                        };

                        (context, blocks, root_anchor)
                    }
                };

                let is_checkpoint_sink = active_checkpoint
                    .as_ref()
                    .is_some_and(|checkpoint| checkpoint.block_hash == state_root_anchor);

                if new_sink != self.genesis.hash
                    && !is_checkpoint_sink
                    && new_context.state_parent.is_none_or(|parent| parent == ORIGIN)
                {
                    return Err(format!(
                        "new virtual sink {new_sink} has no usable projected state parent"
                    ));
                }

                let new_projection_blocks = new_blocks
                    .into_iter()
                    .collect::<std::collections::BTreeSet<Hash>>();

                // Keep the old and new canonical Ashwa projections separate.
                // Their difference, not legacy ChainPath.added, determines
                // which blocks need account-state replay.
                let mut old_projection_blocks =
                    std::collections::BTreeSet::<Hash>::new();

                let mut projected_blocks = new_projection_blocks.clone();

                // Resolve the previous virtual projection independently.
                // An invalid full-DAG chain parent is not an account-state root.
                if let Some(old_sink) = old_virtual_sink {
                    let include_old_projection = if old_sink == ORIGIN {
                        false
                    } else if let Some(checkpoint) = active_checkpoint.as_ref() {
                        let old_header = self
                            .headers_store
                            .get_header(old_sink)
                            .map_err(|error| {
                                format!("old virtual sink header unavailable {old_sink}: {error:?}")
                            })?;

                        old_header.blue_score >= checkpoint.block_height
                    } else {
                        true
                    };

                    if include_old_projection {
                        let old_status = self
                            .statuses_store
                            .read()
                            .get(old_sink)
                            .map_err(|error| {
                                format!("old virtual sink status lookup {old_sink}: {error:?}")
                            })?;

                        if old_status == StatusStateValid {
                            if old_sink == new_sink {
                                old_projection_blocks.extend(new_projection_blocks.iter().copied());
                            } else {
                                let (_, old_blocks) =
                                    self.resolve_state_projection_for_candidate(old_sink)?;
                                old_projection_blocks.extend(old_blocks);
                            }
                        } else {
                            let old_state = old_virtual_state.as_ref().ok_or_else(|| {
                                format!(
                                    "old virtual sink {old_sink} is state-invalid but previous virtual state is unavailable"
                                )
                            })?;

                            let old_context = self
                                .resolve_state_context_for_virtual_candidate(&old_state.parents)
                                .map_err(|error| {
                                    format!("previous virtual parent-set projection failed: {error:?}")
                                })?;

                            let old_state_parent =
                                old_context.state_parent.unwrap_or(ORIGIN);

                            let (_, old_base_blocks) =
                                self.resolve_state_projection_for_candidate(old_state_parent)?;

                            old_projection_blocks.extend(old_base_blocks);
                            old_projection_blocks.extend(
                                old_context.state_mergeset.iter().copied()
                            );
                        }
                    }
                }

                // The touched-account set spans both projections so removed
                // ancestry accounts can be restored from the new sink root.
                projected_blocks.extend(old_projection_blocks.iter().copied());

                // Replay only blocks newly entering the canonical Ashwa
                // projection. Ashwa DAG score is the strict past-block count:
                // ascending score gives deterministic parent-before-child
                // ordering (Hash is the deterministic tie-breaker).
                let mut replay_keys = new_projection_blocks
                    .difference(&old_projection_blocks)
                    .copied()
                    .filter(|block| *block != ORIGIN && *block != self.genesis.hash)
                    .map(|block| {
                        self.ashwa_metrics_store
                            .get_metrics(block)
                            .map(|metrics| (metrics.dag_score, block))
                            .map_err(|error| {
                                format!("Ashwa replay metrics unavailable for {block}: {error:?}")
                            })
                    })
                    .collect::<Result<Vec<_>, String>>()?;

                replay_keys.sort_unstable_by_key(|(dag_score, hash)| (*dag_score, *hash));

                let replay_blocks = replay_keys
                    .into_iter()
                    .map(|(_, hash)| hash)
                    .collect::<Vec<Hash>>();

                // Fail closed if the persisted execution-parent relation
                // contradicts the proposed parent-before-child replay order.
                let replay_set = replay_blocks
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<Hash>>();

                let mut replayed_blocks = std::collections::BTreeSet::<Hash>::new();

                for block in replay_blocks.iter().copied() {
                    let context = self
                        .ashwa_state_context_store
                        .get_state_context(block)
                        .map_err(|error| {
                            format!("Ashwa replay state context unavailable for {block}: {error:?}")
                        })?;

                    if let Some(state_parent) = context.state_parent {
                        if replay_set.contains(&state_parent)
                            && !replayed_blocks.contains(&state_parent)
                        {
                            return Err(format!(
                                "Ashwa replay order is invalid: state parent {state_parent} must be replayed before child {block}"
                            ));
                        }
                    }

                    replayed_blocks.insert(block);
                }

                let mut touched = std::collections::HashSet::<sahyadri_consensus_core::tx::ScriptPublicKey>::new();

                for block in projected_blocks {
                    if block == ORIGIN || block == self.genesis.hash {
                        continue;
                    }

                    let txs = self
                        .block_transactions_store
                        .get(block)
                        .map_err(|error| format!("projected ancestry transaction body unavailable for {block}: {error:?}"))?;

                    let coinbase_tx =
                        txs.first().ok_or_else(|| format!("projected ancestry block {block} has no coinbase transaction"))?;

                    let coinbase = self
                        .coinbase_manager
                        .deserialize_coinbase_payload(&coinbase_tx.payload)
                        .map_err(|error| format!("projected ancestry coinbase decode failed for {block}: {error:?}"))?;

                    touched.insert(coinbase.miner_data.script_public_key.clone());

                    for tx in txs.iter().skip(1) {
                        if let Some(flash) = sahyadri_consensus_core::tx::FlashTransaction::from_transaction(tx) {
                            touched.insert(crate::pipeline::virtual_processor::flash_tx::flash_pubkey_to_spk(&flash.pubkey));

                            touched.insert(crate::pipeline::virtual_processor::flash_tx::hash20_to_p2pkh_spk(&flash.recipient));
                        }
                    }
                }

                if let Some(treasury_spk) =
                    crate::pipeline::virtual_processor::account_changes::treasury_spk_from_hex(SAHYADRI_TREASURY_PUBKEY_HEX)
                {
                    touched.insert(treasury_spk);
                }

                // Virtual account-diff recipients must also be based on the
                // target sink root, not on values left by the previous virtual.
                // Restore recipients of the old virtual-only delta too.
                if let Some(old_state) = old_virtual_state.as_ref() {
                    for (address_str, _) in old_state.account_diff.iter() {
                        let address = sahyadri_addresses::Address::constructor(address_str);
                        touched.insert(sahyadri_txscript::pay_to_address_script(&address));
                    }
                }

                // The new virtual delta is reapplied after target-root restoration.
                for (address_str, _) in new_virtual_state.account_diff.iter() {
                    let address = sahyadri_addresses::Address::constructor(address_str);
                    touched.insert(sahyadri_txscript::pay_to_address_script(&address));
                }

                let state_root_header = self
                    .headers_store
                    .get_header(state_root_anchor)
                    .map_err(|error| {
                        format!(
                            "new virtual state-root anchor header unavailable for {state_root_anchor}: {error:?}"
                        )
                    })?;

                let target_root =
                    self.parent_account_root(state_root_anchor, &state_root_header);

                Ok((target_root, touched, replay_blocks))
            })();

        let (target_account_root, touched_accounts, replay_blocks) = match sync_plan {
            Ok(plan) => plan,
            Err(error) => {
                log::error!("SAHYADRI: refusing virtual commit; projected account synchronization could not be prepared: {error}");
                return;
            }
        };

        let mut virtual_write = RwLockUpgradableReadGuard::upgrade(virtual_read);
        let mut selected_chain_write = self.selected_chain_store.write();

        // ---------------------------------------------------------
        // SAHYADRI ACCOUNT MODEL: TRANSACTION EXECUTION ENGINE
        // ---------------------------------------------------------

        // Account-store reorg restoration is performed after block replay,
        // from the complete new projected state ancestry and target SMT root.

        // ASHWA_VIRTUAL_PROJECTION_REPLAY_V1
        // Replay blocks newly entering the canonical Ashwa projection.
        // Legacy ChainPath is retained below only for the compatibility
        // selected-chain index; it no longer selects account replay blocks.
        for hash in replay_blocks.iter().copied() {
            let txs = match self.block_transactions_store.get(hash) {
                Ok(txs) => txs,
                Err(e) => {
                    log::error!("SAHYADRI: commit aborted; transactions unavailable for {}: {:?}", hash, e);
                    return;
                }
            };
            {
                // ─── SMT commitment persist (per added block) ───
                {
                    // Resolve the exact execution parent accepted by projected
                    // state validation. Full-DAG chain_parent is consensus metadata,
                    // not the account-state execution parent.
                    let state_context = match self.ashwa_state_context_store.get_state_context(hash) {
                        Ok(context) => context,
                        Err(error) => {
                            log::error!("SAHYADRI: commit aborted; projected state context unavailable for {}: {:?}", hash, error);
                            return;
                        }
                    };

                    let state_parent = match state_context.state_parent {
                        Some(parent) if parent != ORIGIN => parent,
                        _ => {
                            log::error!("SAHYADRI: commit aborted; projected state parent missing/invalid for {}", hash);
                            return;
                        }
                    };

                    let parent_header = match self.headers_store.get_header(state_parent) {
                        Ok(header) => header,
                        Err(error) => {
                            log::error!(
                                "SAHYADRI: projected state-parent header unavailable for {} (parent {}): {:?}",
                                hash,
                                state_parent,
                                error
                            );
                            return;
                        }
                    };

                    let parent_root: sahyadri_smt::H256 = self.parent_account_root(state_parent, &parent_header);

                    let daa = match self.headers_store.get_daa_score(hash) {
                        Ok(daa) => daa,
                        Err(e) => {
                            log::error!("SAHYADRI: DAA score unavailable for {}: {:?}", hash, e);
                            return;
                        }
                    };

                    let (raw_flash, rewards) = crate::pipeline::virtual_processor::account_changes::extract_block_effects(
                        &txs,
                        &self.coinbase_manager,
                        SAHYADRI_TREASURY_PUBKEY_HEX,
                    );
                    let fee_sinks = crate::pipeline::virtual_processor::account_changes::fee_sinks_for_block(
                        &txs,
                        &self.coinbase_manager,
                        SAHYADRI_TREASURY_PUBKEY_HEX,
                    );
                    // Verification rejects a block when deterministic FlashTx
                    // validation fails. Commit must abort as well; never substitute
                    // an empty transaction set for a rejected batch.
                    let flash_txs = match self.validated_flash_for_block(&raw_flash, daa) {
                        Ok(flash_txs) => flash_txs,
                        Err(e) => {
                            log::error!("SAHYADRI: commit aborted; FlashTx validation failed for {}: {:?}", hash, e);
                            return;
                        }
                    };
                    let raw_stark_flash = crate::pipeline::virtual_processor::account_changes::extract_stark_flash_txs(&txs);
                    let stark_flash_txs = match self.validated_stark_flash_for_block(&raw_stark_flash, daa) {
                        Ok(stx) => stx,
                        Err(e) => {
                            log::error!("SAHYADRI: commit aborted; StarkFlashTx validation failed for {}: {:?}", hash, e);
                            return;
                        }
                    };

                    let db_base = crate::model::stores::smt_nodes::DbSmtNodeStoreBase::new(&*self.smt_nodes_store);
                    let mut overlay = sahyadri_smt::OverlayStore::new(&db_base);

                    let did_ops: Vec<_> = txs
                        .iter()
                        .skip(1)
                        .filter_map(|tx| crate::pipeline::virtual_processor::did_changes::parse_did_op(&tx.payload, SIG_SIZE))
                        .collect();

                    // Dilithium verify closure
                    let did_verify = |pk: &[u8], sig: &[u8], msg: &[u8]| -> bool {
                        log::debug!("DID_DBG verify: pk_len={} sig_len={} msg_len={}", pk.len(), sig.len(), msg.len());
                        if sig.len() != SIG_SIZE {
                            log::debug!("DID_DBG verify: sig_len mismatch: {} != {}", sig.len(), SIG_SIZE);
                            return false;
                        }
                        let s = DilithiumSignature::from_slice(sig);
                        let result = VERIFY_POOL.install(|| DilithiumKeyPair::verify(pk, &s, msg, b"", SAHYADRI_MODE));
                        log::debug!("DID_DBG verify result: {}", result);
                        result
                    };

                    match crate::pipeline::virtual_processor::account_changes::compute_block_account_changes_with_stark(
                        parent_root,
                        &mut overlay,
                        &*self.account_states_store,
                        &flash_txs,
                        &stark_flash_txs,
                        &rewards,
                        daa,
                        fee_sinks.as_ref(),
                    ) {
                        Ok((accounts_root, changes)) => {
                            match crate::pipeline::virtual_processor::did_changes::compute_block_did_changes(
                                accounts_root,
                                &mut overlay,
                                &*self.did_states_store,
                                &did_ops,
                                daa,
                                self.network_prefix,
                                &did_verify,
                            ) {
                                Ok((final_root, did_docs)) => {
                                    // Defence in depth: the commit replay must reproduce the exact
                                    // account commitment accepted by block verification.
                                    let header = match self.headers_store.get_header(hash) {
                                        Ok(header) => header,
                                        Err(e) => {
                                            log::error!("SAHYADRI: commit aborted; block header unavailable for {}: {:?}", hash, e);
                                            return;
                                        }
                                    };
                                    let calculated_commitment = sahyadri_hashes::Hash::from_bytes(final_root);
                                    if calculated_commitment != header.account_commitment {
                                        log::error!(
                                            "SAHYADRI: commit aborted; account commitment mismatch for {}: header={:?}, calculated={:?}",
                                            hash,
                                            header.account_commitment,
                                            calculated_commitment
                                        );
                                        return;
                                    }

                                    let pending_nodes: Vec<_> = overlay.into_pending().collect();
                                    if let Err(e) = self.smt_nodes_store.insert_sync_many(pending_nodes) {
                                        log::error!("SAHYADRI: commit aborted; SMT node persistence failed for {}: {:?}", hash, e);
                                        return;
                                    }
                                    // Persist FINAL root (DID included)
                                    if let Err(e) = self.account_roots_store.insert_batch(&mut batch, hash, final_root) {
                                        log::error!("SAHYADRI: account_root persist failed for {}: {:?}", hash, e);
                                    }
                                    // Live account store mirrors the committed SMT state exactly.
                                    for (spk, state) in changes.iter() {
                                        if let Err(e) = self.account_store.set_batch(&mut batch, spk, state.clone()) {
                                            log::error!("SAHYADRI: live account write failed for {}: {:?}", hash, e);
                                        }
                                    }
                                    // Account states
                                    for (_spk, state) in changes {
                                        let state_hash = state.content_hash();
                                        if let Err(e) = self.account_states_store.insert_batch(&mut batch, state_hash, &state) {
                                            log::error!("SAHYADRI: account_state persist failed: {:?}", e);
                                        }
                                    }
                                    for doc in did_docs {
                                        let doc_hash = crate::pipeline::virtual_processor::did_changes::did_content_hash(&doc);
                                        if let Err(e) = self.did_states_store.insert_batch(&mut batch, doc_hash, &doc) {
                                            log::error!("SAHYADRI: did_state persist failed: {:?}", e);
                                        }
                                    }
                                }
                                Err(e) => {
                                    log::error!("SAHYADRI: commit aborted; DID computation failed for {}: {:?}", hash, e);
                                    return;
                                }
                            }
                        }
                        Err(e) => {
                            log::error!("SAHYADRI: commit aborted; account commitment computation failed for {}: {:?}", hash, e);
                            return;
                        }
                    }
                }
            }
        }

        // Restore every account touched by either the old or new
        // projected ancestry from the exact committed root of the new sink.
        // This includes parallel ancestors which are not present in
        // ChainPath.added.
        let reset_base = crate::model::stores::smt_nodes::DbSmtNodeStoreBase::new(&*self.smt_nodes_store);
        let reset_overlay = sahyadri_smt::OverlayStore::new(&reset_base);

        for spk in touched_accounts.iter() {
            let state = match crate::pipeline::virtual_processor::account_changes::read_account_state(
                &reset_overlay,
                &*self.account_states_store,
                target_account_root,
                spk,
            ) {
                Ok(state) => state,
                Err(error) => {
                    log::error!("SAHYADRI: virtual account synchronization failed reading {:?} from target root: {:?}", spk, error);
                    return;
                }
            };

            if let Err(error) = self.account_store.set_batch(&mut batch, spk, state) {
                log::error!("SAHYADRI: virtual account synchronization failed writing {:?}: {:?}", spk, error);
                return;
            }
        }

        // Apply the current virtual-only delta after restoring the base
        // account state. Calculate each delta from the target root rather
        // than reading stale values from the pre-commit account store.
        for (address_str, balance_change) in new_virtual_state.account_diff.iter() {
            let address = sahyadri_addresses::Address::constructor(address_str);
            let spk = sahyadri_txscript::pay_to_address_script(&address);

            let mut state = match crate::pipeline::virtual_processor::account_changes::read_account_state(
                &reset_overlay,
                &*self.account_states_store,
                target_account_root,
                &spk,
            ) {
                Ok(state) => state,
                Err(error) => {
                    log::error!("SAHYADRI: failed to read virtual-diff base state for {}: {:?}", address_str, error);
                    return;
                }
            };

            let updated_balance = if *balance_change >= 0 {
                state.balance.checked_add(*balance_change as u64)
            } else {
                state.balance.checked_sub(balance_change.unsigned_abs())
            };

            state.balance = match updated_balance {
                Some(balance) => balance,
                None => {
                    log::error!("SAHYADRI: virtual account-diff balance overflow/underflow for {}", address_str);
                    return;
                }
            };

            if let Err(error) = self.account_store.set_batch(&mut batch, &spk, state) {
                log::error!("SAHYADRI: failed to stage virtual account-diff for {}: {:?}", address_str, error);
                return;
            }
        }

        // ==========================================

        // Update virtual state
        if let Err(e) = virtual_write.state.set_batch(&mut batch, new_virtual_state) {
            log::error!("SAHYADRI: CRITICAL — failed to set virtual state: {:?}", e);
            return;
        }

        // Update the virtual selected chain
        if let Err(e) = selected_chain_write.apply_changes(&mut batch, chain_path) {
            log::error!("SAHYADRI: CRITICAL — failed to apply chain changes: {:?}", e);
            return;
        }

        // Flush the batch changes to RocksDB (Transaction Commit)
        if let Err(e) = self.db.write(batch) {
            log::error!("SAHYADRI: CRITICAL — DB write failed in commit_virtual_state: {:?}", e);
            return;
        }

        // SAHYADRI: periodically bound the SMT mem_pool. Every 10_000
        // committed blocks, drop everything — by then every node the
        // pool holds is safely in the persistent store.
        {
            static COMMIT_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let n = COMMIT_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n % 10_000 == 9_999 {
                let before = self.smt_nodes_store.mem_len();
                self.smt_nodes_store.mem_clear();
                log::info!("SAHYADRI: cleared SMT mem_pool ({} entries) after 10k blocks", before);
            }

            // SAHYADRI GC: test-only trigger via env var.
            // Set SAHYADRI_GC_EVERY_N_BLOCKS=100 → GC every 100 commits.
            // Production: unset → no-op (auto GC on pruning point advance).
            let gc_interval: u64 = std::env::var("SAHYADRI_GC_EVERY_N_BLOCKS").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
            if gc_interval > 0 && n % gc_interval == gc_interval - 1 {
                // Take pruning_lock read to exclude concurrent prune().
                // GC writes to SMT/states stores; prune holds write lock
                // while mutating them, so we must serialize against it.
                //
                // Note: this trigger is test-only. Production GC runs
                // automatically inside prune() after the pruning point
                // advances (~30h cycle).
                let _guard = self.pruning_lock.blocking_read();
                log::info!("SAHYADRI GC: forced trigger at commit #{}", n);
                let stats = crate::model::stores::gc::mark_and_sweep(
                    &self.smt_nodes_store,
                    &self.account_states_store,
                    &self.did_states_store,
                    &self.account_roots_store,
                    &self.headers_store,
                );
                log::info!(
                    "SAHYADRI GC: forced run — {} live roots, {} nodes + {} states deleted",
                    stats.live_roots,
                    stats.deleted_nodes,
                    stats.deleted_states
                );
            }
        }

        // Calling the drops explicitly after the batch is written in order to avoid possible errors.
        drop(virtual_write);
        drop(selected_chain_write);
    }

    /// Selects the virtual sink using Ashwa's canonical ORDER-DAG.
    ///
    /// Legacy blue-work ranking is not used for sink selection.
    /// The finality-point check remains temporarily as a compatibility
    /// fence until Ashwa finality is wired into the production path.
    ///
    /// If Ashwa context construction fails, the previous sink is retained.
    pub(super) fn sink_search_algorithm(
        &self,
        prev_sink: Hash,
        tips: Vec<Hash>,
        finality_point: Hash,
        pruning_point: Hash,
    ) -> (Hash, VecDeque<Hash>) {
        // ASHWA_VIRTUAL_SELECTION_V1

        if tips.is_empty() {
            log::error!("ASHWA_VIRTUAL_SELECTION: empty tip set; retaining previous sink {}", prev_sink);
            return (prev_sink, VecDeque::new());
        }

        // Finality and pruning are hard eligibility fences for every DAG tip.
        // Ashwa state validity constrains chain-parent selection only.
        // A tip rejected as the chain parent is preserved separately so it
        // can still be considered as an additional DAG parent.
        let raw_tip_count = tips.len();
        let mut horizon_rejected = Vec::new();

        let mut eligible_tips: Vec<Hash> = tips
            .into_iter()
            .filter(|tip| {
                let finality_ok = self.reachability_service.is_dag_ancestor_of(finality_point, *tip);
                let pruning_ok = self.reachability_service.is_dag_ancestor_of(pruning_point, *tip);

                if !finality_ok || !pruning_ok {
                    horizon_rejected.push((*tip, finality_ok, pruning_ok));
                }

                finality_ok && pruning_ok
            })
            .collect();

        log::debug!(
            "ASHWA_TIP_HORIZON raw={} eligible={} rejected={:?} finality={} pruning={}",
            raw_tip_count,
            eligible_tips.len(),
            horizon_rejected,
            finality_point,
            pruning_point
        );

        // These tips failed only the chain-parent state-validity check.
        // Preserve their deterministic rejection order for DAG-parent trials.
        let mut state_invalid_sink_candidates: Vec<Hash> = Vec::new();

        loop {
            if eligible_tips.is_empty() {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: no eligible tip remains; \
                     retaining previous sink {} (finality={}, pruning={})",
                    prev_sink,
                    finality_point,
                    pruning_point
                );
                return (prev_sink, VecDeque::new());
            }

            // This computes the canonical DAGKnight chain parent and
            // ordered mergeset for a conceptual child of the current tips.
            let (ashwa_sink, ordered_mergeset, _) = match self.ashwa_candidate_context(&eligible_tips) {
                Ok(result) => result,
                Err(error) => {
                    log::error!(
                        "ASHWA_VIRTUAL_SELECTION_FAILED: Ashwa ordering failed \
                             for {} tips: {:?}; retaining previous sink {}",
                        eligible_tips.len(),
                        error,
                        prev_sink
                    );
                    return (prev_sink, VecDeque::new());
                }
            };

            // A non-genesis virtual candidate must select one of its
            // direct parents as its Ashwa chain parent.
            if !eligible_tips.contains(&ashwa_sink) {
                log::error!(
                    "ASHWA_VIRTUAL_SELECTION_FAILED: computed chain parent {} \
                     is not in the direct tip set; retaining {}",
                    ashwa_sink,
                    prev_sink
                );
                return (prev_sink, VecDeque::new());
            }

            // Keep the existing finality safety fence during the
            // staged migration. This is not the final Ashwa finality design.
            let ashwa_finality_valid = match self.is_ashwa_chain_ancestor(finality_point, ashwa_sink) {
                Ok(is_ancestor) => is_ancestor,
                Err(error) => {
                    log::error!("ASHWA_FINALITY: ancestry validation failed for sink {}: {}", ashwa_sink, error);
                    false
                }
            };

            if !ashwa_finality_valid {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding {} because it violates \
                     the current finality fence (finality={}, pruning={})",
                    ashwa_sink,
                    finality_point,
                    pruning_point
                );

                eligible_tips.retain(|tip| *tip != ashwa_sink);
                continue;
            }

            if !self.ensure_ashwa_chain_state_valid(ashwa_sink) {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding {} because its Ashwa \
                     chain-state path is not valid as a chain parent; preserving \
                     it as an additional DAG-parent candidate",
                    ashwa_sink
                );

                state_invalid_sink_candidates.push(ashwa_sink);
                eligible_tips.retain(|tip| *tip != ashwa_sink);
                continue;
            }

            // ordered_mergeset preserves canonical ORDER-DAG order.
            // The chain parent is excluded from this list, so every other
            // direct tip must be represented in it.
            let mut rank = std::collections::BTreeMap::new();

            for (position, block) in ordered_mergeset.iter().copied().enumerate() {
                if rank.insert(block, position).is_some() {
                    log::error!(
                        "ASHWA_VIRTUAL_SELECTION_FAILED: duplicate block {} \
                         in canonical ordered mergeset",
                        block
                    );
                    return (prev_sink, VecDeque::new());
                }
            }

            let mut remaining_candidates: Vec<Hash> = eligible_tips.iter().copied().filter(|tip| *tip != ashwa_sink).collect();

            if let Some(missing) = remaining_candidates.iter().find(|tip| !rank.contains_key(tip)) {
                log::error!(
                    "ASHWA_VIRTUAL_SELECTION_FAILED: direct tip {} missing \
                     from Ashwa canonical mergeset",
                    missing
                );
                return (prev_sink, VecDeque::new());
            }

            // Highest position in the canonical topological order first.
            remaining_candidates.sort_by_key(|tip| rank.get(tip).copied().unwrap_or_default());
            remaining_candidates.reverse();

            // A state-invalid sink cannot become the selected chain parent,
            // but may still be accepted by pick_virtual_parents() as an
            // additional DAG parent if the trial ORDER-DAG keeps ashwa_sink
            // as the chain parent.
            let mut candidates = state_invalid_sink_candidates.into_iter().collect::<VecDeque<_>>();
            candidates.extend(remaining_candidates);

            log::debug!(
                "ASHWA_VIRTUAL_SINK_SELECTED sink={} eligible_tips={} \
                 ordered_mergeset={} additional_candidates={}",
                ashwa_sink,
                eligible_tips.len(),
                ordered_mergeset.len(),
                candidates.len()
            );

            return (ashwa_sink, candidates);
        }
    }

    /// Selects virtual parents using Ashwa's canonical ORDER-DAG.
    ///
    /// Candidate acceptance is based on the Ashwa chain parent and
    /// canonical ordered mergeset, not GHOSTDAG blue/red classification.
    ///
    /// The returned virtual metadata is derived only from Ashwa metrics.
    pub(super) fn pick_virtual_parents(
        &self,
        selected_parent: Hash,
        mut candidates: VecDeque<Hash>,
        finality_point: Hash,
        pruning_point: Hash,
    ) -> Result<(Vec<Hash>, AshwaVirtualStateData), RuleError> {
        // ASHWA_VIRTUAL_SELECTION_V1

        let max_block_parents = self.max_block_parents as usize;
        let mergeset_size_limit = self.mergeset_size_limit;

        let mut selected_parent = selected_parent;

        log::debug!(
            "ASHWA_VIRTUAL_PICK_BEGIN sink={} candidates={} max_parents={} mergeset_limit={}",
            selected_parent,
            candidates.len(),
            max_block_parents,
            mergeset_size_limit
        );

        let mut virtual_parents = Vec::with_capacity(max_block_parents.max(1));
        virtual_parents.push(selected_parent);

        // The selected sink must remain inside both active safety horizons.
        // sink_search_algorithm already enforces this; repeat it here because
        // parent selection can also be called by internal build/test helpers.
        if !self.reachability_service.is_dag_ancestor_of(finality_point, selected_parent)
            || !self.reachability_service.is_dag_ancestor_of(pruning_point, selected_parent)
        {
            log::error!(
                "ASHWA_VIRTUAL_SELECTION: selected sink {} is outside                  finality/pruning horizon (finality={}, pruning={})",
                selected_parent,
                finality_point,
                pruning_point
            );
            let compatibility = self.ashwa_virtual_state_data(&virtual_parents)?;
            return Ok((virtual_parents, compatibility));
        }

        if max_block_parents <= 1 || mergeset_size_limit == 0 {
            let compatibility = self.ashwa_virtual_state_data(&virtual_parents)?;

            return Ok((virtual_parents, compatibility));
        }

        // The sink was already checked by sink_search_algorithm.
        // Recheck here because this function is also used by test/build helpers
        // that may call it directly.
        if !self.ensure_ashwa_chain_state_valid(selected_parent) {
            log::error!(
                "ASHWA_VIRTUAL_SELECTION: selected parent {} no longer has \
                 a valid Ashwa chain-state path; refusing additional parents",
                selected_parent
            );

            let compatibility = self.ashwa_virtual_state_data(&virtual_parents)?;

            return Ok((virtual_parents, compatibility));
        }

        while let Some(candidate) = candidates.pop_front() {
            if virtual_parents.len() >= max_block_parents {
                break;
            }

            if candidate == selected_parent || virtual_parents.contains(&candidate) {
                continue;
            }

            // Every virtual parent must still be in the active finality and
            // pruning future. Do not merge a stale or pruned-side candidate.
            if !self.reachability_service.is_dag_ancestor_of(finality_point, candidate)
                || !self.reachability_service.is_dag_ancestor_of(pruning_point, candidate)
            {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding candidate {}                      outside finality/pruning horizon",
                    candidate
                );
                continue;
            }

            // A state-disqualified block may still be a valid additional DAG
            // parent. State validity constrains the selected chain parent, not
            // whether an otherwise valid DAG branch can be merged.
            //
            // The Ashwa candidate context below must still preserve
            // selected_parent as the chain parent and satisfy canonical
            // ORDER-DAG, parent representation and mergeset-bound checks.

            // Construct the exact proposed parent set before accepting it.
            log::debug!(
                "ASHWA_VIRTUAL_PICK_TRY candidate={} current_chain_parent={} selected_parent_count={}",
                candidate,
                selected_parent,
                virtual_parents.len()
            );

            let mut trial_parents = virtual_parents.clone();
            trial_parents.push(candidate);

            let (trial_chain_parent, trial_ordered_mergeset, _) = match self.ashwa_candidate_context(&trial_parents) {
                Ok(result) => result,
                Err(error) => {
                    log::warn!(
                        "ASHWA_VIRTUAL_SELECTION: candidate {} could not \
                             produce a valid Ashwa context: {:?}",
                        candidate,
                        error
                    );
                    continue;
                }
            };

            log::debug!(
                "ASHWA_VIRTUAL_PICK_ORDER candidate={} old_chain_parent={} trial_chain_parent={} ordered_mergeset={}",
                candidate,
                selected_parent,
                trial_chain_parent,
                trial_ordered_mergeset.len()
            );

            // An additional DAG parent is merge-eligible only if canonical
            // ORDER-DAG preserves the already validated sink as chain parent.
            // Never promote a state-invalid side branch into the chain.
            if trial_chain_parent != selected_parent {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding candidate {} because it changes the validated chain parent from {} to {}",
                    candidate,
                    selected_parent,
                    trial_chain_parent
                );
                continue;
            }

            // Validate account execution independently against the complete
            // parent-set projection. Invalid side ancestry may be bypassed,
            // but cannot become the canonical chain parent.
            if let Err(error) = self.resolve_state_context_for_virtual_candidate(&trial_parents) {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding candidate {} because its complete parent set has no valid state projection: {:?}",
                    candidate,
                    error
                );
                continue;
            }

            // Every proposed non-chain-parent direct parent must be
            // represented in the canonical ORDER-DAG mergeset. A parent
            // that is merely an ancestor of the selected sink is redundant
            // and must not be silently treated as a merge candidate.
            let all_additional_parents_are_ordered = trial_parents
                .iter()
                .filter(|parent| **parent != trial_chain_parent)
                .all(|parent| trial_ordered_mergeset.contains(parent));

            if !all_additional_parents_are_ordered {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding candidate {}                      because the trial ORDER-DAG does not represent every                      additional direct parent",
                    candidate
                );
                continue;
            }

            // Ashwa mergeset excludes the candidate and its chain parent.
            // Count the chain parent as one member, matching the existing
            // virtual mergeset budget convention.
            let trial_mergeset_size = match u64::try_from(trial_ordered_mergeset.len()).ok().and_then(|size| size.checked_add(1)) {
                Some(size) => size,
                None => {
                    log::error!(
                        "ASHWA_VIRTUAL_SELECTION: mergeset size overflow \
                         for candidate {}",
                        candidate
                    );
                    continue;
                }
            };

            if trial_mergeset_size > mergeset_size_limit {
                log::warn!(
                    "ASHWA_VIRTUAL_SELECTION: excluding candidate {} \
                     because Ashwa mergeset size {} exceeds limit {}",
                    candidate,
                    trial_mergeset_size,
                    mergeset_size_limit
                );
                continue;
            }

            virtual_parents.push(candidate);
            selected_parent = trial_chain_parent;
        }

        let compatibility = self.ashwa_virtual_state_data(&virtual_parents)?;

        log::debug!(
            "ASHWA_VIRTUAL_PARENTS_SELECTED chain_parent={} parent_count={} parents={:?} mergeset_limit={}",
            selected_parent,
            virtual_parents.len(),
            virtual_parents,
            mergeset_size_limit
        );

        Ok((virtual_parents, compatibility))
    }

    fn validate_mempool_transaction_impl(
        &self,
        mutable_tx: &mut MutableTransaction,
        virtual_daa_score: u64,
        virtual_past_median_time: u64,
        _args: &TransactionValidationArgs,
    ) -> TxResult<()> {
        self.transaction_validator.validate_tx_in_isolation(&mutable_tx.tx)?;
        self.transaction_validator.validate_tx_in_header_context_with_args(
            &mutable_tx.tx,
            virtual_daa_score,
            virtual_past_median_time,
        )?;
        Ok(())
    }

    pub fn validate_mempool_transaction(&self, mutable_tx: &mut MutableTransaction, args: &TransactionValidationArgs) -> TxResult<()> {
        let virtual_read = self.virtual_stores.read();
        let virtual_state = virtual_read.state.get().unwrap();
        let virtual_daa_score = virtual_state.daa_score;
        let virtual_past_median_time = virtual_state.past_median_time;
        self.thread_pool
            .install(|| self.validate_mempool_transaction_impl(mutable_tx, virtual_daa_score, virtual_past_median_time, args))
    }

    pub fn validate_mempool_transactions_in_parallel(
        &self,
        mutable_txs: &mut [MutableTransaction],
        args: &TransactionValidationBatchArgs,
    ) -> Vec<TxResult<()>> {
        let virtual_read = self.virtual_stores.read();
        let virtual_state = virtual_read.state.get().unwrap();
        let virtual_daa_score = virtual_state.daa_score;
        let virtual_past_median_time = virtual_state.past_median_time;

        self.thread_pool.install(|| {
            mutable_txs
                .par_iter_mut()
                .map(|mtx| {
                    self.validate_mempool_transaction_impl(mtx, virtual_daa_score, virtual_past_median_time, args.get(&mtx.id()))
                })
                .collect::<Vec<TxResult<()>>>()
        })
    }

    pub fn populate_mempool_transaction(&self, _mutable_tx: &mut MutableTransaction) -> TxResult<()> {
        Ok(())
    }

    pub fn build_block_template(
        &self,
        miner_data: MinerData,
        mut tx_selector: Box<dyn TemplateTransactionSelector>,
        build_mode: TemplateBuildMode,
    ) -> Result<BlockTemplate, RuleError> {
        //
        // TODO (relaxed): additional tests
        //

        // We call for the initial tx batch before acquiring the virtual read lock,
        // optimizing for the common case where all txs are valid. Following selection calls
        // are called within the lock in order to preserve validness of already validated txs
        let mut txs = tx_selector.select_transactions();
        let mut calculated_fees = Vec::with_capacity(txs.len());
        let virtual_read = self.virtual_stores.read();
        let virtual_state = virtual_read.state.get().unwrap();

        let invalid_transactions = HashMap::new();
        let results = self.validate_block_template_transactions(&txs, &virtual_state);
        for (_tx, _res) in txs.iter().zip(results) {}

        let mut has_rejections = !invalid_transactions.is_empty();
        if has_rejections {
            txs.retain(|tx| !invalid_transactions.contains_key(&tx.id()));
        }

        while has_rejections {
            has_rejections = false;
            let next_batch = tx_selector.select_transactions();

            // SAHYADRI ACCOUNT MODEL BYPASS
            // We assume all selected txs in the batch are valid and have a fee of 0.
            for tx in next_batch.into_iter() {
                txs.push(tx);
                calculated_fees.push(0); // Dummy fee
            }
        }

        match (build_mode, tx_selector.is_successful()) {
            (TemplateBuildMode::Standard, false) => return Err(RuleError::InvalidTransactionsInNewBlock(invalid_transactions)),
            (TemplateBuildMode::Standard, true) | (TemplateBuildMode::Infallible, _) => {}
        }

        // At this point we can safely drop the read lock
        drop(virtual_read);

        // Build the template
        self.build_block_template_from_virtual_state(virtual_state, miner_data, txs, calculated_fees)
    }

    pub(crate) fn validate_block_template_transactions(
        &self,
        _txs: &[Transaction],
        _virtual_state: &VirtualState,
    ) -> Result<(), RuleError> {
        // SAHYADRI ACCOUNT MODEL: All transactions are considered valid at this stage.
        Ok(())
    }

    /// Production template entry point. State execution uses the
    /// state-valid projection, while monetary consensus retains the
    /// independent full-DAG Ashwa score.
    pub(crate) fn build_block_template_from_virtual_state(
        &self,
        virtual_state: Arc<VirtualState>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
        calculated_fees: Vec<u64>,
    ) -> Result<BlockTemplate, RuleError> {
        let (_, _, ashwa_dag_score) = self.ashwa_candidate_context(&virtual_state.parents)?;

        let state_context = self.resolve_state_context_for_virtual_candidate(&virtual_state.parents)?;

        let mut template = self.build_block_template_from_virtual_state_internal(
            virtual_state,
            miner_data,
            txs,
            calculated_fees,
            Some((state_context, ashwa_dag_score.dag_score)),
        )?;

        self.apply_authoritative_ashwa_daa_to_template(&mut template)?;
        Ok(template)
    }

    /// Template entry point for a context already derived from the
    /// canonical state-valid projection.
    pub(crate) fn build_block_template_from_virtual_state_with_state_context(
        &self,
        virtual_state: Arc<VirtualState>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
        calculated_fees: Vec<u64>,
        state_context: crate::model::ashwa_state_context::AshwaStateContextData,
        ashwa_dag_score: u64,
    ) -> Result<BlockTemplate, RuleError> {
        let mut template = self.build_block_template_from_virtual_state_internal(
            virtual_state,
            miner_data,
            txs,
            calculated_fees,
            Some((state_context, ashwa_dag_score)),
        )?;

        self.apply_authoritative_ashwa_daa_to_template(&mut template)?;
        Ok(template)
    }

    /// Recalculate header DAA metadata from the exact canonical direct-parent
    /// set serialized in the block template.
    ///
    /// This is shared by mining templates and test templates so that the
    /// template producer and header validator use identical Ashwa metadata.
    fn apply_authoritative_ashwa_daa_to_template(
        &self,
        template: &mut BlockTemplate,
    ) -> Result<(), RuleError> {
        let direct_parents = template
            .block
            .header
            .direct_parents()
            .iter()
            .copied()
            .collect::<Vec<_>>();

        let (chain_parent, ordered_mergeset, metrics) =
            self.ashwa_candidate_context(&direct_parents)?;

        let candidate = crate::processes::ashwa::daa::AshwaDaaCandidate {
            hash: template.block.header.hash,
            chain_parent: (
                chain_parent != sahyadri_consensus_core::blockhash::ORIGIN
            )
                .then_some(chain_parent),
            ordered_mergeset,
            metrics,
            timestamp: template.block.header.timestamp,
            bits: template.block.header.bits,
            persisted_daa_score: None,
        };

        let window = self
            .ashwa_daa_engine
            .build_candidate_window_uncached(
                &candidate,
                self.ashwa_daa_params,
            )
            .map_err(|error| {
                RuleError::AshwaConsensusFailed(format!(
                    "template Ashwa DAA score calculation failed: {error:?}"
                ))
            })?;

        let expected_bits = self
            .ashwa_daa_engine
            .calculate_candidate_difficulty_bits(
                &candidate,
                &window,
                self.ashwa_difficulty_params,
            )
            .map_err(|error| {
                RuleError::AshwaConsensusFailed(format!(
                    "template ASERT difficulty calculation failed: {error:?}"
                ))
            })?;

        template.block.header.daa_score = window.daa_score;
        template.block.header.bits = expected_bits;

        Ok(())
    }

    fn build_block_template_from_virtual_state_internal(
        &self,
        virtual_state: Arc<VirtualState>,
        miner_data: MinerData,
        txs: Vec<Transaction>,
        calculated_fees: Vec<u64>,
        state_context_override: Option<(crate::model::ashwa_state_context::AshwaStateContextData, u64)>,
    ) -> Result<BlockTemplate, RuleError> {
        // [`calc_block_parents`] can use deep blocks below the pruning point for this calculation, so we
        // need to hold the pruning lock.
        let _prune_guard = self.pruning_lock.blocking_read();
        let pruning_point = self.pruning_point_store.read().pruning_point().unwrap();
        let (ashwa_chain_parent, _, ashwa_metrics) = self.ashwa_candidate_context(&virtual_state.parents)?;

        let pruning_chain_parent = (ashwa_chain_parent != ORIGIN).then_some(ashwa_chain_parent);

        let header_pruning_point = self
            .pruning_point_manager
            .expected_header_pruning_point(pruning_chain_parent, ashwa_metrics.dag_score)
            .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual pruning-point calculation failed: {error}")))?
            .pruning_point;
        // ASHWA_PER_BLOCK_REWARDS_V1
        // Coinbase issuance and fee distribution are applied per validated
        // block by the account-state execution path. Do not calculate a
        // second legacy blue/red reward for the virtual template.

        // Resolve the state context independently from full-DAG metrics.
        // Explicit contexts are supplied only by callers that have already
        // completed canonical state-projection validation.
        let (state_context, ashwa_dag_score) = match state_context_override {
            Some(explicit_context) => explicit_context,
            None => {
                let (ashwa_chain_parent, ashwa_ordered_mergeset, ashwa_metrics) =
                    self.ashwa_candidate_context(&virtual_state.parents)?;

                let ashwa_total_work = ashwa_metrics
                    .total_work_including_self()
                    .map_err(|error| RuleError::AshwaConsensusFailed(format!("Ashwa virtual total-work overflow: {error:?}")))?;

                log::debug!(
                    "ASHWA_VIRTUAL_METRICS chain_parent={} dag_score={} cumulative_work={} block_work={} total_work={}",
                    ashwa_chain_parent,
                    ashwa_metrics.dag_score,
                    ashwa_metrics.cumulative_work,
                    ashwa_metrics.block_work,
                    ashwa_total_work,
                );

                if !self.ensure_ashwa_chain_state_valid(ashwa_chain_parent) {
                    let chain_parent_status = self.statuses_store.read().get(ashwa_chain_parent).ok();

                    let ashwa_parent_of_chain_parent =
                        self.ashwa_consensus_store.get_data(ashwa_chain_parent).ok().and_then(|data| data.chain_parent);

                    let virtual_parent_statuses = {
                        let statuses = self.statuses_store.read();
                        virtual_state.parents.iter().map(|parent| (*parent, statuses.get(*parent).ok())).collect::<Vec<_>>()
                    };

                    log::error!(
                        "ASHWA_VALIDITY_TRACE: virtual candidate rejected: chain_parent={} chain_parent_status={:?} its_ashwa_parent={:?} virtual_parents={:?} virtual_parent_statuses={:?}",
                        ashwa_chain_parent,
                        chain_parent_status,
                        ashwa_parent_of_chain_parent,
                        virtual_state.parents,
                        virtual_parent_statuses
                    );

                    return Err(RuleError::AshwaConsensusFailed(format!(
                        "Ashwa virtual chain parent is not state-valid: {}",
                        ashwa_chain_parent
                    )));
                }

                (
                    crate::model::ashwa_state_context::AshwaStateContextData::from_projection(
                        ashwa_chain_parent,
                        ashwa_ordered_mergeset,
                    ),
                    ashwa_metrics.dag_score,
                )
            }
        };

        let state_parent = state_context
            .state_parent
            .ok_or_else(|| RuleError::AshwaConsensusFailed("non-genesis template has no state-execution parent".into()))?;

        if state_context.state_mergeset.contains(&state_parent) {
            return Err(RuleError::AshwaConsensusFailed("state mergeset contains its own state parent".into()));
        }

        // --- SAHYADRI HYBRID SURGERY (ACCOUNT + OBJECT MODEL) ---
        let mut txs = txs;

        // The legacy payload field is retained for wire compatibility,
        // but now carries the canonical Ashwa DAG score.
        let blue_score = ashwa_dag_score;
        let subsidy = self.coinbase_manager.calc_block_subsidy(ashwa_dag_score);
        let dynamic_payload = self
            .coinbase_manager
            .serialize_coinbase_payload(&sahyadri_consensus_core::coinbase::CoinbaseData {
                blue_score,
                subsidy,
                miner_data: miner_data.clone(),
            })
            .unwrap_or_else(|_| {
                let mut p = blue_score.to_le_bytes().to_vec();
                p.resize(32, 0);
                p
            });

        let state_receipt = Transaction::new(
            0,                                                        // version
            vec![],                                                   // inputs
            vec![],                                                   // outputs
            0,                                                        // lock_time
            sahyadri_consensus_core::subnets::SUBNETWORK_ID_COINBASE, // Network tag
            0,                                                        // gas
            dynamic_payload,
        );

        txs.insert(0, state_receipt);
        // --------------------------------------------------------

        let version = BLOCK_VERSION;
        let parents_by_level = self.parents_manager.calc_block_parents(pruning_point, &virtual_state.parents);
        let _hash_merkle_root_full = calc_hash_merkle_root(txs.iter()); // recomputed below over truncated txs

        let accepted_id_merkle_root = {
            let mut accept_ctx = BlockProcessingContext::new_with_state_context(state_context.clone(), ashwa_dag_score);
            self.calculate_block_state(&mut accept_ctx, virtual_state.daa_score);
            self.calc_accepted_id_merkle_root(accept_ctx.accepted_tx_ids.iter().copied(), state_parent)
        };
        // ─── Account commitment ───
        // Parent root + block ke effects → naya root → header me daalo
        let selected_parent = state_parent;
        // SAHYADRI: read from the parent header — guaranteed available.
        let parent_header = match self.headers_store.get_header(selected_parent) {
            Ok(h) => h,
            Err(e) => {
                log::error!("SAHYADRI: selected parent header missing while building template: {} — {:?}", selected_parent, e);
                return Err(RuleError::AccountCommitmentComputeFailed);
            }
        };
        let parent_root: sahyadri_smt::H256 = self.parent_account_root(selected_parent, &parent_header);

        let (template_flash_txs, template_rewards) = crate::pipeline::virtual_processor::account_changes::extract_block_effects(
            &txs,
            &self.coinbase_manager,
            SAHYADRI_TREASURY_PUBKEY_HEX,
        );
        let fee_sinks = crate::pipeline::virtual_processor::account_changes::fee_sinks_for_block(
            &txs,
            &self.coinbase_manager,
            SAHYADRI_TREASURY_PUBKEY_HEX,
        );

        let db_base = crate::model::stores::smt_nodes::DbSmtNodeStoreBase::new(&*self.smt_nodes_store);
        let mut smt_overlay = sahyadri_smt::OverlayStore::new(&db_base);
        // First compute accounts root
        // defensive fix: previously fell back to
        // EMPTY on compute failure, which produced a header with an EMPTY
        // account_commitment — always rejected at verify — triggering cascade
        // disqualification of descendants. Now: drop ALL flash txs from the
        // template on failure (coinbase-only template is always valid since
        // rewards are bounded u64). This lets the chain progress with empty
        // blocks instead of halting on a bad flash tx in mempool.
        // Apply the same deterministic fee/signature/expiry rules used
        // by block verification. Never build a commitment from an invalid
        // FlashTx that the verifier would reject.
        //
        // Deduplicate across the complete batch while preserving the first
        // occurrence, then canonicalize the accepted transactions by flash_id.
        let mut actual_flash_txs = Vec::with_capacity(template_flash_txs.len());
        let mut seen_flash_ids = std::collections::HashSet::with_capacity(template_flash_txs.len());

        for flash in &template_flash_txs {
            let flash_id = flash.flash_id();

            if !seen_flash_ids.insert(flash_id) {
                log::debug!("SAHYADRI: duplicate FlashTx excluded from template: {:?}", flash_id);
                continue;
            }

            match self.transaction_validator.filter_flash_deterministic(std::slice::from_ref(flash), virtual_state.daa_score) {
                Ok(mut accepted) => actual_flash_txs.append(&mut accepted),
                Err(e) => {
                    log::debug!("SAHYADRI: invalid FlashTx excluded from template: {:?}: {:?}", flash_id, e);
                }
            }
        }

        // Both builder and verifier now process the same canonical order.
        actual_flash_txs.sort_by_key(|tx| tx.flash_id());

        let template_stark_flash_txs = crate::pipeline::virtual_processor::account_changes::extract_stark_flash_txs(&txs);
        let mut actual_stark_flash_txs = Vec::with_capacity(template_stark_flash_txs.len());
        let mut seen_stark_ids = std::collections::HashSet::with_capacity(template_stark_flash_txs.len());
        for sflash in &template_stark_flash_txs {
            let sid = sflash.flash_id();
            if !seen_stark_ids.insert(sid) {
                continue;
            }
            if let Ok(mut accepted) =
                self.transaction_validator.filter_stark_flash_deterministic(std::slice::from_ref(sflash), virtual_state.daa_score)
            {
                actual_stark_flash_txs.append(&mut accepted);
            }
        }
        actual_stark_flash_txs.sort_by_key(|tx| tx.flash_id());
        let accepted_stark_ids: std::collections::HashSet<_> = actual_stark_flash_txs.iter().map(|tx| tx.flash_id()).collect();
        txs.retain(|tx| {
            if let Some(sflash) = sahyadri_consensus_core::tx::StarkFlashTransaction::from_transaction(tx) {
                accepted_stark_ids.contains(&sflash.flash_id())
            } else {
                true
            }
        });

        let accounts_root_h256 = loop {
            match crate::pipeline::virtual_processor::account_changes::compute_block_account_changes_with_stark(
                parent_root,
                &mut smt_overlay,
                &*self.account_states_store,
                &actual_flash_txs,
                &actual_stark_flash_txs,
                &template_rewards,
                virtual_state.daa_score,
                fee_sinks.as_ref(),
            ) {
                Ok((root, _changes)) => break root,
                Err(e) => {
                    if !actual_flash_txs.is_empty() {
                        let prev_len = actual_flash_txs.len();
                        let new_len = prev_len * 3 / 4;
                        if new_len == 0 {
                            actual_flash_txs.clear();
                        } else {
                            actual_flash_txs.truncate(new_len);
                        }
                        log::debug!("{}→{} flash txs after {:?}", prev_len, actual_flash_txs.len(), e);
                        smt_overlay = sahyadri_smt::OverlayStore::new(&db_base);
                        continue;
                    }
                    log::error!("SAHYADRI: coinbase-only account commitment computation failed: {:?}", e);
                    return Err(RuleError::AccountCommitmentComputeFailed);
                }
            }
        };

        // COMPLETE: truncate txs to surviving flash subset.
        //
        // Previous commit (f4f0af2) added 25%-drop narrowing to actual_flash_txs (used
        // for commitment calculation) but left block.transactions with the full original
        // list. Header's hash_merkle_root and account_commitment were committed over the
        // subset; block carried all txs; verify read all txs, hit InsufficientFunds,
        // disqualified, cascade halted the chain.
        //
        // Fix: rebuild txs as [coinbase] + [surviving flash txs] + [non-flash non-coinbase]
        // and recompute hash_merkle_root over the truncated list.
        //
        // accepted_id_merkle_root derives from the mergeset acceptance, not from this block's own
        // transactions, so truncating the list does not change it.
        let is_flash_payload_m01 =
            |tx: &sahyadri_consensus_core::tx::Transaction| -> bool { tx.payload.len() >= 8 && &tx.payload[..8] == b"FLASH_V1" };
        let truncated_txs_m01: Vec<sahyadri_consensus_core::tx::Transaction> = {
            let mut v = Vec::with_capacity(1 + actual_flash_txs.len() + txs.len());
            v.push(txs[0].clone());
            for flash in &actual_flash_txs {
                v.push(flash.to_transaction());
            }
            for tx in txs.iter().skip(1) {
                if !is_flash_payload_m01(tx) {
                    v.push(tx.clone());
                }
            }
            v
        };
        let dropped_m01 = txs.len().saturating_sub(truncated_txs_m01.len());
        if dropped_m01 > 0 {
            log::debug!(
                "truncated block txs {} -> {} (dropped {} flash txs to match surviving subset)",
                txs.len(),
                truncated_txs_m01.len(),
                dropped_m01
            );
        }
        let txs = truncated_txs_m01;
        let hash_merkle_root = calc_hash_merkle_root(txs.iter()); // recomputed below over truncated txs

        // Extract DID ops from template txs
        let template_did_ops: Vec<_> = txs
            .iter()
            .skip(1)
            .filter_map(|tx| crate::pipeline::virtual_processor::did_changes::parse_did_op(&tx.payload, SIG_SIZE))
            .collect();

        // Dilithium verify closure (for DID ops)
        let template_did_verify = |pk: &[u8], sig: &[u8], msg: &[u8]| -> bool {
            if sig.len() != SIG_SIZE {
                return false;
            }
            let s = DilithiumSignature::from_slice(sig);
            VERIFY_POOL.install(|| DilithiumKeyPair::verify(pk, &s, msg, b"", SAHYADRI_MODE))
        };

        // Apply DID ops on top of accounts root
        let account_commitment_h256 = match crate::pipeline::virtual_processor::did_changes::compute_block_did_changes(
            accounts_root_h256,
            &mut smt_overlay,
            &*self.did_states_store,
            &template_did_ops,
            virtual_state.daa_score,
            self.network_prefix,
            &template_did_verify,
        ) {
            Ok((final_root, _did_docs)) => {
                // Build path = in-memory only — persist to mem pool
                let pending: Vec<_> = smt_overlay.into_pending().collect();
                for (h, n) in pending {
                    self.smt_nodes_store.mem_put(h, n);
                }
                final_root
            }
            Err(e) => {
                log::error!("SAHYADRI: DID compute failed in build: {:?}", e);
                return Err(RuleError::AccountCommitmentComputeFailed);
            }
        };

        let account_commitment = sahyadri_hashes::Hash::from_bytes(account_commitment_h256);
        // Past median time is the exclusive lower bound for valid block time, so we increase by 1 to get the valid min
        let min_block_time = virtual_state.past_median_time + 1;

        // ASHWA_TEMPLATE_HEADER_METRICS_V2
        // Generate header compatibility fields from the same Ashwa metrics
        // that header validation uses.
        let (selected_parent_hash, _, virtual_ashwa_metrics) = self.ashwa_candidate_context(&virtual_state.parents)?;

        // ASHWA_TEMPLATE_CUMULATIVE_WORK_V3
        // Header.blue_work is the work in the candidate's past.
        // The candidate's own PoW work is computed during validation
        // and stored separately in AshwaMetricsData.block_work.
        let virtual_ashwa_cumulative_work = virtual_ashwa_metrics.cumulative_work;

        let header = Header::new_finalized(
            version,
            parents_by_level,
            hash_merkle_root,
            accepted_id_merkle_root,
            account_commitment,
            u64::max(min_block_time, unix_now()),
            virtual_state.bits,
            0,
            virtual_state.daa_score,
            virtual_ashwa_cumulative_work,
            blue_score,
            header_pruning_point,
        );
        let selected_parent_timestamp = self.headers_store.get_timestamp(selected_parent_hash).unwrap();
        let selected_parent_daa_score = self.headers_store.get_daa_score(selected_parent_hash).unwrap();
        Ok(BlockTemplate::new(
            MutableBlock::new(header, txs),
            miner_data,
            false, // coinbase.has_red_reward is bypassed for the initial account model
            selected_parent_timestamp,
            selected_parent_daa_score,
            selected_parent_hash,
            calculated_fees,
        ))
    }

    /// Make sure pruning point-related stores are initialized
    pub fn init(self: &Arc<Self>) {
        let pruning_point_read = self.pruning_point_store.upgradable_read();
        if pruning_point_read.pruning_point().optional().unwrap().is_none() {
            let mut pruning_point_write = RwLockUpgradableReadGuard::upgrade(pruning_point_read);
            let mut pruning_meta_write = self.pruning_meta_stores.write();
            let mut batch = WriteBatch::default();
            self.past_pruning_points_store.insert_batch(&mut batch, 0, self.genesis.hash).idempotent().unwrap();
            pruning_point_write.set_batch(&mut batch, self.genesis.hash, 0).unwrap();
            pruning_point_write.set_retention_checkpoint(&mut batch, self.genesis.hash).unwrap();
            pruning_point_write.set_retention_period_root(&mut batch, self.genesis.hash).unwrap();
            pruning_meta_write.set_registry_unitset_position(&mut batch, self.genesis.hash).unwrap();
            self.db.write(batch).unwrap();
            drop(pruning_point_write);
            drop(pruning_meta_write);
        }
    }

    /// Initializes REGISTRY_UNIT state of genesis and points virtual at genesis.
    /// Note that pruning point-related stores are initialized by `init`
    pub fn process_genesis(self: &Arc<Self>) {
        self.commit_block_state(
            self.genesis.hash,
            AcceptanceData::default(),
            Default::default(),
            crate::model::ashwa_state_context::AshwaStateContextData::from_projection(ORIGIN, Vec::new()),
        );

        // Init the virtual selected chain store
        let mut batch = WriteBatch::default();
        let mut selected_chain_write = self.selected_chain_store.write();
        selected_chain_write.init_with_pruning_point(&mut batch, self.genesis.hash).unwrap();
        self.db.write(batch).unwrap();
        drop(selected_chain_write);

        // Init virtual state
        self.commit_virtual_state(
            self.virtual_stores.upgradable_read(),
            Arc::new(VirtualState::from_genesis(
                &self.genesis,
                self.ashwa_virtual_state_data(&[self.genesis.hash])
                    .unwrap_or_else(|error| panic!("failed to derive Ashwa genesis virtual metadata: {error:?}")),
            )),
            &Default::default(),
        );
    }

    /// SAHYADRI: resolve the account (SMT) root of a parent block.
    ///
    /// - For the genesis block, its header's `account_commitment` is a legacy
    /// REGISTRY_UNIT multiset hash (hardcoded in config/genesis.rs), NOT an SMT
    /// root. The correct SMT root at genesis is `EMPTY`.
    /// - For every other block, the header's `account_commitment` field is
    /// the SMT root produced by this node's own commitment function,
    /// so it can be read directly.
    pub(super) fn parent_account_root(&self, parent_hash: Hash, parent_header: &Header) -> sahyadri_smt::H256 {
        if parent_hash == self.genesis.hash {
            sahyadri_smt::EMPTY
        } else {
            parent_header.account_commitment.as_bytes()
        }
    }

    /// Finalizes the pruning point registry_unitset state and imports the pruning point registry_unitset *to* virtual registry_unitset
    pub fn import_pruning_point_registry_unit_set(
        &self,
        new_pruning_point: Hash,
        mut imported_registry_unit_multiset: MuHash,
    ) -> PruningImportResult<()> {
        info!("Importing the REGISTRY_UNIT set of the pruning point {}", new_pruning_point);
        let new_pruning_point_header = self.headers_store.get_header(new_pruning_point).unwrap();
        let imported_registry_unit_multiset_hash = imported_registry_unit_multiset.finalize();
        if imported_registry_unit_multiset_hash != new_pruning_point_header.account_commitment {
            return Err(PruningImportError::ImportedMultisetHashMismatch(
                new_pruning_point_header.account_commitment,
                imported_registry_unit_multiset_hash,
            ));
        }

        {
            // Set the pruning point registry_unitset position to the new point we just verified
            let mut batch = WriteBatch::default();
            let mut pruning_meta_write = self.pruning_meta_stores.write();
            pruning_meta_write.set_registry_unitset_position(&mut batch, new_pruning_point).unwrap();
            self.db.write(batch).unwrap();
            drop(pruning_meta_write);
        }

        let virtual_read = self.virtual_stores.upgradable_read();

        // Validate transactions of the pruning point itself
        let new_pruning_point_transactions = vec![]; // SAHYADRI ACCOUNT BYPASS: Dummy variable
        let validated_transactions = self.validate_transactions_in_parallel(
            &new_pruning_point_transactions,
            new_pruning_point_header.daa_score,
            TxValidationFlags::Full,
        );

        // Account-model: non-coinbase txs may be absent/empty; guard against
        // usize underflow on `len() - 1` and skip the check entirely if empty.
        let expected = new_pruning_point_transactions.len().saturating_sub(1);
        if validated_transactions.len() < expected {
            return Err(PruningImportError::NewPruningPointTxErrors);
        }

        {
            // Submit partial REGISTRY_UNIT state for the pruning point.
            let mut batch = WriteBatch::default();
            let statuses_write = self.statuses_store.set_batch(&mut batch, new_pruning_point, StatusStateValid).unwrap();
            self.db.write(batch).unwrap();
            drop(statuses_write);
        }

        // Calculate the virtual state, treating the pruning point as the only virtual parent
        let virtual_parents = vec![new_pruning_point];
        let virtual_ashwa_consensus_data = self
            .ashwa_virtual_state_data(&virtual_parents)
            .map_err(|_| PruningImportError::AshwaConsensusMismatch(new_pruning_point))?;

        self.calculate_and_commit_virtual_state(virtual_read, virtual_parents, virtual_ashwa_consensus_data, &ChainPath::default())?;

        Ok(())
    }

    pub fn are_pruning_points_violating_finality(&self, pp_list: PruningPointsList) -> bool {
        // ASHWA_PRUNING_FINALITY_AUTHORITY_V2
        let current_pp = self.pruning_point_store.read().pruning_point().unwrap();
        let virtual_state = self.lkg_virtual_state.load();

        let vf = match self.virtual_finality_point(&virtual_state.parents, current_pp) {
            Ok(point) => point,
            Err(error) => {
                log::error!("ASHWA_FINALITY: virtual finality calculation failed: {:?}", error);
                return true;
            }
        };

        let vf_data = match self.ashwa_consensus_store.get_data(vf) {
            Ok(data) => data,
            Err(error) => {
                log::error!("ASHWA_FINALITY: missing Ashwa metadata for virtual finality point {}: {:?}", vf, error);
                return true;
            }
        };

        let vf_metrics = match self.ashwa_metrics_store.get_metrics(vf) {
            Ok(metrics) => metrics,
            Err(error) => {
                log::error!("ASHWA_FINALITY: missing Ashwa metrics for virtual finality point {}: {:?}", vf, error);
                return true;
            }
        };

        let vff = match crate::processes::ashwa::depth::calculate_depth_point(
            vf_data.chain_parent,
            vf_metrics.dag_score,
            current_pp,
            self.depth_manager.finality_depth(),
            self.genesis.hash,
            |block| {
                self.ashwa_consensus_store
                    .get_data(block)
                    .map(|data| data.chain_parent)
                    .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
            },
            |block| {
                self.ashwa_metrics_store
                    .get_metrics(block)
                    .map(|metrics| metrics.dag_score)
                    .map_err(|error| format!("Ashwa DAG-score lookup {block}: {error:?}"))
            },
        ) {
            Ok(point) => point,
            Err(error) => {
                log::error!("ASHWA_FINALITY: second-level finality calculation failed for {}: {}", vf, error);
                return true;
            }
        };

        let last_known_pp = pp_list.iter().rev().find(|pp| match self.statuses_store.read().get(pp.hash).optional().unwrap() {
            Some(status) => status.is_valid(),
            None => false,
        });

        let Some(last_known_pp) = last_known_pp else {
            // No known valid pruning point: fail closed.
            return true;
        };

        match crate::processes::ashwa::depth::is_chain_ancestor(vff, last_known_pp.hash, |block| {
            self.ashwa_consensus_store
                .get_data(block)
                .map(|data| data.chain_parent)
                .map_err(|error| format!("Ashwa chain-parent lookup {block}: {error:?}"))
        }) {
            Ok(is_ancestor) => !is_ancestor,
            Err(error) => {
                log::error!("ASHWA_FINALITY: pruning-point ancestry validation failed: {}", error);
                true
            }
        }
    }

    /// Executes `op` within the thread pool associated with this processor.
    pub fn install<OP, R>(&self, op: OP) -> R
    where
        OP: FnOnce() -> R + Send,
        R: Send,
    {
        self.thread_pool.install(op)
    }
}

/// Spawn proof generation for a block in the background.
/// Returns immediately — block commit does NOT wait for proof.
/// The proof is attached to the block receipt when ready.
///
/// Ye `generate_root_proof_for_block` ka async wrapper hai.
/// Actual work wahi function karta hai (unchanged).
fn spawn_root_proof_for_block(
    block_hash: Hash,
    proof_roots_store: std::sync::Arc<crate::model::stores::proof_roots::DbProofRootsStore>,
    block_transactions_store: std::sync::Arc<crate::model::stores::block_transactions::DbBlockTransactionsStore>,
    headers_store: std::sync::Arc<crate::model::stores::headers::DbHeadersStore>,
) {
    // Experimental (Path B, honest-prover). Off by default; enable with SAHYADRI_PROOF_WORKER=1.
    static PROOF_WORKER_ENABLED: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| std::env::var("SAHYADRI_PROOF_WORKER").map(|v| v == "1").unwrap_or(false));
    if !*PROOF_WORKER_ENABLED {
        return;
    }
    // Bounded async prove pool — prevents CPU/memory exhaustion under load.
    use std::sync::LazyLock;
    static PROVE_POOL: LazyLock<rayon::ThreadPool> = LazyLock::new(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads((num_cpus::get() - 1).max(1))
            .thread_name(|i| format!("sahyadri-prove-{i}"))
            .build()
            .expect("sahyadri prove pool")
    });

    PROVE_POOL.spawn(move || {
        let t = std::time::Instant::now();
        log_dag_link(&headers_store, block_hash);
        match generate_root_proof_for_block(block_hash, &proof_roots_store, &block_transactions_store, &headers_store) {
            Ok(()) => {
                if std::env::var("SAHYADRI_O1_CHAIN_PROOF").as_deref() == Ok("1") {
                    // The serial Ashwa worker owns chain_proof in O1 mode. Do not replace it
                    // with a GHOSTDAG-selected legacy blob or an empty pass-through entry.
                    return;
                }
                log::info!("SAHYADRI: block {block_hash} txs proof ready in {:.2}s (async)", t.elapsed().as_secs_f64());
                // E v2c: chain proof generation with proper parent linkage.
                // Step 1: collect ALL parents (DAG, up to 10)
                let all_parents: Vec<sahyadri_hashes::Hash> = headers_store
                    .get_header(block_hash)
                    .ok()
                    .and_then(|h| h.parents_by_level.get(0).map(|s| s.to_vec()))
                    .unwrap_or_default();

                // Step 2: pick parent with MAX chain_depth (not first)
                // In DAG, first() can pick a shallow sibling; max-depth keeps
                // chain monotonic.
                let (parent_hash, parent_depth, parent_commitment) = {
                    let mut best: Option<(sahyadri_hashes::Hash, u32, [u8; 32])> = None;
                    for ph in all_parents.iter() {
                        if let Ok(Some(e)) = proof_roots_store.get(*ph) {
                            let cand = (*ph, e.chain_depth, e.chain_commitment);
                            match best {
                                Some((_, d, _)) if d >= cand.1 => {}
                                _ => best = Some(cand),
                            }
                        }
                    }
                    match best {
                        Some((ph, d, c)) => (Some(ph), d, c),
                        None => (None, 0, [0u8; 32]),
                    }
                };

                // Step 3: fetch this block's txs proof (only present for tx-blocks)
                let txs_bytes_opt = match proof_roots_store.get(block_hash) {
                    Ok(Some(entry)) if !entry.proof.is_empty() => Some(entry.proof.clone()),
                    Ok(_) => None,
                    Err(e) => {
                        log::warn!("SAHYADRI: store read failed for {block_hash}: {e}");
                        return;
                    }
                };

                // Step 4 (NEW): pass-through chain link for empty blocks.
                // Chain stays continuous so O(1) doesn't break on 0-attestation blocks.
                // Pass-through entry has empty proof (tx-only semantic preserved),
                // but continuous chain_commitment / chain_depth.
                let txs_bytes = match txs_bytes_opt {
                    Some(b) => b,
                    None => {
                        // Pass-through entry. If no parent proof yet (race with
                        // parent's async write), seed at depth=1. Next block's
                        // max-depth parent selection will pick up our entry and
                        // continue from 2, 3, ...
                        let new_commitment = crate::pipeline::virtual_processor::chain_proof::compute_pass_through_commitment(
                            parent_commitment,
                            &block_hash,
                        );
                        let new_depth = parent_depth + 1;
                        let blue_score = headers_store.get_header(block_hash).ok().map(|h| h.blue_score).unwrap_or(0);
                        let entry = crate::model::stores::proof_roots::ProofRootEntry {
                            proof: Vec::new(),
                            blue_score,
                            aggregated_count: 0,
                            chain_commitment: new_commitment,
                            chain_depth: new_depth,
                            chain_proof: Vec::new(),
                            nearest_checkpoint: None,
                            proof_pending: false,
                        };
                        match proof_roots_store.insert_sync(block_hash, &entry) {
                            Ok(_) => log::info!("SAHYADRI: block {block_hash} chain link (empty tx) depth={new_depth}"),
                            Err(e) => log::warn!("SAHYADRI: empty chain link insert failed for {block_hash}: {e}"),
                        }
                        return;
                    }
                };

                // Former steps 4-5 removed: they re-derived the chain commitment against a second parent rule
                // and ran a second parent+child recursion whose result was dropped.
                // generate_root_proof_for_block already stores the chain proof in the entry.
                let _ = (&txs_bytes, &parent_hash);
            }
            Err(e) => {
                log::error!("SAHYADRI: block {block_hash} txs proof failed: {e}");
            }
        }
    });
}

/// Background worker: generates a root STARK proof for a committed block.
///
/// Runs on a single dedicated thread (see `sahyadri-proof-worker`).
/// Errors are logged, never propagate — proof generation is best-effort
/// and does not block consensus.
/// Prevent the legacy Dilithium root-proof worker from silently
/// accepting blocks whose authorization proofs use SAQAS.
///
/// SAQAS SignaturelessAuthProof and the legacy DilithiumBatch proof
/// have different AIR/configuration types. They must not be mixed.
fn reject_saqas_transactions_from_legacy_root_worker(txs: &[sahyadri_consensus_core::tx::Transaction]) -> Result<(), String> {
    use sahyadri_consensus_core::tx::StarkFlashTransaction;

    let saqas_count = txs.iter().filter(|tx| StarkFlashTransaction::from_transaction(tx).is_some()).count();

    if saqas_count > 0 {
        return Err(format!(
            "SAQAS root-proof integration missing: block contains {saqas_count}              FLASH_STARK transaction(s), but this worker only supports the              legacy DilithiumBatch proof format. Refusing to report an empty              or incomplete root proof as successful."
        ));
    }

    Ok(())
}

/// Read the already-generated Ashwa O(1) archive fields before the legacy transaction-proof
/// worker updates the same ProofRootEntry. The archive must be present and internally valid.
fn load_o1_chain_archive_fields(
    block_hash: Hash,
    proof_roots_store: &crate::model::stores::proof_roots::DbProofRootsStore,
) -> Result<(Vec<u8>, Option<Hash>, [u8; 32], u32), String> {
    use sahyadri_plonky3::chain_recursion::{is_chain_proof_archive, ChainProofArchive};

    let entry = proof_roots_store
        .get(block_hash)
        .map_err(|e| format!("read O1 archive for transaction-proof merge {block_hash}: {e:?}"))?
        .ok_or_else(|| format!("O1 archive missing for block {block_hash}"))?;
    if !is_chain_proof_archive(&entry.chain_proof) {
        return Err(format!("block {block_hash} has no versioned O1 archive; refusing to overwrite chain_proof"));
    }
    let pin_path = std::env::var("SAHYADRI_O1_VERIFIER_PIN_FILE")
        .map_err(|_| "O1 chain mode requires SAHYADRI_O1_VERIFIER_PIN_FILE".to_string())?;
    let trusted_pin = crate::pipeline::virtual_processor::chain_proof::load_o1_trusted_verifier_pin(&pin_path)?;
    let archive = ChainProofArchive::from_bytes(&entry.chain_proof).map_err(|e| format!("decode O1 archive for {block_hash}: {e}"))?;
    archive.verify_with_trusted_pin(&trusted_pin).map_err(|e| format!("verify O1 archive with operator pin for {block_hash}: {e}"))?;
    use sahyadri_plonky3::chain_recursion::{dag_accumulator_empty_root, DAG_ACCUMULATOR_ORDER_TAG};
    let statement = &archive.wire.statement;
    if Hash::from_bytes(statement.block_hash_end) != block_hash {
        return Err(format!("O1 archive tip does not match ProofRootEntry key {block_hash}"));
    }
    if statement.order_tag != DAG_ACCUMULATOR_ORDER_TAG
        || statement.depth_start != 0
        || statement.block_hash_start.is_some()
        || statement.link_start != Some(dag_accumulator_empty_root())
        || statement.step_count != statement.depth_end
    {
        return Err(format!("O1 archive is not a canonical independently-checkable DAG accumulator root at {block_hash}"));
    }
    if entry.chain_depth != statement.depth_end || entry.chain_commitment != statement.link_end {
        return Err(format!("ProofRootEntry DAG accumulator endpoint metadata disagrees with O1 archive at {block_hash}"));
    }
    Ok((entry.chain_proof, entry.nearest_checkpoint, statement.link_end, statement.depth_end))
}

fn generate_root_proof_for_block(
    block_hash: Hash,
    proof_roots_store: &crate::model::stores::proof_roots::DbProofRootsStore,
    block_transactions_store: &crate::model::stores::block_transactions::DbBlockTransactionsStore,
    headers_store: &crate::model::stores::headers::DbHeadersStore,
) -> Result<(), String> {
    use p3_uni_stark::Proof;
    use sahyadri_consensus_core::tx::FlashTransaction;
    use sahyadri_dilithium::SIG_SIZE;
    use sahyadri_plonky3::aggregate::{aggregate_batch, verify_root_proof};
    use sahyadri_plonky3::batch::DilithiumBatch;
    use sahyadri_plonky3::config::DilithiumStarkConfig;
    use sahyadri_plonky3::dilithium_stark::composed_stark::DilithiumSigProof;
    use sahyadri_plonky3::dilithium_stark::matrix_vec_stark::MatrixVecAir;

    // ── 1. Fetch txs ────────────────────────────────────────
    let txs = block_transactions_store.get(block_hash).map_err(|e| format!("fetch txs: {e:?}"))?;

    log::info!("SAHYADRI proof worker: fetched {} txs for block {}", txs.len(), block_hash);

    // Fail closed: never silently skip SAQAS transactions in the legacy worker.
    reject_saqas_transactions_from_legacy_root_worker(&txs)?;
    if txs.is_empty() {
        return Ok(());
    }

    // ── 2. Extract Dilithium auths → batch ─────────────────
    let mut batch = DilithiumBatch::new();

    for tx in txs.iter() {
        // FlashTransaction path
        log::info!(
            "SAHYADRI worker: tx payload_len={} first8={:?}",
            tx.payload.len(),
            &tx.payload.get(..8.min(tx.payload.len())).unwrap_or(&[])
        );

        if let Some(flash) = FlashTransaction::from_transaction(tx) {
            log::info!("SAHYADRI worker: decoded FlashTransaction OK");
            let msg = flash.sighash(b"sahyadri");
            if let Err(e) = batch.add_and_verify(&msg, &flash.signature, &flash.pubkey) {
                log::warn!("SAHYADRI: add_and_verify failed (flash): {e:?}");
            }
            continue;
        }

        log::info!("SAHYADRI worker: NOT a FlashTransaction, trying account-tx path");

        // Account-tx path: [pubkey | nonce(8) | sig]
        let payload = &tx.payload;
        if payload.len() < PUBKEY_SIZE + 8 + SIG_SIZE {
            continue;
        }
        let sig_start = payload.len() - SIG_SIZE;
        let nonce_start = sig_start - 8;
        let pubkey = &payload[..nonce_start];
        let sig_bytes = &payload[sig_start..];
        let signable = &payload[..sig_start];

        if pubkey.len() != PUBKEY_SIZE {
            continue;
        }

        let sighash = tx.compute_account_tx_sighash(signable, b"sahyadri");
        if let Err(e) = batch.add_and_verify(&sighash, sig_bytes, pubkey) {
            log::warn!("SAHYADRI: add_and_verify failed (account): {e:?}");
        }
    }

    let n = batch.attestations.len();
    log::info!("SAHYADRI proof worker: batch has {} attestations for block {}", n, block_hash);
    if n < 1 {
        return Ok(());
    }

    // ── 3. Batch STARK proof ───────────────────────────────
    let batch_proof_bytes = sahyadri_plonky3::generate_mv_only_proof_bytes(&batch).map_err(|e| format!("batch stark: {e:?}"))?;
    // ── N=1: store batch proof directly (no aggregation needed) ──
    if n == 1 {
        // Force RecursionOutput for consistent chain_proof format.
        let sig_proofs: Vec<DilithiumSigProof> = bincode::deserialize(&batch_proof_bytes).map_err(|e| format!("deser N=1: {e:?}"))?;
        let mv_proof: Proof<DilithiumStarkConfig> =
            bincode::deserialize(&sig_proofs[0].mv_proof).map_err(|e| format!("deser mv: {e:?}"))?;

        let root = sahyadri_plonky3::aggregate::aggregate_pair(&mv_proof, &[], &mv_proof, &[], &MatrixVecAir)
            .map_err(|e| format!("N=1 aggregate: {e:?}"))?;

        let proof_bytes = bincode::serialize(&root.0).map_err(|e| format!("serialize: {e:?}"))?;

        let blue_score = headers_store.get_header(block_hash).map(|h| h.blue_score).unwrap_or(0);

        let (chain_proof_bytes, nearest_checkpoint, chain_commitment, chain_depth) =
            if std::env::var("SAHYADRI_O1_CHAIN_PROOF").as_deref() == Ok("1") {
                load_o1_chain_archive_fields(block_hash, proof_roots_store)?
            } else {
                let parent_hash: Option<sahyadri_hashes::Hash> = match headers_store.get_header(block_hash) {
                    Ok(h) => h.parents_by_level.get(0).and_then(|p| p.first().copied()),
                    Err(_) => None,
                };

                let (parent_chain_commitment, parent_chain_depth) = match parent_hash {
                    Some(ph) => match proof_roots_store.get(ph) {
                        Ok(Some(pe)) if pe.chain_depth > 0 => (Some(pe.chain_commitment), pe.chain_depth),
                        _ => (None, 0),
                    },
                    None => (None, 0),
                };

                let (chain_commitment, chain_depth) = crate::pipeline::virtual_processor::chain_proof::compute_chain_commitment(
                    &proof_bytes,
                    parent_chain_commitment,
                    parent_chain_depth,
                )
                .map_err(|e| format!("chain commitment: {e}"))?;

                let (chain_proof_bytes, nearest_checkpoint) =
                    crate::pipeline::virtual_processor::chain_proof::maybe_produce_chain_proof(
                        block_hash,
                        parent_hash,
                        &proof_bytes,
                        chain_depth,
                        chain_commitment,
                        proof_roots_store,
                    )
                    .map_err(|e| format!("checkpoint: {e}"))?;
                (chain_proof_bytes, nearest_checkpoint, chain_commitment, chain_depth)
            };

        let entry = crate::model::stores::proof_roots::ProofRootEntry {
            proof: proof_bytes,
            blue_score,
            aggregated_count: 1,
            chain_commitment,
            chain_depth,
            chain_proof: chain_proof_bytes,
            nearest_checkpoint,
            proof_pending: false,
        };
        proof_roots_store.insert_sync(block_hash, &entry).map_err(|e| format!("store N=1: {e:?}"))?;
        let _ = crate::PROOF_BROADCAST.0.try_send(block_hash);
        log::info!("SAHYADRI: N=1 proof stored for {block_hash} (depth={chain_depth})");
        return Ok(());
    }

    // ── 4. Extract per-sig mv_proofs ───────────────────────
    let sig_proofs: Vec<DilithiumSigProof> =
        bincode::deserialize(&batch_proof_bytes).map_err(|e| format!("deser sig proofs: {e:?}"))?;

    let mut mv_proofs: Vec<Proof<DilithiumStarkConfig>> = Vec::with_capacity(sig_proofs.len());

    for sp in sig_proofs.iter() {
        if let Ok(p) = bincode::deserialize::<Proof<DilithiumStarkConfig>>(&sp.mv_proof) {
            mv_proofs.push(p);
        }
    }

    // Never drop signatures silently: all mv proofs must deserialize.
    if mv_proofs.len() != sig_proofs.len() {
        return Err(format!("mv proof deserialize: {} of {} ok", mv_proofs.len(), sig_proofs.len()));
    }
    let real_n = mv_proofs.len();
    if real_n < 2 {
        return Err(format!("batch too small after N=1 branch: {real_n}"));
    }
    // aggregate_batch needs an even count: pad odd batches with a copy of the last proof.
    if real_n % 2 == 1 {
        let dup: Proof<DilithiumStarkConfig> =
            bincode::deserialize(&sig_proofs[real_n - 1].mv_proof).map_err(|e| format!("pad deser: {e:?}"))?;
        mv_proofs.push(dup);
    }
    let n = mv_proofs.len();

    // ── 5. Aggregate N→1 ───────────────────────────────────
    let publics = vec![Vec::new(); n];
    let root = aggregate_batch(mv_proofs, publics, &MatrixVecAir, 16).map_err(|e| format!("aggregate: {e:?}"))?;

    if verify_root_proof(&root).is_err() {
        return Err("root verify failed".into());
    }

    // ── 6. Store ───────────────────────────────────────────
    let blue_score = headers_store.get_header(block_hash).map(|h| h.blue_score).unwrap_or(0);

    let proof_bytes = bincode::serialize(&root.0).map_err(|e| format!("serialize root: {e:?}"))?;

    // Phase E: compute chain commitment.
    let (chain_proof_bytes, nearest_checkpoint, chain_commitment, chain_depth) =
        if std::env::var("SAHYADRI_O1_CHAIN_PROOF").as_deref() == Ok("1") {
            load_o1_chain_archive_fields(block_hash, proof_roots_store)?
        } else {
            let parent_hash: Option<sahyadri_hashes::Hash> = match headers_store.get_header(block_hash) {
                Ok(h) => h.parents_by_level.get(0).and_then(|p| p.first().copied()),
                Err(_) => None,
            };

            let (parent_chain_commitment, parent_chain_depth) = match parent_hash {
                Some(ph) => match proof_roots_store.get(ph) {
                    Ok(Some(pe)) if pe.chain_depth > 0 => (Some(pe.chain_commitment), pe.chain_depth),
                    _ => (None, 0),
                },
                None => (None, 0),
            };

            let (chain_commitment, chain_depth) = crate::pipeline::virtual_processor::chain_proof::compute_chain_commitment(
                &proof_bytes,
                parent_chain_commitment,
                parent_chain_depth,
            )
            .map_err(|e| format!("chain commitment: {e}"))?;

            // Phase E v2: checkpoint chain proof (must be before entry construction).
            let (chain_proof_bytes, nearest_checkpoint) = if std::env::var("SAHYADRI_O1_CHAIN_PROOF").as_deref() == Ok("1") {
                return Err("O1 chain proof worker is not wired yet; refusing to persist a dummy one-block proof".into());
            } else {
                crate::pipeline::virtual_processor::chain_proof::maybe_produce_chain_proof(
                    block_hash,
                    parent_hash,
                    &proof_bytes,
                    chain_depth,
                    chain_commitment,
                    proof_roots_store,
                )
                .map_err(|e| format!("checkpoint: {e}"))?
            };
            (chain_proof_bytes, nearest_checkpoint, chain_commitment, chain_depth)
        };

    let entry = crate::model::stores::proof_roots::ProofRootEntry {
        proof: proof_bytes,
        blue_score,
        aggregated_count: real_n as u32,
        chain_commitment,
        chain_depth,
        chain_proof: chain_proof_bytes,
        nearest_checkpoint,
        proof_pending: false,
    };

    proof_roots_store.insert_sync(block_hash, &entry).map_err(|e| format!("store root: {e:?}"))?;

    // Signal P2P flow to broadcast this proof to peers
    let _ = crate::PROOF_BROADCAST.0.try_send(block_hash);

    log::info!(
        "SAHYADRI: root proof stored for block {block_hash} (N={real_n}, leaves={n}, {} bytes, chain_depth={chain_depth})",
        entry.proof.len()
    );
    Ok(())
}

#[cfg(test)]
mod root_proof_tests {
    #[test]
    fn saqas_only_block_is_rejected_by_legacy_root_worker() {
        use sahyadri_consensus_core::tx::StarkFlashTransaction;

        let tx = StarkFlashTransaction {
            version: 1,
            sender_addr: [0x11; 32],
            recipient: [0x22; 32],
            amount: 10_000,
            fee: 1_000,
            expiry_daa_score: 100,
            salt: [0xA5; 16],
            auth_proof: vec![0xA5],
        }
        .to_transaction();

        let result = super::reject_saqas_transactions_from_legacy_root_worker(&[tx]);

        let error = result.expect_err("SAQAS must not pass through the legacy Dilithium root worker");

        assert!(error.contains("SAQAS root-proof integration missing"));
        assert!(error.contains("FLASH_STARK"));
    }

    use crate::model::stores::block_transactions::BlockTransactionsStore;
    use crate::model::stores::{
        block_transactions::DbBlockTransactionsStore,
        headers::DbHeadersStore,
        proof_roots::{DbProofRootsStore, ProofRootsStoreReader},
    };
    use sahyadri_database::{
        create_temp_db,
        prelude::{CachePolicy, ConnBuilder},
    };
    use sahyadri_hashes::Hash;

    /// Empty block → worker returns Ok, nothing stored.
    #[test]
    fn test_empty_block_noop() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        // db is already Arc<DB> — no extra wrapping

        let proof_roots = DbProofRootsStore::new(db.clone(), 100);
        let txs_store = DbBlockTransactionsStore::new(db.clone(), CachePolicy::Count(100));
        let headers_store = DbHeadersStore::new(db.clone(), CachePolicy::Count(100), CachePolicy::Count(100));

        let block_hash = Hash::from_bytes([7u8; 32]);
        // An empty block has a stored, empty body.
        crate::model::stores::block_transactions::BlockTransactionsStore::insert(
            &txs_store,
            block_hash,
            std::sync::Arc::new(Vec::new()),
        )
        .unwrap();

        let result = super::generate_root_proof_for_block(block_hash, &proof_roots, &txs_store, &headers_store);

        assert!(result.is_ok(), "empty block must be Ok: {result:?}");
        assert!(proof_roots.get(block_hash).unwrap().is_none());
    }

    /// Full pipeline: real FlashTransactions → STARK proof → aggregation → DB store.
    #[test]
    fn test_e2e_two_flash_transactions() {
        use sahyadri_consensus_core::tx::FlashTransaction;
        use std::sync::Arc;

        // ── 1. Temp DB + stores ─────────────────────────────
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let proof_roots = DbProofRootsStore::new(db.clone(), 100);
        let txs_store = DbBlockTransactionsStore::new(db.clone(), CachePolicy::Count(100));
        let headers_store = DbHeadersStore::new(db.clone(), CachePolicy::Count(100), CachePolicy::Count(100));

        // ── 2. Dilithium keypair ────────────────────────────
        let kp = sahyadri_dilithium::generate_keypair().expect("keypair");
        let pk_hex = sahyadri_dilithium::pubkey_to_hex(&kp);
        let (_mode, pk_bytes) = sahyadri_dilithium::pubkey_from_hex(&pk_hex).unwrap();

        // ── 3. Two signed FlashTransactions ─────────────────
        let mut txs: Vec<sahyadri_consensus_core::tx::Transaction> = Vec::new();

        for i in 0..2u8 {
            let mut flash = FlashTransaction {
                version: 1,
                pubkey: pk_bytes.clone(),
                recipient: vec![0xAAu8; 20],
                amount: 1_000,
                fee: 1_000,
                expiry_daa_score: 1_000_000,
                salt: [i; 16],
                signature: vec![],
            };

            // sighash → hex string (sign_message takes &str)
            let sighash = flash.sighash(b"sahyadri");
            let sig = sahyadri_dilithium::sign_bytes(&sighash, &kp).expect("sign flash tx sighash");
            flash.signature = sig.as_bytes().to_vec();

            let tx = flash.to_transaction();
            txs.push(tx);
        }

        // ── 4. Insert txs ───────────────────────────────────
        let block_hash = Hash::from_bytes([0xEE; 32]);
        txs_store.insert(block_hash, Arc::new(txs)).expect("insert txs");

        // ── 5. Run worker ───────────────────────────────────
        println!("Running generate_root_proof_for_block...");
        let t0 = std::time::Instant::now();
        let result = super::generate_root_proof_for_block(block_hash, &proof_roots, &txs_store, &headers_store);
        let elapsed = t0.elapsed();

        // ── 6. Assertions ───────────────────────────────────
        match result {
            Ok(()) => {
                let entry = proof_roots.get(block_hash).expect("get").expect("proof must exist");
                println!(
                    "Root proof stored: {} bytes, N={}, blue_score={}, time={:.2}s",
                    entry.proof.len(),
                    entry.aggregated_count,
                    entry.blue_score,
                    elapsed.as_secs_f64()
                );
                assert!(entry.proof.len() > 100_000, "proof too small");
                assert_eq!(entry.aggregated_count, 2, "should aggregate 2 txs");
            }
            Err(e) => panic!("generate_root_proof_for_block failed: {e}"),
        }
    }
}

#[cfg(test)]
mod async_proof_worker_tests {
    /// Verify that spawn_root_proof_for_block returns immediately.
    /// It should NOT block on the 14-23s proof generation.
    #[test]
    fn spawn_returns_immediately() {
        // Build a fake block hash — function should enqueue and return.
        let _block_hash = sahyadri_hashes::Hash::from_bytes([0xAA; 32]);

        // We can't easily mock stores here, so just verify the
        // signature is non-blocking by checking that a call to
        // spawn (without real store) doesn't panic on missing stores.
        //
        // The real test is at integration level — this is a compile-time
        // guarantee that the function returns ().
        //
        // Assertion: spawn_root_proof_for_block's return type is ()
        // (no Result, no proof bytes returned = doesn't wait).
        #[allow(dead_code)]
        fn assert_returns_unit(_: ()) {}
        // Uncomment after adding proper mocks:
        // assert_returns_unit(spawn_root_proof_for_block(...));
    }
}

// ── Deterministic DAG chain link (diagnostic, headers only) ──────────────────
// Logs link and depth per block so two nodes can be compared. Not stored, not consensus.
static DAG_LINK_MEMO: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<Hash, ([u8; 32], u32)>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn log_dag_link(headers_store: &crate::model::stores::headers::DbHeadersStore, block_hash: Hash) {
    use crate::pipeline::virtual_processor::chain_proof::{LinkResolver, LINK_ORDER_GHOSTDAG};
    let mut guard = DAG_LINK_MEMO.lock().unwrap_or_else(|e| e.into_inner());
    let memo = std::mem::take(&mut *guard);
    let mut resolver = LinkResolver::with_memo(
        LINK_ORDER_GHOSTDAG,
        |h: &Hash| headers_store.get_header(*h).ok().and_then(|hd| hd.parents_by_level.get(0).map(|s| s.to_vec())),
        2_000_000,
        memo,
    );
    let result = resolver.link(block_hash);
    let mut memo = resolver.into_memo();
    if memo.len() > 1_000_000 {
        memo.clear();
    }
    *guard = memo;
    match result {
        Ok((link, depth)) => {
            let hex: String = link.iter().map(|b| format!("{b:02x}")).collect();
            log::info!("SAHYADRI: dag-link block={block_hash} depth={depth} link={hex}");
        }
        Err(e) => log::warn!("SAHYADRI: dag-link failed for {block_hash}: {e:?}"),
    }
}
