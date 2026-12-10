//!
//! Integration tests
//!

use async_channel::unbounded;
use sahyadri_alloc::init_allocator_with_default_settings;
use sahyadri_consensus::config::{Config, ConfigBuilder};
use sahyadri_consensus::consensus::factory::Factory as ConsensusFactory;
use sahyadri_consensus::consensus::test_consensus::{TestConsensus, TestConsensusFactory};
use sahyadri_consensus::model::stores::block_transactions::{
    BlockTransactionsStore, BlockTransactionsStoreReader, DbBlockTransactionsStore,
};
use sahyadri_consensus::model::stores::headers::HeaderStoreReader;
use sahyadri_consensus::model::stores::reachability::DbReachabilityStore;
use sahyadri_consensus::model::stores::relations::DbRelationsStore;
use sahyadri_consensus::model::stores::selected_chain::SelectedChainStoreReader;
use sahyadri_consensus::params::{DEVNET_PARAMS, ForkActivation, MAINNET_PARAMS, OverrideParams};
use sahyadri_consensus::pipeline::ProcessingCounters;
use sahyadri_consensus::pipeline::monitor::ConsensusMonitor;
use sahyadri_consensus::processes::reachability::tests::{DagBlock, DagBuilder, StoreValidationExtensions};
use sahyadri_consensus_core::api::args::TransactionValidationArgs;
use sahyadri_consensus_core::api::{BlockValidationFutures, ConsensusApi};
use sahyadri_consensus_core::block::Block;
use sahyadri_consensus_core::blockhash::{self, new_unique};
use sahyadri_consensus_core::blockstatus::BlockStatus;
use sahyadri_consensus_core::coinbase::MinerData;
use sahyadri_consensus_core::constants::{BLOCK_VERSION, KANA_PER_SAHYADRI, TRANSIENT_BYTE_TO_MASS_FACTOR};
use sahyadri_consensus_core::errors::block::{BlockProcessResult, RuleError};
use sahyadri_consensus_core::hashing;
use sahyadri_consensus_core::header::Header;
use sahyadri_consensus_core::mining_rules::MiningRules;
use sahyadri_consensus_core::subnets::SubnetworkId;
use sahyadri_consensus_core::tx::{
    MutableTransaction, RegistryRef, RegistryUnit, ScriptPublicKey, Transaction, TransactionInput, TransactionOutput,
};
use sahyadri_consensus_notify::root::ConsensusNotificationRoot;
use sahyadri_consensus_notify::service::NotifyService;
use sahyadri_consensusmanager::ConsensusManager;
use sahyadri_core::task::tick::TickService;
use sahyadri_core::time::unix_now;
use sahyadri_database::utils::get_sahyadri_tempdir;
use sahyadri_hashes::Hash;
use sahyadri_rpc_core::RpcHeader;
use sahyadri_utils::arc::ArcExtensions;

use crate::common;
use crate::common::json::{json_line_to_block, json_line_to_trusted_block};
use flate2::read::GzDecoder;
use futures_util::{FutureExt, future::try_join_all};
use itertools::Itertools;
// use sahyadri_consensus_core::hashing::sighash::calc_Dilithium3_signature_hash;
use sahyadri_consensus_core::muhash::MuHashExtensions;
use sahyadri_core::core::Core;
use sahyadri_core::signals::Shutdown;
use sahyadri_core::task::runtime::AsyncRuntime;
use sahyadri_core::{assert_match, info};
use sahyadri_database::create_temp_db;
use sahyadri_database::prelude::{CachePolicy, ConnBuilder};
use sahyadri_math::Uint256;
use sahyadri_muhash::MuHash;
use sahyadri_notify::subscription::context::SubscriptionContext;
use sahyadri_txscript::caches::TxScriptCacheCounters;
use sahyadri_txscript::opcodes::codes::OpTrue;
// use sahyadri_txscript::script_builder::ScriptBuilderResult;
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering, max};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use std::{
    collections::HashMap,
    fs::File,
    future::Future,
    io::{BufRead, BufReader},
};

#[derive(Serialize, Deserialize, Debug)]
struct JsonBlock {
    id: String,
    parents: Vec<String>,
}

impl From<&JsonBlock> for DagBlock {
    fn from(src: &JsonBlock) -> Self {
        // Apply +1 to ids to avoid the zero hash
        Self::new(
            (src.id.parse::<u64>().unwrap() + 1).into(),
            src.parents.iter().map(|id| (id.parse::<u64>().unwrap() + 1).into()).collect(),
        )
    }
}

// Test configuration
const NUM_BLOCKS_EXPONENT: i32 = 12;

fn reachability_stretch_test(use_attack_json: bool) {
    // Arrange
    let path_str = format!(
        "testdata/reachability/{}attack-dag-blocks--2^{}-delay-factor--1-k--18.json.gz",
        if use_attack_json { "" } else { "no" },
        NUM_BLOCKS_EXPONENT
    );
    let file = common::open_file(Path::new(&path_str));
    let decoder = GzDecoder::new(file);
    let json_blocks: Vec<JsonBlock> = serde_json::from_reader(decoder).unwrap();

    let root = blockhash::ORIGIN;
    let mut map = HashMap::<Hash, DagBlock>::new();
    let mut blocks = Vec::<Hash>::new();

    for json_block in &json_blocks {
        let block: DagBlock = json_block.into();
        blocks.push(block.hash);
        map.insert(block.hash, block);
    }
    // Set root as genesis parent
    map.get_mut(&blocks[0]).unwrap().parents.push(root);

    // Act
    let (_temp_db_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let mut store = DbReachabilityStore::new(db.clone(), CachePolicy::Count(50_000), CachePolicy::Count(50_000));
    let mut relations = DbRelationsStore::new(db, 0, CachePolicy::Count(100_000), CachePolicy::Count(100_000)); // TODO: remove level
    let mut builder = DagBuilder::new(&mut store, &mut relations);

    builder.init();

    for (i, block) in blocks.iter().enumerate() {
        builder.add_block(map[block].clone());
        if i % 100 == 0 {
            builder.store().validate_intervals(root).unwrap();
        }
    }
    builder.store().validate_intervals(root).unwrap();

    let num_chains = if use_attack_json { blocks.len() / 8 } else { blocks.len() / 2 };
    let max_chain = 20;
    let validation_freq = usize::max(1, num_chains / 100);

    use rand::prelude::*;
    let mut rng: StdRng = StdRng::seed_from_u64(22322);

    for i in 0..num_chains {
        let rand_idx = rng.gen_range(0..blocks.len());
        let rand_parent = blocks[rand_idx];
        let new_hash: Hash = ((blocks.len() + 1) as u64).into();
        let new_block = DagBlock::new(new_hash, vec![rand_parent]);
        builder.add_block(new_block.clone());
        blocks.push(new_hash);
        map.insert(new_hash, new_block);

        // Add a random-length chain with probability 1/8
        if rng.gen_range(0..8) == 0 {
            let chain_len = rng.gen_range(0..max_chain);
            let mut chain_tip = new_hash;
            for _ in 0..chain_len {
                let new_hash: Hash = ((blocks.len() + 1) as u64).into();
                let new_block = DagBlock::new(new_hash, vec![chain_tip]);
                builder.add_block(new_block.clone());
                blocks.push(new_hash);
                map.insert(new_hash, new_block);
                chain_tip = new_hash;
            }
        }

        if i % validation_freq == 0 {
            builder.store().validate_intervals(root).unwrap();
        } else {
            // For most iterations, validate intervals for
            // new chain only in order to shorten the test
            builder.store().validate_intervals(new_hash).unwrap();
        }
    }

    // Assert
    store.validate_intervals(root).unwrap();
}

#[test]
fn test_attack_json() {
    init_allocator_with_default_settings();
    reachability_stretch_test(true);
}

#[test]
fn test_noattack_json() {
    init_allocator_with_default_settings();
    reachability_stretch_test(false);
}

#[tokio::test]
async fn consensus_sanity_test() {
    init_allocator_with_default_settings();
    let genesis_child: Hash = 2.into();
    let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    consensus
        .validate_and_insert_block(
            consensus.build_header_only_block_with_parents(genesis_child, vec![MAINNET_PARAMS.genesis.hash]).to_immutable(),
        )
        .virtual_state_task
        .await
        .unwrap();

    consensus.shutdown(wait_handles);
}

#[tokio::test]
async fn ashwa_consensus_dag_fixtures_test() {
    init_allocator_with_default_settings();

    let mut paths: Vec<String> =
        common::read_dir("testdata/dags").map(|entry| entry.unwrap().path().to_str().unwrap().to_owned()).collect();

    paths.sort();

    for path in paths {
        info!("Running Ashwa DAG fixture {path}");

        let file = File::open(&path).unwrap();
        let test: serde_json::Value = serde_json::from_reader(BufReader::new(file)).unwrap();

        let genesis_id = test["GenesisID"].as_str().expect("fixture GenesisID must be a string");

        let fixture_k = test["K"].as_u64().unwrap_or(1);
        let genesis_hash = string_to_hash(genesis_id);

        let config = ConfigBuilder::new(MAINNET_PARAMS)
            .skip_proof_of_work()
            .edit_consensus_params(|p| {
                p.genesis.hash = genesis_hash;
                p.sahyadri_consensus_k = fixture_k as _;
                p.min_difficulty_window_size = p.difficulty_window_size;
            })
            .build();

        let consensus = TestConsensus::new(&config);
        let wait_handles = consensus.init();

        // Always stop consensus processors before TestConsensus/DbLifetime drops.
        let fixture_result = std::panic::AssertUnwindSafe(async {
            let blocks = test["Blocks"].as_array().expect("fixture Blocks must be an array");

            for block in blocks {
                let id = block["ID"].as_str().expect("fixture block ID must be a string");

                let parents: Vec<String> = block["Parents"]
                    .as_array()
                    .expect("fixture Parents must be an array")
                    .iter()
                    .map(|value| value.as_str().expect("parent ID must be a string").to_owned())
                    .collect();

                let block_hash = string_to_hash(id);
                let parent_hashes = strings_to_hashes(&parents);

                let chain_parent = consensus.ashwa_chain_parent_for_parents(&parent_hashes);

                assert!(
                    parent_hashes.contains(&chain_parent),
                    "Ashwa chain parent is not a direct parent: block={id}, chain_parent={chain_parent:?}"
                );

                let block = consensus.build_registry_unit_valid_block_with_parents(
                    block_hash,
                    parent_hashes.clone(),
                    MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
                    vec![],
                );

                let expected_daa_score = block.header.daa_score;
                let expected_bits = block.header.bits;

                consensus
                    .validate_and_insert_block(block.to_immutable())
                    .virtual_state_task
                    .await
                    .unwrap_or_else(|error| panic!("Ashwa fixture block {id} rejected: {error:?}"));

                // Verify that the accepted block persisted the canonical Ashwa result.
                consensus.assert_ashwa_metadata_matches_candidate(block_hash, &parent_hashes);

                let headers = consensus.headers_store();

                assert_eq!(headers.get_daa_score(block_hash).unwrap(), expected_daa_score, "Persisted DAA score mismatch for {id}");

                assert_eq!(headers.get_bits(block_hash).unwrap(), expected_bits, "Persisted difficulty bits mismatch for {id}");

                let timestamp = headers.get_timestamp(block_hash).unwrap();
                let pmt = consensus.ashwa_past_median_time_for_hash(block_hash);

                assert!(
                    timestamp > pmt,
                    "Accepted block timestamp must exceed Ashwa PMT: block={id}, timestamp={timestamp}, pmt={pmt}"
                );
            }
        })
        .catch_unwind()
        .await;

        consensus.shutdown(wait_handles);

        if let Err(payload) = fixture_result {
            std::panic::resume_unwind(payload);
        }
    }
}

fn string_to_hash(s: &str) -> Hash {
    let mut data = s.as_bytes().to_vec();
    data.resize(32, 0);
    Hash::from_slice(&data)
}

fn strings_to_hashes(strings: &Vec<String>) -> Vec<Hash> {
    let mut vec = Vec::with_capacity(strings.len());
    for string in strings {
        vec.push(string_to_hash(string));
    }
    vec
}

#[tokio::test]
async fn ashwa_daa_window_test() {
    init_allocator_with_default_settings();

    let config = ConfigBuilder::new(MAINNET_PARAMS)
        .skip_proof_of_work()
        .edit_consensus_params(|p| {
            p.genesis.hash = string_to_hash("A");
        })
        .build();

    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    struct TestBlock {
        parents: Vec<&'static str>,
        id: &'static str,
    }

    let blocks = vec![
        TestBlock { parents: vec!["A"], id: "B" },
        TestBlock { parents: vec!["B"], id: "C" },
        TestBlock { parents: vec!["B"], id: "D" },
        TestBlock { parents: vec!["D", "C"], id: "E" },
        TestBlock { parents: vec!["D", "C"], id: "F" },
        TestBlock { parents: vec!["A"], id: "G" },
        TestBlock { parents: vec!["G"], id: "H" },
        TestBlock { parents: vec!["H", "F"], id: "I" },
        TestBlock { parents: vec!["I"], id: "J" },
        TestBlock { parents: vec!["J"], id: "K" },
        TestBlock { parents: vec!["K"], id: "L" },
        TestBlock { parents: vec!["L"], id: "M" },
        TestBlock { parents: vec!["M"], id: "N" },
        TestBlock { parents: vec!["N"], id: "O" },
    ];

    for item in blocks {
        let block_hash = string_to_hash(item.id);
        let parents: Vec<String> = item.parents.iter().map(|value| (*value).to_owned()).collect();
        let parent_hashes = strings_to_hashes(&parents);

        let chain_parent = consensus.ashwa_chain_parent_for_parents(&parent_hashes);

        assert!(parent_hashes.contains(&chain_parent), "Ashwa chain parent must be a direct parent of {}", item.id);

        let block = consensus.build_registry_unit_valid_block_with_parents(
            block_hash,
            parent_hashes,
            MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
            vec![],
        );

        let expected_daa_score = block.header.daa_score;
        let expected_bits = block.header.bits;

        consensus
            .validate_and_insert_block(block.to_immutable())
            .virtual_state_task
            .await
            .unwrap_or_else(|error| panic!("Ashwa test block {} rejected: {error:?}", item.id));

        let headers = consensus.headers_store();

        assert_eq!(headers.get_daa_score(block_hash).unwrap(), expected_daa_score);

        assert_eq!(headers.get_bits(block_hash).unwrap(), expected_bits);

        let samples = consensus.ashwa_daa_window_sample_hashes_for_hash(block_hash);

        let unique: std::collections::HashSet<Hash> = samples.iter().copied().collect();

        assert_eq!(samples.len(), unique.len(), "Duplicate DAA samples in block {}", item.id);

        assert!(!samples.contains(&block_hash), "DAA window must not contain its candidate block: {}", item.id);

        let timestamp = headers.get_timestamp(block_hash).unwrap();
        let pmt = consensus.ashwa_past_median_time_for_hash(block_hash);

        assert!(timestamp > pmt, "Timestamp/PMT invariant failed for {}", item.id);
    }

    consensus.shutdown(wait_handles);
}

#[tokio::test]
async fn header_in_isolation_validation_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).edit_consensus_params(|p| p.skip_proof_of_work = true).build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();
    let block = consensus.build_header_only_block_with_parents(1.into(), vec![config.genesis.hash]);

    {
        let mut block = block.clone();
        let block_version = BLOCK_VERSION - 1;
        block.header.version = block_version;
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::WrongBlockVersion(wrong_version)) => {
                assert_eq!(wrong_version, block_version)
            }
            res => {
                panic!("Unexpected result: {res:?}")
            }
        }
    }

    {
        let mut block = block.clone();
        block.header.hash = 2.into();

        let now = unix_now();
        // Timestamp deviation tolerance is in seconds so we multiply by 1000 to get milliseconds (without BPS dependency)
        let block_ts = now + config.timestamp_deviation_tolerance * 1000 + 2000;
        block.header.timestamp = block_ts;
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::TimeTooFarIntoTheFuture(ts, _)) => {
                assert_eq!(ts, block_ts)
            }
            res => {
                panic!("Unexpected result: {res:?}")
            }
        }
    }

    {
        let mut block = block.clone();
        block.header.hash = 3.into();
        block.header.parents_by_level.set_direct_parents(vec![]);
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::NoParents) => {}
            res => {
                panic!("Unexpected result: {res:?}")
            }
        }
    }

    {
        let mut block = block.clone();
        block.header.hash = 4.into();
        let max_block_parents = config.max_block_parents() as usize;
        let parents = std::iter::repeat_n(config.genesis.hash, max_block_parents + 1).collect();
        block.header.parents_by_level.set_direct_parents(parents);
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::TooManyParents(num_parents, limit)) => {
                assert_eq!(max_block_parents + 1, num_parents);
                assert_eq!(limit, max_block_parents);
            }
            res => {
                panic!("Unexpected result: {res:?}")
            }
        }
    }

    consensus.shutdown(wait_handles);
}

#[tokio::test]
async fn incest_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();
    let block = consensus.build_header_only_block_with_parents(1.into(), vec![config.genesis.hash]);
    let BlockValidationFutures { block_task, virtual_state_task } = consensus.validate_and_insert_block(block.to_immutable());
    block_task.await.unwrap(); // Assert that block task completes as well
    virtual_state_task.await.unwrap();

    let mut block = consensus.build_header_only_block_with_parents(2.into(), vec![config.genesis.hash]);
    block.header.parents_by_level.set_direct_parents(vec![1.into(), config.genesis.hash]);

    let BlockValidationFutures { block_task, virtual_state_task } = consensus.validate_and_insert_block(block.to_immutable());
    match virtual_state_task.await {
        Err(RuleError::InvalidParentsRelation(a, b)) => {
            assert_eq!(a, config.genesis.hash);
            assert_eq!(b, 1.into());
            // Assert that block task returns the same error as well
            assert_match!(block_task.await, Err(RuleError::InvalidParentsRelation(_, _)));
        }
        res => {
            panic!("Unexpected result: {res:?}")
        }
    }

    consensus.shutdown(wait_handles);
}

#[tokio::test]
async fn missing_parents_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();
    let mut block = consensus.build_header_only_block_with_parents(1.into(), vec![config.genesis.hash]);
    block.header.parents_by_level.set_direct_parents(vec![0.into()]);

    let BlockValidationFutures { block_task, virtual_state_task } = consensus.validate_and_insert_block(block.to_immutable());
    match virtual_state_task.await {
        Err(RuleError::MissingParents(missing)) => {
            assert_eq!(missing, vec![0.into()]);
            // Assert that block task returns the same error as well
            assert_match!(block_task.await, Err(RuleError::MissingParents(_)));
        }
        res => {
            panic!("Unexpected result: {res:?}")
        }
    }

    consensus.shutdown(wait_handles);
}

// Errors such as ErrTimeTooOld which happen after DAA and PoW validation should set the block
// as a known invalid.
#[tokio::test]
async fn known_invalid_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();
    let mut block = consensus.build_header_only_block_with_parents(1.into(), vec![config.genesis.hash]);
    block.header.timestamp -= 1;

    match consensus.validate_and_insert_block(block.clone().to_immutable()).virtual_state_task.await {
        Err(RuleError::TimeTooOld(_, _)) => {}
        res => {
            panic!("Unexpected result: {res:?}")
        }
    }

    match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
        Err(RuleError::KnownInvalid) => {}
        res => {
            panic!("Unexpected result: {res:?}")
        }
    }

    consensus.shutdown(wait_handles);
}

#[tokio::test]
async fn median_time_test() {
    init_allocator_with_default_settings();
    struct Test {
        name: &'static str,
        config: Config,
    }

    let tests = vec![Test {
        name: "MAINNET with sampled window",
        config: ConfigBuilder::new(MAINNET_PARAMS)
            .skip_proof_of_work()
            .edit_consensus_params(|p| {
                p.raigad_activation = ForkActivation::always();
                p.timestamp_deviation_tolerance = 120;
                p.past_median_time_sample_rate = 3;
                p.past_median_time_window_size = (2 * 120 - 1) / 3;
            })
            .build(),
    }];

    for test in tests {
        let consensus = TestConsensus::new(&test.config);
        let wait_handles = consensus.init();

        let num_blocks = test.config.past_median_time_window_size as u64 * test.config.past_median_time_sample_rate();
        let timestamp_deviation_tolerance = test.config.timestamp_deviation_tolerance;
        for i in 1..(num_blocks + 1) {
            let parent = if i == 1 { test.config.genesis.hash } else { (i - 1).into() };
            let mut block = consensus.build_registry_unit_valid_block_with_parents(
                i.into(),
                vec![parent],
                MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
                vec![],
            );
            block.header.timestamp = test.config.genesis.timestamp + i;
            consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await.unwrap();
        }

        let mut block = consensus.build_header_only_block_with_parents((num_blocks + 2).into(), vec![num_blocks.into()]);
        // We set the timestamp to be less than the median time and expect the block to be rejected
        block.header.timestamp = test.config.genesis.timestamp + num_blocks - timestamp_deviation_tolerance - 1;
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::TimeTooOld(_, _)) => {}
            res => {
                panic!("{}: Unexpected result: {:?}", test.name, res)
            }
        }

        let mut block = consensus.build_header_only_block_with_parents((num_blocks + 3).into(), vec![num_blocks.into()]);
        // We set the timestamp to be the exact median time and expect the block to be rejected
        block.header.timestamp = test.config.genesis.timestamp + num_blocks - timestamp_deviation_tolerance;
        match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
            Err(RuleError::TimeTooOld(_, _)) => {}
            res => {
                panic!("{}: Unexpected result: {:?}", test.name, res)
            }
        }

        let mut block = consensus.build_registry_unit_valid_block_with_parents(
            (num_blocks + 4).into(),
            vec![(num_blocks).into()],
            MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
            vec![],
        );
        // We set the timestamp to be bigger than the median time and expect the block to be inserted successfully.
        block.header.timestamp = test.config.genesis.timestamp + timestamp_deviation_tolerance + 1;
        consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await.unwrap();

        consensus.shutdown(wait_handles);
    }
}

#[tokio::test]
async fn mergeset_size_limit_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    let num_blocks_per_chain = config.mergeset_size_limit() + 1;

    let mut tip1_hash = config.genesis.hash;
    for i in 1..(num_blocks_per_chain + 1) {
        let block = consensus.build_header_only_block_with_parents(i.into(), vec![tip1_hash]);
        tip1_hash = block.header.hash;
        consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await.unwrap();
    }

    let mut tip2_hash = config.genesis.hash;
    for i in (num_blocks_per_chain + 2)..(2 * num_blocks_per_chain + 1) {
        let block = consensus.build_header_only_block_with_parents(i.into(), vec![tip2_hash]);
        tip2_hash = block.header.hash;
        consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await.unwrap();
    }

    let block = consensus.build_header_only_block_with_parents((3 * num_blocks_per_chain + 1).into(), vec![tip1_hash, tip2_hash]);
    match consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await {
        Err(RuleError::MergeSetTooBig(a, b)) => {
            assert_eq!(a, config.mergeset_size_limit() + 1);
            assert_eq!(b, config.mergeset_size_limit());
        }
        res => {
            panic!("Unexpected result: {res:?}")
        }
    }

    consensus.shutdown(wait_handles);
}

#[ignore]
#[tokio::test]
async fn goref_custom_pruning_depth_test() {
    init_allocator_with_default_settings();
    json_test("testdata/dags_for_json_tests/goref_custom_pruning_depth", false).await
}

#[ignore]
#[tokio::test]
async fn goref_notx_test() {
    init_allocator_with_default_settings();
    json_test("testdata/dags_for_json_tests/goref-notx-5000-blocks", false).await
}

#[ignore]
#[tokio::test]
async fn goref_notx_concurrent_test() {
    init_allocator_with_default_settings();
    json_test("testdata/dags_for_json_tests/goref-notx-5000-blocks", true).await
}

#[ignore]
#[tokio::test]
async fn goref_tx_small_test() {
    init_allocator_with_default_settings();
    json_test("testdata/dags_for_json_tests/goref-1060-tx-265-blocks", false).await
}

#[ignore]
#[tokio::test]
async fn goref_tx_small_concurrent_test() {
    init_allocator_with_default_settings();
    json_test("testdata/dags_for_json_tests/goref-1060-tx-265-blocks", true).await
}

fn gzip_file_lines(path: &Path) -> impl Iterator<Item = String> + 'static {
    let file = common::open_file(path);
    let decoder = GzDecoder::new(file);
    BufReader::new(decoder).lines().map(|line| line.unwrap())
}

async fn json_test(file_path: &str, concurrency: bool) {
    sahyadri_core::log::try_init_logger("info");
    let main_path = Path::new(file_path);
    let proof_exists = common::file_exists(&main_path.join("proof.json.gz"));

    let mut lines = gzip_file_lines(&main_path.join("blocks.json.gz"));
    let params = {
        let first_line = lines.next().unwrap();
        let parsed_params = if let Ok(override_params) = serde_json::from_str::<OverrideParams>(&first_line) {
            Some(DEVNET_PARAMS.override_params(override_params))
        } else {
            None
        };

        if let Some(mut params) = parsed_params {
            if !proof_exists {
                let second_line = lines.next().unwrap();
                let genesis_block = json_line_to_block(second_line);
                params.genesis = (genesis_block.header.as_ref(), DEVNET_PARAMS.genesis.coinbase_payload).into();
            }
            params
        } else {
            let genesis_block = json_line_to_block(first_line);
            let mut params = DEVNET_PARAMS;
            params.genesis = (genesis_block.header.as_ref(), params.genesis.coinbase_payload).into();
            params.min_difficulty_window_size = params.difficulty_window_size;
            params
        }
    };

    let mut config = Config::new(params);
    if proof_exists {
        config.process_genesis = false;
    }
    let config = Arc::new(config);

    let tick_service = Arc::new(TickService::default());
    let (notification_send, notification_recv) = unbounded();
    let subscription_context = SubscriptionContext::new();
    let tc = Arc::new(TestConsensus::with_notifier(&config, notification_send, subscription_context.clone()));
    let notify_service = Arc::new(NotifyService::new(tc.notification_root(), notification_recv, subscription_context.clone()));

    // External storage for storing block bodies. This allows separating header and body processing phases
    let (_external_db_lifetime, external_storage) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
    let external_block_store = DbBlockTransactionsStore::new(external_storage, CachePolicy::Count(config.perf.block_data_cache_size));
    let consensus_manager = Arc::new(ConsensusManager::new(Arc::new(TestConsensusFactory::new(tc.clone()))));

    let async_runtime = Arc::new(AsyncRuntime::new(2));
    async_runtime.register(tick_service.clone());
    async_runtime.register(notify_service.clone());
    async_runtime.register(Arc::new(ConsensusMonitor::new(tc.processing_counters().clone(), tick_service)));

    let core = Arc::new(Core::new());
    core.bind(consensus_manager);
    core.bind(async_runtime);
    let joins = core.start();

    let pruning_point = if proof_exists {
        let proof_lines = gzip_file_lines(&main_path.join("proof.json.gz"));
        let proof = proof_lines
            .map(|line| {
                let rpc_headers: Vec<RpcHeader> = serde_json::from_str(&line).unwrap();
                rpc_headers.iter().map(|rh| Arc::new(rh.try_into().unwrap())).collect_vec()
            })
            .collect_vec();

        let trusted_blocks = gzip_file_lines(&main_path.join("trusted.json.gz")).map(json_line_to_trusted_block).collect_vec();
        tc.apply_pruning_proof(proof, &trusted_blocks).unwrap();

        let past_pruning_points =
            gzip_file_lines(&main_path.join("past-pps.json.gz")).map(|line| json_line_to_block(line).header).collect_vec();
        let pruning_point = past_pruning_points.last().unwrap().hash;

        tc.import_pruning_points(past_pruning_points).unwrap();

        info!("Processing {} trusted blocks...", trusted_blocks.len());
        for tb in trusted_blocks.into_iter() {
            tc.validate_and_insert_trusted_block(tb).virtual_state_task.await.unwrap();
        }
        Some(pruning_point)
    } else {
        None
    };

    info!("Processing block headers...");

    if concurrency {
        let chunks = lines.chunks(1000);
        let mut iter = chunks.into_iter();
        let chunk = iter.next().unwrap();
        let mut prev_joins = submit_header_chunk(&tc, &external_block_store, chunk);

        for chunk in iter {
            let current_joins = submit_header_chunk(&tc, &external_block_store, chunk);
            let statuses = try_join_all(prev_joins).await.unwrap();
            assert!(statuses.iter().all(|s| s.is_header_only()));
            prev_joins = current_joins;
        }

        let statuses = try_join_all(prev_joins).await.unwrap();
        assert!(statuses.iter().all(|s| s.is_header_only()));
    } else {
        for line in lines {
            let block = json_line_to_block(line);
            let hash = block.header.hash;
            // Test our hashing implementation vs the hash accepted from the json source
            assert_eq!(hashing::header::hash(&block.header), hash, "header hashing for block {hash} failed");

            external_block_store.insert(hash, block.transactions).unwrap();
            let block = Block::from_header_arc(block.header);
            let status =
                tc.validate_and_insert_block(block).virtual_state_task.await.unwrap_or_else(|e| panic!("block {hash} failed: {e}"));
            assert!(status.is_header_only());
        }
    }

    if proof_exists {
        info!("Importing the REGISTRY_UNIT set...");
        let multiset = MuHash::new();
        // REGISTRY_UNIT-REMOVED:         for outpoint_registry_unit_pairs in gzip_file_lines(&main_path.join("pp-registry_unit.json.gz")).map(json_line_to_registry_unit_pairs) {

        tc.import_pruning_point_registry_unit_set(pruning_point.unwrap(), multiset).unwrap();
        // TODO: Add consensus validation that the pruning point is actually the right block according to the rules (in pruning depth etc).
    }

    let missing_bodies = tc.get_missing_block_body_hashes(tc.get_headers_selected_tip()).unwrap();

    info!("Processing {} block bodies...", missing_bodies.len());

    if concurrency {
        let chunks = missing_bodies.into_iter().chunks(1000);
        let mut iter = chunks.into_iter();
        let chunk = iter.next().unwrap();
        let mut prev_joins = submit_body_chunk(&tc, &external_block_store, chunk);

        for chunk in iter {
            let current_joins = submit_body_chunk(&tc, &external_block_store, chunk);
            let statuses = try_join_all(prev_joins).await.unwrap();
            assert!(statuses.iter().all(|s| s.is_state_valid_or_pending()));
            prev_joins = current_joins;
        }

        let statuses = try_join_all(prev_joins).await.unwrap();
        assert!(statuses.iter().all(|s| s.is_state_valid_or_pending()));
    } else {
        for hash in missing_bodies {
            let block = Block::from_arcs(tc.get_header(hash).unwrap(), external_block_store.get(hash).unwrap());
            let status =
                tc.validate_and_insert_block(block).virtual_state_task.await.unwrap_or_else(|e| panic!("block {hash} failed: {e}"));
            assert!(status.is_state_valid_or_pending());
        }
    }

    core.shutdown();
    core.join(joins);

    // Assert that at least one body tip was resolved with valid REGISTRY_UNIT
    assert!(tc.body_tips().iter().copied().any(|h| tc.block_status(h) == BlockStatus::StatusStateValid));
    // Assert that the indexed selected chain store matches the virtual chain obtained
    // through the reachability iterator
    assert_selected_chain_store_matches_virtual_chain(&tc);
    let _virtual_registry_units: HashSet<RegistryRef> =
        HashSet::from_iter(tc.get_virtual_registry(None, usize::MAX, false).into_iter().map(|(outpoint, _)| outpoint));
    // SAHYADRI: REGISTRY_UNIT index removed — the virtual REGISTRY_UNIT check no longer applies.
}

fn submit_header_chunk(
    tc: &TestConsensus,
    external_block_store: &DbBlockTransactionsStore,
    chunk: impl Iterator<Item = String>,
) -> Vec<impl Future<Output = BlockProcessResult<BlockStatus>>> {
    let mut futures = Vec::new();
    for line in chunk {
        let block = json_line_to_block(line);
        external_block_store.insert(block.hash(), block.transactions).unwrap();
        let block = Block::from_header_arc(block.header);
        let f = tc.validate_and_insert_block(block).virtual_state_task;
        futures.push(f);
    }
    futures
}

fn submit_body_chunk(
    tc: &TestConsensus,
    external_block_store: &DbBlockTransactionsStore,
    chunk: impl Iterator<Item = Hash>,
) -> Vec<impl Future<Output = BlockProcessResult<BlockStatus>>> {
    let mut futures = Vec::new();
    for hash in chunk {
        let block = Block::from_arcs(tc.get_header(hash).unwrap(), external_block_store.get(hash).unwrap());
        let f = tc.validate_and_insert_block(block).virtual_state_task;
        futures.push(f);
    }
    futures
}

#[tokio::test]
async fn bounded_merge_depth_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(DEVNET_PARAMS)
        .skip_proof_of_work()
        .edit_consensus_params(|p| {
            p.sahyadri_consensus_k = 5;
            p.merge_depth = 7;
        })
        .build();

    assert!((config.sahyadri_consensus_k() as u64) < config.merge_depth(), "K must be smaller than merge depth for this test to run");

    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    let mut selected_chain = vec![config.genesis.hash];
    for i in 1..(config.merge_depth + 3) {
        let hash: Hash = (i + 1).into();
        consensus.add_header_only_block_with_parents(hash, vec![*selected_chain.last().unwrap()]).await.unwrap();
        selected_chain.push(hash);
    }

    // The length of block_chain_2 is shorter by one than selected_chain, so selected_chain will remain the selected chain.
    let mut block_chain_2 = vec![config.genesis.hash];
    for i in 1..(config.merge_depth + 2) {
        let hash: Hash = (i + config.merge_depth + 3).into();
        consensus.add_header_only_block_with_parents(hash, vec![*block_chain_2.last().unwrap()]).await.unwrap();
        block_chain_2.push(hash);
    }

    // The merge depth root belongs to selected_chain, and block_chain_2[1] is red and doesn't have it in its past, and is not in the
    // past of any kosherizing block, so we expect the next block to be rejected.
    match consensus.add_header_only_block_with_parents(100.into(), vec![block_chain_2[1], *selected_chain.last().unwrap()]).await {
        Err(RuleError::ViolatingBoundedMergeDepth) => {}
        res => panic!("Unexpected result: {res:?}"),
    }

    // A block that points to tip of both chains will be rejected for similar reasons (since block_chain_2 tip is also red).
    match consensus
        .add_header_only_block_with_parents(101.into(), vec![*block_chain_2.last().unwrap(), *selected_chain.last().unwrap()])
        .await
    {
        Err(RuleError::ViolatingBoundedMergeDepth) => {}
        res => panic!("Unexpected result: {res:?}"),
    }

    let kosherizing_hash: Hash = 102.into();
    // This will pass since now genesis is the mutual merge depth root.
    consensus
        .add_header_only_block_with_parents(
            kosherizing_hash,
            vec![block_chain_2[block_chain_2.len() - 3], selected_chain[selected_chain.len() - 3]],
        )
        .await
        .unwrap();

    let point_at_blue_kosherizing: Hash = 103.into();
    // We expect it to pass because all of the reds are in the past of a blue kosherizing block.
    consensus
        .add_header_only_block_with_parents(point_at_blue_kosherizing, vec![kosherizing_hash, *selected_chain.last().unwrap()])
        .await
        .unwrap();

    // We extend the selected chain until kosherizing_hash will be red from the virtual POV.
    for i in 0..config.sahyadri_consensus_k() {
        let hash = Hash::from_u64_word((i + 1) as u64 * 1000);
        consensus.add_header_only_block_with_parents(hash, vec![*selected_chain.last().unwrap()]).await.unwrap();
        selected_chain.push(hash);
    }

    // Since kosherizing_hash is now red, we expect this to fail.
    match consensus.add_header_only_block_with_parents(1200.into(), vec![kosherizing_hash, *selected_chain.last().unwrap()]).await {
        Err(RuleError::ViolatingBoundedMergeDepth) => {}
        res => panic!("Unexpected result: {res:?}"),
    }

    // point_at_blue_kosherizing is kosherizing kosherizing_hash, so this should pass.
    consensus
        .add_header_only_block_with_parents(1201.into(), vec![point_at_blue_kosherizing, *selected_chain.last().unwrap()])
        .await
        .unwrap();

    consensus.shutdown(wait_handles);
}

#[tokio::test]
#[ignore = "legacy sampled-window semantics; superseded by ashwa::daa_asert simulation tests"]
async fn difficulty_test() {
    init_allocator_with_default_settings();
    async fn add_block(consensus: &TestConsensus, block_time: Option<u64>, parents: Vec<Hash>) -> Header {
        // This DAA test helper only builds a linear chain with one direct parent.
        // That parent is necessarily the selected Ashwa chain parent, so avoid
        // reconstructing the full candidate context just to retrieve its hash.
        assert_eq!(parents.len(), 1, "difficulty_test add_block expects one direct parent");
        let selected_parent = parents[0];
        let hash = new_unique();

        // Build the exact candidate template so its parent-specific Ashwa PMT
        // is used as the lower timestamp bound.
        let phase_timing_enabled =
            std::env::var_os("SAHYADRI_DAA_TEST_PHASE_TIMING").is_some();

        static PHASE_TIMING_CALLS: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);

        let phase_call = if phase_timing_enabled {
            PHASE_TIMING_CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
        } else {
            0
        };

        let template_started = std::time::Instant::now();

        let mut block = consensus.build_registry_unit_valid_block_with_parents(
            hash,
            parents,
            MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
            vec![],
        );

        let template_elapsed = template_started.elapsed();

        let candidate_minimum_timestamp = block.header.timestamp;

        let target_timestamp =
            consensus.headers_store().get_timestamp(selected_parent).unwrap()
                + consensus.params().target_time_per_block();

        let requested_timestamp = block_time.unwrap_or(target_timestamp);

        // Preserve normal target-time progression without ever producing a
        // block timestamp that violates the candidate-specific Ashwa PMT.
        let effective_timestamp = requested_timestamp.max(candidate_minimum_timestamp);



        block.header.timestamp = effective_timestamp;
        let header = block.header.clone();

        let dispatch_started = std::time::Instant::now();
        let process_result = consensus.validate_and_insert_block(block.to_immutable());
        let dispatch_elapsed = dispatch_started.elapsed();

        let virtual_state_started = std::time::Instant::now();
        let validation_result = process_result.virtual_state_task.await;
        let virtual_state_elapsed = virtual_state_started.elapsed();

        validation_result.unwrap_or_else(|error| {
            panic!(
                "Ashwa test block rejected: timestamp={} minimum={} error={error:?}",
                effective_timestamp,
                candidate_minimum_timestamp,
            )
        });

        if phase_timing_enabled {
            info!(
                "DAA_TEST_PHASE_TIMING call={} template_us={} dispatch_us={} virtual_state_ms={} daa={} bits={:#010x}",
                phase_call,
                template_elapsed.as_micros(),
                dispatch_elapsed.as_micros(),
                virtual_state_elapsed.as_millis(),
                header.daa_score,
                header.bits,
            );
        }

        header
    }

    async fn add_block_with_min_time(consensus: &TestConsensus, parents: Vec<Hash>) -> Header {
        // Deliberately use the candidate-specific PMT minimum. This helper is
        // used when a test needs a block as early as consensus permits.
        let hash = new_unique();
        let mut block = consensus.build_registry_unit_valid_block_with_parents(
            hash,
            parents,
            MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
            vec![],
        );

        let minimum_timestamp = block.header.timestamp;



        block.header.timestamp = minimum_timestamp;
        let header = block.header.clone();

        consensus.validate_and_insert_block(block.to_immutable()).virtual_state_task.await
            .unwrap_or_else(|error| {
                panic!(
                    "Ashwa minimum-time block rejected: timestamp={} error={error:?}",
                    minimum_timestamp,
                )
            });

        header
    }

    fn compare_bits(a: u32, b: u32) -> Ordering {
        Uint256::from_compact_target_bits(a).cmp(&Uint256::from_compact_target_bits(b))
    }

    fn full_window_bits(consensus: &TestConsensus, hash: Hash) -> u32 {
        consensus.ashwa_difficulty_bits_for_hash(hash)
    }

    struct Test {
        name: &'static str,
        enabled: bool,
        config: Config,
    }

    // FAST profile for normal development iterations.
    // Set SAHYADRI_TEST_FULL_SIZE_DAA=1 for full MAINNET-sized DAA.
    let full_size_daa = std::env::var("SAHYADRI_TEST_FULL_SIZE_DAA")
        .map(|value| value == "1")
        .unwrap_or(false);

    let sampled_window_size: usize = if full_size_daa { 11 } else { 5 };
    let sample_rate: u64 = if full_size_daa { 6 } else { 2 };

    const PMT_DEVIATION_TOLERANCE: u64 = 20;
    // Keep PMT on its original full-size profile in both modes.
    let pmt_sample_rate: u64 = if full_size_daa { 3 } else { 1 };
    const PMT_SAMPLED_WINDOW_SIZE: usize = 13;
    const HIGH_BPS_SAMPLED_WINDOW_SIZE: usize = 12;
    const HIGH_BPS: u64 = 4;

    let tests = [
        Test {
            name: "MAINNET with sampled window",
            enabled: true,
            config: ConfigBuilder::new(MAINNET_PARAMS)
                .skip_proof_of_work()
                .edit_consensus_params(|p| {
                    p.sahyadri_consensus_k = 1;
                    p.difficulty_window_size = sampled_window_size;
                    p.difficulty_sample_rate = sample_rate;
                    p.raigad_activation = ForkActivation::always();
                    // Use template-generated minimum timestamps from the full-size Ashwa PMT window.
                    p.past_median_time_sample_rate = pmt_sample_rate;
                    p.past_median_time_window_size = PMT_SAMPLED_WINDOW_SIZE;
                    p.timestamp_deviation_tolerance = PMT_DEVIATION_TOLERANCE;
                })
                .edit_consensus_params(|p| {
                    p.timestamp_deviation_tolerance = 3600;
                })
                .build(),
        },
        Test {
            name: "MAINNET with sampled window & high BPS",
            enabled: false,
            config: ConfigBuilder::new(MAINNET_PARAMS)
                .skip_proof_of_work()
                .edit_consensus_params(|p| {
                    p.sahyadri_consensus_k = 1;
                    p.target_time_per_block /= HIGH_BPS;
                    p.difficulty_window_size = HIGH_BPS_SAMPLED_WINDOW_SIZE;
                    p.difficulty_sample_rate = sample_rate * HIGH_BPS;
                    p.raigad_activation = ForkActivation::always();
                    // Use template-generated minimum timestamps from the full-size Ashwa PMT window.
                    p.past_median_time_sample_rate = pmt_sample_rate * HIGH_BPS;
                    p.past_median_time_window_size = PMT_SAMPLED_WINDOW_SIZE;
                    p.timestamp_deviation_tolerance = PMT_DEVIATION_TOLERANCE;
                })
                .edit_consensus_params(|p| {
                    p.timestamp_deviation_tolerance = 3600;
                })
                .build(),
        },
    ];

    sahyadri_core::log::try_init_logger("info");
    for test in tests.iter().filter(|x| x.enabled) {
        let consensus = TestConsensus::new(&test.config);
        let wait_handles = consensus.init();

        let sample_rate = test.config.difficulty_sample_rate();
        let expanded_window_size = test.config.difficulty_window_size * sample_rate as usize;

        let fake_genesis = Header {
            hash: test.config.genesis.hash,
            version: 0,
            parents_by_level: Vec::<Vec<Hash>>::new().try_into().unwrap(),
            hash_merkle_root: 0.into(),
            accepted_id_merkle_root: 0.into(),
            account_commitment: 0.into(),
            timestamp: 0,
            bits: 0,
            nonce: 0,
            daa_score: 0,
            blue_work: 0.into(),
            blue_score: 0,
            pruning_point: 0.into(),
        };

        // Stage 0
        info!("{} - Stage 0", test.name);
        let mut tip = fake_genesis;
        for i in 0..expanded_window_size {
            tip = add_block(&consensus, None, vec![tip.hash]).await;
            assert_eq!(
                tip.bits, test.config.genesis.bits,
                "{}: {} until first DAA window is created difficulty should remain unchanged",
                test.name, i
            );
        }

        // Stage 1
        info!("{} - Stage 1", test.name);
        for _ in 0..expanded_window_size + 10 {
            tip = add_block(&consensus, None, vec![tip.hash]).await;
            assert_eq!(
                tip.bits, test.config.genesis.bits,
                "{}: block rate wasn't changed so difficulty is not expected to change",
                test.name
            );
        }
        let stage_1_bits = full_window_bits(&consensus, tip.hash);

        // Stage 2
        // Add exactly one block in the past to the sampled window.
        info!("{} - Stage 2", test.name);

        let mut injected_past_block: Option<Header> = None;

        for _ in 0..sample_rate {
            if (tip.daa_score + 2).is_multiple_of(sample_rate) {
                let block_in_the_past = add_block_with_min_time(&consensus, vec![tip.hash]).await;
                tip = block_in_the_past.clone();
                injected_past_block = Some(block_in_the_past);
                break;
            } else {
                tip = add_block(&consensus, None, vec![tip.hash]).await;
            }
        }

        let injected_past_block =
            injected_past_block.expect("Stage 2 failed to produce its backdated block");

        [(tip.bits, test.config.genesis.bits), (full_window_bits(&consensus, tip.hash), stage_1_bits)].iter().for_each(|(a, b)| {
            assert_eq!(*a, *b, "{}: block_in_the_past shouldn't affect its own difficulty, but only its future", test.name);
        });

        for _ in 0..sample_rate {
            tip = add_block(&consensus, None, vec![tip.hash]).await;
        }

        let stage_2_sample_hashes = consensus.ashwa_daa_window_sample_hashes_for_hash(tip.hash);

        assert!(
            stage_2_sample_hashes.contains(&injected_past_block.hash),
            "{}: backdated block {} (DAA score {}) did not enter the future sampled DAA window",
            test.name,
            injected_past_block.hash,
            injected_past_block.daa_score,
        );

        let stage_2_bits = full_window_bits(&consensus, tip.hash);

        [(tip.bits, test.config.genesis.bits), (stage_2_bits, stage_1_bits)].iter().for_each(|(a, b)| {
            assert_eq!(
                compare_bits(*a, *b),
                Ordering::Less,
                "{}: block_in_the_past should affect the difficulty of its future",
                test.name
            );
        });

        let one_block_in_the_past_bits = tip.bits;

        // Stage 3
        // Increase block rate to increase difficulty
        info!("{} - Stage 3", test.name);
        let stage3_trace_enabled =
            std::env::var_os("SAHYADRI_DAA_STAGE3_TRACE").is_some();

        for stage3_step in 0..expanded_window_size {
            let parent_hash = tip.hash;
            let prev_bits = tip.bits;

            let trace_context = if stage3_trace_enabled {
                let parent_timestamp =
                    consensus.headers_store().get_timestamp(parent_hash).unwrap();

                let selected_chain_parent =
                    consensus.ashwa_chain_parent_for_parents(&[parent_hash]);

                let parent_pmt =
                    consensus.ashwa_past_median_time_for_parents(&[parent_hash]);

                let before_samples =
                    consensus.ashwa_daa_window_sample_hashes_for_hash(parent_hash);

                let before_sample_trace = before_samples
                    .iter()
                    .map(|sample_hash| {
                        let timestamp =
                            consensus.headers_store().get_timestamp(*sample_hash).unwrap();
                        let daa_score =
                            consensus.headers_store().get_daa_score(*sample_hash).unwrap();

                        format!("{:?}:daa={}:ts={}", sample_hash, daa_score, timestamp)
                    })
                    .collect::<Vec<_>>()
                    .join("|");

                Some((
                    parent_timestamp,
                    selected_chain_parent,
                    parent_pmt,
                    before_sample_trace,
                ))
            } else {
                None
            };

            let next_tip =
                add_block_with_min_time(&consensus, vec![parent_hash]).await;

            if let Some((
                parent_timestamp,
                selected_chain_parent,
                parent_pmt,
                before_sample_trace,
            )) = trace_context
            {
                let after_samples =
                    consensus.ashwa_daa_window_sample_hashes_for_hash(next_tip.hash);

                let after_sample_trace = after_samples
                    .iter()
                    .map(|sample_hash| {
                        let timestamp =
                            consensus.headers_store().get_timestamp(*sample_hash).unwrap();
                        let daa_score =
                            consensus.headers_store().get_daa_score(*sample_hash).unwrap();

                        format!("{:?}:daa={}:ts={}", sample_hash, daa_score, timestamp)
                    })
                    .collect::<Vec<_>>()
                    .join("|");

                let sample_timestamps = after_samples
                    .iter()
                    .map(|sample_hash| {
                        consensus.headers_store().get_timestamp(*sample_hash).unwrap()
                    })
                    .collect::<Vec<_>>();

                let min_sample_timestamp =
                    sample_timestamps.iter().copied().min().unwrap_or(0);
                let max_sample_timestamp =
                    sample_timestamps.iter().copied().max().unwrap_or(0);

                let recomputed_bits = full_window_bits(&consensus, next_tip.hash);

                let direction = match compare_bits(next_tip.bits, prev_bits) {
                    Ordering::Less => "harder",
                    Ordering::Greater => "easier",
                    Ordering::Equal => "same",
                };

                info!(
                    "DAA_STAGE3_TRACE step={} parent={:?} chain_parent={:?} chain_parent_matches={} parent_ts={} parent_pmt={} next_ts={} prev_bits={:#010x} next_bits={:#010x} recomputed_bits={:#010x} direction={} samples={} min_sample_ts={} max_sample_ts={} before=[{}] after=[{}]",
                    stage3_step + 1,
                    parent_hash,
                    selected_chain_parent,
                    selected_chain_parent == parent_hash,
                    parent_timestamp,
                    parent_pmt,
                    next_tip.timestamp,
                    prev_bits,
                    next_tip.bits,
                    recomputed_bits,
                    direction,
                    after_samples.len(),
                    min_sample_timestamp,
                    max_sample_timestamp,
                    before_sample_trace,
                    after_sample_trace,
                );
            }

            tip = next_tip;

            assert!(
                compare_bits(tip.bits, prev_bits) != Ordering::Greater,
                "{}: because we're increasing the block rate, the difficulty can't decrease",
                test.name
            );
        }
        let stage_3_bits = full_window_bits(&consensus, tip.hash);
        [(tip.bits, one_block_in_the_past_bits), (stage_3_bits, stage_2_bits)].iter().for_each(|(a, b)| {
            assert_eq!(
                compare_bits(*a, *b),
                Ordering::Less,
                "{}: since we increased the block rate in the whole window, we expect the difficulty to be increased",
                test.name
            );
        });

        // Stage 4
        // Add blocks until difficulty stabilizes
        info!("{} - Stage 4", test.name);

        let stage_4_started = std::time::Instant::now();
        let mut same_bits_count = 0usize;
        let mut stabilization_blocks = 0usize;

        // Once the old sampled window has rolled out, difficulty must stabilize.
        // Bound the integration test so a regression cannot create an endless loop.
        let required_stable_blocks = expanded_window_size + 1;
        let max_stabilization_blocks = expanded_window_size * 10 + required_stable_blocks;

        info!(
            "{} - Stage 4 config: required_stable={} max_attempts={} expanded_window={} sample_rate={}",
            test.name,
            required_stable_blocks,
            max_stabilization_blocks,
            expanded_window_size,
            sample_rate,
        );

        let stage4_trace_cap: usize = std::env::var("SAHYADRI_STAGE4_TRACE_CAP").ok().and_then(|v| v.parse().ok()).unwrap_or(usize::MAX);
        while same_bits_count < required_stable_blocks && stabilization_blocks < max_stabilization_blocks {
            if stabilization_blocks >= stage4_trace_cap {
                info!("STAGE4_TRACE cap reached; stopping early for diagnosis");
                break;
            }
            let prev_bits = tip.bits;
            let prev_ts = tip.timestamp;
            tip = add_block(&consensus, None, vec![tip.hash]).await;
            stabilization_blocks += 1;
            info!(
                "STAGE4_TRACE n={} daa={} ts={} dt={} bits={:#010x} changed={}",
                stabilization_blocks, tip.daa_score, tip.timestamp, tip.timestamp as i64 - prev_ts as i64, tip.bits, tip.bits != prev_bits
            );

            if tip.bits == prev_bits {
                same_bits_count += 1;
            } else {
                same_bits_count = 0;
            }

            if stabilization_blocks % 10 == 0 || tip.bits != prev_bits {
                info!(
                    "{} - Stage 4 progress: attempts={}/{} stable={}/{} elapsed={}s",
                    test.name,
                    stabilization_blocks,
                    max_stabilization_blocks,
                    same_bits_count,
                    required_stable_blocks,
                    stage_4_started.elapsed().as_secs(),
                );
            }

        }

        assert!(
            same_bits_count >= required_stable_blocks,
            "{}: difficulty failed to stabilize after {} blocks (stable={} required={})",
            test.name,
            stabilization_blocks,
            same_bits_count,
            required_stable_blocks,
        );

        info!("{} - Stage 4 stabilized after {} blocks", test.name, stabilization_blocks);
        let stage_4_bits = full_window_bits(&consensus, tip.hash);

        // Stage 5
        // Add a slow block
        info!("{} - Stage 5", test.name);
        let pre_slow_block_bits = tip.bits;
        for _ in 0..sample_rate {
            if (tip.daa_score + 2).is_multiple_of(sample_rate) {
                // This block should be part of the sampled window
                let slow_block_time = tip.timestamp + test.config.target_time_per_block() * 3;
                let slow_block = add_block(&consensus, Some(slow_block_time), vec![tip.hash]).await;
                tip = slow_block;
                break;
            } else {
                tip = add_block(&consensus, None, vec![tip.hash]).await;
            }
        }
        [(tip.bits, pre_slow_block_bits), (full_window_bits(&consensus, tip.hash), stage_4_bits)].iter().for_each(|(a, b)| {
            assert_eq!(*a, *b, "{}: the difficulty should change only when slow_block is in the past", test.name);
        });

        for _ in 0..sample_rate {
            tip = add_block(&consensus, None, vec![tip.hash]).await;
        }
        let stage_5_bits = full_window_bits(&consensus, tip.hash);
        [(tip.bits, pre_slow_block_bits), (stage_5_bits, stage_4_bits)].iter().for_each(|(a, b)| {
            assert_eq!(
                compare_bits(*a, *b),
                Ordering::Greater,
                "{}: block rate was decreased due to slow_block, so we expected difficulty to be reduced",
                test.name
            );
        });

        // Stage 6
        // Here we create two chains: a chain of blue blocks, and a chain of red blocks with
        // very low timestamps. Because the red blocks should be part of the difficulty
        // window, their low timestamps should lower the difficulty, and we check it by
        // comparing the bits of two blocks with the same blue score, one with the red
        // blocks in its past and one without.
        info!("{} - Stage 6", test.name);
        let split_hash = tip.hash;
        let mut blue_tip_hash = split_hash;
        for _ in 0..expanded_window_size {
            blue_tip_hash = add_block(&consensus, None, vec![blue_tip_hash]).await.hash;
        }

        let split_hash = tip.hash;
        let mut red_tip_hash = split_hash;
        let red_chain_len = max(sample_rate as usize * 2, 10);
        for _ in 0..red_chain_len {
            red_tip_hash = add_block(&consensus, None, vec![red_tip_hash]).await.hash;
        }

        let tip_with_red_past = add_block(&consensus, None, vec![red_tip_hash, blue_tip_hash]).await;
        let tip_without_red_past = add_block(&consensus, None, vec![blue_tip_hash]).await;

        // ASHWA_STAGE7_DIAGNOSTICS
        let selected_with_red =
            consensus.ashwa_chain_parent_for_parents(&[red_tip_hash, blue_tip_hash]);
        let selected_without_red =
            consensus.ashwa_chain_parent_for_parents(&[blue_tip_hash]);

        let with_red_samples =
            consensus.ashwa_daa_window_sample_hashes_for_hash(tip_with_red_past.hash);
        let without_red_samples =
            consensus.ashwa_daa_window_sample_hashes_for_hash(tip_without_red_past.hash);

        let with_red_set: std::collections::HashSet<Hash> =
            with_red_samples.iter().copied().collect();
        let without_red_set: std::collections::HashSet<Hash> =
            without_red_samples.iter().copied().collect();

        let only_with_red: Vec<Hash> = with_red_samples
            .iter()
            .copied()
            .filter(|hash| !without_red_set.contains(hash))
            .collect();

        let only_without_red: Vec<Hash> = without_red_samples
            .iter()
            .copied()
            .filter(|hash| !with_red_set.contains(hash))
            .collect();

        let headers = consensus.headers_store();

        let describe_samples = |hashes: &[Hash]| {
            hashes
                .iter()
                .map(|hash| (
                    *hash,
                    headers.get_daa_score(*hash).unwrap(),
                    headers.get_timestamp(*hash).unwrap(),
                ))
                .collect::<Vec<_>>()
        };

        info!(
            "ASHWA_STAGE7_PARENT_AUDIT selected_with_red={:?} selected_without_red={:?} blue_tip={:?} red_tip={:?} with_red_bits={:#x} without_red_bits={:#x}",
            selected_with_red,
            selected_without_red,
            blue_tip_hash,
            red_tip_hash,
            tip_with_red_past.bits,
            tip_without_red_past.bits,
        );

        info!(
            "ASHWA_STAGE7_SAMPLE_AUDIT with_red_count={} without_red_count={} only_with_red={:?} only_without_red={:?} with_red_samples={:?} without_red_samples={:?}",
            with_red_samples.len(),
            without_red_samples.len(),
            describe_samples(&only_with_red),
            describe_samples(&only_without_red),
            describe_samples(&with_red_samples),
            describe_samples(&without_red_samples),
        );
        [
            (tip_with_red_past.bits, tip_without_red_past.bits),
            (full_window_bits(&consensus, tip_with_red_past.hash), full_window_bits(&consensus, tip_without_red_past.hash)),
        ]
        .iter()
        .for_each(|(a, b)| {
            assert_eq!(
                compare_bits(*a, *b),
                Ordering::Less,
                "{}: we expect the red blocks to increase the difficulty of tip_with_red_past",
                test.name
            );
        });

        // Stage 7
        // Extend the blue chain enough to filter the red branch
        // from the full-size Ashwa DAA sampled window.
        info!("{} - Stage 7", test.name);

        blue_tip_hash = split_hash;
        for _ in 0..expanded_window_size + red_chain_len + sample_rate as usize {
            blue_tip_hash = add_block(&consensus, None, vec![blue_tip_hash]).await.hash;
        }


        red_tip_hash = split_hash;
        for _ in 0..red_chain_len {
            red_tip_hash = add_block(&consensus, None, vec![red_tip_hash]).await.hash;
        }

        let tip_with_red_past = add_block(&consensus, None, vec![red_tip_hash, blue_tip_hash]).await;
        let tip_without_red_past = add_block(&consensus, None, vec![blue_tip_hash]).await;

        [
            (tip_with_red_past.bits, tip_without_red_past.bits),
            (full_window_bits(&consensus, tip_with_red_past.hash), full_window_bits(&consensus, tip_without_red_past.hash)),
        ]
        .iter()
        .for_each(|(a, b)| {
            assert_eq!(*a, *b, "{}: red blocks outside the DAA window must not affect difficulty", test.name);
        });

        consensus.shutdown(wait_handles);
    }
}

#[tokio::test]
async fn selected_chain_test() {
    init_allocator_with_default_settings();
    sahyadri_core::log::try_init_logger("info");

    let config = ConfigBuilder::new(MAINNET_PARAMS)
        .skip_proof_of_work()
        .edit_consensus_params(|p| {
            p.min_difficulty_window_size = p.difficulty_window_size;
        })
        .build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    consensus.add_registry_unit_valid_block_with_parents(1.into(), vec![config.genesis.hash], vec![]).await.unwrap();
    for i in 2..7 {
        let hash = i.into();
        consensus.add_registry_unit_valid_block_with_parents(hash, vec![(i - 1).into()], vec![]).await.unwrap();
    }
    consensus.add_registry_unit_valid_block_with_parents(7.into(), vec![1.into()], vec![]).await.unwrap(); // Adding a non chain block shouldn't affect the selected chain store.

    assert_eq!(consensus.selected_chain_store.read().get_by_index(0).unwrap(), config.genesis.hash);
    for i in 1..7 {
        assert_eq!(consensus.selected_chain_store.read().get_by_index(i).unwrap(), i.into());
    }
    assert!(consensus.selected_chain_store.read().get_by_index(7).is_err());

    consensus.add_registry_unit_valid_block_with_parents(8.into(), vec![config.genesis.hash], vec![]).await.unwrap();
    for i in 9..15 {
        let hash = i.into();
        consensus.add_registry_unit_valid_block_with_parents(hash, vec![(i - 1).into()], vec![]).await.unwrap();
    }

    assert_eq!(consensus.selected_chain_store.read().get_by_index(0).unwrap(), config.genesis.hash);
    for i in 1..8 {
        assert_eq!(consensus.selected_chain_store.read().get_by_index(i).unwrap(), (i + 7).into());
    }
    assert!(consensus.selected_chain_store.read().get_by_index(8).is_err());

    // We now check a situation where there's a shorter selected chain (3 blocks) with more blue work
    for i in 15..23 {
        consensus.add_registry_unit_valid_block_with_parents(i.into(), vec![config.genesis.hash], vec![]).await.unwrap();
    }
    consensus.add_registry_unit_valid_block_with_parents(23.into(), (15..23).map(|i| i.into()).collect_vec(), vec![]).await.unwrap();

    assert_eq!(consensus.selected_chain_store.read().get_by_index(0).unwrap(), config.genesis.hash);
    assert_eq!(consensus.selected_chain_store.read().get_by_index(1).unwrap(), 22.into()); // We expect 23's selected parent to be 22 because of SAHYADRI_CONSENSUS tie-breaking rules.
    assert_eq!(consensus.selected_chain_store.read().get_by_index(2).unwrap(), 23.into());
    assert!(consensus.selected_chain_store.read().get_by_index(3).is_err());
    assert_selected_chain_store_matches_virtual_chain(&consensus);

    consensus.shutdown(wait_handles);
}

fn assert_selected_chain_store_matches_virtual_chain(consensus: &TestConsensus) {
    let pruning_point = consensus.pruning_point();
    let iter1 = selected_chain_store_iterator(consensus, pruning_point);
    let iter2 = consensus.reachability_service().backward_chain_iterator(consensus.get_sink(), pruning_point, false);
    itertools::assert_equal(iter1, iter2);
}

fn selected_chain_store_iterator(consensus: &TestConsensus, pruning_point: Hash) -> impl Iterator<Item = Hash> + '_ {
    let selected_chain_read = consensus.selected_chain_store.read();
    let (idx, current) = selected_chain_read.get_tip().unwrap();
    std::iter::once(current)
        .chain((0..idx).rev().map(move |i| selected_chain_read.get_by_index(i).unwrap()))
        .take_while(move |&h| h != pruning_point)
}

#[tokio::test]
async fn staging_consensus_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS).build();

    let db_tempdir = get_sahyadri_tempdir();
    let db_path = db_tempdir.path().to_owned();
    let consensus_db_dir = db_path.join("consensus");
    let meta_db_dir = db_path.join("meta");

    let meta_db = sahyadri_database::prelude::ConnBuilder::default().with_db_path(meta_db_dir).with_files_limit(5).build().unwrap();

    let (notification_send, _notification_recv) = unbounded();
    let notification_root = Arc::new(ConsensusNotificationRoot::new(notification_send));
    let counters = Arc::new(ProcessingCounters::default());
    let tx_script_cache_counters = Arc::new(TxScriptCacheCounters::default());

    let consensus_factory = Arc::new(ConsensusFactory::new(
        meta_db,
        &config,
        consensus_db_dir,
        4,
        notification_root,
        counters,
        tx_script_cache_counters,
        200,
        Arc::new(MiningRules::default()),
        sahyadri_database::prelude::RocksDbPreset::Default,
        None,
        None,
    ));
    let consensus_manager = Arc::new(ConsensusManager::new(consensus_factory));

    let core = Arc::new(Core::new());
    core.bind(consensus_manager.clone());
    let joins = core.start();

    let staging = consensus_manager.new_staging_consensus();
    staging.commit();

    core.shutdown();
    core.join(joins);
}

/// Tests the KIP-10 transaction introspection opcodes by verifying that:
/// 1. Transactions using these opcodes are accepted from genesis (DAA score 0)
/// 2. The introspection opcodes (like OpInputSpk) function correctly in transaction validation
///
/// KIP-10 is now enabled by default from the genesis block, allowing scripts to access
/// transaction data through introspection opcodes for advanced smart contract capabilities.
#[tokio::test]
#[ignore]
async fn kip10_test() {
    use sahyadri_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
    use sahyadri_txscript::opcodes::codes::{Op0, OpTxInputSpk};
    use sahyadri_txscript::pay_to_script_hash_script;
    use sahyadri_txscript::script_builder::ScriptBuilder;

    init_allocator_with_default_settings();

    // Create P2SH script that attempts to use OpInputSpk - this will be our test subject
    // The script should fail before KIP-10 activation and succeed after
    let redeem_script = ScriptBuilder::new()
            .add_op(Op0).unwrap() // Push 0 for input index
            .add_op(OpTxInputSpk).unwrap() // Get the input's script pubkey
            .drain();
    let spk = pay_to_script_hash_script(&redeem_script);

    // Set up initial REGISTRY_UNIT with our test script
    let initial_registry_unit_collection = [(
        RegistryRef::new(1.into(), 0),
        RegistryUnit { amount: KANA_PER_SAHYADRI, script_public_key: spk.clone(), block_daa_score: 0, is_coinbase: false },
    )];

    // Initialize consensus with KIP-10 activation point
    let config = ConfigBuilder::new(DEVNET_PARAMS)
        .skip_proof_of_work()
        .apply_args(|cfg| {
            let mut genesis_multiset = MuHash::new();
            initial_registry_unit_collection.iter().for_each(|(outpoint, registry_unit)| {
                genesis_multiset.add_registry_unit(outpoint, registry_unit);
            });
            cfg.params.genesis.account_commitment = genesis_multiset.finalize();
            let genesis_header: Header = (&cfg.params.genesis).into();
            cfg.params.genesis.hash = genesis_header.hash;
        })
        .edit_consensus_params(|p| {
            p.raigad_activation = ForkActivation::always();
        })
        .build();

    let consensus = TestConsensus::new(&config);
    let mut genesis_multiset = MuHash::new();
    consensus.append_imported_pruning_point_registry_units(&initial_registry_unit_collection, &mut genesis_multiset);
    consensus.import_pruning_point_registry_unit_set(config.genesis.hash, genesis_multiset).unwrap();
    consensus.init();

    // Start from genesis block
    let index = 0;

    // Create transaction that attempts to use the KIP-10 opcode
    let mut tx = Transaction::new(
        0,
        vec![TransactionInput::new(
            initial_registry_unit_collection[0].0,
            ScriptBuilder::new().add_data(&redeem_script).unwrap().drain(),
            0,
            0,
        )],
        vec![TransactionOutput::new(initial_registry_unit_collection[0].1.amount - 5000, spk)],
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        vec![],
    );
    tx.finalize();
    let tx_id = tx.id();

    let mut tx = MutableTransaction::from_tx(tx);
    // This triggers storage mass population
    let _ = consensus.validate_mempool_transaction(&mut tx, &TransactionValidationArgs::default());
    let tx = tx.tx.unwrap_or_clone();
    // Verify the transaction with KIP-10 opcodes is accepted
    let status =
        consensus.add_registry_unit_valid_block_with_parents((index + 1).into(), vec![config.genesis.hash], vec![tx.clone()]).await;
    assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
    assert!(consensus.lkg_virtual_state.load().accepted_tx_ids.contains(&tx_id));
}

#[tokio::test]
#[ignore]
async fn payload_test() {
    let config = ConfigBuilder::new(DEVNET_PARAMS)
        .skip_proof_of_work()
        .edit_consensus_params(|p| {
            p.coinbase_maturity = 0;
            p.raigad_activation = ForkActivation::always()
        })
        .build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    let miner_data = MinerData::new(ScriptPublicKey::from_vec(0, vec![OpTrue]), vec![]);
    let b = consensus.build_registry_unit_valid_block_with_parents(1.into(), vec![config.genesis.hash], miner_data.clone(), vec![]);
    consensus.validate_and_insert_block(b.to_immutable()).virtual_state_task.await.unwrap();
    let funding_block = consensus.build_registry_unit_valid_block_with_parents(2.into(), vec![1.into()], miner_data, vec![]);
    let (cb_id, cb_amount) = {
        let mut cb = funding_block.transactions[0].clone();
        cb.finalize();
        (cb.id(), cb.outputs[0].value)
    };

    consensus.validate_and_insert_block(funding_block.to_immutable()).virtual_state_task.await.unwrap();
    let mut txx = Transaction::new(
        0,
        vec![TransactionInput::new(RegistryRef { transaction_id: cb_id, index: 0 }, vec![], 0, 0)],
        vec![TransactionOutput::new(cb_amount / 2, ScriptPublicKey::default())],
        0,
        SubnetworkId::default(),
        0,
        vec![0; (config.params.max_block_mass / TRANSIENT_BYTE_TO_MASS_FACTOR / 2) as usize],
    );

    // Create a tx with transient mass over the block limit
    txx.payload = vec![0; (2 * config.params.max_block_mass / TRANSIENT_BYTE_TO_MASS_FACTOR) as usize];
    let mut tx = MutableTransaction::from_tx(txx.clone());
    // This triggers storage mass population
    consensus.validate_mempool_transaction(&mut tx, &TransactionValidationArgs::default()).unwrap();
    let consensus_res =
        consensus.add_registry_unit_valid_block_with_parents(4.into(), vec![2.into()], vec![tx.tx.unwrap_or_clone()]).await;
    assert_match!(consensus_res, Err(RuleError::ExceedsTransientMassLimit(_, _)));

    // Fix the payload to be below the limit
    txx.payload = vec![0; (config.params.max_block_mass / TRANSIENT_BYTE_TO_MASS_FACTOR / 2) as usize];
    let mut tx = MutableTransaction::from_tx(txx.clone());
    // This triggers storage mass population
    consensus.validate_mempool_transaction(&mut tx, &TransactionValidationArgs::default()).unwrap();
    let status = consensus.add_registry_unit_valid_block_with_parents(3.into(), vec![2.into()], vec![tx.tx.unwrap_or_clone()]).await;
    assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));

    consensus.shutdown(wait_handles);
}

#[tokio::test]
#[ignore]
async fn payload_for_native_tx_test() {
    use sahyadri_consensus_core::subnets::SUBNETWORK_ID_NATIVE;

    init_allocator_with_default_settings();

    // Create initial REGISTRY_UNIT to fund our test transactions
    let initial_registry_unit_collection = [(
        RegistryRef::new(1.into(), 0),
        RegistryUnit {
            amount: KANA_PER_SAHYADRI,
            script_public_key: ScriptPublicKey::from_vec(0, vec![OpTrue]),
            block_daa_score: 0,
            is_coinbase: false,
        },
    )];

    // Initialize consensus with payload activation point
    let config = ConfigBuilder::new(DEVNET_PARAMS)
        .skip_proof_of_work()
        .apply_args(|cfg| {
            let mut genesis_multiset = MuHash::new();
            initial_registry_unit_collection.iter().for_each(|(outpoint, registry_unit)| {
                genesis_multiset.add_registry_unit(outpoint, registry_unit);
            });
            cfg.params.genesis.account_commitment = genesis_multiset.finalize();
            let genesis_header: Header = (&cfg.params.genesis).into();
            cfg.params.genesis.hash = genesis_header.hash;
        })
        .build();

    let consensus = TestConsensus::new(&config);
    let mut genesis_multiset = MuHash::new();
    consensus.append_imported_pruning_point_registry_units(&initial_registry_unit_collection, &mut genesis_multiset);
    consensus.import_pruning_point_registry_unit_set(config.genesis.hash, genesis_multiset).unwrap();
    consensus.init();

    // Create transaction with large payload
    let large_payload = vec![0u8; (config.params.max_block_mass / TRANSIENT_BYTE_TO_MASS_FACTOR / 2) as usize];
    let mut tx_with_payload = Transaction::new(
        0,
        vec![TransactionInput::new(
            initial_registry_unit_collection[0].0,
            vec![], // Empty signature script since we're using OpTrue
            0,
            0,
        )],
        vec![TransactionOutput::new(initial_registry_unit_collection[0].1.amount - 5000, ScriptPublicKey::from_vec(0, vec![OpTrue]))],
        0,
        SUBNETWORK_ID_NATIVE,
        0,
        large_payload,
    );
    tx_with_payload.finalize();
    let tx_id = tx_with_payload.id();

    let mut tx = MutableTransaction::from_tx(tx_with_payload.clone());
    // This triggers storage mass population
    let _ = consensus.validate_mempool_transaction(&mut tx, &TransactionValidationArgs::default());

    // Test 2: Verify the same transaction is accepted after activation
    let status =
        consensus.add_registry_unit_valid_block_with_parents(1.into(), vec![config.genesis.hash], vec![tx.tx.unwrap_or_clone()]).await;

    assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
    assert!(consensus.lkg_virtual_state.load().accepted_tx_ids.contains(&tx_id));
}

/// Tests runtime signature operation counting by verifying that:
/// 1. Transactions are validated using runtime (execution-time) sig op counting from genesis (DAA score 0)
/// 2. Only executed signature operations are counted, not all opcodes in the script
///
/// Runtime sig op counting is now enabled by default from genesis. This allows scripts with
/// multiple signature opcodes to pass validation if only a subset are actually executed
/// (e.g., in if-branches), as opposed to static counting which counts all sig ops regardless
/// of execution path.
///
/// Test scenario: A P2SH script with sig_op_count=1 contains 3 CheckSig opcodes, but only 1
/// is executed due to conditional logic. With runtime counting enabled from genesis, this
/// transaction is accepted because only 1 sig op is actually executed, even though static
/// analysis would see 3 sig ops.
// #[tokio::test]
// async fn runtime_sig_op_counting_test() {
//     use sahyadri_consensus_core::{
//         hashing::sighash::SigHashReusedValuesUnsync, hashing::sighash_type::SIG_HASH_ALL, subnets::SUBNETWORK_ID_NATIVE,
//     };
//     use sahyadri_txscript::{opcodes::codes::*, script_builder::ScriptBuilder};
//
//     init_allocator_with_default_settings();
//
//     // Set up signing key for signature verification
//     let (secret_key, _) = secp.generate_keypair(&mut rand::thread_rng());
//     let keypair = Dilithium::Keypair::from_seckey_slice(Dilithium::DILITHIUM3, &secret_key.secret_bytes()).unwrap();
//     let pub_key = keypair.x_only_public_key().0.serialize();
//
//     let reused_values = SigHashReusedValuesUnsync::new();
//
//     // Create redeem script that has 1 sig op in the executed branch (true)
//     // and 3 sig ops in the non-executed branch (false)
//     let redeem_script = || -> ScriptBuilderResult<Vec<u8>> {
//         Ok(ScriptBuilder::new()
//             .add_op(OpTrue)?
//             .add_op(OpIf)?
//             .add_op(OpCheckSig)?     // This sig op gets executed
//             .add_op(OpElse)?
//             .add_op(OpCheckSig)?     // These sig ops are skipped
//             .add_op(OpCheckSig)?
//             .add_op(OpCheckSig)?
//             .add_op(OpEndIf)?
//             .drain())
//     }()
//     .unwrap();
//
//     let script_pub_key = sahyadri_txscript::pay_to_script_hash_script(&redeem_script);
//
//     // Set up initial REGISTRY_UNIT with P2SH script
//     let initial_registry_unit_collection = [(
//         RegistryRef::new(1.into(), 0),
//         RegistryUnit { amount: KANA_PER_SAHYADRI, script_public_key: script_pub_key.clone(), block_daa_score: 0, is_coinbase: false },
//     )];
//
//     let config = ConfigBuilder::new(DEVNET_PARAMS)
//         .skip_proof_of_work()
//         .apply_args(|cfg| {
//             let mut genesis_multiset = MuHash::new();
//             initial_registry_unit_collection.iter().for_each(|(outpoint, registry_unit)| {
//                 genesis_multiset.add_registry_unit(outpoint, registry_unit);
//             });
//             cfg.params.genesis.account_commitment = genesis_multiset.finalize();
//             let genesis_header: Header = (&cfg.params.genesis).into();
//             cfg.params.genesis.hash = genesis_header.hash;
//         })
//         .edit_consensus_params(|p| {
//             p.raigad_activation = ForkActivation::always();
//         })
//         .build();
//
//     let consensus = TestConsensus::new(&config);
//     let mut genesis_multiset = MuHash::new();
//     consensus.append_imported_pruning_point_registry_units(&initial_registry_unit_collection, &mut genesis_multiset);
//     consensus.import_pruning_point_registry_unit_set(config.genesis.hash, genesis_multiset).unwrap();
//     consensus.init();
//
//     // Build blockchain up to one block before activation
//     let index = 0;
//
//     // Create transaction spending P2SH with 1 sig op limit
//     let mut tx = Transaction::new(
//         0,
//         vec![TransactionInput::new(
//             initial_registry_unit_collection[0].0,
//             vec![], // Placeholder for signature script
//             0,
//             1, // Script declares 1 sig op (will execute only 1 despite having 3 CheckSig opcodes)
//         )],
//         vec![TransactionOutput::new(initial_registry_unit_collection[0].1.amount - 5000, ScriptPublicKey::from_vec(0, vec![OpTrue]))],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//
//     // Sign transaction
//     let mut tx_for_signing = MutableTransaction::new(tx.clone());
//     tx_for_signing.entries = vec![Some(initial_registry_unit_collection[0].1.clone())];
//
//     let signature = {
//         let hash = calc_Dilithium3_signature_hash(&tx_for_signing.as_verifiable(), 0, SIG_HASH_ALL, &reused_values);
//         let msg = Dilithium::Message::from_digest_slice(hash.as_bytes().as_slice()).unwrap();
//         let sig = keypair.sign_Dilithium3(msg);
//         let mut signature = sig.as_ref().to_vec();
//         signature.push(SIG_HASH_ALL.to_u8());
//         signature
//     };
//
//     // Complete transaction with signature script
//     tx.inputs[0].signature_script =
//         ScriptBuilder::new().add_data(&signature).unwrap().add_data(&pub_key).unwrap().add_data(&redeem_script).unwrap().drain();
//
//     tx.finalize();
//
//     let mut tx = MutableTransaction::from_tx(tx);
//     // This triggers storage mass population
//     let _ = consensus.validate_mempool_transaction(&mut tx, &TransactionValidationArgs::default());
//     let tx = tx.tx.unwrap_or_clone();
//
//     // Verify transaction is accepted with runtime sig op counting from genesis
//     // Runtime counting sees only 1 executed sig op (in the IF branch), not the 3 total CheckSig opcodes
//     let status = consensus.add_registry_unit_valid_block_with_parents((index + 1).into(), vec![config.genesis.hash], vec![tx]).await;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
// }
//
// #[tokio::test]
// async fn sighash_type_commitment_test() {
//     use sahyadri_consensus_core::hashing::sighash::SigHashReusedValuesUnsync;
//     use sahyadri_consensus_core::hashing::sighash_type::{
//         SIG_HASH_ALL, SIG_HASH_ANY_ONE_CAN_PAY, SIG_HASH_NONE, SIG_HASH_SINGLE, SigHashType,
//     };
//     use sahyadri_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
//     use sahyadri_txscript::opcodes::codes::*;
//     use sahyadri_txscript::pay_to_script_hash_script;
//     use sahyadri_txscript::script_builder::ScriptBuilder;
//     use Dilithium::Keypair;
//
//     init_allocator_with_default_settings();
//
//     let (secret_key, _) = secp.generate_keypair(&mut rand::thread_rng());
//     let keypair = Keypair::from_seckey_slice(Dilithium::DILITHIUM3, &secret_key.secret_bytes()).unwrap();
//     let pub_key = keypair.x_only_public_key().0.serialize();
//
//     // Basic redeem script: check a single Dilithium3 signature against the generated pubkey
//     let redeem_script = ScriptBuilder::new().add_data(&pub_key).unwrap().add_op(OpCheckSig).unwrap().drain();
//     let p2sh_script = pay_to_script_hash_script(&redeem_script);
//     let op_true_spk = ScriptPublicKey::from_vec(0, vec![OpTrue]);
//
//     let mut initial_registry_unit_collection: Vec<(RegistryRef, RegistryUnit)> = Vec::new();
//     for i in 0..6 {
//         initial_registry_unit_collection.push((
//             RegistryRef::new((i + 1).into(), 0),
//             RegistryUnit { amount: KANA_PER_SAHYADRI / 10, script_public_key: p2sh_script.clone(), block_daa_score: 0, is_coinbase: false },
//         ));
//     }
//     for i in 0..3 {
//         initial_registry_unit_collection.push((
//             RegistryRef::new((i + 7).into(), 0),
//             RegistryUnit { amount: KANA_PER_SAHYADRI / 20, script_public_key: op_true_spk.clone(), block_daa_score: 0, is_coinbase: false },
//         ));
//     }
//
//     let config = ConfigBuilder::new(DEVNET_PARAMS)
//         .skip_proof_of_work()
//         .apply_args(|cfg| {
//             let mut genesis_multiset = MuHash::new();
//             initial_registry_unit_collection.iter().for_each(|(outpoint, registry_unit)| {
//                 genesis_multiset.add_registry_unit(outpoint, registry_unit);
//             });
//             cfg.params.genesis.account_commitment = genesis_multiset.finalize();
//             let genesis_header: Header = (&cfg.params.genesis).into();
//             cfg.params.genesis.hash = genesis_header.hash;
//         })
//         .build();
//
//     let consensus = TestConsensus::new(&config);
//     let mut genesis_multiset = MuHash::new();
//     consensus.append_imported_pruning_point_registry_units(&initial_registry_unit_collection, &mut genesis_multiset);
//     consensus.import_pruning_point_registry_unit_set(config.genesis.hash, genesis_multiset).unwrap();
//     consensus.init();
//
//     let make_sig_script = |tx: &Transaction, registry_unit: &RegistryUnit, sig_hash: SigHashType| -> Vec<u8> {
//         let reused_values = SigHashReusedValuesUnsync::new();
//         let mut tx_for_signing = MutableTransaction::from_tx(tx.clone());
//         tx_for_signing.entries[0] = Some(registry_unit.clone());
//         let hash = calc_Dilithium3_signature_hash(&tx_for_signing.as_verifiable(), 0, sig_hash, &reused_values);
//         let msg = Dilithium::Message::from_digest_slice(hash.as_bytes().as_slice()).unwrap();
//         let sig = keypair.sign_Dilithium3(msg);
//         let mut signature = sig.as_ref().to_vec();
//         signature.push(sig_hash.to_u8());
//         ScriptBuilder::new().add_data(&signature).unwrap().add_data(&redeem_script).unwrap().drain()
//     };
//
//     let mut block_index: u64 = 0;
//
//     // SIGHASH_ALL commits to every input and output. Signed transaction is accepted as-is.
//     let mut tx_all = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[0].0, vec![], 0, 1)],
//         vec![TransactionOutput::new(initial_registry_unit_collection[0].1.amount - 1_000, op_true_spk.clone())],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_all, &initial_registry_unit_collection[0].1, SIG_HASH_ALL);
//     tx_all.inputs[0].signature_script = sig_script;
//     tx_all.finalize();
//     let mut tx_all = MutableTransaction::from_tx(tx_all);
//     let _ = consensus.validate_mempool_transaction(&mut tx_all, &TransactionValidationArgs::default());
//     let tx_all = tx_all.tx.unwrap_or_clone();
//     let status = consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_all]).await;
//     block_index += 1;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
//
//     // SIGHASH_NONE commits to inputs only; outputs can be added after signing.
//     let mut tx_none = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[1].0, vec![], 0, 1)],
//         vec![],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_none, &initial_registry_unit_collection[1].1, SIG_HASH_NONE);
//     tx_none.inputs[0].signature_script = sig_script;
//     tx_none.outputs.push(TransactionOutput::new(initial_registry_unit_collection[1].1.amount - 2_000, op_true_spk.clone()));
//     tx_none.finalize();
//     let mut tx_none = MutableTransaction::from_tx(tx_none);
//     let _ = consensus.validate_mempool_transaction(&mut tx_none, &TransactionValidationArgs::default());
//     let tx_none = tx_none.tx.unwrap_or_clone();
//     let status = consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_none]).await;
//     block_index += 1;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
//
//     // SIGHASH_SINGLE commits input 0 to output 0 only; later outputs do not invalidate the signature.
//     let mut tx_single = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[2].0, vec![], 0, 1)],
//         vec![TransactionOutput::new(initial_registry_unit_collection[2].1.amount - 5_500_000, op_true_spk.clone())],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_single, &initial_registry_unit_collection[2].1, SIG_HASH_SINGLE);
//     tx_single.inputs[0].signature_script = sig_script;
//     tx_single.outputs.push(TransactionOutput::new(5_000_000, op_true_spk.clone()));
//     tx_single.finalize();
//     let mut tx_single = MutableTransaction::from_tx(tx_single);
//     let _ = consensus.validate_mempool_transaction(&mut tx_single, &TransactionValidationArgs::default());
//     let tx_single = tx_single.tx.unwrap_or_clone();
//     let status =
//         consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_single]).await;
//     block_index += 1;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
//
//     // SIGHASH_ALL | ANYONECANPAY commits to this input and all outputs; adding inputs later remains valid.
//     let mut tx_all_acp = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[3].0, vec![], 0, 1)],
//         vec![TransactionOutput::new(
//             initial_registry_unit_collection[3].1.amount + initial_registry_unit_collection[6].1.amount - 4_000, // The first inputs signs an output that will be feasible only after adding the second input
//             op_true_spk.clone(),
//         )],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_all_acp, &initial_registry_unit_collection[3].1, SIG_HASH_ALL | SIG_HASH_ANY_ONE_CAN_PAY);
//     tx_all_acp.inputs[0].signature_script = sig_script;
//     tx_all_acp.inputs.push(TransactionInput::new(initial_registry_unit_collection[6].0, vec![], 0, 0));
//     tx_all_acp.finalize();
//     let mut tx_all_acp = MutableTransaction::from_tx(tx_all_acp);
//     let _ = consensus.validate_mempool_transaction(&mut tx_all_acp, &TransactionValidationArgs::default());
//     let tx_all_acp = tx_all_acp.tx.unwrap_or_clone();
//     let status =
//         consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_all_acp]).await;
//     block_index += 1;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
//
//     // SIGHASH_NONE | ANYONECANPAY commits to this input only; outputs and additional inputs may be appended after signing.
//     let mut tx_none_acp = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[4].0, vec![], 0, 1)],
//         vec![],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_none_acp, &initial_registry_unit_collection[4].1, SIG_HASH_NONE | SIG_HASH_ANY_ONE_CAN_PAY);
//     tx_none_acp.inputs[0].signature_script = sig_script;
//     tx_none_acp.inputs.push(TransactionInput::new(initial_registry_unit_collection[7].0, vec![], 0, 0));
//     tx_none_acp.outputs.push(TransactionOutput::new(initial_registry_unit_collection[4].1.amount - 5_000, op_true_spk.clone()));
//     tx_none_acp.finalize();
//     let mut tx_none_acp = MutableTransaction::from_tx(tx_none_acp);
//     let _ = consensus.validate_mempool_transaction(&mut tx_none_acp, &TransactionValidationArgs::default());
//     let tx_none_acp = tx_none_acp.tx.unwrap_or_clone();
//     let status =
//         consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_none_acp]).await;
//     block_index += 1;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
//
//     // SIGHASH_SINGLE | ANYONECANPAY commits to this input and its matching output; other outputs and inputs are free to change.
//     let mut tx_single_acp = Transaction::new(
//         0,
//         vec![TransactionInput::new(initial_registry_unit_collection[5].0, vec![], 0, 1)],
//         vec![TransactionOutput::new(initial_registry_unit_collection[5].1.amount - 5_500_000, op_true_spk.clone())],
//         0,
//         SUBNETWORK_ID_NATIVE,
//         0,
//         vec![],
//     );
//     let sig_script = make_sig_script(&tx_single_acp, &initial_registry_unit_collection[5].1, SIG_HASH_SINGLE | SIG_HASH_ANY_ONE_CAN_PAY);
//     tx_single_acp.inputs[0].signature_script = sig_script;
//     tx_single_acp.inputs.push(TransactionInput::new(initial_registry_unit_collection[8].0, vec![], 0, 0));
//     tx_single_acp.outputs.push(TransactionOutput::new(5_000_000, op_true_spk.clone()));
//     tx_single_acp.finalize();
//     let mut tx_single_acp = MutableTransaction::from_tx(tx_single_acp);
//     let _ = consensus.validate_mempool_transaction(&mut tx_single_acp, &TransactionValidationArgs::default());
//     let tx_single_acp = tx_single_acp.tx.unwrap_or_clone();
//     let status =
//         consensus.add_registry_unit_valid_block_with_parents((block_index + 1).into(), vec![config.genesis.hash], vec![tx_single_acp]).await;
//     assert!(matches!(status, Ok(BlockStatus::StatusStateValid)));
// }
//
// // Checks that pruning works and that we do not allow attaching a body to a pruned block
#[tokio::test]
async fn pruning_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(MAINNET_PARAMS)
        .skip_proof_of_work()
        .edit_consensus_params(|p| {
            p.finality_depth = 2;
            p.mergeset_size_limit = 2;
            p.sahyadri_consensus_k = 2;
            p.merge_depth = 3;
            p.pruning_depth = 100;
        })
        .build();

    assert!((config.sahyadri_consensus_k() as u64) < config.merge_depth(), "K must be smaller than merge depth for this test to run");

    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    let mut selected_chain = vec![config.genesis.hash];

    let genesis_child = 1.into();
    consensus.add_empty_registry_unit_valid_block_with_parents(genesis_child, vec![*selected_chain.last().unwrap()]).await.unwrap();
    selected_chain.push(genesis_child);
    let genesis_child_block = consensus.get_block(genesis_child).unwrap();

    let genesis_child_child = 2.into();
    consensus
        .add_empty_registry_unit_valid_block_with_parents(genesis_child_child, vec![*selected_chain.last().unwrap()])
        .await
        .unwrap();
    selected_chain.push(genesis_child_child);
    let genesis_child_child_block = consensus.get_block(genesis_child_child).unwrap();

    for i in 3..config.pruning_depth() + config.finality_depth() + 100 {
        let hash: Hash = i.into();
        consensus.add_empty_registry_unit_valid_block_with_parents(hash, vec![*selected_chain.last().unwrap()]).await.unwrap();
        selected_chain.push(hash);
    }

    // Waiting for genesis_child_child to get pruned
    let start = Instant::now();
    while consensus.get_block_status(genesis_child_child).unwrap() == BlockStatus::StatusStateValid {
        if start.elapsed() > Duration::from_secs(10) {
            panic!("Timed out waiting 10 seconds for pruning to occur");
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Since pruning happens topologically from older to later blocks, we expect both blocks to be pruned at this point
    assert_match!(
        consensus.validate_and_insert_block(genesis_child_block).virtual_state_task.await,
        Err(RuleError::MissingParents(_))
    );

    assert_match!(
        consensus.validate_and_insert_block(genesis_child_child_block).virtual_state_task.await,
        Err(RuleError::MissingParents(_))
    );

    consensus.shutdown(wait_handles);
}

// Checks that consensus can handle blocks from multiple levels
#[tokio::test]
async fn indirect_parents_test() {
    init_allocator_with_default_settings();
    let config = ConfigBuilder::new(DEVNET_PARAMS).skip_proof_of_work().build();
    let consensus = TestConsensus::new(&config);
    let wait_handles = consensus.init();

    let mut level_3_count = 3;
    let mut selected_chain = vec![config.genesis.hash];
    for i in 1.. {
        let hash: Hash = i.into();
        consensus.add_header_only_block_with_parents(hash, vec![*selected_chain.last().unwrap()]).await.unwrap();
        selected_chain.push(hash);
        if consensus.get_header(*selected_chain.last().unwrap()).unwrap().parents_by_level.expanded_len() >= 3 {
            level_3_count += 1;
        }

        if level_3_count > 5 {
            break;
        }
    }

    consensus.shutdown(wait_handles);
}


#[cfg(test)]
mod asert_end_to_end {
    use super::*;

    struct GenesisRef {
        bits: u32,
        timestamp: u64,
        daa_score: u64,
    }

    fn bits_f64(bits: u32) -> f64 {
        let exp = (bits >> 24) as i32;
        let mant = (bits & 0x007f_ffff) as f64;
        mant * 256f64.powi(exp - 3)
    }

    /// Adds one block on `parent` with timestamp parent+step_ms (never below the PMT bound),
    /// checks the accepted bits against closed-form ASERT, returns (header, deviation_ms).
    async fn add(consensus: &TestConsensus, g: &GenesisRef, parent: Hash, step_ms: u64) -> (Header, f64) {
        let mut block = consensus.build_registry_unit_valid_block_with_parents(
            new_unique(),
            vec![parent],
            MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
            vec![],
        );
        let parent_ts = consensus.headers_store().get_timestamp(parent).unwrap();
        // The harness template timestamp is wall-clock based; the Ashwa PMT is the real lower bound.
        let pmt = consensus.ashwa_past_median_time_for_parents(&[parent]);
        block.header.timestamp = (parent_ts + step_ms).max(pmt + 1);
        let header = block.header.clone();
        consensus
            .validate_and_insert_block(block.to_immutable())
            .virtual_state_task
            .await
            .unwrap_or_else(|e| panic!("ASERT block rejected: bits={:#x} ts={} err={e:?}", header.bits, header.timestamp));

        let t = consensus.params().target_time_per_block() as f64;
        let parent_daa = consensus.headers_store().get_daa_score(parent).unwrap();
        let dev = (parent_ts as f64 - g.timestamp as f64) - (parent_daa as f64 - g.daa_score as f64) * t;
        // tau must match ASHWA_ASERT_TAU_MS (30 s)
        let expected = bits_f64(g.bits) * 2f64.powf(dev / 30_000.0);
        let ratio = bits_f64(header.bits) / expected;
        assert!((ratio - 1.0).abs() < 0.02, "bits {:#x} deviate from closed-form ASERT: dev_ms={dev} ratio={ratio}", header.bits);
        (header, dev)
    }

    #[tokio::test]
    async fn asert_end_to_end_difficulty_test() {
        init_allocator_with_default_settings();
        let config = ConfigBuilder::new(MAINNET_PARAMS).skip_proof_of_work().build();
        let consensus = TestConsensus::new(&config);
        let wait_handles = consensus.init();
        let t = consensus.params().target_time_per_block();
        let g = GenesisRef { bits: config.genesis.bits, timestamp: config.genesis.timestamp, daa_score: config.genesis.daa_score };

        let mut tip = config.genesis.hash;
        let mut last = None;
        let mut dev = 0.0;

        // Phase A: exactly on schedule -> difficulty stays at genesis.
        for _ in 0..10 {
            let (h, d) = add(&consensus, &g, tip, t).await;
            tip = h.hash;
            dev = d;
            last = Some(h);
        }
        assert!(dev.abs() < 2.0 * t as f64, "phase A deviation {dev}");

        // Phase B: faster than target -> target falls.
        for _ in 0..30 {
            let (h, d) = add(&consensus, &g, tip, t / 2).await;
            tip = h.hash;
            dev = d;
            last = Some(h);
        }
        assert!(dev < -5000.0, "phase B deviation {dev}");
        assert!(bits_f64(last.as_ref().unwrap().bits) < bits_f64(g.bits), "target must fall under fast blocks");

        // Phase C: slower than target -> target rises above genesis.
        for _ in 0..30 {
            let (h, d) = add(&consensus, &g, tip, 3 * t).await;
            tip = h.hash;
            dev = d;
            last = Some(h);
        }
        let last = last.unwrap();
        assert!(dev > 0.0, "phase C deviation {dev}");
        assert!(bits_f64(last.bits) > bits_f64(g.bits), "target must rise under slow blocks");
        assert_eq!(last.daa_score, g.daa_score + 70, "linear chain: daa_score = genesis + blocks");

        // Header validation must reject wrong bits and wrong daa_score.
        let tip_ts = consensus.headers_store().get_timestamp(tip).unwrap();
        for case in 0..2 {
            let mut bad = consensus.build_registry_unit_valid_block_with_parents(
                new_unique(),
                vec![tip],
                MinerData::new(ScriptPublicKey::from_vec(0, vec![]), vec![]),
                vec![],
            );
            bad.header.timestamp = tip_ts + t;
            if case == 0 {
                bad.header.bits ^= 1;
            } else {
                bad.header.daa_score += 1;
            }
            let err = consensus
                .validate_and_insert_block(bad.to_immutable())
                .virtual_state_task
                .await
                .expect_err("tampered header must be rejected");
            let msg = format!("{err:?}");
            let want = if case == 0 { "UnexpectedDifficulty" } else { "UnexpectedHeaderDaaScore" };
            assert!(msg.contains(want), "expected {want}, got {msg}");
        }

        consensus.shutdown(wait_handles);
    }
}
