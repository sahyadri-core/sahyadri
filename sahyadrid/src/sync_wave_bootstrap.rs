//! SyncWave bootstrap — fast node bootstrap from a peer's state.
//!
//! Reduces fresh-node startup from hours of full IBD to seconds:
//! 1. Connect to a seed peer (gRPC)
//! 2. Fetch SyncWaveMetadata (a few hundred bytes)
//! 3. Download all chunks, reassemble SyncWaveSnapshot
//! 4. Verify: rebuild SMT root locally, compare against checkpoint header
//! 5. Load into local stores (idempotent content-addressed inserts)
//! 6. Resume ordinary IBD from checkpoint forward
//!
//! SyncWave is UNTRUSTED. Any peer may serve; verification is local.

use std::time::Instant;

use sahyadri_consensus::model::sync_wave::SyncWaveExporter;
use sahyadri_consensus_core::api::ConsensusApi;
use sahyadri_consensus_core::model::sync_wave::{SyncWaveChunkWire, SyncWaveSnapshot};
use sahyadri_core::{debug, info};
use sahyadri_grpc_client::GrpcClient;
use sahyadri_hashes::Hash;
use sahyadri_rpc_core::api::rpc::RpcApi;

/// Configuration for a SyncWave bootstrap attempt.
#[derive(Debug, Clone)]
pub struct SyncWaveBootstrapConfig {
    /// Peer gRPC URL, e.g. `grpc://127.0.0.1:16110`.
    pub peer_url: String,
    /// Trusted checkpoint block hash. Required unless `insecure = true`.
    /// Verified against `metadata.block_hash` before any state is loaded.
    pub checkpoint_hash: Option<Hash>,
    /// Optional trusted account root for the checkpoint block. When set,
    /// `metadata.account_root` is verified to match before any state is loaded.
    /// Get it from the archival node's log line at checkpoint height, or from
    /// the checkpoint header returned by a trusted `get_block` RPC.
    pub checkpoint_root: Option<Hash>,
    /// Optional locally pinned verifier artifact for verifying the O(1) `ChainProofWire`
    /// attached to SyncWave metadata before downloading state chunks.
    pub pinned_chain_verifier: Option<Vec<u8>>,
    /// Hard timeout for the entire bootstrap.
    pub timeout_secs: u64,
    /// bypass all checkpoint anchoring. A
    /// malicious seed in this mode controls the entire loaded ledger.
    /// Allowed only for local development / integration tests.
    pub insecure: bool,
}

impl Default for SyncWaveBootstrapConfig {
    fn default() -> Self {
        Self {
            peer_url: String::new(),
            checkpoint_hash: None,
            checkpoint_root: None,
            pinned_chain_verifier: None,
            timeout_secs: 60,
            insecure: false,
        }
    }
}

#[derive(Debug)]
pub enum SyncWaveBootstrapError {
    Connect(String),
    Rpc(String),
    Timeout,
    Verify(String),
    Load(String),
    /// bootstrap attempted without a trusted checkpoint and without
    /// explicitly opting into insecure mode.
    CheckpointRequired,
    /// peer-supplied checkpoint metadata did not match the trusted
    /// checkpoint hash or trusted account root.
    CheckpointMismatch {
        expected: Hash,
        got: Hash,
    },
}

impl std::fmt::Display for SyncWaveBootstrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(s) => write!(f, "connect: {s}"),
            Self::Rpc(s) => write!(f, "rpc: {s}"),
            Self::Timeout => write!(f, "timeout"),
            Self::Verify(s) => write!(f, "verify: {s}"),
            Self::Load(s) => write!(f, "load: {s}"),
            Self::CheckpointRequired => write!(
                f,
                "checkpoint required: pass --sync-wave-checkpoint or set \
                 SAHYADRI_CHECKPOINT_HASH (use SAHYADRI_SYNC_INSECURE=1 only for local testing)"
            ),
            Self::CheckpointMismatch { expected, got } => write!(f, "checkpoint mismatch: expected {expected}, peer sent {got}"),
        }
    }
}

impl std::error::Error for SyncWaveBootstrapError {}

pub type Result<T> = std::result::Result<T, SyncWaveBootstrapError>;

/// Run a full SyncWave bootstrap against a single peer.
///
/// Returns the verified SyncWave on success — the caller may use it for
/// logging or further inspection. The consensus stores already hold the
/// loaded state by the time this returns.
pub async fn bootstrap_from_peer(config: SyncWaveBootstrapConfig, consensus: &dyn ConsensusApi) -> Result<SyncWaveSnapshot> {
    let t_start = Instant::now();

    // ─── 1. Connect ───
    info!("SyncWave: connecting to peer {}", config.peer_url);
    let client = GrpcClient::connect(config.peer_url.clone()).await.map_err(|e| SyncWaveBootstrapError::Connect(format!("{e:?}")))?;

    // ─── 2. Metadata ───
    info!("SyncWave: fetching checkpoint metadata");
    let metadata = client
        .get_sync_wave_metadata(config.checkpoint_hash)
        .await
        .map_err(|e| SyncWaveBootstrapError::Rpc(format!("metadata: {e:?}")))?;

    info!(
        "SyncWave: checkpoint block={} height={} smt_nodes={} accounts={} chunks={}",
        metadata.block_hash, metadata.block_height, metadata.total_smt_nodes, metadata.total_accounts, metadata.total_chunks
    );

    // ─── 2a. Clamp peer-controlled allocation sizes ───
    // A malicious seed can declare huge counts to OOM the node.
    // Reject metadata that exceeds sane bounds.
    const MAX_SMT_NODES: u64 = 50_000_000;
    const MAX_ACCOUNTS: u64 = 50_000_000;
    const MAX_DID_STATES: u64 = 10_000_000;
    const MAX_CHUNKS: u32 = 10_000;
    const MAX_CHUNK_ITEMS: u32 = 8_192;
    const MAX_CHAIN_PROOF_BYTES: usize = 2 * 1024 * 1024;

    if let Some(ref wire) = metadata.chain_proof_wire {
        if wire.len() > MAX_CHAIN_PROOF_BYTES {
            return Err(SyncWaveBootstrapError::Rpc(format!(
                "chain_proof_wire exceeds safety limit: {} > {}",
                wire.len(),
                MAX_CHAIN_PROOF_BYTES
            )));
        }
    }

    if metadata.total_smt_nodes > MAX_SMT_NODES
        || metadata.total_accounts > MAX_ACCOUNTS
        || metadata.total_did_states > MAX_DID_STATES
        || metadata.total_chunks > MAX_CHUNKS
    {
        return Err(SyncWaveBootstrapError::Rpc("metadata sizes exceed safety limits — possible malicious seed".into()));
    }

    // ─── 2b. Enforce checkpoint anchoring ───
    let mut authenticated_checkpoint_header: Option<sahyadri_consensus_core::header::Header> = None;
    if config.insecure {
        log::warn!(
            "SyncWave: INSECURE mode active — checkpoint hash NOT verified. \
             A malicious seed can inject arbitrary state. Use only for local testing."
        );
    } else {
        let expected_hash = config.checkpoint_hash.ok_or(SyncWaveBootstrapError::CheckpointRequired)?;
        if metadata.block_hash != expected_hash {
            return Err(SyncWaveBootstrapError::CheckpointMismatch { expected: expected_hash, got: metadata.block_hash });
        }

        // Authenticate the account root through the trusted checkpoint header.
        // The peer cannot substitute another root without finding a header hash
        // collision against the independently trusted checkpoint hash.
        let rpc_block = client
            .get_block(expected_hash, false)
            .await
            .map_err(|e| SyncWaveBootstrapError::Rpc(format!("checkpoint header retrieval: {e:?}")))?;

        if rpc_block.header.hash != expected_hash {
            return Err(SyncWaveBootstrapError::CheckpointMismatch { expected: expected_hash, got: rpc_block.header.hash });
        }

        let checkpoint_header: sahyadri_consensus_core::header::Header =
            rpc_block.header.try_into().map_err(|e| SyncWaveBootstrapError::Verify(format!("checkpoint header conversion: {e:?}")))?;

        let computed_hash = sahyadri_consensus_core::hashing::header::hash(&checkpoint_header);

        if computed_hash != expected_hash {
            return Err(SyncWaveBootstrapError::CheckpointMismatch { expected: expected_hash, got: computed_hash });
        }

        if checkpoint_header.account_commitment != metadata.account_root {
            return Err(SyncWaveBootstrapError::CheckpointMismatch {
                expected: checkpoint_header.account_commitment,
                got: metadata.account_root,
            });
        }

        if checkpoint_header.blue_score != metadata.block_height {
            return Err(SyncWaveBootstrapError::Verify(format!(
                "checkpoint height mismatch: header={}, SyncWave metadata={}",
                checkpoint_header.blue_score, metadata.block_height,
            )));
        }

        if let Some(expected_root) = config.checkpoint_root {
            if checkpoint_header.account_commitment != expected_root {
                return Err(SyncWaveBootstrapError::CheckpointMismatch {
                    expected: expected_root,
                    got: checkpoint_header.account_commitment,
                });
            }
        }

        authenticated_checkpoint_header = Some(checkpoint_header);
        log::info!("SyncWave: checkpoint header hash and account root authenticated ✓ (block={})", expected_hash);
    }

    // ─── 2c. Verify O(1) recursive chain proof if a verifier pin is configured ───
    let require_proof =
        matches!(std::env::var("SAHYADRI_REQUIRE_CHAIN_PROOF").as_deref(), Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes"));
    if require_proof && (config.pinned_chain_verifier.is_none() || metadata.chain_proof_wire.is_none()) {
        return Err(SyncWaveBootstrapError::Verify(
            "SAHYADRI_REQUIRE_CHAIN_PROOF is set but the seed sent no chain proof, or no SAHYADRI_CHAIN_VERIFIER_PIN is configured"
                .into(),
        ));
    }
    if let Some(ref pin) = config.pinned_chain_verifier {
        let preview_meta = sahyadri_consensus_core::model::sync_wave::SyncWaveMetadata {
            block_hash: metadata.block_hash,
            block_height: metadata.block_height,
            account_root: metadata.account_root,
            total_smt_nodes: metadata.total_smt_nodes,
            total_accounts: metadata.total_accounts,
            total_did_states: metadata.total_did_states,
            chunk_size: metadata.chunk_size,
            total_chunks: metadata.total_chunks,
            chain_proof_wire: metadata.chain_proof_wire.clone(),
        };
        let stmt = SyncWaveExporter::verify_chain_proof(&preview_meta, pin)
            .map_err(|e| SyncWaveBootstrapError::Verify(format!("O(1) chain proof: {e}")))?;
        if stmt.state_root_end != metadata.account_root.as_bytes() {
            if require_proof {
                return Err(SyncWaveBootstrapError::Verify(
                    "chain proof state_root_end does not match the snapshot account root".into(),
                ));
            }
            log::warn!(
                "SyncWave: chain proof state_root_end != snapshot account_root (not enforced; set SAHYADRI_REQUIRE_CHAIN_PROOF=1 to enforce)"
            );
        }
        info!("SyncWave: O(1) chain proof verified ✓ (steps={}, depth_end={})", stmt.step_count, stmt.depth_end);
    }

    // ─── 3. Download chunks ───
    info!("SyncWave: downloading {} chunks", metadata.total_chunks);
    // Do not preallocate from peer-controlled counts. Grow only after
    // validating each bounded chunk and its cumulative item counts.
    let mut all_smt_nodes = Vec::new();
    let mut all_states = Vec::new();
    let mut all_did_states = Vec::new();

    if metadata.chunk_size == 0 || metadata.chunk_size > MAX_CHUNK_ITEMS {
        return Err(SyncWaveBootstrapError::Rpc(format!("metadata chunk size outside allowed range: {}", metadata.chunk_size)));
    }

    let mut downloaded_smt_nodes = 0u64;
    let mut downloaded_accounts = 0u64;
    let mut downloaded_did_states = 0u64;

    let total_items = metadata
        .total_smt_nodes
        .checked_add(metadata.total_accounts)
        .and_then(|count| count.checked_add(metadata.total_did_states))
        .ok_or_else(|| SyncWaveBootstrapError::Rpc("metadata item count overflow".into()))?;
    let expected_chunks = total_items.div_ceil(metadata.chunk_size as u64);
    if expected_chunks != metadata.total_chunks as u64 {
        return Err(SyncWaveBootstrapError::Rpc(format!(
            "metadata chunk count mismatch: declared {}, expected {}",
            metadata.total_chunks, expected_chunks
        )));
    }

    for i in 0..metadata.total_chunks {
        let resp = client
            .download_sync_wave_chunk(metadata.block_hash, i)
            .await
            .map_err(|e| SyncWaveBootstrapError::Rpc(format!("chunk {i}: {e:?}")))?;

        if resp.chunk_index != i || resp.total_chunks != metadata.total_chunks {
            return Err(SyncWaveBootstrapError::Rpc(format!(
                "chunk {i} response envelope mismatch: index={}, total_chunks={}",
                resp.chunk_index, resp.total_chunks
            )));
        }

        let chunk: SyncWaveChunkWire =
            bincode::deserialize(&resp.data).map_err(|e| SyncWaveBootstrapError::Rpc(format!("chunk {i} deser: {e:?}")))?;

        if chunk.chunk_index != i || chunk.total_chunks != metadata.total_chunks {
            return Err(SyncWaveBootstrapError::Rpc(format!(
                "chunk {i} payload mismatch: index={}, total_chunks={}",
                chunk.chunk_index, chunk.total_chunks
            )));
        }

        let chunk_smt = chunk.smt_nodes.len() as u64;
        let chunk_accounts = chunk.account_states.len() as u64;
        let chunk_dids = chunk.did_states.len() as u64;

        let chunk_items = chunk_smt
            .checked_add(chunk_accounts)
            .and_then(|n| n.checked_add(chunk_dids))
            .ok_or_else(|| SyncWaveBootstrapError::Rpc(format!("chunk {i} item count overflow")))?;

        if chunk_items > metadata.chunk_size as u64 {
            return Err(SyncWaveBootstrapError::Rpc(format!(
                "chunk {i} exceeds declared chunk size: {} > {}",
                chunk_items, metadata.chunk_size
            )));
        }

        let next_smt = downloaded_smt_nodes
            .checked_add(chunk_smt)
            .ok_or_else(|| SyncWaveBootstrapError::Rpc("downloaded SMT count overflow".into()))?;
        let next_accounts = downloaded_accounts
            .checked_add(chunk_accounts)
            .ok_or_else(|| SyncWaveBootstrapError::Rpc("downloaded account count overflow".into()))?;
        let next_dids = downloaded_did_states
            .checked_add(chunk_dids)
            .ok_or_else(|| SyncWaveBootstrapError::Rpc("downloaded DID count overflow".into()))?;

        if next_smt > metadata.total_smt_nodes || next_accounts > metadata.total_accounts || next_dids > metadata.total_did_states {
            return Err(SyncWaveBootstrapError::Rpc(format!("chunk {i} exceeds advertised cumulative item counts")));
        }

        downloaded_smt_nodes = next_smt;
        downloaded_accounts = next_accounts;
        downloaded_did_states = next_dids;

        all_smt_nodes.extend(chunk.smt_nodes);
        all_states.extend(chunk.account_states);
        all_did_states.extend(chunk.did_states);

        if i % 8 == 0 || i + 1 == metadata.total_chunks {
            debug!("SyncWave: {}/{} chunks ({} smt, {} states)", i + 1, metadata.total_chunks, all_smt_nodes.len(), all_states.len());
        }
    }

    info!(
        "SyncWave: downloaded {} smt nodes, {} states in {:.2}s",
        all_smt_nodes.len(),
        all_states.len(),
        t_start.elapsed().as_secs_f64()
    );

    // ─── 4. Reassemble + verify ───
    // RPC metadata fields are hex-encoded; convert to core types.
    let core_metadata = sahyadri_consensus_core::model::sync_wave::SyncWaveMetadata {
        block_hash: metadata.block_hash,
        block_height: metadata.block_height,
        account_root: metadata.account_root,
        total_smt_nodes: metadata.total_smt_nodes,
        total_accounts: metadata.total_accounts,
        total_did_states: metadata.total_did_states,
        chunk_size: metadata.chunk_size,
        total_chunks: metadata.total_chunks,
        chain_proof_wire: metadata.chain_proof_wire.clone(),
    };

    if all_smt_nodes.len() as u64 != metadata.total_smt_nodes
        || all_states.len() as u64 != metadata.total_accounts
        || all_did_states.len() as u64 != metadata.total_did_states
    {
        return Err(SyncWaveBootstrapError::Rpc(format!(
            "downloaded item count mismatch: smt {}/{}, accounts {}/{}, DID states {}/{}",
            all_smt_nodes.len(),
            metadata.total_smt_nodes,
            all_states.len(),
            metadata.total_accounts,
            all_did_states.len(),
            metadata.total_did_states
        )));
    }

    let snapshot =
        SyncWaveSnapshot { metadata: core_metadata, smt_nodes: all_smt_nodes, account_states: all_states, did_states: all_did_states };

    info!("SyncWave: verifying snapshot against checkpoint root");
    SyncWaveExporter::verify(&snapshot).map_err(|e| SyncWaveBootstrapError::Verify(format!("{e:?}")))?;

    // ─── 5. Load ───
    info!("SyncWave: loading into local stores");
    consensus.load_sync_wave(&snapshot).map_err(|e| SyncWaveBootstrapError::Load(format!("{e:?}")))?;

    // Install a trusted marker only after:
    // 1. the configured checkpoint header was authenticated;
    // 2. its account commitment and height matched the metadata;
    // 3. the entire snapshot passed local verification;
    // 4. all snapshot state was loaded successfully.
    //
    // In insecure local-development mode, imported data is not promoted
    // into a trusted consensus checkpoint.
    if !config.insecure {
        let checkpoint_header = authenticated_checkpoint_header
            .ok_or_else(|| SyncWaveBootstrapError::Verify("trusted checkpoint header missing after authentication".into()))?;

        consensus
            .persist_sync_wave_checkpoint(checkpoint_header)
            .map_err(|error| SyncWaveBootstrapError::Load(format!("persist trusted SyncWave checkpoint: {error:?}")))?;
    } else {
        log::warn!("SyncWave: insecure bootstrap completed without a trusted checkpoint marker");
    }

    info!(
        "SyncWave: bootstrap complete in {:.2}s (checkpoint={} height={})",
        t_start.elapsed().as_secs_f64(),
        snapshot.metadata.block_hash,
        snapshot.metadata.block_height
    );

    Ok(snapshot)
}
