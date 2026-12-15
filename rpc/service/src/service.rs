//! Core server implementation for ClientAPI
use super::collector::CollectorFromConsensus;
use crate::converter::feerate_estimate::{FeeEstimateConverter, FeeEstimateVerboseConverter};
use crate::converter::{consensus::ConsensusConverter, protocol::ProtocolConverter};
use async_trait::async_trait;
use faster_hex::hex_decode;
use sahyadri_consensus_core::api::counters::ProcessingCounters;
use sahyadri_consensus_core::daa_score_timestamp::DaaScoreTimestamp;
use sahyadri_consensus_core::errors::block::RuleError;
use sahyadri_consensus_core::tx::{TransactionQueryResult, TransactionType};
use sahyadri_consensus_core::{
    block::Block,
    coinbase::MinerData,
    config::Config,
    constants::MAX_KANA,
    network::NetworkType,
    tx::{COINBASE_TRANSACTION_INDEX, Transaction},
};
use sahyadri_consensus_notify::{
    notifier::ConsensusNotifier,
    {connection::ConsensusChannelConnection, notification::Notification as ConsensusNotification},
};
use sahyadri_consensusmanager::ConsensusManager;
use sahyadri_core::time::unix_now;
use sahyadri_core::{
    core::Core,
    debug,
    sahyadrid_env::version,
    signals::Shutdown,
    task::service::{AsyncService, AsyncServiceError, AsyncServiceFuture},
    task::tick::TickService,
    trace, warn,
};
use sahyadri_mining::feerate::FeeEstimateVerbose;
use sahyadri_mining::manager::MiningManagerProxy;
use sahyadri_mining::mempool::tx::{Orphan, Priority, RbfPolicy};
use sahyadri_mining::model::tx_query::TransactionQuery;
use sahyadri_notify::listener::ListenerLifespan;
use sahyadri_notify::subscription::context::SubscriptionContext;
use sahyadri_notify::subscription::{MutationPolicies, RegistryChangedMutationPolicy};
use sahyadri_notify::{
    collector::DynCollector,
    connection::ChannelType,
    events::{EVENT_TYPE_ARRAY, EventSwitches, EventType},
    listener::ListenerId,
    notifier::Notifier,
    scope::Scope,
    subscriber::{Subscriber, SubscriptionManager},
};
use sahyadri_p2p_flows::flow_context::FlowContext;
use sahyadri_p2p_lib::common::ProtocolError;
use sahyadri_p2p_mining::rule_engine::MiningRuleEngine;
use sahyadri_perf_monitor::{Monitor as PerfMonitor, counters::CountersSnapshot};
use sahyadri_rpc_core::{
    Notification, RpcError, RpcResult,
    api::{
        connection::DynRpcConnection,
        ops::{RPC_API_REVISION, RPC_API_VERSION},
        rpc::{MAX_SAFE_WINDOW_SIZE, RpcApi},
    },
    model::*,
    notify::connection::ChannelConnection,
};
use sahyadri_txscript::{extract_script_pub_key_address, pay_to_address_script};
use sahyadri_utils::expiring_cache::ExpiringCache;
use sahyadri_utils::sysinfo::SystemInfo;
use sahyadri_utils::{channel::Channel, triggers::SingleTrigger};
use sahyadri_utils_tower::counters::TowerConnectionCounters;
use std::time::Duration;
use std::{
    collections::{HashMap, VecDeque},
    iter::once,
    sync::{Arc, atomic::Ordering},
    time::Instant,
    vec,
};
use dashmap::DashMap;
use tokio::join;
use workflow_rpc::server::WebSocketCounters as WrpcServerCounters;
use sahyadri_rpc_core::model::sync_wave::{
    DownloadSyncWaveChunkRequest, DownloadSyncWaveChunkResponse,
    GetSyncWaveMetadataRequest, RpcSyncWaveMetadata,
};
/// A service implementing the Rpc API at sahyadri_rpc_core level.
///
/// Collects notifications from the consensus and forwards them to
/// actual protocol-featured services. Thanks to the subscription pattern,
/// notifications are sent to the registered services only if the actually
/// need them.
///
/// ### Implementation notes
///
/// This was designed to have a unique instance in the whole application,
/// though multiple instances could coexist safely.
///
/// Any lower-level service providing an actual protocol, like gPRC should
/// register into this instance in order to get notifications. The data flow
/// from this instance to registered services and backwards should occur
/// by adding respectively to the registered service a Collector and a
/// Subscriber.
pub struct RpcCoreService {
    consensus_manager: Arc<ConsensusManager>,
    notifier: Arc<Notifier<Notification, ChannelConnection>>,
    mining_manager: MiningManagerProxy,
    flow_context: Arc<FlowContext>,
    #[allow(dead_code)]
    config: Arc<Config>,
    consensus_converter: Arc<ConsensusConverter>,
    protocol_converter: Arc<ProtocolConverter>,
    core: Arc<Core>,
    processing_counters: Arc<ProcessingCounters>,
    wrpc_borsh_counters: Arc<WrpcServerCounters>,
    wrpc_json_counters: Arc<WrpcServerCounters>,
    shutdown: SingleTrigger,
    core_shutdown_request: SingleTrigger,
    perf_monitor: Arc<PerfMonitor<Arc<TickService>>>,
    p2p_tower_counters: Arc<TowerConnectionCounters>,
    grpc_tower_counters: Arc<TowerConnectionCounters>,
    system_info: SystemInfo,
    fee_estimate_cache: ExpiringCache<RpcFeeEstimate>,
    fee_estimate_verbose_cache: ExpiringCache<sahyadri_mining::errors::MiningManagerResult<GetFeeEstimateExperimentalResponse>>,
    mining_rule_engine: Arc<MiningRuleEngine>,
    relay_state: Arc<RelayState>,
    /// Caches the most recently exported SyncWave snapshot to avoid
    /// re-walking the SMT for every chunk download. Evicted when a
    /// different block_hash is requested.
    sync_wave_cache: Arc<std::sync::RwLock<std::collections::HashMap<sahyadri_hashes::Hash, Arc<sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot>>>>,
    sync_wave_rate_limiter: Arc<SyncWaveRateLimiter>,
}


/// Global rate limiter for SyncWave serving. Sliding 60-second window.
/// Prevents anonymous clients from alternating block hashes to force a
/// full sparse-Merkle-tree walk per request (CPU/IO amplification).
struct SyncWaveRateLimiter {
    window: std::sync::Mutex<std::collections::VecDeque<std::time::Instant>>,
    max_per_minute: u32,
}

impl SyncWaveRateLimiter {
    fn new(max_per_minute: u32) -> Self {
        Self {
            window: std::sync::Mutex::new(std::collections::VecDeque::with_capacity(64)),
            max_per_minute,
        }
    }

    fn try_acquire(&self) -> bool {
        let now = std::time::Instant::now();
        let cutoff = now - std::time::Duration::from_secs(60);
        let mut w = self.window.lock().unwrap();
        while w.front().map_or(false, |t| *t < cutoff) {
            w.pop_front();
        }
        if w.len() >= self.max_per_minute as usize {
            return false;
        }
        w.push_back(now);
        true
    }
}

const SYNC_WAVE_MAX_PER_MINUTE: u32 = 60;
const SYNC_WAVE_MAX_CACHE_ENTRIES: usize = 8;


const RPC_CORE: &str = "rpc-core";


// ============================================================================
// DWN RELAY — RAM-only encrypted envelope forwarding
// ============================================================================
//
// Zero disk persistence. Node holds:
//   sessions: did -> (conn_id, last_seen)   [presence]
//   queues:   did -> VecDeque<QueuedEnvelope> [offline messages, TTL 48h]
//
// Envelopes are opaque E2E-encrypted blobs. Node never decrypts.
// Node restart = both maps empty. By design.

#[derive(Clone, Copy, Debug)]
struct SessionInfo {
    conn_id: u64,
    last_seen: Instant,
}

struct QueuedEnvelope {
    envelope: RelayEnvelope,
    enqueued_at: Instant,
}

struct RelayState {
    sessions: DashMap<String, SessionInfo>,
    queues: DashMap<String, VecDeque<QueuedEnvelope>>,
    ttl: Duration,
    max_per_did: usize,
    max_envelope_bytes: usize,
    max_total_envelopes: usize,
    max_total_queues: usize,
    cleanup_started: std::sync::atomic::AtomicBool,
}

impl RelayState {
    fn new() -> Self {
        Self {
            sessions: DashMap::new(),
            queues: DashMap::new(),
            ttl: Duration::from_secs(24 * 3600),
            max_per_did: 50,
            max_envelope_bytes: 8 * 1024,
            max_total_envelopes: 50_000,
            max_total_queues: 5_000,
            cleanup_started: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn cleanup(&self) {
        let now = Instant::now();
        self.sessions
            .retain(|_, s| now.duration_since(s.last_seen) < Duration::from_secs(90));
        let ttl = self.ttl;
        self.queues.retain(|_, q| {
            while let Some(front) = q.front() {
                if now.duration_since(front.enqueued_at) >= ttl {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    fn ensure_cleanup_task(self: Arc<Self>) {
        if self
            .cleanup_started
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            return;
        }
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                self.cleanup();
            }
        });
    }
}

impl RpcCoreService {
    async fn get_or_export_sync_wave(
        &self,
        block_hash: sahyadri_hashes::Hash,
    ) -> RpcResult<Arc<sahyadri_consensus_core::model::sync_wave::SyncWaveSnapshot>> {
        // Apply global rate limit before any expensive work. Prevents
        // alternating-hash clients from forcing a full SMT walk per request.
        if !self.sync_wave_rate_limiter.try_acquire() {
            return Err(RpcError::General(
                "sync wave rate limit exceeded (60 req/min). Retry in a minute.".into(),
            ));
        }

        // Fast path: cached for this block
        {
            let guard = self.sync_wave_cache.read().unwrap();
            if let Some(snapshot) = guard.get(&block_hash) {
                return Ok(snapshot.clone());
            }
        }

        // Slow path: full SMT walk
        let session = self.consensus_manager.consensus().session().await;
        let snapshot = session
            .async_export_sync_wave(block_hash)
            .await
            .map_err(|e| RpcError::General(format!("sync_wave export failed: {e:?}")))?;

        let snapshot = Arc::new(snapshot);
        // Bound cache size. Eviction is coarse (full clear on overflow) but
        // avoids pulling in an `lru` dependency for what is a small cache.
        let mut guard = self.sync_wave_cache.write().unwrap();
        if guard.len() >= SYNC_WAVE_MAX_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(block_hash, snapshot.clone());
        Ok(snapshot)
    }
    pub const IDENT: &'static str = "rpc-core-service";

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        consensus_manager: Arc<ConsensusManager>,
        consensus_notifier: Arc<ConsensusNotifier>,
        mining_manager: MiningManagerProxy,
        flow_context: Arc<FlowContext>,
        subscription_context: SubscriptionContext,
        config: Arc<Config>,
        core: Arc<Core>,
        processing_counters: Arc<ProcessingCounters>,
        wrpc_borsh_counters: Arc<WrpcServerCounters>,
        wrpc_json_counters: Arc<WrpcServerCounters>,
        perf_monitor: Arc<PerfMonitor<Arc<TickService>>>,
        p2p_tower_counters: Arc<TowerConnectionCounters>,
        grpc_tower_counters: Arc<TowerConnectionCounters>,
        system_info: SystemInfo,
        mining_rule_engine: Arc<MiningRuleEngine>,
    ) -> Self {
        // SAHYADRI: REGISTRY_UNIT index retired — no address-set mutation policy needed.
        let policies = MutationPolicies::new(RegistryChangedMutationPolicy::Wildcard);

        let relay_state = Arc::new(RelayState::new());

        // Prepare consensus-notify objects
        let consensus_notify_channel = Channel::<ConsensusNotification>::default();
        let consensus_notify_listener_id = consensus_notifier.register_new_listener(
            ConsensusChannelConnection::new(RPC_CORE, consensus_notify_channel.sender(), ChannelType::Closable),
            ListenerLifespan::Static(Default::default()),
        );

        // Prepare the rpc-core notifier objects
        let mut consensus_events: EventSwitches = EVENT_TYPE_ARRAY[..].into();
        consensus_events[EventType::RegistryChanged] = false;
        consensus_events[EventType::PruningPointRegistryUnitSetOverride] = true;
        let consensus_converter = Arc::new(ConsensusConverter::new(consensus_manager.clone(), config.clone()));
        let consensus_collector = Arc::new(CollectorFromConsensus::new(
            "rpc-core <= consensus",
            consensus_notify_channel.receiver(),
            consensus_converter.clone(),
        ));
        let consensus_subscriber =
            Arc::new(Subscriber::new("rpc-core => consensus", consensus_events, consensus_notifier, consensus_notify_listener_id));

        let collectors: Vec<DynCollector<Notification>> = vec![consensus_collector];
        let subscribers = vec![consensus_subscriber];

        // Protocol converter
        let protocol_converter = Arc::new(ProtocolConverter::new(flow_context.clone()));

        // Create the rcp-core notifier
        let notifier =
            Arc::new(Notifier::new(RPC_CORE, EVENT_TYPE_ARRAY[..].into(), collectors, subscribers, subscription_context, 1, policies));

        Self {
            consensus_manager,
            notifier,
            mining_manager,
            flow_context,
            config,
            consensus_converter,
            protocol_converter,
            core,
            processing_counters,
            wrpc_borsh_counters,
            wrpc_json_counters,
            shutdown: SingleTrigger::default(),
            core_shutdown_request: SingleTrigger::default(),
            perf_monitor,
            p2p_tower_counters,
            grpc_tower_counters,
            system_info,
            fee_estimate_cache: ExpiringCache::new(Duration::from_millis(500), Duration::from_millis(1000)),
            fee_estimate_verbose_cache: ExpiringCache::new(Duration::from_millis(500), Duration::from_millis(1000)),
            mining_rule_engine,
            relay_state,
            sync_wave_cache: Arc::new(std::sync::RwLock::new(std::collections::HashMap::new())),
            sync_wave_rate_limiter: Arc::new(SyncWaveRateLimiter::new(SYNC_WAVE_MAX_PER_MINUTE)),
        }
    }


    fn drain_queue(&self, did: &str, limit: usize) -> Vec<RelayEnvelope> {
        let mut out = Vec::new();
        if let Some(mut q) = self.relay_state.queues.get_mut(did) {
            let take = limit.min(q.len());
            for _ in 0..take {
                if let Some(item) = q.pop_front() {
                    out.push(item.envelope);
                }
            }
        }
        let empty = self
            .relay_state
            .queues
            .get(did)
            .map(|q| q.is_empty())
            .unwrap_or(false);
        if empty {
            self.relay_state.queues.remove(did);
        }
        out
    }

    pub fn start_impl(&self) {
        self.notifier().start();
    }

    pub async fn join(&self) -> RpcResult<()> {
        trace!("{} joining notifier", Self::IDENT);
        self.notifier().join().await?;
        Ok(())
    }

    #[inline(always)]
    pub fn notifier(&self) -> Arc<Notifier<Notification, ChannelConnection>> {
        self.notifier.clone()
    }

    #[inline(always)]
    pub fn subscription_context(&self) -> SubscriptionContext {
        self.notifier.subscription_context().clone()
    }

    pub fn core_shutdown_request_listener(&self) -> triggered::Listener {
        self.core_shutdown_request.listener.clone()
    }

    async fn submit_account_transaction_call(
        &self,
        request: SubmitAccountTransactionRequest,
    ) -> RpcResult<SubmitAccountTransactionResponse> {
        // SDK already built the FLASH_V1 payload via
        // buildFlashTransactionHex() (matches FlashTransaction::to_transaction).
        // We just decode hex and embed it. No reconstruction.
        if request.payload_hex.len() % 2 != 0 {
            return Err(RpcError::General(
                "payload_hex must have even length".into(),
            ));
        }

        let mut payload = vec![0u8; request.payload_hex.len() / 2];
        hex_decode(request.payload_hex.as_bytes(), &mut payload)
            .map_err(|_| RpcError::General("Invalid payload_hex".into()))?;

        // Sanity check: FLASH_V1 magic prefix
        if payload.len() < 8 || &payload[..8] != b"FLASH_V1" {
            return Err(RpcError::General(
                "payload missing FLASH_V1 magic prefix".into(),
            ));
        }

        // Build transaction exactly as FlashTransaction::to_transaction does:
        // empty inputs/outputs, native subnetwork, payload carries everything.
        let tx = sahyadri_consensus_core::tx::Transaction::new(
            0,
            vec![],
            vec![],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([0u8; 20]),
            0,
            payload,
        );

        let tx_id = tx.id();

        let session = self.consensus_manager.consensus().session().await;

        match self
            .mining_manager
            .clone()
            .validate_and_insert_transaction(&session, tx, Priority::High, Orphan::Forbidden, RbfPolicy::Forbidden)
            .await
        {
            Ok(_) => Ok(SubmitAccountTransactionResponse { transaction_id: tx_id.to_string(), error: None }),
            Err(e) => Ok(SubmitAccountTransactionResponse { transaction_id: tx_id.to_string(), error: Some(e.to_string()) }),
        }
    }

    async fn submit_salher_transaction_call(
        &self,
        request: SubmitSalherTransactionRequest,
    ) -> RpcResult<SubmitSalherTransactionResponse> {
        // 1. Decode hex → bytes
<<<<<<< Updated upstream
        let mut flash_bytes = vec![0u8; request.flash_hex.len() / 2];
        hex_decode(request.flash_hex.as_bytes(), &mut flash_bytes)
            .map_err(|_| RpcError::General("Invalid flash tx hex".into()))?;

        // 2. Wrap in Transaction envelope (FLASH_V1 payload lives inside)
=======
        let mut flash_bytes = vec![0u8; request.salher_hex.len() / 2];
        hex_decode(request.salher_hex.as_bytes(), &mut flash_bytes).map_err(|_| RpcError::General("Invalid SALHER tx hex".into()))?;

        // 2. Wrap the exact SALHER_TX payload bytes in a Transaction envelope.
>>>>>>> Stashed changes
        let tx = sahyadri_consensus_core::tx::Transaction::new(
            0,
            vec![],
            vec![],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([0; 20]),
            0,
            flash_bytes,
        );

<<<<<<< Updated upstream
        // 3. Sanity: must decode as FlashTransaction
        let _flash_tx = sahyadri_consensus_core::tx::FlashTransaction::from_transaction(&tx)
            .ok_or_else(|| RpcError::General("Invalid FLASH_V1 payload".into()))?;
=======
        // 3. Enforce SALHER_TX payload format (legacy FLASH_V1 and FLASH_STARK rejected)
        if sahyadri_consensus_core::tx::SalherTransaction::from_transaction(&tx).is_none() {
            return Err(RpcError::General("Invalid or legacy payload: node only accepts SALHER_TX".into()));
        }
>>>>>>> Stashed changes

        let tx_id = tx.id();

        let session = self.consensus_manager.consensus().session().await;

        match self
            .mining_manager
            .clone()
            .validate_and_insert_transaction(&session, tx, Priority::High, Orphan::Forbidden, RbfPolicy::Forbidden)
            .await
        {
            Ok(_) => Ok(SubmitSalherTransactionResponse { transaction_id: tx_id.to_string(), error: None }),
            Err(e) => Ok(SubmitSalherTransactionResponse { transaction_id: tx_id.to_string(), error: Some(e.to_string()) }),
        }
    }

    async fn submit_did_create(
        &self,
        request: SubmitDidCreateRequest,
    ) -> RpcResult<SubmitDidCreateResponse> {
        log::debug!("[DID CREATE] Creating DID transaction for did={}", request.did);

        // ──── STEP 1: BUILD + VERIFY SIGNATURE ────
        // Decode pubkey and signature from hex
        let mut pubkey_bytes = vec![0u8; request.public_key_hex.len() / 2];
        faster_hex::hex_decode(request.public_key_hex.as_bytes(), &mut pubkey_bytes)
            .map_err(|_| RpcError::General("Invalid public key hex".into()))?;

        let mut sig_bytes = vec![0u8; request.signature.len() / 2];
        faster_hex::hex_decode(request.signature.as_bytes(), &mut sig_bytes)
            .map_err(|_| RpcError::General("Invalid signature hex".into()))?;

        // Compute binding hash — must match consensus did_binding_hash
        let binding_hex = {
            use sha3::{Digest, Sha3_256};
            let mut out: Vec<u8> = Vec::new();
            // put_str: u32 LE length prefix + bytes
            let put_str = |out: &mut Vec<u8>, s: &str| {
                let b = s.as_bytes();
                out.extend_from_slice(&(b.len() as u32).to_le_bytes());
                out.extend_from_slice(b);
            };
            put_str(&mut out, &request.did);
            put_str(&mut out, &request.sender);
            put_str(&mut out, &request.public_key_hex);
            put_str(&mut out, &request.document);
            out.extend_from_slice(&1u64.to_le_bytes()); // version = 1

            let mut h = Sha3_256::new();
            h.update(b"SAHYADRI_DID_BIND_V1");
            h.update(&out);
            faster_hex::hex_string(&h.finalize())
        };

        // Reconstruct signed message — matches wallet
        let message = format!("did:create:{}:1:{}", request.sender, binding_hex);

        // Verify ML-DSA-65 signature
        let sig = sahyadri_dilithium::DilithiumSignature::from_slice(&sig_bytes);
        let msg_bytes = message.as_bytes();
        let is_valid = sahyadri_dilithium::DilithiumKeyPair::verify(
            &pubkey_bytes,
            &sig,
            msg_bytes,
            b"",
            sahyadri_dilithium::SAHYADRI_MODE,
        );

        if !is_valid {
            log::debug!("[DID CREATE] Signature verification FAILED");
            return Ok(SubmitDidCreateResponse {
                transaction_id: "".to_string(),
                error: Some("Invalid signature — DID create rejected".to_string()),
            });
        }
        log::debug!("[DID CREATE] Signature verified");
        
        // ──── STEP 2: Build payload (raw bytes, no length prefixes for fixed-size fields) ────
        let mut payload = Vec::new();
        payload.extend_from_slice(b"DCRT");
        
        // DID string (length-prefixed)
        let did_bytes = request.did.as_bytes();
        payload.extend_from_slice(&(did_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(did_bytes);
        
        // Public key — RAW 1952 bytes, NO length prefix
        payload.extend_from_slice(&pubkey_bytes);
        
        // Address/sender (length-prefixed)
        let addr_bytes = request.sender.as_bytes();
        payload.extend_from_slice(&(addr_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(addr_bytes);
        
        // Document JSON (length-prefixed)
        let doc_bytes = request.document.as_bytes();
        payload.extend_from_slice(&(doc_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(doc_bytes);
        
        // Timestamp (8 bytes — needed by processor for message reconstruction)
        payload.extend_from_slice(&request.timestamp.to_le_bytes());
        
        // Signature — RAW 3309 bytes, at end, NO length prefix
        payload.extend_from_slice(&sig_bytes);
        
        // Parse sender address → real P2PKH script (mempool requires standard form)
        let sender_address = sahyadri_addresses::Address::try_from(request.sender.as_str())
            .map_err(|_| RpcError::General("Invalid sender address".into()))?;
<<<<<<< Updated upstream
=======
        if sender_address.version != sahyadri_addresses::Version::SignaturelessStark {
            return Ok(SubmitDidCreateResponse {
                transaction_id: String::new(),
                error: Some("Sender must be a Version::SignaturelessStark address".into()),
            });
        }
        let sender_addr32: [u8; 32] = sender_address
            .payload
            .as_slice()
            .try_into()
            .map_err(|_| RpcError::General("Signatureless address payload must be 32 bytes".into()))?;

        let challenge =
            did_stark_challenge_bytes("did:create", &request.did, &request.sender, &request.document, 1, request.timestamp);
        let sender_prefix = sahyadri_addresses::Address::try_from(request.sender.as_str())
            .map(|a| a.prefix.to_string())
            .unwrap_or_else(|_| "csm".to_string());
        let mut net_id_bytes = [0u8; 4];
        <salher::hash_suite::Shake256Suite as salher::hash_suite::HashSuite>::xof(
            &salher::hash_suite::Shake256Suite,
            b"SALHER_NET_ID",
            &[sender_prefix.as_bytes()],
            &mut net_id_bytes,
        );
        let net_id = u32::from_le_bytes(net_id_bytes);
        let Ok(payload) = salher::epoch::SalherEpochPayload::from_bytes(&proof_bytes, true) else {
            return Ok(SubmitDidCreateResponse {
                transaction_id: String::new(),
                error: Some("Malformed SALHER epoch payload".into()),
            });
        };
        let genesis = salher::epoch::AccountEpochState::genesis();
        if salher::epoch::verify_epoch(
            &salher::hash_suite::Shake256Suite,
            net_id,
            salher::params::ActionDomain::DidUpdate,
            &sender_addr32,
            &genesis,
            &challenge,
            &payload,
        )
        .is_err()
        {
            return Ok(SubmitDidCreateResponse {
                transaction_id: String::new(),
                error: Some("SALHER proof verification failed — DID create rejected".into()),
            });
        }

        let mut payload = Vec::new();
        payload.extend_from_slice(b"DCRT_STARK");
        let put_str = |out: &mut Vec<u8>, s: &str| {
            out.extend_from_slice(&(s.len() as u32).to_le_bytes());
            out.extend_from_slice(s.as_bytes());
        };
        put_str(&mut payload, &request.did);
        put_str(&mut payload, &request.sender);
        put_str(&mut payload, &request.document);
        payload.extend_from_slice(&request.timestamp.to_le_bytes());
        payload.extend_from_slice(&(proof_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(&proof_bytes);

>>>>>>> Stashed changes
        let sender_spk = sahyadri_txscript::pay_to_address_script(&sender_address);

        // Create transaction
        let tx = sahyadri_consensus_core::tx::Transaction::new(
            0,
            vec![],
            vec![sahyadri_consensus_core::tx::TransactionOutput {
                value: 0,  // Free DID — no CSM needed
                script_public_key: sender_spk,
            }],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([b'D', b'I', b'D', b'_', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            1000,
            payload,
        );

        let transaction_id = tx.id();
        let session = self.consensus_manager.consensus().unguarded_session();
        self.flow_context.submit_rpc_transaction(&session, tx, Orphan::Forbidden).await.map_err(|err| {
            let err = RpcError::RejectedTransaction(transaction_id, err.to_string());
            debug!("{err}");
            err
        })?;

        Ok(SubmitDidCreateResponse { transaction_id: transaction_id.to_string(), error: None })
    }

    async fn submit_did_update(
        &self,
        request: SubmitDidUpdateRequest,
    ) -> RpcResult<SubmitDidUpdateResponse> {
        log::debug!("[DID UPDATE] Updating DID transaction for did={}", request.did);
        
        let mut payload = Vec::new();
        payload.extend_from_slice(b"DUPD");

        // DID string (length-prefixed — matches parser's rd_str)
        let did_bytes = request.did.as_bytes();
        payload.extend_from_slice(&(did_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(did_bytes);

        // Document (length-prefixed string — matches parser's rd_str).
        // The new public key and purposes are embedded in the document JSON.
        let document = format!(
            r#"{{"publicKey":"{}","purposes":"{}"}}"#,
            json_escape(&request.new_public_key_hex),
            json_escape(&request.purposes)
        );
        let doc_bytes = document.as_bytes();
        payload.extend_from_slice(&(doc_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(doc_bytes);

        // Timestamp (8 bytes LE — parser reads last_u64 from body)
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        payload.extend_from_slice(&timestamp.to_le_bytes());

        // Signature (raw 3309 bytes at end, NO length prefix — matches parser)
        let Some(sig_bytes) = did_sig_bytes(&request.signature) else {
            return Ok(SubmitDidUpdateResponse { transaction_id: String::new(), error: Some("Invalid signature encoding".to_string()) });
        };
        payload.extend_from_slice(&sig_bytes);
        
        // Create transaction
        let tx = sahyadri_consensus_core::tx::Transaction::new(
            0,
            vec![],
            vec![sahyadri_consensus_core::tx::TransactionOutput {
                value: 0,
                script_public_key: sahyadri_consensus_core::tx::ScriptPublicKey::from_vec(0, vec![]),
            }],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([b'D', b'I', b'D', b'_', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            1000,
            payload,
        );
        
        let transaction_id = tx.id();
        let session = self.consensus_manager.consensus().unguarded_session();
        self.flow_context.submit_rpc_transaction(&session, tx, Orphan::Forbidden).await.map_err(|err| {
            let err = RpcError::RejectedTransaction(transaction_id, err.to_string());
            debug!("{err}");
            err
        })?;
        
        Ok(SubmitDidUpdateResponse { transaction_id: transaction_id.to_string(), error: None })
    }

    async fn submit_did_deactivate(
        &self,
        request: SubmitDidDeactivateRequest,
    ) -> RpcResult<SubmitDidDeactivateResponse> {
        log::debug!("[DID DEACTIVATE] Deactivating DID for did={}", request.did);
        
        let mut payload = Vec::new();
        payload.extend_from_slice(b"DDEC");
        
        // DID string
        let did_bytes = request.did.as_bytes();
        payload.extend_from_slice(&(did_bytes.len() as u32).to_le_bytes());
        payload.extend_from_slice(did_bytes);
        
        // Timestamp (8 bytes LE), then the raw signature at the end with no length prefix.
        let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
        payload.extend_from_slice(&timestamp.to_le_bytes());
        let Some(sig_bytes) = did_sig_bytes(&request.signature) else {
            return Ok(SubmitDidDeactivateResponse { transaction_id: String::new(), error: Some("Invalid signature encoding".to_string()) });
        };
        payload.extend_from_slice(&sig_bytes);
        
        // Create transaction
        let tx = sahyadri_consensus_core::tx::Transaction::new(
            0,
            vec![],
            vec![sahyadri_consensus_core::tx::TransactionOutput {
                value: 0,
                script_public_key: sahyadri_consensus_core::tx::ScriptPublicKey::from_vec(0, vec![]),
            }],
            0,
            sahyadri_consensus_core::subnets::SubnetworkId::from_bytes([b'D', b'I', b'D', b'_', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
            1000,
            payload,
        );
        
        let transaction_id = tx.id();
        let session = self.consensus_manager.consensus().unguarded_session();
        self.flow_context.submit_rpc_transaction(&session, tx, Orphan::Forbidden).await.map_err(|err| {
            let err = RpcError::RejectedTransaction(transaction_id, err.to_string());
            debug!("{err}");
            err
        })?;
        
        Ok(SubmitDidDeactivateResponse { transaction_id: transaction_id.to_string(), error: None })
    }

    fn extract_tx_query(&self, filter_transaction_pool: bool, include_orphan_pool: bool) -> RpcResult<TransactionQuery> {
        match (filter_transaction_pool, include_orphan_pool) {
            (true, true) => Ok(TransactionQuery::OrphansOnly),
            (true, false) => Err(RpcError::InconsistentMempoolTxQuery),
            (false, true) => Ok(TransactionQuery::All),
            (false, false) => Ok(TransactionQuery::TransactionsOnly),
        }
    }
}

#[async_trait]
impl RpcApi for RpcCoreService {
    async fn submit_did_create(&self, request: SubmitDidCreateRequest) -> RpcResult<SubmitDidCreateResponse> {
        self.submit_did_create(request).await
    }
    async fn submit_did_update(&self, request: SubmitDidUpdateRequest) -> RpcResult<SubmitDidUpdateResponse> {
        self.submit_did_update(request).await
    }
    async fn submit_did_deactivate(&self, request: SubmitDidDeactivateRequest) -> RpcResult<SubmitDidDeactivateResponse> {
        self.submit_did_deactivate(request).await
    }
    async fn submit_block_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitBlockRequest,
    ) -> RpcResult<SubmitBlockResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();
        let sink_daa_score_timestamp = session.async_get_sink_daa_score_timestamp().await;

        // do not attempt to submit blocks while in unstable ibd state.
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }

        // TODO: consider adding an error field to SubmitBlockReport to document both the report and error fields
        let _is_synced = self.mining_rule_engine.should_mine(sink_daa_score_timestamp);

        // if !self.config.enable_unsynced_mining && !is_synced {
        // error = "Block not submitted - node is not synced"
        //  return Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::IsInIBD) });
        // }

        let try_block: RpcResult<Block> = request.block.try_into();
        if let Err(err) = &try_block {
            trace!("incoming SubmitBlockRequest with block conversion error: {}", err);
            // error = format!("Could not parse block: {0}", err)
            return Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::BlockInvalid) });
        }
        let block = try_block?;
        let hash = block.hash();

        if !request.allow_non_daa_blocks {
            let virtual_daa_score = session.get_virtual_daa_score();

            // A simple heuristic check which signals that the mined block is out of date
            // and should not be accepted unless user explicitly requests.
            let difficulty_window_duration = self.config.difficulty_window_duration_in_block_units();
            if virtual_daa_score > difficulty_window_duration
                && block.header.daa_score < virtual_daa_score - difficulty_window_duration
            {
                // error = format!("Block rejected. Reason: block DAA score {0} is too far behind virtual's DAA score {1}", block.header.daa_score, virtual_daa_score)
                return Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::BlockInvalid) });
            }
        }

        trace!("incoming SubmitBlockRequest for block {}", hash);
        match self.flow_context.submit_rpc_block(&session, block.clone()).await {
            Ok(_) => Ok(SubmitBlockResponse { report: SubmitBlockReport::Success }),
            Err(ProtocolError::RuleError(RuleError::BadMerkleRoot(h1, h2))) => {
                warn!(
                    "The RPC submitted block {} triggered a {} error: {}.
NOTE: This error usually indicates an RPC conversion error between the node and the miner. This is likely to reflect using a NON-SUPPORTED miner.",
                    hash,
                    stringify!(RuleError::BadMerkleRoot),
                    RuleError::BadMerkleRoot(h1, h2)
                );
                if self.config.net.is_mainnet() {
                    warn!("Printing the full block for debug purposes:\n{:?}", block);
                }
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::BlockInvalid) })
            }
            Err(err) => {
                warn!("The RPC submitted block triggered an error: {}\nPrinting the full block for debug purposes:\n{:?}", err, block);
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::BlockInvalid) })
            }
        }
    }

    async fn get_block_proof_call(

        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetBlockProofRequest,
    ) -> RpcResult<GetBlockProofResponse> {
        let session = self.consensus_manager.consensus().session().await;

        let result = session
            .async_get_block_proof(request.block_hash)
            .await
            .map_err(|e| RpcError::General(format!("{e:?}")))?;

        Ok(match result {
            Some(bp) => GetBlockProofResponse {
                block_hash: request.block_hash,
                blue_score: Some(bp.blue_score),
                aggregated_count: Some(bp.aggregated_count),
                proof_bytes: Some(bp.proof_bytes),
            },
            None => GetBlockProofResponse {
                block_hash: request.block_hash,
                blue_score: None,
                aggregated_count: None,
                proof_bytes: None,
            },
        })
    }

    async fn get_block_template_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetBlockTemplateRequest,
    ) -> RpcResult<GetBlockTemplateResponse> {
        trace!("incoming GetBlockTemplate request");

        if *self.config.net == NetworkType::Mainnet && !self.config.enable_mainnet_mining {
            return Err(RpcError::General("Mining on mainnet is not supported for initial Rust versions".to_owned()));
        }

        // Make sure the pay address prefix matches the config network type
        if request.pay_address.prefix != self.config.prefix() {
            return Err(sahyadri_addresses::AddressError::InvalidPrefix(request.pay_address.prefix.to_string()))?;
        }

        // Build block template
        let session = self.consensus_manager.consensus().unguarded_session();

        // do not attempt to mine blocks while in unstable ibd state.
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }
        let script_public_key = sahyadri_txscript::pay_to_address_script(&request.pay_address);
        let extra_data = version().as_bytes().iter().chain(once(&(b'/'))).chain(&request.extra_data).cloned().collect::<Vec<_>>();
        let miner_data: MinerData = MinerData::new(script_public_key, extra_data);
        let block_template = self.mining_manager.clone().get_block_template(&session, miner_data).await?;

        // Check coinbase tx payload length
        if !block_template.block.transactions.is_empty()
            && block_template.block.transactions[COINBASE_TRANSACTION_INDEX].payload.len() > self.config.max_coinbase_payload_len
        {
            return Err(RpcError::CoinbasePayloadLengthAboveMax(self.config.max_coinbase_payload_len));
        }

        Ok(GetBlockTemplateResponse {
            block: block_template.block.into(),
            is_synced: self.mining_rule_engine.should_mine(DaaScoreTimestamp {
                timestamp: block_template.selected_parent_timestamp,
                daa_score: block_template.selected_parent_daa_score,
            }),
        })
    }

    async fn get_current_block_color_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetCurrentBlockColorRequest,
    ) -> RpcResult<GetCurrentBlockColorResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();

        match session.async_get_current_block_color(request.hash).await {
            Some(blue) => Ok(GetCurrentBlockColorResponse { blue }),
            None => Err(RpcError::MergerNotFound(request.hash)),
        }
    }

    async fn get_block_call(&self, _connection: Option<&DynRpcConnection>, request: GetBlockRequest) -> RpcResult<GetBlockResponse> {
        // TODO: test
        let session = self.consensus_manager.consensus().session().await;
        let block = session.async_get_block_even_if_header_only(request.hash).await?;
        Ok(GetBlockResponse {
            block: self
                .consensus_converter
                .get_block(&session, &block, request.include_transactions, request.include_transactions)
                .await?,
        })
    }

    async fn get_blocks_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetBlocksRequest,
    ) -> RpcResult<GetBlocksResponse> {
        // Validate that user didn't set include_transactions without setting include_blocks
        if !request.include_blocks && request.include_transactions {
            return Err(RpcError::InvalidGetBlocksRequest);
        }

        let session = self.consensus_manager.consensus().session().await;

        // If low_hash is empty - use genesis instead.
        let low_hash = match request.low_hash {
            Some(low_hash) => {
                // Make sure low_hash points to an existing and valid block
                session.async_get_sahyadri_consensus_data(low_hash).await?;
                low_hash
            }
            None => self.config.genesis.hash,
        };

        // Get hashes between low_hash and sink
        let sink_hash = session.async_get_sink().await;

        // We use +1 because low_hash is also returned
        // max_blocks MUST be >= mergeset_size_limit + 1
        let max_blocks = self.config.mergeset_size_limit() as usize + 1;
        let (block_hashes, high_hash) = session.async_get_hashes_between(low_hash, sink_hash, max_blocks).await?;

        // If the high hash is equal to sink it means get_hashes_between didn't skip any hashes, and
        // there's space to add the sink anticone, otherwise we cannot add the anticone because
        // there's no guarantee that all of the anticone root ancestors will be present.
        let filtered_sink_anticone = if high_hash == sink_hash {
            // Get the sink anticone and filter out duplicates: remove low_hash and any blocks already in block_hashes
            // This prevents the bug where low_hash appears twice (once at the start and once in sink_anticone)
            let sink_anticone = session.async_get_anticone(sink_hash).await?;
            let mut seen_hashes: std::collections::HashSet<_> = once(low_hash).chain(block_hashes.iter().copied()).collect();
            sink_anticone.into_iter().filter(|hash| seen_hashes.insert(*hash)).collect()
        } else {
            vec![]
        };

        // Prepend low hash to make it inclusive and append the filtered sink anticone
        let block_hashes = once(low_hash).chain(block_hashes).chain(filtered_sink_anticone).collect::<Vec<_>>();
        let blocks = if request.include_blocks {
            let mut blocks = Vec::with_capacity(block_hashes.len());
            for hash in block_hashes.iter().copied() {
                let block = session.async_get_block_even_if_header_only(hash).await?;
                let rpc_block = self
                    .consensus_converter
                    .get_block(&session, &block, request.include_transactions, request.include_transactions)
                    .await?;
                blocks.push(rpc_block)
            }
            blocks
        } else {
            Vec::new()
        };
        Ok(GetBlocksResponse { block_hashes, blocks })
    }

    async fn get_sync_wave_metadata_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetSyncWaveMetadataRequest,
    ) -> RpcResult<GetSyncWaveMetadataResponse> {
        // SyncWave serving exposes the full ledger to any caller. It is
        // disabled by default and must be explicitly opted into via
        // `--unsafe-rpc` so a public-facing node doesn't leak bulk state.
        if !self.config.unsafe_rpc {
            return Err(RpcError::General(
                "sync wave serving disabled; enable with --unsafe-rpc".into(),
            ));
        }
        let block_hash = match request.block_hash {
            Some(h) => h,
            None => {
                let session = self.consensus_manager.consensus().session().await;
                let tips = session.async_get_tips().await;
                *tips.first().ok_or_else(|| RpcError::General("no virtual tips available".into()))?
            }
        };

        let snapshot = self.get_or_export_sync_wave(block_hash).await?;
        let m = &snapshot.metadata;
        Ok(GetSyncWaveMetadataResponse::new(RpcSyncWaveMetadata {
            block_hash: m.block_hash,
            block_height: m.block_height,
            account_root: m.account_root,
            total_smt_nodes: m.total_smt_nodes,
            total_accounts: m.total_accounts,
            total_did_states: m.total_did_states,
            chunk_size: m.chunk_size,
            total_chunks: m.total_chunks,
        }))
    }

    async fn download_sync_wave_chunk_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: DownloadSyncWaveChunkRequest,
    ) -> RpcResult<DownloadSyncWaveChunkResponse> {
        // Same gate as metadata.
        if !self.config.unsafe_rpc {
            return Err(RpcError::General(
                "sync wave serving disabled; enable with --unsafe-rpc".into(),
            ));
        }
        let snapshot = self.get_or_export_sync_wave(request.block_hash).await?;

        let chunk_size = snapshot.metadata.chunk_size as usize;
        let total_chunks = snapshot.metadata.total_chunks;

        if request.chunk_index >= total_chunks {
            return Err(RpcError::General(format!(
                "chunk_index {} out of range (total_chunks = {})",
                request.chunk_index, total_chunks
            )));
        }

        // Concatenate (smt_nodes, account_states, did_states) and slice
        let start = request.chunk_index as usize * chunk_size;
        let total_items = snapshot.smt_nodes.len()
            + snapshot.account_states.len()
            + snapshot.did_states.len();
        let end = (start + chunk_size).min(total_items);

        // Slice smt_nodes first
        let n_smt = snapshot.smt_nodes.len();
        let smt_start = start.min(n_smt);
        let smt_end = end.min(n_smt);

        // Then account_states
        let n_acct = snapshot.account_states.len();
        let acct_start = start.saturating_sub(n_smt).min(n_acct);
        let acct_end = end.saturating_sub(n_smt).min(n_acct);

        // Then did_states
        let n_did = snapshot.did_states.len();
        let did_start = start.saturating_sub(n_smt + n_acct).min(n_did);
        let did_end = end.saturating_sub(n_smt + n_acct).min(n_did);

        let chunk = sahyadri_consensus_core::model::sync_wave::SyncWaveChunkWire {
            chunk_index: request.chunk_index,
            total_chunks,
            smt_nodes: snapshot.smt_nodes[smt_start..smt_end].to_vec(),
            account_states: snapshot.account_states[acct_start..acct_end].to_vec(),
            did_states: snapshot.did_states[did_start..did_end].to_vec(),
        };
        let data = bincode::serialize(&chunk)
            .map_err(|e| RpcError::General(format!("serialize chunk: {e}")))?;

        Ok(DownloadSyncWaveChunkResponse::new(data, request.chunk_index, total_chunks))
    }

    async fn get_info_call(&self, _connection: Option<&DynRpcConnection>, _request: GetInfoRequest) -> RpcResult<GetInfoResponse> {
        Ok(GetInfoResponse {
            p2p_id: self.flow_context.node_id.to_string(),
            mempool_size: self.mining_manager.transaction_count_sample(TransactionQuery::TransactionsOnly),
            server_version: version().to_string(),
            is_registry_unit_indexed: false,  // SAHYADRI: REGISTRY_UNIT index disabled
            is_synced: true,

            has_notify_command: true,
            has_message_id: true,
        })
    }

    async fn get_mempool_entry_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetMempoolEntryRequest,
    ) -> RpcResult<GetMempoolEntryResponse> {
        let query = self.extract_tx_query(request.filter_transaction_pool, request.include_orphan_pool)?;
        let Some(transaction) = self.mining_manager.clone().get_transaction(request.transaction_id, query).await else {
            return Err(RpcError::TransactionNotFound(request.transaction_id));
        };
        let session = self.consensus_manager.consensus().unguarded_session();
        Ok(GetMempoolEntryResponse::new(self.consensus_converter.get_mempool_entry(&session, &transaction)))
    }

    async fn get_mempool_entries_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetMempoolEntriesRequest,
    ) -> RpcResult<GetMempoolEntriesResponse> {
        let query = self.extract_tx_query(request.filter_transaction_pool, request.include_orphan_pool)?;
        let session = self.consensus_manager.consensus().unguarded_session();
        let (transactions, orphans) = self.mining_manager.clone().get_all_transactions(query).await;
        let mempool_entries = transactions
            .iter()
            .chain(orphans.iter())
            .map(|transaction| self.consensus_converter.get_mempool_entry(&session, transaction))
            .collect();
        Ok(GetMempoolEntriesResponse::new(mempool_entries))
    }

    async fn get_mempool_entries_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetMempoolEntriesByAddressesRequest,
    ) -> RpcResult<GetMempoolEntriesByAddressesResponse> {
        let query = self.extract_tx_query(request.filter_transaction_pool, request.include_orphan_pool)?;
        let session = self.consensus_manager.consensus().unguarded_session();
        let script_public_keys = request.addresses.iter().map(pay_to_address_script).collect();
        let grouped_txs = self.mining_manager.clone().get_transactions_by_addresses(script_public_keys, query).await;
        let mempool_entries = grouped_txs
            .owners
            .iter()
            .map(|(script_public_key, owner_transactions)| {
                let address = extract_script_pub_key_address(script_public_key, self.config.prefix())
                    .expect("script public key is convertible into an address");
                self.consensus_converter.get_mempool_entries_by_address(
                    &session,
                    address,
                    owner_transactions,
                    &grouped_txs.transactions,
                )
            })
            .collect();
        Ok(GetMempoolEntriesByAddressesResponse::new(mempool_entries))
    }

    async fn submit_account_transaction(
        &self,
        request: SubmitAccountTransactionRequest,
    ) -> RpcResult<SubmitAccountTransactionResponse> {
        self.submit_account_transaction_call(request).await
    }

    async fn get_account_proof(
        &self,
        address: RpcAddress,
        block_hash: Option<RpcHash>,
    ) -> RpcResult<GetAccountProofResponse> {
        self.get_account_proof_call(None, GetAccountProofRequest::new(address, block_hash)).await
    }

    async fn get_account_proof_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetAccountProofRequest,
    ) -> RpcResult<GetAccountProofResponse> {
        let session = self.consensus_manager.consensus().session().await;
        let block_hash = match request.block_hash {
            Some(h) => h,
            None => {
                let tips = session.async_get_tips().await;
                *tips.first().ok_or_else(|| RpcError::General("no virtual tips available".into()))?
            }
        };
        let spk = sahyadri_txscript::pay_to_address_script(&request.address);
        let proof = session
            .async_get_account_proof(spk, block_hash)
            .await
            .map_err(|e| RpcError::General(format!("{e:?}")))?;
        Ok(GetAccountProofResponse::new(proof.into()))
    }

    async fn get_chain_proof_call(

        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetChainProofRequest,
    ) -> RpcResult<GetChainProofResponse> {
        let block_hash: sahyadri_hashes::Hash = request.block_hash;

        let session = self.consensus_manager.consensus().session().await;

        let proof = session
            .async_get_chain_proof(block_hash)
            .await
            .map_err(|e| RpcError::General(format!("get_chain_proof: {e:?}")))?;

        match proof {

            Some(dto) => Ok(GetChainProofResponse {
                block_hash: RpcHash::from(dto.block_hash),
                proof_bytes: dto.proof_bytes,
                chain_depth: dto.chain_depth,
                chain_commitment: RpcHash::from(dto.chain_commitment),
                proof_pending: dto.proof_pending,
            }),
            None => Err(RpcError::NotFound),
        }
    }

    async fn submit_account_transaction_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitAccountTransactionRequest,
    ) -> RpcResult<SubmitAccountTransactionResponse> {
        self.submit_account_transaction(request).await
    }

<<<<<<< Updated upstream

    async fn submit_flash_transaction(
        &self,
        request: SubmitFlashTransactionRequest,
    ) -> RpcResult<SubmitFlashTransactionResponse> {
        self.submit_flash_transaction_call(request).await
=======
    async fn submit_salher_transaction(&self, request: SubmitSalherTransactionRequest) -> RpcResult<SubmitSalherTransactionResponse> {
        self.submit_salher_transaction_call(request).await
>>>>>>> Stashed changes
    }

    async fn submit_salher_transaction_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitSalherTransactionRequest,
    ) -> RpcResult<SubmitSalherTransactionResponse> {
        self.submit_salher_transaction(request).await
    }

    async fn submit_did_create_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitDidCreateRequest,
    ) -> RpcResult<SubmitDidCreateResponse> {
        self.submit_did_create(request).await
    }

    async fn submit_did_update_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitDidUpdateRequest,
    ) -> RpcResult<SubmitDidUpdateResponse> {
        self.submit_did_update(request).await
    }

    async fn submit_did_deactivate_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitDidDeactivateRequest,
    ) -> RpcResult<SubmitDidDeactivateResponse> {
        self.submit_did_deactivate(request).await
    }
    async fn submit_transaction_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitTransactionRequest,
    ) -> RpcResult<SubmitTransactionResponse> {
        let allow_orphan = self.config.unsafe_rpc && request.allow_orphan;
        if !self.config.unsafe_rpc && request.allow_orphan {
            debug!(
                "SubmitTransaction RPC command called with AllowOrphan enabled while node in safe RPC mode -- switching to ForbidOrphan."
            );
        }

        let transaction: Transaction = request.transaction.try_into()?;
        let transaction_id = transaction.id();
        let session = self.consensus_manager.consensus().unguarded_session();
        let orphan = match allow_orphan {
            true => Orphan::Allowed,
            false => Orphan::Forbidden,
        };
        self.flow_context.submit_rpc_transaction(&session, transaction, orphan).await.map_err(|err| {
            let err = RpcError::RejectedTransaction(transaction_id, err.to_string());
            debug!("{err}");
            err
        })?;
        Ok(SubmitTransactionResponse::new(transaction_id))
    }

    async fn submit_transaction_replacement_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: SubmitTransactionReplacementRequest,
    ) -> RpcResult<SubmitTransactionReplacementResponse> {
        let transaction: Transaction = request.transaction.try_into()?;
        let transaction_id = transaction.id();
        let session = self.consensus_manager.consensus().unguarded_session();
        let replaced_transaction =
            self.flow_context.submit_rpc_transaction_replacement(&session, transaction).await.map_err(|err| {
                let err = RpcError::RejectedTransaction(transaction_id, err.to_string());
                debug!("{err}");
                err
            })?;
        Ok(SubmitTransactionReplacementResponse::new(transaction_id, (&*replaced_transaction).into()))
    }

    async fn get_current_network_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetCurrentNetworkRequest,
    ) -> RpcResult<GetCurrentNetworkResponse> {
        Ok(GetCurrentNetworkResponse::new(*self.config.net))
    }

    async fn get_subnetwork_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetSubnetworkRequest,
    ) -> RpcResult<GetSubnetworkResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sink_call(&self, _connection: Option<&DynRpcConnection>, _: GetSinkRequest) -> RpcResult<GetSinkResponse> {
        Ok(GetSinkResponse::new(self.consensus_manager.consensus().unguarded_session().async_get_sink().await))
    }

    async fn get_sink_blue_score_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetSinkBlueScoreRequest,
    ) -> RpcResult<GetSinkBlueScoreResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();
        Ok(GetSinkBlueScoreResponse::new(session.async_get_sahyadri_consensus_data(session.async_get_sink().await).await?.blue_score))
    }

    async fn get_virtual_chain_from_block_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetVirtualChainFromBlockRequest,
    ) -> RpcResult<GetVirtualChainFromBlockResponse> {
        let session = self.consensus_manager.consensus().session().await;

        // This RPC call attempts to retrieve transactions on route from the block to the virtual
        // These transactions may not be present during a transitional state where the sink is missing a block body
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }
        // batch_size is set to 10 times the mergeset_size_limit.
        // this means batch_size is 2480 on 10 bps, and 1800 on mainnet.
        // this bounds by number of merged blocks, if include_accepted_transactions = true
        // else it returns the batch_size amount on pure chain blocks.
        // Note: batch_size does not bound removed chain blocks, only added chain blocks.
        let batch_size = (self.config.mergeset_size_limit() * 10) as usize;
        let mut virtual_chain_batch = session.async_get_virtual_chain_from_block(request.start_hash, Some(batch_size)).await?;

        if let Some(min_confirmation_count) = request.min_confirmation_count
            && min_confirmation_count > 0
        {
            let sink_blue_score = session.async_get_sink_blue_score().await;

            while !virtual_chain_batch.added.is_empty() {
                let vc_last_accepted_block_hash = virtual_chain_batch.added.last().unwrap();
                let vc_last_accepted_block = session.async_get_block(*vc_last_accepted_block_hash).await?;

                let distance = sink_blue_score.saturating_sub(vc_last_accepted_block.header.blue_score);

                if distance > min_confirmation_count {
                    break;
                }

                virtual_chain_batch.added.pop();
            }
        }

        let accepted_transaction_ids = if request.include_accepted_transaction_ids {
            let accepted_transaction_ids = self
                .consensus_converter
                .get_virtual_chain_accepted_transaction_ids(&session, &virtual_chain_batch, Some(batch_size))
                .await?;
            // bound added to the length of the accepted transaction ids, which is bounded by merged blocks
            virtual_chain_batch.added.truncate(accepted_transaction_ids.len());
            accepted_transaction_ids
        } else {
            vec![]
        };
        Ok(GetVirtualChainFromBlockResponse::new(virtual_chain_batch.removed, virtual_chain_batch.added, accepted_transaction_ids))
    }

    async fn get_block_count_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetBlockCountRequest,
    ) -> RpcResult<GetBlockCountResponse> {
        Ok(self.consensus_manager.consensus().unguarded_session().async_estimate_block_count().await)
    }

    async fn get_registry_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetRegistryByAddressesRequest,
    ) -> RpcResult<GetRegistryByAddressesResponse> {
        // SAHYADRI: REGISTRY_UNIT index disabled. This endpoint is preserved as a
        // compatibility shim for legacy wallets — it presents each account's
        // balance as a single synthetic REGISTRY_UNIT entry so that existing wallet
        // code continues to work while the network transitions to the pure
        // account model. Real REGISTRY_UNIT tracking is not performed.
        let session = self.consensus_manager.consensus().unguarded_session();
        let mut entries = vec![];

        for address in request.addresses {
            let balance = session.get_account_balance(&address).unwrap_or(0);

            if balance > 0 {
                let script_public_key = sahyadri_txscript::pay_to_address_script(&address);

                let outpoint = sahyadri_rpc_core::RpcRegistryRef { transaction_id: Default::default(), index: 0 };

                let registry_unit_entry =
                    sahyadri_rpc_core::RpcRegistryUnit { amount: balance, script_public_key, block_daa_score: 0, is_coinbase: false };

                entries.push(sahyadri_rpc_core::RpcRegistryByAddressesEntry { address: Some(address.clone()), outpoint, registry_unit_entry });
            }
        }

        Ok(GetRegistryByAddressesResponse::new(entries))
    }

    async fn get_balance_by_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetBalanceByAddressRequest,
    ) -> RpcResult<GetBalanceByAddressResponse> {
        let address = request.address;
        let session = self.consensus_manager.consensus().unguarded_session();
        let real_balance = session.get_account_balance(&address).unwrap_or(0);
        println!("WALLET CHECK: Address {} asked for balance, DB returned: {}", address, real_balance);

        Ok(GetBalanceByAddressResponse::new(real_balance))
    }

    async fn get_daa_score_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetDaaScoreRequest,
    ) -> RpcResult<GetDaaScoreResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();
        let daa_score = session.get_virtual_daa_score();
        Ok(GetDaaScoreResponse::new(daa_score))
    }

    async fn resolve_did_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: ResolveDidRequest,
    ) -> RpcResult<ResolveDidResponse> {
        log::debug!("[RESOLVE DID] Looking up: {}", request.did);

        // Normalize: extract address from DID
        let address_str = if request.did.starts_with("did:sahyadri:") {
            request.did.strip_prefix("did:sahyadri:").unwrap_or("")
        } else {
            request.did.as_str()
        };

        if address_str.is_empty() {
            return Ok(ResolveDidResponse {
                found: false,
                active: false,
                did: Some(request.did.clone()),
                document: None,
                public_key: None,
                csm_address: None,
                version: None,
                created_at: None,
                error: Some("Invalid DID format".to_string()),
            });
        }

        let session = self.consensus_manager.consensus().unguarded_session();

        // Sync call — no .await, returns Option<DidDocumentDto>
        match session.get_did_document(&request.did) {
            Some(doc) => Ok(ResolveDidResponse {
                found: true,
                active: doc.active,
                did: Some(doc.did.clone()),
                document: Some(doc.document.clone()),
                public_key: Some(doc.public_key.clone()),
                csm_address: Some(doc.csm_address.clone()),
                version: Some(doc.version),
                created_at: Some(doc.created_at),
                error: None,
            }),
            None => Ok(ResolveDidResponse {
                found: false,
                active: false,
                did: Some(request.did.clone()),
                document: None,
                public_key: None,
                csm_address: None,
                version: None,
                created_at: None,
                error: Some("DID not found".to_string()),
            }),
        }
    }

    async fn resolve_did_by_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: ResolveDidByAddressRequest,
    ) -> RpcResult<ResolveDidByAddressResponse> {
        log::debug!("[RESOLVE BY ADDRESS] Looking up: {}", request.address);

        let session = self.consensus_manager.consensus().unguarded_session();

        match session.get_did_by_address(&request.address) {
            Some(doc) => Ok(ResolveDidByAddressResponse {
                found: true,
                did: Some(doc.did),
                document: Some(doc.document),
                error: None,
            }),
            None => Ok(ResolveDidByAddressResponse {
                found: false,
                did: None,
                document: None,
                error: Some("DID not found for address".to_string()),
            }),
        }
    }


    async fn relay_subscribe_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelaySubscribeRequest,
    ) -> RpcResult<RelaySubscribeResponse> {
        self.relay_state.clone().ensure_cleanup_task();
        let conn_id = match connection {
            Some(c) => c.id(),
            None => {
                return Ok(RelaySubscribeResponse {
                    subscribed: false,
                    pending: Vec::new(),
                    error: Some("relay_subscribe requires an active connection".to_string()),
                });
            }
        };

        if request.did.is_empty() {
            return Ok(RelaySubscribeResponse {
                subscribed: false,
                pending: Vec::new(),
                error: Some("did required".to_string()),
            });
        }

        // Verify DID ownership via ML-DSA-65 signature proof.
        if !self.verify_did_proof(&request.did, &request.proof, request.timestamp) {
            return Ok(RelaySubscribeResponse {
                subscribed: false,
                pending: Vec::new(),
                error: Some("DID ownership proof required (sign did||timestamp with your DID key)".to_string()),
            });
        }

        // Prevent session hijacking: if the DID already has an active session
        // bound to a different connection, reject the new subscriber.
        if let Some(existing) = self.relay_state.sessions.get(&request.did) {
            if existing.conn_id != conn_id
                && Instant::now().duration_since(existing.last_seen) < Duration::from_secs(90)
            {
                return Ok(RelaySubscribeResponse {
                    subscribed: false,
                    pending: Vec::new(),
                    error: Some("did already subscribed on another connection".to_string()),
                });
            }
        }

        // Enforce global queue cap.
        if self.relay_state.queues.len() >= self.relay_state.max_total_queues
            && !self.relay_state.queues.contains_key(&request.did)
        {
            return Ok(RelaySubscribeResponse {
                subscribed: false,
                pending: Vec::new(),
                error: Some("relay queue capacity reached".to_string()),
            });
        }

        self.relay_state.sessions.insert(
            request.did.clone(),
            SessionInfo { conn_id, last_seen: Instant::now() },
        );

        // Do not drain the queue on subscribe. The subscriber must call
        // relay_poll, which enforces connection ownership, to retrieve messages.
        Ok(RelaySubscribeResponse {
            subscribed: true,
            pending: Vec::new(),
            error: None,
        })
    }

    async fn relay_send_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelaySendRequest,
    ) -> RpcResult<RelaySendResponse> {
        self.relay_state.clone().ensure_cleanup_task();
        let conn_id = match connection.map(|c| c.id()) {
            Some(id) => id,
            None => {
                return Ok(RelaySendResponse {
                    status: "error".to_string(),
                    error: Some("relay_send requires an active connection".to_string()),
                });
            }
        };
        // Verify sender ownership: the `from` DID must have an active session
        // bound to this connection.
        let sender_ok = {
            if let Some(mut s) = self.relay_state.sessions.get_mut(&request.from) {
                if s.conn_id == conn_id {
                    s.last_seen = Instant::now();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if !sender_ok {
            return Ok(RelaySendResponse {
                status: "error".to_string(),
                error: Some("sender is not subscribed with this connection".to_string()),
            });
        }

        if request.to.is_empty() || request.id.is_empty() {
            return Ok(RelaySendResponse {
                status: "error".to_string(),
                error: Some("to and id are required".to_string()),
            });
        }

        if request.envelope.len() > self.relay_state.max_envelope_bytes {
            return Ok(RelaySendResponse {
                status: "error".to_string(),
                error: Some(format!(
                    "envelope exceeds {} bytes",
                    self.relay_state.max_envelope_bytes
                )),
            });
        }

        let envelope = RelayEnvelope {
            id: request.id,
            from: request.from.clone(),
            to: request.to.clone(),
            envelope: request.envelope,
            timestamp: request.timestamp,
        };

        let recipient_online = self.relay_state.sessions.contains_key(&request.to);
        let max = self.relay_state.max_per_did;

        {
            // Enforce global envelope cap before inserting.
            let total: usize = self.relay_state.queues.iter().map(|q| q.len()).sum();
            if total >= self.relay_state.max_total_envelopes {
                return Ok(RelaySendResponse {
                    status: "error".to_string(),
                    error: Some("relay global envelope capacity reached".to_string()),
                });
            }
            let mut entry = self
                .relay_state
                .queues
                .entry(request.to.clone())
                .or_insert_with(VecDeque::new);
            // Reject new envelopes when the per-DID queue is full instead of
            // evicting existing (potentially legitimate) messages.
            if entry.len() >= max {
                return Ok(RelaySendResponse {
                    status: "error".to_string(),
                    error: Some(format!("recipient queue is full (max {})", max)),
                });
            }
            entry.push_back(QueuedEnvelope {
                envelope,
                enqueued_at: Instant::now(),
            });
        }

        Ok(RelaySendResponse {
            status: if recipient_online {
                "delivered".to_string()
            } else {
                "queued".to_string()
            },
            error: None,
        })
    }

    async fn relay_poll_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelayPollRequest,
    ) -> RpcResult<RelayPollResponse> {
        self.relay_state.clone().ensure_cleanup_task();

        let conn_id = match connection.map(|c| c.id()) {
            Some(id) => id,
            None => {
                return Ok(RelayPollResponse {
                    envelopes: Vec::new(),
                    remaining: 0,
                    error: Some("relay_poll requires an active connection".to_string()),
                });
            }
        };

        if request.did.is_empty() {
            return Ok(RelayPollResponse {
                envelopes: Vec::new(),
                remaining: 0,
                error: Some("did required".to_string()),
            });
        }

        // Verify DID ownership via ML-DSA-65 signature proof.
        if !self.verify_did_proof(&request.did, &request.proof, request.timestamp) {
            return Ok(RelayPollResponse {
                envelopes: Vec::new(),
                remaining: 0,
                error: Some("DID ownership proof required".to_string()),
            });
        }

        // Verify ownership: the caller's connection must match the session
        // bound to this DID.
        let owns_session = {
            if let Some(mut s) = self.relay_state.sessions.get_mut(&request.did) {
                if s.conn_id == conn_id {
                    s.last_seen = Instant::now();
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if !owns_session {
            return Ok(RelayPollResponse {
                envelopes: Vec::new(),
                remaining: 0,
                error: Some("did is not subscribed with this connection".to_string()),
            });
        }

        let limit = request.limit.clamp(1, 200) as usize;
        let envelopes = self.drain_queue(&request.did, limit);

        let remaining = self
            .relay_state
            .queues
            .get(&request.did)
            .map(|q| q.len() as u32)
            .unwrap_or(0);

        Ok(RelayPollResponse {
            envelopes,
            remaining,
            error: None,
        })
    }

    async fn relay_presence_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: RelayPresenceRequest,
    ) -> RpcResult<RelayPresenceResponse> {
        self.relay_state.clone().ensure_cleanup_task();
        let now = Instant::now();
        let stale = Duration::from_secs(90);
        let mut statuses = HashMap::new();
        for did in request.dids {
            let online = self
                .relay_state
                .sessions
                .get(&did)
                .map(|s| now.duration_since(s.last_seen) < stale)
                .unwrap_or(false);
            statuses.insert(did, online);
        }
        Ok(RelayPresenceResponse { statuses })
    }

    async fn get_balances_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetBalancesByAddressesRequest,
    ) -> RpcResult<GetBalancesByAddressesResponse> {
        // if !self.config.registry_unitindex {
        //  return Err(RpcError::NoRegistryUnitIndex);
        // }
        let session = self.consensus_manager.consensus().unguarded_session();

        // do not retrieve registry_unit balances while in unstable ibd state.
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }
        // SAHYADRI: REGISTRY_UNIT index retired — pull each address's balance directly
        // from the account store via the consensus session.
        let entries = request
            .addresses
            .iter()
            .map(|address| {
                let balance = session.get_account_balance(address);
                RpcBalancesByAddressesEntry { address: address.to_owned(), balance }
            })
            .collect();
        Ok(GetBalancesByAddressesResponse::new(entries))
    }

    async fn get_coin_supply_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetCoinSupplyRequest,
    ) -> RpcResult<GetCoinSupplyResponse> {
        // if !self.config.registry_unitindex {
        //  return Err(RpcError::NoRegistryUnitIndex);
        // }
        let session = self.consensus_manager.consensus().unguarded_session();

        // do not retrieve supply balances while in unstable ibd state.
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }
        // SAHYADRI: REGISTRY_UNIT index disabled — supply from treasury/emission model (TODO)
        Ok(GetCoinSupplyResponse::new(MAX_KANA, 0u64))
    }

    async fn get_daa_score_timestamp_estimate_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetDaaScoreTimestampEstimateRequest,
    ) -> RpcResult<GetDaaScoreTimestampEstimateResponse> {
        let session = self.consensus_manager.consensus().session().await;
        // TODO: cache samples based on sufficient recency of the data and append sink data
        let mut headers = session.async_get_chain_block_samples().await;
        let mut requested_daa_scores = request.daa_scores.clone();
        let mut daa_score_timestamp_map = HashMap::<u64, u64>::new();

        headers.reverse();
        requested_daa_scores.sort_by(|a, b| b.cmp(a));

        let mut header_idx = 0;
        let mut req_idx = 0;

        // TODO (relaxed; post-HF): the below interpolation should remain valid also after the hardfork as long
        // as the two pruning points used are both either from before activation or after. The only exception are
        // the two pruning points before and after activation. However this inaccuracy can be considered negligible.
        // Alternatively, we can remedy this post the HF by manually adding a (DAA score, timestamp) point from the
        // moment of activation.

        // Loop runs at O(n + m) where n = # pp headers, m = # requested daa_scores
        // Loop will always end because in the worst case the last header with daa_score = 0 (the genesis)
        // will cause every remaining requested daa_score to be "found in range"
        //
        // TODO: optimize using binary search over the samples to obtain O(m log n) complexity (which is an improvement assuming m << n)
        while header_idx < headers.len() && req_idx < request.daa_scores.len() {
            let header = headers.get(header_idx).unwrap();
            let curr_daa_score = requested_daa_scores[req_idx];

            // Found daa_score in range
            if header.daa_score <= curr_daa_score {
                // For daa_score later than the last header, we estimate in milliseconds based on the difference
                let time_adjustment = if header_idx == 0 {
                    // estimate milliseconds = (daa_score * target_time_per_block)
                    (curr_daa_score - header.daa_score).saturating_mul(self.config.target_time_per_block())
                } else {
                    // "next" header is the one that we processed last iteration
                    let next_header = &headers[header_idx - 1];
                    // Unlike DAA scores which are monotonic (over the selected chain), timestamps are not strictly monotonic, so we avoid assuming so
                    let time_between_headers = next_header.timestamp.saturating_sub(header.timestamp);
                    let score_between_query_and_header = (curr_daa_score - header.daa_score) as f64;
                    let score_between_headers = (next_header.daa_score - header.daa_score) as f64;
                    // Interpolate the timestamp delta using the estimated fraction based on DAA scores
                    ((time_between_headers as f64) * (score_between_query_and_header / score_between_headers)) as u64
                };

                let daa_score_timestamp = header.timestamp.saturating_add(time_adjustment);
                daa_score_timestamp_map.insert(curr_daa_score, daa_score_timestamp);

                // Process the next daa score that's <= than current one (at earlier idx)
                req_idx += 1;
            } else {
                header_idx += 1;
            }
        }

        // Note: it is safe to assume all entries exist in the map since the first sampled header is expected to have daa_score=0
        let timestamps = request.daa_scores.iter().map(|curr_daa_score| daa_score_timestamp_map[curr_daa_score]).collect();

        Ok(GetDaaScoreTimestampEstimateResponse::new(timestamps))
    }

    async fn get_fee_estimate_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetFeeEstimateRequest,
    ) -> RpcResult<GetFeeEstimateResponse> {
        let mining_manager = self.mining_manager.clone();
        let estimate =
            self.fee_estimate_cache.get(async move { mining_manager.get_realtime_feerate_estimations().await.into_rpc() }).await;
        Ok(GetFeeEstimateResponse { estimate })
    }

    async fn get_fee_estimate_experimental_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetFeeEstimateExperimentalRequest,
    ) -> RpcResult<GetFeeEstimateExperimentalResponse> {
        if request.verbose {
            let mining_manager = self.mining_manager.clone();
            let consensus_manager = self.consensus_manager.clone();
            let prefix = self.config.prefix();

            let response = self
                .fee_estimate_verbose_cache
                .get(async move {
                    let session = consensus_manager.consensus().unguarded_session();
                    mining_manager.get_realtime_feerate_estimations_verbose(&session, prefix).await.map(FeeEstimateVerbose::into_rpc)
                })
                .await?;
            Ok(response)
        } else {
            let estimate = self.get_fee_estimate_call(connection, GetFeeEstimateRequest {}).await?.estimate;
            Ok(GetFeeEstimateExperimentalResponse { estimate, verbose: None })
        }
    }

    async fn get_registry_unit_return_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetRegistryUnitReturnAddressRequest,
    ) -> RpcResult<GetRegistryUnitReturnAddressResponse> {
        let session = self.consensus_manager.consensus().session().await;

        // do not retrieve registry_units while in unstable ibd state.
        if session.async_is_consensus_in_transitional_ibd_state().await {
            return Err(RpcError::ConsensusInTransitionalIbdState);
        }

        match session
            .async_get_transactions_by_accepting_daa_score(
                request.accepting_block_daa_score,
                Some(vec![request.txid]),
                TransactionType::SignableTransaction,
            )
            .await?
        {
            TransactionQueryResult::SignableTransaction(txs) => {
                if txs.is_empty() {
                    return Err(RpcError::General("account-model: registry_unit return address unavailable".to_string()));
                };

                if txs[0].tx.inputs.is_empty() || txs[0].entries.is_empty() {
                    return Err(RpcError::General("account-model: coinbase tx has no registry_unit return address".to_string()));
                }

                if let Some(registry_unit_entry) = &txs[0].entries[0] {
                    if let Ok(address) = extract_script_pub_key_address(&registry_unit_entry.script_public_key, self.config.prefix()) {
                        Ok(GetRegistryUnitReturnAddressResponse { return_address: address })
                    } else {
                        Err(RpcError::General("account-model: non-standard tx".to_string()))
                    }
                } else {
                    Err(RpcError::General("account-model: registry_unit entry not available".to_string()))
                }
            }
            TransactionQueryResult::Transaction(_) => Err(RpcError::General("account-model: registry_unit return address unavailable".to_string())),
        }
    }

    async fn ping_call(&self, _connection: Option<&DynRpcConnection>, _: PingRequest) -> RpcResult<PingResponse> {
        Ok(PingResponse {})
    }

    async fn get_headers_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetHeadersRequest,
    ) -> RpcResult<GetHeadersResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sahyadri_dag_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetSahyadriDagInfoRequest,
    ) -> RpcResult<GetSahyadriDagInfoResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();
        let (consensus_stats, tips, pruning_point, sink) =
            join!(session.async_get_stats(), session.async_get_tips(), session.async_pruning_point(), session.async_get_sink());
        Ok(GetSahyadriDagInfoResponse::new(
            self.config.net,
            consensus_stats.block_counts.block_count,
            consensus_stats.block_counts.header_count,
            tips,
            self.consensus_converter.get_difficulty_ratio(consensus_stats.virtual_stats.bits),
            consensus_stats.virtual_stats.past_median_time,
            session.get_virtual_parents().into_iter().collect::<Vec<_>>(),
            pruning_point,
            consensus_stats.virtual_stats.daa_score,
            sink,
        ))
    }

    async fn estimate_network_hashes_per_second_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: EstimateNetworkHashesPerSecondRequest,
    ) -> RpcResult<EstimateNetworkHashesPerSecondResponse> {
        if !self.config.unsafe_rpc && request.window_size > MAX_SAFE_WINDOW_SIZE {
            return Err(RpcError::WindowSizeExceedingMaximum(request.window_size, MAX_SAFE_WINDOW_SIZE));
        }
        if request.window_size as u64 > self.config.pruning_depth() {
            return Err(RpcError::WindowSizeExceedingPruningDepth(request.window_size, self.config.pruning_depth()));
        }

        // In the previous golang implementation the convention for virtual was the following const.
        // In the current implementation, consensus behaves the same when it gets a None instead.
        const LEGACY_VIRTUAL: sahyadri_hashes::Hash = sahyadri_hashes::Hash::from_bytes([0xff; sahyadri_hashes::HASH_SIZE]);
        let mut start_hash = request.start_hash;
        if let Some(start) = start_hash
            && start == LEGACY_VIRTUAL
        {
            start_hash = None;
        }

        Ok(EstimateNetworkHashesPerSecondResponse::new(
            self.consensus_manager
                .consensus()
                .session()
                .await
                .async_estimate_network_hashes_per_second(start_hash, request.window_size as usize)
                .await?,
        ))
    }

    async fn add_peer_call(&self, _connection: Option<&DynRpcConnection>, request: AddPeerRequest) -> RpcResult<AddPeerResponse> {
        if !self.config.unsafe_rpc {
            warn!("AddPeer RPC command called while node in safe RPC mode -- ignoring.");
            return Err(RpcError::UnavailableInSafeMode);
        }
        let peer_address = request.peer_address.normalize(self.config.net.default_p2p_port());
        if let Some(connection_manager) = self.flow_context.connection_manager() {
            connection_manager.add_connection_request(peer_address.into(), request.is_permanent).await;
        } else {
            return Err(RpcError::NoConnectionManager);
        }
        Ok(AddPeerResponse {})
    }

    async fn get_peer_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetPeerAddressesRequest,
    ) -> RpcResult<GetPeerAddressesResponse> {
        let address_manager = self.flow_context.address_manager.lock();
        Ok(GetPeerAddressesResponse::new(address_manager.get_all_addresses(), address_manager.get_all_banned_addresses()))
    }

    async fn ban_call(&self, _connection: Option<&DynRpcConnection>, request: BanRequest) -> RpcResult<BanResponse> {
        if !self.config.unsafe_rpc {
            warn!("Ban RPC command called while node in safe RPC mode -- ignoring.");
            return Err(RpcError::UnavailableInSafeMode);
        }
        if let Some(connection_manager) = self.flow_context.connection_manager() {
            let ip = request.ip.into();
            if connection_manager.ip_has_permanent_connection(ip).await {
                return Err(RpcError::IpHasPermanentConnection(request.ip));
            }
            connection_manager.ban(ip).await;
        } else {
            return Err(RpcError::NoConnectionManager);
        }
        Ok(BanResponse {})
    }

    async fn unban_call(&self, _connection: Option<&DynRpcConnection>, request: UnbanRequest) -> RpcResult<UnbanResponse> {
        if !self.config.unsafe_rpc {
            warn!("Unban RPC command called while node in safe RPC mode -- ignoring.");
            return Err(RpcError::UnavailableInSafeMode);
        }
        let mut address_manager = self.flow_context.address_manager.lock();
        if address_manager.is_banned(request.ip) {
            address_manager.unban(request.ip)
        } else {
            return Err(RpcError::IpIsNotBanned(request.ip));
        }
        Ok(UnbanResponse {})
    }

    async fn get_connected_peer_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _: GetConnectedPeerInfoRequest,
    ) -> RpcResult<GetConnectedPeerInfoResponse> {
        let peers = self.flow_context.hub().active_peers();
        let peer_info = self.protocol_converter.get_peers_info(&peers);
        Ok(GetConnectedPeerInfoResponse::new(peer_info))
    }

    async fn shutdown_call(&self, _connection: Option<&DynRpcConnection>, _: ShutdownRequest) -> RpcResult<ShutdownResponse> {
        if !self.config.unsafe_rpc {
            warn!("Shutdown RPC command called while node in safe RPC mode -- ignoring.");
            return Err(RpcError::UnavailableInSafeMode);
        }
        warn!("Shutdown RPC command was called, shutting down in 1 second...");

        // Signal the shutdown request
        self.core_shutdown_request.trigger.trigger();

        // Wait for a second before shutting down,
        // giving time for the response to be sent to the caller.
        let core = self.core.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            core.shutdown();
        });

        Ok(ShutdownResponse {})
    }

    async fn resolve_finality_conflict_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: ResolveFinalityConflictRequest,
    ) -> RpcResult<ResolveFinalityConflictResponse> {
        // TODO(Relaxed): implement this functionality
        // When implementing, make sure to consider transitional IBD state
        if !self.config.unsafe_rpc {
            warn!("ResolveFinalityConflict RPC command called while node in safe RPC mode -- ignoring.");
            return Err(RpcError::UnavailableInSafeMode);
        }
        Err(RpcError::NotImplemented)
    }

    async fn get_connections_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        req: GetConnectionsRequest,
    ) -> RpcResult<GetConnectionsResponse> {
        let clients = (self.wrpc_borsh_counters.active_connections.load(Ordering::Relaxed)
            + self.wrpc_json_counters.active_connections.load(Ordering::Relaxed)) as u32;
        let peers = self.flow_context.hub().active_peers_len() as u16;

        let profile_data = req.include_profile_data.then(|| {
            let CountersSnapshot { resident_set_size: memory_usage, cpu_usage, .. } = self.perf_monitor.snapshot();

            ConnectionsProfileData { cpu_usage: cpu_usage as f32, memory_usage }
        });

        Ok(GetConnectionsResponse { clients, peers, profile_data })
    }

    async fn get_metrics_call(&self, _connection: Option<&DynRpcConnection>, req: GetMetricsRequest) -> RpcResult<GetMetricsResponse> {
        let CountersSnapshot {
            resident_set_size,
            virtual_memory_size,
            core_num,
            cpu_usage,
            fd_num,
            disk_io_read_bytes,
            disk_io_write_bytes,
            disk_io_read_per_sec,
            disk_io_write_per_sec,
        } = self.perf_monitor.snapshot();

        let process_metrics = req.process_metrics.then_some(ProcessMetrics {
            resident_set_size,
            virtual_memory_size,
            core_num: core_num as u32,
            cpu_usage: cpu_usage as f32,
            fd_num: fd_num as u32,
            disk_io_read_bytes,
            disk_io_write_bytes,
            disk_io_read_per_sec: disk_io_read_per_sec as f32,
            disk_io_write_per_sec: disk_io_write_per_sec as f32,
        });

        let connection_metrics = req.connection_metrics.then(|| ConnectionMetrics {
            borsh_live_connections: self.wrpc_borsh_counters.active_connections.load(Ordering::Relaxed) as u32,
            borsh_connection_attempts: self.wrpc_borsh_counters.total_connections.load(Ordering::Relaxed) as u64,
            borsh_handshake_failures: self.wrpc_borsh_counters.handshake_failures.load(Ordering::Relaxed) as u64,
            json_live_connections: self.wrpc_json_counters.active_connections.load(Ordering::Relaxed) as u32,
            json_connection_attempts: self.wrpc_json_counters.total_connections.load(Ordering::Relaxed) as u64,
            json_handshake_failures: self.wrpc_json_counters.handshake_failures.load(Ordering::Relaxed) as u64,

            active_peers: self.flow_context.hub().active_peers_len() as u32,
        });

        let bandwidth_metrics = req.bandwidth_metrics.then(|| BandwidthMetrics {
            borsh_bytes_tx: self.wrpc_borsh_counters.tx_bytes.load(Ordering::Relaxed) as u64,
            borsh_bytes_rx: self.wrpc_borsh_counters.rx_bytes.load(Ordering::Relaxed) as u64,
            json_bytes_tx: self.wrpc_json_counters.tx_bytes.load(Ordering::Relaxed) as u64,
            json_bytes_rx: self.wrpc_json_counters.rx_bytes.load(Ordering::Relaxed) as u64,
            p2p_bytes_tx: self.p2p_tower_counters.bytes_tx.load(Ordering::Relaxed) as u64,
            p2p_bytes_rx: self.p2p_tower_counters.bytes_rx.load(Ordering::Relaxed) as u64,
            grpc_bytes_tx: self.grpc_tower_counters.bytes_tx.load(Ordering::Relaxed) as u64,
            grpc_bytes_rx: self.grpc_tower_counters.bytes_rx.load(Ordering::Relaxed) as u64,
        });

        let consensus_metrics = if req.consensus_metrics {
            let consensus_stats = self.consensus_manager.consensus().unguarded_session().async_get_stats().await;
            let processing_counters = self.processing_counters.snapshot();

            Some(ConsensusMetrics {
                node_blocks_submitted_count: processing_counters.blocks_submitted,
                node_headers_processed_count: processing_counters.header_counts,
                node_dependencies_processed_count: processing_counters.dep_counts,
                node_bodies_processed_count: processing_counters.body_counts,
                node_transactions_processed_count: processing_counters.txs_counts,
                node_chain_blocks_processed_count: processing_counters.chain_block_counts,
                node_mass_processed_count: processing_counters.mass_counts,
                // ---
                node_database_blocks_count: consensus_stats.block_counts.block_count,
                node_database_headers_count: consensus_stats.block_counts.header_count,
                // ---
                network_mempool_size: self.mining_manager.transaction_count_sample(TransactionQuery::TransactionsOnly),
                network_tip_hashes_count: consensus_stats.num_tips.try_into().unwrap_or(u32::MAX),
                network_difficulty: self.consensus_converter.get_difficulty_ratio(consensus_stats.virtual_stats.bits),
                network_past_median_time: consensus_stats.virtual_stats.past_median_time,
                network_virtual_parent_hashes_count: consensus_stats.virtual_stats.num_parents,
                network_virtual_daa_score: consensus_stats.virtual_stats.daa_score,
            })
        } else {
            None
        };

        let storage_metrics = req.storage_metrics.then_some(StorageMetrics { storage_size_bytes: 0 });

        let custom_metrics: Option<HashMap<String, CustomMetricValue>> = None;

        let server_time = unix_now();

        let response = GetMetricsResponse {
            server_time,
            process_metrics,
            connection_metrics,
            bandwidth_metrics,
            consensus_metrics,
            storage_metrics,
            custom_metrics,
        };

        Ok(response)
    }

    async fn get_system_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSystemInfoRequest,
    ) -> RpcResult<GetSystemInfoResponse> {
        let response = GetSystemInfoResponse {
            version: self.system_info.version.clone(),
            system_id: self.system_info.system_id.clone(),
            git_hash: self.system_info.git_short_hash.clone(),
            cpu_physical_cores: self.system_info.cpu_physical_cores,
            total_memory: self.system_info.total_memory,
            fd_limit: self.system_info.fd_limit,
            proxy_socket_limit_per_cpu_core: self.system_info.proxy_socket_limit_per_cpu_core,
        };

        Ok(response)
    }

    async fn get_server_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetServerInfoRequest,
    ) -> RpcResult<GetServerInfoResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();
        let sink_daa_score_timestamp = session.async_get_sink_daa_score_timestamp().await;
        let is_synced = self.mining_rule_engine.is_sink_recent_and_connected(sink_daa_score_timestamp);
        let virtual_daa_score = session.get_virtual_daa_score();

        Ok(GetServerInfoResponse {
            rpc_api_version: RPC_API_VERSION,
            rpc_api_revision: RPC_API_REVISION,
            server_version: version().to_string(),
            network_id: self.config.net,
            has_registry_unit_index: false,  // SAHYADRI: REGISTRY_UNIT index disabled
            is_synced,
            virtual_daa_score,
        })
    }

    async fn get_sync_status_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSyncStatusRequest,
    ) -> RpcResult<GetSyncStatusResponse> {
        let session = self.consensus_manager.consensus().unguarded_session();

        let sink_daa_score_timestamp = session.async_get_sink_daa_score_timestamp().await;
        let is_synced = self.mining_rule_engine.is_sink_recent_and_connected(sink_daa_score_timestamp)
            && !session.async_is_consensus_in_transitional_ibd_state().await;
        Ok(GetSyncStatusResponse { is_synced })
    }

    async fn get_virtual_chain_from_block_v2_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetVirtualChainFromBlockV2Request,
    ) -> RpcResult<GetVirtualChainFromBlockV2Response> {
        let session = self.consensus_manager.consensus().session().await;
        // sets to full by default
        let data_verbosity_level = request.data_verbosity_level.or(Some(RpcDataVerbosityLevel::Full));
        let verbosity: RpcAcceptanceDataVerbosity = data_verbosity_level.map(RpcAcceptanceDataVerbosity::from).unwrap_or_default();
        let batch_size = (self.config.mergeset_size_limit() * 10) as usize;

        let mut chain_path = session.async_get_virtual_chain_from_block(request.start_hash, Some(batch_size)).await?;

        // if min confirmation count is present, strip chain head if needed
        // so the new head has at least min_confirmation_count confirmations
        if let Some(min_confirmation_count) = request.min_confirmation_count
            && min_confirmation_count > 0
        {
            let sink_blue_score = session.async_get_sink_blue_score().await;

            while !chain_path.added.is_empty() {
                let vc_last_accepted_block_hash = chain_path.added.last().unwrap();
                let vc_last_accepted_block = session.async_get_block(*vc_last_accepted_block_hash).await?;

                let distance = sink_blue_score.saturating_sub(vc_last_accepted_block.header.blue_score);

                if distance > min_confirmation_count {
                    break;
                }

                chain_path.added.pop();
            }
        }

        let chain_blocks_accepted_transactions = self
            .consensus_converter
            .get_chain_blocks_accepted_transactions(&session, &verbosity, &chain_path, Some(batch_size))
            .await?;

        chain_path.added.truncate(chain_blocks_accepted_transactions.len());

        Ok(GetVirtualChainFromBlockV2Response {
            removed_chain_block_hashes: chain_path.removed.into(),
            added_chain_block_hashes: chain_path.added.into(),
            chain_block_accepted_transactions: chain_blocks_accepted_transactions.into(),
        })
    }

    // ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    // Notification API

    /// Register a new listener and returns an id identifying it.
    fn register_new_listener(&self, connection: ChannelConnection) -> ListenerId {
        self.notifier.register_new_listener(connection, ListenerLifespan::Dynamic)
    }

    /// Unregister an existing listener.
    ///
    /// Stop all notifications for this listener, unregister the id and its associated connection.
    async fn unregister_listener(&self, id: ListenerId) -> RpcResult<()> {
        self.notifier.unregister_listener(id)?;
        Ok(())
    }

    /// Start sending notifications of some type to a listener.
    async fn start_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()> {
        match scope {
            Scope::RegistryChanged(ref registry_changed_scope) if !self.config.unsafe_rpc && registry_changed_scope.addresses.is_empty() => {
                // The subscription to blanket RegistryChanged notifications is restricted to unsafe mode only
                // since the notifications yielded are highly resource intensive.
                //
                // Please note that unsubscribing to blanket RegistryChanged is always allowed and cancels
                // the whole subscription no matter if blanket or targeting specified addresses.

                warn!("RPC subscription to blanket RegistryChanged called while node in safe RPC mode -- ignoring.");
                Err(RpcError::UnavailableInSafeMode)
            }
            _ => {
                self.notifier.clone().start_notify(id, scope).await?;
                Ok(())
            }
        }
    }

    /// Stop sending notifications of some type to a listener.
    async fn stop_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()> {
        self.notifier.clone().stop_notify(id, scope).await?;
        Ok(())
    }

}

// It might be necessary to opt this out in the context of wasm32

impl AsyncService for RpcCoreService {
    fn ident(self: Arc<Self>) -> &'static str {
        Self::IDENT
    }

    fn start(self: Arc<Self>) -> AsyncServiceFuture {
        trace!("{} starting", Self::IDENT);
        let service = self.clone();

        // Prepare a shutdown signal receiver
        let shutdown_signal = self.shutdown.listener.clone();

        // Launch the service and wait for a shutdown signal
        Box::pin(async move {
            service.clone().start_impl();
            shutdown_signal.await;
            match service.join().await {
                Ok(_) => Ok(()),
                Err(err) => {
                    warn!("Error while stopping {}: {}", Self::IDENT, err);
                    Err(AsyncServiceError::Service(err.to_string()))
                }
            }
        })
    }

    fn signal_exit(self: Arc<Self>) {
        trace!("sending an exit signal to {}", Self::IDENT);
        self.shutdown.trigger.trigger();
    }

    fn stop(self: Arc<Self>) -> AsyncServiceFuture {
        Box::pin(async move {
            trace!("{} stopped", Self::IDENT);
            Ok(())
        })
    }
}

impl RpcCoreService {
<<<<<<< Updated upstream
    /// Verifies that the caller owns the given DID by checking an ML-DSA-65
    /// signature against the DID document's registered public key.
=======
    /// Verifies DID ownership with a canonical SALHER authorization payload
    /// bound to the DID identifier and relay timestamp challenge.
>>>>>>> Stashed changes
    fn verify_did_proof(&self, did: &str, proof: &[u8], timestamp: u64) -> bool {
        if proof.is_empty() {
            return false;
        }
        // Reject stale or future timestamps (5-minute window).
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if timestamp.abs_diff(now) > 300 {
            return false;
        }
        // Look up the DID document.
        let session = self.consensus_manager.consensus().unguarded_session();
        let doc = match session.get_did_document(did) {
            Some(d) if d.active => d,
            _ => return false,
        };
<<<<<<< Updated upstream
        // Decode the public key from hex.
        let hex_str = doc.public_key.as_bytes();
        if hex_str.len() % 2 != 0 {
=======
        // Verify the SALHER Web5 relay authorization against doc.csm_address.
        let Ok(addr) = sahyadri_addresses::Address::try_from(doc.csm_address.as_str()) else {
            return false;
        };
        if addr.version != sahyadri_addresses::Version::SignaturelessStark {
>>>>>>> Stashed changes
            return false;
        }
        let mut pubkey_bytes = vec![0u8; hex_str.len() / 2];
        if faster_hex::hex_decode(hex_str, &mut pubkey_bytes).is_err() {
            return false;
<<<<<<< Updated upstream
        }
        // Build the signed message: did_bytes || timestamp_le_bytes.
        let mut msg = Vec::with_capacity(did.len() + 8);
        msg.extend_from_slice(did.as_bytes());
        msg.extend_from_slice(&timestamp.to_le_bytes());
        // Verify the ML-DSA-65 signature.
        use sahyadri_dilithium::{DilithiumKeyPair, DilithiumSignature, SAHYADRI_MODE};
        let sig = DilithiumSignature::from_slice(proof);
        DilithiumKeyPair::verify(&pubkey_bytes, &sig, &msg, b"sahyadri-relay", SAHYADRI_MODE)
=======
        };
        let mut h = <sha3::Sha3_256 as sha3::Digest>::new();
        sha3::Digest::update(&mut h, b"SAHYADRI_RELAY_AUTH_V1");
        sha3::Digest::update(&mut h, did.as_bytes());
        sha3::Digest::update(&mut h, &timestamp.to_le_bytes());
        let challenge: [u8; 32] = sha3::Digest::finalize(h).into();
        let mut net_id_bytes = [0u8; 4];
        <salher::hash_suite::Shake256Suite as salher::hash_suite::HashSuite>::xof(
            &salher::hash_suite::Shake256Suite,
            b"SALHER_NET_ID",
            &[b"csm"],
            &mut net_id_bytes,
        );
        let net_id = u32::from_le_bytes(net_id_bytes);
        let Ok(payload) = salher::epoch::SalherEpochPayload::from_bytes(proof, true) else {
            return false;
        };
        let genesis = salher::epoch::AccountEpochState::genesis();
        salher::epoch::verify_epoch(
            &salher::hash_suite::Shake256Suite,
            net_id,
            salher::params::ActionDomain::DidUpdate,
            &sender_addr32,
            &genesis,
            &challenge,
            &payload,
        )
        .is_ok()
>>>>>>> Stashed changes
    }

}


/// Accepts a signature as hex (2 x SIG_SIZE chars) or as raw bytes (SIG_SIZE); returns the raw bytes.
fn did_sig_bytes(sig: &str) -> Option<Vec<u8>> {
    let want = sahyadri_dilithium::SIG_SIZE;
    let raw = sig.as_bytes();
    if raw.len() == want {
        return Some(raw.to_vec());
    }
    if raw.len() != want * 2 {
        return None;
    }
    let nib = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(want);
    for pair in raw.chunks(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Some(out)
}

/// Escapes a string for embedding inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
