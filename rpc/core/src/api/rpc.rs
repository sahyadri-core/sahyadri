//!
//! The main [`RpcApi`] trait that defines all RPC methods available in the Sahyadri p2p node.
//!
//! Rpc = External RPC Service
//! All data provided by the RPC server can be trusted by the client
//! No data submitted by the client to the node can be trusted
//!

use crate::api::connection::DynRpcConnection;
use crate::{RpcResult, model::*, notify::connection::ChannelConnection};
use async_trait::async_trait;
use downcast::{AnySync, downcast_sync};
use sahyadri_notify::{listener::ListenerId, scope::Scope, subscription::Command};
use std::sync::Arc;
use crate::model::sync_wave::{
    DownloadSyncWaveChunkRequest, DownloadSyncWaveChunkResponse,
    GetSyncWaveMetadataRequest, RpcSyncWaveMetadata,
};
pub const MAX_SAFE_WINDOW_SIZE: u32 = 10_000;


/// Client RPC Api
///
/// The [`RpcApi`] trait defines RPC calls taking a request message as unique parameter.
///
/// For each RPC call a matching readily implemented function taking detailed parameters is also provided.
#[async_trait]
pub trait RpcApi: Sync + Send + AnySync {
    ///
    async fn submit_account_transaction(
        &self,
        request: SubmitAccountTransactionRequest,
    ) -> RpcResult<SubmitAccountTransactionResponse>;

    ///
<<<<<<< Updated upstream
    async fn submit_flash_transaction(
        &self,
        request: SubmitFlashTransactionRequest,
    ) -> RpcResult<SubmitFlashTransactionResponse>;
=======
    async fn submit_salher_transaction(&self, request: SubmitSalherTransactionRequest) -> RpcResult<SubmitSalherTransactionResponse>;
>>>>>>> Stashed changes

    async fn get_account_proof(
        &self,
        address: RpcAddress,
        block_hash: Option<RpcHash>,
    ) -> RpcResult<GetAccountProofResponse> {
        self.get_account_proof_call(None, GetAccountProofRequest { address, block_hash }).await
    }

<<<<<<< Updated upstream
    /// Get the chain proof for a specific block.
    ///
    /// The chain proof attests to the validity of every block
    /// from genesis up to and including the requested block.
    /// Returns `proof_pending: true` if generation is async and
    /// not yet complete.
    async fn get_chain_proof(
        &self,
        block_hash: sahyadri_hashes::Hash,
    ) -> RpcResult<GetChainProofResponse> {
        self.get_chain_proof_call(None, GetChainProofRequest::new(block_hash))
            .await
=======
    /// Legacy chain-proof RPC retained for wire compatibility. Current nodes return no proof.
    async fn get_chain_proof(&self, block_hash: sahyadri_hashes::Hash) -> RpcResult<GetChainProofResponse> {
        self.get_chain_proof_call(None, GetChainProofRequest::new(block_hash)).await
>>>>>>> Stashed changes
    }

    // ─── SyncWave: bulk state transfer for fast bootstrap ───

    async fn get_sync_wave_metadata(
        &self,
        block_hash: Option<RpcHash>,
    ) -> RpcResult<RpcSyncWaveMetadata> {
        Ok(self
            .get_sync_wave_metadata_call(None, GetSyncWaveMetadataRequest::new(block_hash))
            .await?
            .metadata)
    }

<<<<<<< Updated upstream
    /// Return the recursively-aggregated root STARK proof for a block.
    ///
    /// Proofs are produced asynchronously after block commit (~30s for N=8).
    /// A freshly committed block may return `None`; callers should retry.
    async fn get_block_proof(
        &self,
        block_hash: RpcHash,
    ) -> RpcResult<GetBlockProofResponse> {
=======
    /// Legacy block-proof RPC retained for compatibility. Current nodes return no proof.
    async fn get_block_proof(&self, block_hash: RpcHash) -> RpcResult<GetBlockProofResponse> {
>>>>>>> Stashed changes
        self.get_block_proof_call(None, GetBlockProofRequest::new(block_hash)).await
    }

    async fn get_block_proof_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetBlockProofRequest,
    ) -> RpcResult<GetBlockProofResponse>;

    async fn get_sync_wave_metadata_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSyncWaveMetadataRequest,
    ) -> RpcResult<GetSyncWaveMetadataResponse>;

    async fn download_sync_wave_chunk(
        &self,
        block_hash: RpcHash,
        chunk_index: u32,
    ) -> RpcResult<DownloadSyncWaveChunkResponse> {
        self.download_sync_wave_chunk_call(
            None,
            DownloadSyncWaveChunkRequest::new(block_hash, chunk_index),
        )
        .await
    }

    async fn download_sync_wave_chunk_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: DownloadSyncWaveChunkRequest,
    ) -> RpcResult<DownloadSyncWaveChunkResponse>;

    async fn get_account_proof_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetAccountProofRequest,
    ) -> RpcResult<GetAccountProofResponse>;

    async fn get_chain_proof_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetChainProofRequest,
    ) -> RpcResult<GetChainProofResponse>;

    async fn submit_salher_transaction_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitSalherTransactionRequest,
    ) -> RpcResult<SubmitSalherTransactionResponse>;

    async fn submit_did_create(
        &self,
        request: SubmitDidCreateRequest,
    ) -> RpcResult<SubmitDidCreateResponse>;

    async fn submit_did_update(
        &self,
        request: SubmitDidUpdateRequest,
    ) -> RpcResult<SubmitDidUpdateResponse>;

    async fn submit_did_deactivate(
        &self,
        request: SubmitDidDeactivateRequest,
    ) -> RpcResult<SubmitDidDeactivateResponse>;

    async fn submit_did_create_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitDidCreateRequest,
    ) -> RpcResult<SubmitDidCreateResponse>;

    async fn submit_did_update_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitDidUpdateRequest,
    ) -> RpcResult<SubmitDidUpdateResponse>;

    async fn submit_did_deactivate_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitDidDeactivateRequest,
    ) -> RpcResult<SubmitDidDeactivateResponse>;

    // ============= SAHYADRI DID RESOLVE METHODS =============
    async fn resolve_did_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: ResolveDidRequest,
    ) -> RpcResult<ResolveDidResponse>;

    async fn resolve_did_by_address_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: ResolveDidByAddressRequest,
    ) -> RpcResult<ResolveDidByAddressResponse>;
    async fn ping(&self) -> RpcResult<()> {
        self.ping_call(None, PingRequest {}).await?;
        Ok(())
    }


    // ============= DWN RELAY METHODS =============

    /// Register this connection as online for a DID. Returns any pending envelopes.
    async fn relay_subscribe_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelaySubscribeRequest,
    ) -> RpcResult<RelaySubscribeResponse>;

    /// Route an encrypted envelope to a recipient DID (delivered or queued).
    async fn relay_send_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelaySendRequest,
    ) -> RpcResult<RelaySendResponse>;

    /// Poll and drain queued envelopes for a DID.
    async fn relay_poll_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelayPollRequest,
    ) -> RpcResult<RelayPollResponse>;

    /// Online presence check for a list of DIDs.
    async fn relay_presence_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: RelayPresenceRequest,
    ) -> RpcResult<RelayPresenceResponse>;

    async fn ping_call(&self, connection: Option<&DynRpcConnection>, request: PingRequest) -> RpcResult<PingResponse>;


    // ---

    async fn get_system_info(&self) -> RpcResult<GetSystemInfoResponse> {
        Ok(self.get_system_info_call(None, GetSystemInfoRequest {}).await?)
    }
    async fn get_system_info_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSystemInfoRequest,
    ) -> RpcResult<GetSystemInfoResponse>;

    // ---

    async fn get_connections(&self, include_profile_data: bool) -> RpcResult<GetConnectionsResponse> {
        self.get_connections_call(None, GetConnectionsRequest { include_profile_data }).await
    }
    async fn get_connections_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetConnectionsRequest,
    ) -> RpcResult<GetConnectionsResponse>;

    // ---

    async fn get_metrics(
        &self,
        process_metrics: bool,
        connection_metrics: bool,
        bandwidth_metrics: bool,
        consensus_metrics: bool,
        storage_metrics: bool,
        custom_metrics: bool,
    ) -> RpcResult<GetMetricsResponse> {
        self.get_metrics_call(
            None,
            GetMetricsRequest {
                process_metrics,
                connection_metrics,
                bandwidth_metrics,
                consensus_metrics,
                storage_metrics,
                custom_metrics,
            },
        )
        .await
    }
    async fn get_metrics_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetMetricsRequest,
    ) -> RpcResult<GetMetricsResponse>;

    // get_info alternative that carries only version, network_id (full), is_synced, virtual_daa_score
    // these are the only variables needed to negotiate a wRPC connection (besides the wRPC handshake)
    async fn get_server_info(&self) -> RpcResult<GetServerInfoResponse> {
        self.get_server_info_call(None, GetServerInfoRequest {}).await
    }
    async fn get_server_info_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetServerInfoRequest,
    ) -> RpcResult<GetServerInfoResponse>;

    // Get current sync status of the node (should be converted to a notification subscription)
    async fn get_sync_status(&self) -> RpcResult<bool> {
        Ok(self.get_sync_status_call(None, GetSyncStatusRequest {}).await?.is_synced)
    }
    async fn get_sync_status_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSyncStatusRequest,
    ) -> RpcResult<GetSyncStatusResponse>;

    // ---

    /// Requests the network the node is currently running against.
    async fn get_current_network(&self) -> RpcResult<RpcNetworkType> {
        Ok(self.get_current_network_call(None, GetCurrentNetworkRequest {}).await?.network)
    }
    async fn get_current_network_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetCurrentNetworkRequest,
    ) -> RpcResult<GetCurrentNetworkResponse>;

    /// Submit a block into the DAG.
    ///
    /// Blocks are generally expected to have been generated using the get_block_template call.
    async fn submit_block(&self, block: RpcRawBlock, allow_non_daa_blocks: bool) -> RpcResult<SubmitBlockResponse> {
        self.submit_block_call(None, SubmitBlockRequest::new(block, allow_non_daa_blocks)).await
    }
    async fn submit_block_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitBlockRequest,
    ) -> RpcResult<SubmitBlockResponse>;

    /// Request a current block template.
    ///
    /// Callers are expected to solve the block template and submit it using the submit_block call.
    async fn get_block_template(&self, pay_address: RpcAddress, extra_data: RpcExtraData) -> RpcResult<GetBlockTemplateResponse> {
        self.get_block_template_call(None, GetBlockTemplateRequest::new(pay_address, extra_data)).await
    }
    async fn get_block_template_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetBlockTemplateRequest,
    ) -> RpcResult<GetBlockTemplateResponse>;

    /// Requests the list of known sahyadrid addresses in the current network (mainnet, testnet, etc.)
    async fn get_peer_addresses(&self) -> RpcResult<GetPeerAddressesResponse> {
        self.get_peer_addresses_call(None, GetPeerAddressesRequest {}).await
    }
    async fn get_peer_addresses_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetPeerAddressesRequest,
    ) -> RpcResult<GetPeerAddressesResponse>;

    /// requests the hash of the current virtual's selected parent.
    async fn get_sink(&self) -> RpcResult<GetSinkResponse> {
        self.get_sink_call(None, GetSinkRequest {}).await
    }
    async fn get_sink_call(&self, connection: Option<&DynRpcConnection>, request: GetSinkRequest) -> RpcResult<GetSinkResponse>;

    /// Requests information about a specific transaction in the mempool.
    async fn get_mempool_entry(
        &self,
        transaction_id: RpcTransactionId,
        include_orphan_pool: bool,
        filter_transaction_pool: bool,
    ) -> RpcResult<RpcMempoolEntry> {
        Ok(self
            .get_mempool_entry_call(None, GetMempoolEntryRequest::new(transaction_id, include_orphan_pool, filter_transaction_pool))
            .await?
            .mempool_entry)
    }
    async fn get_mempool_entry_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetMempoolEntryRequest,
    ) -> RpcResult<GetMempoolEntryResponse>;

    /// Requests information about all the transactions currently in the mempool.
    async fn get_mempool_entries(&self, include_orphan_pool: bool, filter_transaction_pool: bool) -> RpcResult<Vec<RpcMempoolEntry>> {
        Ok(self
            .get_mempool_entries_call(None, GetMempoolEntriesRequest::new(include_orphan_pool, filter_transaction_pool))
            .await?
            .mempool_entries)
    }
    async fn get_mempool_entries_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetMempoolEntriesRequest,
    ) -> RpcResult<GetMempoolEntriesResponse>;

    /// requests information about all the p2p peers currently connected to this node.
    async fn get_connected_peer_info(&self) -> RpcResult<GetConnectedPeerInfoResponse> {
        self.get_connected_peer_info_call(None, GetConnectedPeerInfoRequest {}).await
    }
    async fn get_connected_peer_info_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetConnectedPeerInfoRequest,
    ) -> RpcResult<GetConnectedPeerInfoResponse>;

    /// Adds a peer to the node's outgoing connection list.
    ///
    /// This will, in most cases, result in the node connecting to said peer.
    async fn add_peer(&self, peer_address: RpcContextualPeerAddress, is_permanent: bool) -> RpcResult<()> {
        self.add_peer_call(None, AddPeerRequest::new(peer_address, is_permanent)).await?;
        Ok(())
    }
    async fn add_peer_call(&self, connection: Option<&DynRpcConnection>, request: AddPeerRequest) -> RpcResult<AddPeerResponse>;

    /// Submits a transaction to the mempool.
    async fn submit_transaction(&self, transaction: RpcTransaction, allow_orphan: bool) -> RpcResult<RpcTransactionId> {
        Ok(self.submit_transaction_call(None, SubmitTransactionRequest { transaction, allow_orphan }).await?.transaction_id)
    }
    async fn submit_transaction_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitTransactionRequest,
    ) -> RpcResult<SubmitTransactionResponse>;

    /// Submits a transaction replacement to the mempool, applying a mandatory Replace by Fee policy.
    ///
    /// Returns the ID of the inserted transaction and the transaction the submission replaced in the mempool.
    async fn submit_transaction_replacement(&self, transaction: RpcTransaction) -> RpcResult<SubmitTransactionReplacementResponse> {
        self.submit_transaction_replacement_call(None, SubmitTransactionReplacementRequest { transaction }).await
    }
    async fn submit_transaction_replacement_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitTransactionReplacementRequest,
    ) -> RpcResult<SubmitTransactionReplacementResponse>;

    async fn submit_account_transaction_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: SubmitAccountTransactionRequest,
    ) -> RpcResult<SubmitAccountTransactionResponse>;

    /// Requests information about a specific block.
    async fn get_block(&self, hash: RpcHash, include_transactions: bool) -> RpcResult<RpcBlock> {
        Ok(self.get_block_call(None, GetBlockRequest::new(hash, include_transactions)).await?.block)
    }
    async fn get_block_call(&self, connection: Option<&DynRpcConnection>, request: GetBlockRequest) -> RpcResult<GetBlockResponse>;

    /// Requests information about a specific subnetwork.
    async fn get_subnetwork(&self, subnetwork_id: RpcSubnetworkId) -> RpcResult<GetSubnetworkResponse> {
        self.get_subnetwork_call(None, GetSubnetworkRequest::new(subnetwork_id)).await
    }
    async fn get_subnetwork_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSubnetworkRequest,
    ) -> RpcResult<GetSubnetworkResponse>;

    /// Requests the virtual selected parent chain from some `start_hash` to this node's current virtual.
    async fn get_virtual_chain_from_block(
        &self,
        start_hash: RpcHash,
        include_accepted_transaction_ids: bool,
        min_confirmation_count: Option<u64>,
    ) -> RpcResult<GetVirtualChainFromBlockResponse> {
        self.get_virtual_chain_from_block_call(
            None,
            GetVirtualChainFromBlockRequest::new(start_hash, include_accepted_transaction_ids, min_confirmation_count),
        )
        .await
    }
    async fn get_virtual_chain_from_block_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetVirtualChainFromBlockRequest,
    ) -> RpcResult<GetVirtualChainFromBlockResponse>;

    /// Requests blocks between a certain block `low_hash` up to this node's current virtual.
    async fn get_blocks(
        &self,
        low_hash: Option<RpcHash>,
        include_blocks: bool,
        include_transactions: bool,
    ) -> RpcResult<GetBlocksResponse> {
        self.get_blocks_call(None, GetBlocksRequest::new(low_hash, include_blocks, include_transactions)).await
    }
    async fn get_blocks_call(&self, connection: Option<&DynRpcConnection>, request: GetBlocksRequest) -> RpcResult<GetBlocksResponse>;

    /// Requests the current number of blocks in this node.
    ///
    /// Note that this number may decrease as pruning occurs.
    async fn get_block_count(&self) -> RpcResult<GetBlockCountResponse> {
        self.get_block_count_call(None, GetBlockCountRequest {}).await
    }
    async fn get_block_count_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetBlockCountRequest,
    ) -> RpcResult<GetBlockCountResponse>;

    /// Requests general information about the current state of this node's DAG.
    async fn get_sahyadri_dag_info(&self) -> RpcResult<GetSahyadriDagInfoResponse> {
        self.get_sahyadri_dag_info_call(None, GetSahyadriDagInfoRequest {}).await
    }
    async fn get_sahyadri_dag_info_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSahyadriDagInfoRequest,
    ) -> RpcResult<GetSahyadriDagInfoResponse>;

    ///
    async fn resolve_finality_conflict(&self, finality_block_hash: RpcHash) -> RpcResult<()> {
        self.resolve_finality_conflict_call(None, ResolveFinalityConflictRequest::new(finality_block_hash)).await?;
        Ok(())
    }
    async fn resolve_finality_conflict_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: ResolveFinalityConflictRequest,
    ) -> RpcResult<ResolveFinalityConflictResponse>;

    /// Shuts down this node.
    async fn shutdown(&self) -> RpcResult<()> {
        self.shutdown_call(None, ShutdownRequest {}).await?;
        Ok(())
    }
    async fn shutdown_call(&self, connection: Option<&DynRpcConnection>, request: ShutdownRequest) -> RpcResult<ShutdownResponse>;

    /// Requests headers between the given `start_hash` and the current virtual, up to the given limit.
    async fn get_headers(&self, start_hash: RpcHash, limit: u64, is_ascending: bool) -> RpcResult<Vec<RpcHeader>> {
        Ok(self.get_headers_call(None, GetHeadersRequest::new(start_hash, limit, is_ascending)).await?.headers)
    }
    async fn get_headers_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetHeadersRequest,
    ) -> RpcResult<GetHeadersResponse>;

    /// Returns the total balance in unspent transactions towards a given address.
    ///
    /// This call is only available when this node was started with `--registry_unitindex`.
    async fn get_balance_by_address(&self, address: RpcAddress) -> RpcResult<u64> {
        Ok(self.get_balance_by_address_call(None, GetBalanceByAddressRequest::new(address)).await?.balance)
    }
    async fn get_balance_by_address_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetBalanceByAddressRequest,
    ) -> RpcResult<GetBalanceByAddressResponse>;

    /// Returns the current virtual DAA score of the node.
    /// Used by wallets to compute `expiry_daa_score` for FlashTransactions.
    async fn get_daa_score(&self) -> RpcResult<u64> {
        Ok(self.get_daa_score_call(None, GetDaaScoreRequest {}).await?.daa_score)
    }
    async fn get_daa_score_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetDaaScoreRequest,
    ) -> RpcResult<GetDaaScoreResponse>;

    ///
    async fn get_balances_by_addresses(&self, addresses: Vec<RpcAddress>) -> RpcResult<Vec<RpcBalancesByAddressesEntry>> {
        Ok(self.get_balances_by_addresses_call(None, GetBalancesByAddressesRequest::new(addresses)).await?.entries)
    }
    async fn get_balances_by_addresses_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetBalancesByAddressesRequest,
    ) -> RpcResult<GetBalancesByAddressesResponse>;

    /// Requests all current REGISTRY_UNITs for the given node addresses.
    ///
    /// This call is only available when this node was started with `--registry_unitindex`.
    async fn get_registry_by_addresses(&self, addresses: Vec<RpcAddress>) -> RpcResult<Vec<RpcRegistryByAddressesEntry>> {
        Ok(self.get_registry_by_addresses_call(None, GetRegistryByAddressesRequest::new(addresses)).await?.entries)
    }
    async fn get_registry_by_addresses_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetRegistryByAddressesRequest,
    ) -> RpcResult<GetRegistryByAddressesResponse>;

    /// Requests the blue score of the current selected parent of the virtual block.
    async fn get_sink_blue_score(&self) -> RpcResult<u64> {
        Ok(self.get_sink_blue_score_call(None, GetSinkBlueScoreRequest {}).await?.blue_score)
    }
    async fn get_sink_blue_score_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetSinkBlueScoreRequest,
    ) -> RpcResult<GetSinkBlueScoreResponse>;

    /// Bans the given ip.
    async fn ban(&self, ip: RpcIpAddress) -> RpcResult<()> {
        self.ban_call(None, BanRequest::new(ip)).await?;
        Ok(())
    }
    async fn ban_call(&self, connection: Option<&DynRpcConnection>, request: BanRequest) -> RpcResult<BanResponse>;

    /// Unbans the given ip.
    async fn unban(&self, ip: RpcIpAddress) -> RpcResult<()> {
        self.unban_call(None, UnbanRequest::new(ip)).await?;
        Ok(())
    }
    async fn unban_call(&self, connection: Option<&DynRpcConnection>, request: UnbanRequest) -> RpcResult<UnbanResponse>;

    /// Returns info about the node.
    async fn get_info(&self) -> RpcResult<GetInfoResponse> {
        self.get_info_call(None, GetInfoRequest {}).await
    }
    async fn get_info_call(&self, connection: Option<&DynRpcConnection>, request: GetInfoRequest) -> RpcResult<GetInfoResponse>;

    ///
    async fn estimate_network_hashes_per_second(&self, window_size: u32, start_hash: Option<RpcHash>) -> RpcResult<u64> {
        Ok(self
            .estimate_network_hashes_per_second_call(None, EstimateNetworkHashesPerSecondRequest::new(window_size, start_hash))
            .await?
            .network_hashes_per_second)
    }
    async fn estimate_network_hashes_per_second_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: EstimateNetworkHashesPerSecondRequest,
    ) -> RpcResult<EstimateNetworkHashesPerSecondResponse>;

    ///
    async fn get_mempool_entries_by_addresses(
        &self,
        addresses: Vec<RpcAddress>,
        include_orphan_pool: bool,
        filter_transaction_pool: bool,
    ) -> RpcResult<Vec<RpcMempoolEntryByAddress>> {
        Ok(self
            .get_mempool_entries_by_addresses_call(
                None,
                GetMempoolEntriesByAddressesRequest::new(addresses, include_orphan_pool, filter_transaction_pool),
            )
            .await?
            .entries)
    }
    async fn get_mempool_entries_by_addresses_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetMempoolEntriesByAddressesRequest,
    ) -> RpcResult<GetMempoolEntriesByAddressesResponse>;

    ///
    async fn get_coin_supply(&self) -> RpcResult<GetCoinSupplyResponse> {
        self.get_coin_supply_call(None, GetCoinSupplyRequest {}).await
    }
    async fn get_coin_supply_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetCoinSupplyRequest,
    ) -> RpcResult<GetCoinSupplyResponse>;

    async fn get_daa_score_timestamp_estimate(&self, daa_scores: Vec<u64>) -> RpcResult<Vec<u64>> {
        Ok(self.get_daa_score_timestamp_estimate_call(None, GetDaaScoreTimestampEstimateRequest { daa_scores }).await?.timestamps)
    }
    async fn get_daa_score_timestamp_estimate_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetDaaScoreTimestampEstimateRequest,
    ) -> RpcResult<GetDaaScoreTimestampEstimateResponse>;

    async fn get_registry_unit_return_address(&self, txid: RpcHash, accepting_block_daa_score: u64) -> RpcResult<RpcAddress> {
        Ok(self
            .get_registry_unit_return_address_call(None, GetRegistryUnitReturnAddressRequest { txid, accepting_block_daa_score })
            .await?
            .return_address)
    }
    async fn get_registry_unit_return_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        request: GetRegistryUnitReturnAddressRequest,
    ) -> RpcResult<GetRegistryUnitReturnAddressResponse>;

    // ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    // Fee estimation API

    async fn get_fee_estimate(&self) -> RpcResult<RpcFeeEstimate> {
        Ok(self.get_fee_estimate_call(None, GetFeeEstimateRequest {}).await?.estimate)
    }
    async fn get_fee_estimate_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetFeeEstimateRequest,
    ) -> RpcResult<GetFeeEstimateResponse>;

    async fn get_fee_estimate_experimental(&self, verbose: bool) -> RpcResult<GetFeeEstimateExperimentalResponse> {
        self.get_fee_estimate_experimental_call(None, GetFeeEstimateExperimentalRequest { verbose }).await
    }
    async fn get_fee_estimate_experimental_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetFeeEstimateExperimentalRequest,
    ) -> RpcResult<GetFeeEstimateExperimentalResponse>;

    ///
    async fn get_current_block_color(&self, hash: RpcHash) -> RpcResult<GetCurrentBlockColorResponse> {
        Ok(self.get_current_block_color_call(None, GetCurrentBlockColorRequest { hash }).await?)
    }
    async fn get_current_block_color_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetCurrentBlockColorRequest,
    ) -> RpcResult<GetCurrentBlockColorResponse>;

    async fn get_virtual_chain_from_block_v2(
        &self,
        start_hash: RpcHash,
        data_verbosity_level: Option<RpcDataVerbosityLevel>,
        min_confirmation_count: Option<u64>,
    ) -> RpcResult<GetVirtualChainFromBlockV2Response> {
        self.get_virtual_chain_from_block_v2_call(
            None,
            GetVirtualChainFromBlockV2Request::new(start_hash, data_verbosity_level, min_confirmation_count),
        )
        .await
    }
    async fn get_virtual_chain_from_block_v2_call(
        &self,
        connection: Option<&DynRpcConnection>,
        request: GetVirtualChainFromBlockV2Request,
    ) -> RpcResult<GetVirtualChainFromBlockV2Response>;

    // ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    // Notification API

    /// Register a new listener and returns an id identifying it.
    fn register_new_listener(&self, connection: ChannelConnection) -> ListenerId;

    /// Unregister an existing listener.
    ///
    /// Stop all notifications for this listener, unregister the id and its associated connection.
    async fn unregister_listener(&self, id: ListenerId) -> RpcResult<()>;

    /// Start sending notifications of some type to a listener.
    async fn start_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()>;

    /// Stop sending notifications of some type to a listener.
    async fn stop_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()>;

    /// Execute a subscription command leading to either start or stop sending notifications
    /// of some type to a listener.
    async fn execute_subscribe_command(&self, id: ListenerId, scope: Scope, command: Command) -> RpcResult<()> {
        match command {
            Command::Start => self.start_notify(id, scope).await,
            Command::Stop => self.stop_notify(id, scope).await,
        }
    }
}

pub type DynRpcService = Arc<dyn RpcApi>;

downcast_sync!(dyn RpcApi);
