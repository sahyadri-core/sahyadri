use crate::imports::*;

use async_channel::{Receiver, unbounded};
use async_trait::async_trait;
use sahyadri_notify::events::EVENT_TYPE_ARRAY;
use sahyadri_notify::listener::{ListenerId, ListenerLifespan};
use sahyadri_notify::notifier::{Notifier, Notify};
use sahyadri_notify::scope::Scope;
use sahyadri_notify::subscription::context::SubscriptionContext;
use sahyadri_notify::subscription::{MutationPolicies, RegistryChangedMutationPolicy};
use sahyadri_rpc_core::api::ctl::RpcCtl;
use sahyadri_rpc_core::{RpcResult, notify::connection::ChannelConnection};
use sahyadri_rpc_core::{api::connection::DynRpcConnection, api::rpc::RpcApi, *};
use std::sync::Arc;

pub type RpcCoreNotifier = Notifier<Notification, ChannelConnection>;

impl From<Arc<RpcCoreMock>> for Rpc {
    fn from(rpc_mock: Arc<RpcCoreMock>) -> Self {
        Self::new(rpc_mock.clone(), rpc_mock.ctl.clone())
    }
}

pub struct RpcCoreMock {
    ctl: RpcCtl,
    core_notifier: Arc<RpcCoreNotifier>,
    _sync_receiver: Receiver<()>,
}

impl RpcCoreMock {
    pub fn new() -> Self {
        let (sync_sender, sync_receiver) = unbounded();
        let policies = MutationPolicies::new(RegistryChangedMutationPolicy::AddressSet);
        let core_notifier: Arc<RpcCoreNotifier> = Arc::new(Notifier::with_sync(
            "rpc-core",
            EVENT_TYPE_ARRAY[..].into(),
            vec![],
            vec![],
            SubscriptionContext::new(),
            10,
            policies,
            Some(sync_sender),
        ));
        Self { core_notifier, _sync_receiver: sync_receiver, ctl: RpcCtl::new() }
    }

    pub fn core_notifier(&self) -> Arc<RpcCoreNotifier> {
        self.core_notifier.clone()
    }

    #[allow(dead_code)]
    pub fn notify_new_block_template(&self) -> sahyadri_notify::error::Result<()> {
        let notification = Notification::NewBlockTemplate(NewBlockTemplateNotification {});
        self.core_notifier.notify(notification)
    }

    #[allow(dead_code)]
    pub async fn notify_complete(&self) {
        assert!(self._sync_receiver.recv().await.is_ok(), "the notifier sync channel is unexpectedly empty and closed");
    }

    pub fn start(&self) {
        self.core_notifier.clone().start();
    }

    pub async fn join(&self) {
        self.core_notifier.join().await.expect("core notifier shutdown")
    }

    // ---

    pub fn ctl(&self) -> RpcCtl {
        self.ctl.clone()
    }
}

impl Default for RpcCoreMock {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl RpcApi for RpcCoreMock {
<<<<<<< Updated upstream
    async fn submit_flash_transaction(&self, _request: sahyadri_rpc_core::SubmitFlashTransactionRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitFlashTransactionResponse> {
=======
    async fn submit_salher_transaction(
        &self,
        _request: sahyadri_rpc_core::SubmitSalherTransactionRequest,
    ) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitSalherTransactionResponse> {
>>>>>>> Stashed changes
        unimplemented!()
    }
    async fn submit_did_create(&self, _request: sahyadri_rpc_core::SubmitDidCreateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidCreateResponse> {
        unimplemented!()
    }
    async fn submit_did_update(&self, _request: sahyadri_rpc_core::SubmitDidUpdateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidUpdateResponse> {
        unimplemented!()
    }
    async fn submit_did_deactivate(&self, _request: sahyadri_rpc_core::SubmitDidDeactivateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidDeactivateResponse> {
        unimplemented!()
    }
<<<<<<< Updated upstream
    async fn submit_flash_transaction_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::SubmitFlashTransactionRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitFlashTransactionResponse> {
=======
    async fn submit_salher_transaction_call(
        &self,
        _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>,
        _request: sahyadri_rpc_core::SubmitSalherTransactionRequest,
    ) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitSalherTransactionResponse> {
>>>>>>> Stashed changes
        unimplemented!()
    }
    async fn submit_did_create_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::SubmitDidCreateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidCreateResponse> {
        unimplemented!()
    }
    async fn submit_did_update_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::SubmitDidUpdateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidUpdateResponse> {
        unimplemented!()
    }
    async fn submit_did_deactivate_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::SubmitDidDeactivateRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::SubmitDidDeactivateResponse> {
        unimplemented!()
    }
    async fn get_sync_wave_metadata_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::GetSyncWaveMetadataRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::GetSyncWaveMetadataResponse> {
        unimplemented!()
    }
    async fn download_sync_wave_chunk_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::DownloadSyncWaveChunkRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::DownloadSyncWaveChunkResponse> {
        unimplemented!()
    }
    async fn get_account_proof_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::GetAccountProofRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::GetAccountProofResponse> {
        unimplemented!()
    }
    async fn get_block_proof_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::GetBlockProofRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::GetBlockProofResponse> {
        unimplemented!()
    }
    async fn get_chain_proof_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::GetChainProofRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::GetChainProofResponse> {
        Err(sahyadri_rpc_core::RpcError::NotImplemented)
    }
    async fn resolve_did_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::ResolveDidRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::ResolveDidResponse> {
        unimplemented!()
    }
    async fn resolve_did_by_address_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::ResolveDidByAddressRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::ResolveDidByAddressResponse> {
        unimplemented!()
    }
    async fn relay_subscribe_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::RelaySubscribeRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::RelaySubscribeResponse> {
        unimplemented!()
    }
    async fn relay_send_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::RelaySendRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::RelaySendResponse> {
        unimplemented!()
    }
    async fn relay_poll_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::RelayPollRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::RelayPollResponse> {
        unimplemented!()
    }
    async fn relay_presence_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::RelayPresenceRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::RelayPresenceResponse> {
        unimplemented!()
    }
    async fn get_daa_score_call(&self, _connection: Option<&sahyadri_rpc_core::api::connection::DynRpcConnection>, _request: sahyadri_rpc_core::GetDaaScoreRequest) -> sahyadri_rpc_core::RpcResult<sahyadri_rpc_core::GetDaaScoreResponse> {
        unimplemented!()
    }
    async fn submit_account_transaction(
        &self,
        _request: sahyadri_rpc_core::SubmitAccountTransactionRequest,
    ) -> Result<sahyadri_rpc_core::SubmitAccountTransactionResponse, sahyadri_rpc_core::RpcError> {
        unimplemented!()
    }

    async fn submit_account_transaction_call(
        &self,
        _request: Option<&std::sync::Arc<dyn sahyadri_rpc_core::api::connection::RpcConnection>>,
        _req: sahyadri_rpc_core::SubmitAccountTransactionRequest,
    ) -> Result<sahyadri_rpc_core::SubmitAccountTransactionResponse, sahyadri_rpc_core::RpcError> {
        unimplemented!()
    }
    // This fn needs to succeed while the client connects
    async fn get_info_call(&self, _connection: Option<&DynRpcConnection>, _request: GetInfoRequest) -> RpcResult<GetInfoResponse> {
        Ok(GetInfoResponse {
            p2p_id: "wallet-mock".to_string(),
            mempool_size: 1234,
            server_version: "mock".to_string(),
            is_registry_unit_indexed: false,
            is_synced: false,
            has_notify_command: false,
            has_message_id: false,
        })
    }

    async fn ping_call(&self, _connection: Option<&DynRpcConnection>, _request: PingRequest) -> RpcResult<PingResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_metrics_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetMetricsRequest,
    ) -> RpcResult<GetMetricsResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_connections_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetConnectionsRequest,
    ) -> RpcResult<GetConnectionsResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_server_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetServerInfoRequest,
    ) -> RpcResult<GetServerInfoResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_system_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSystemInfoRequest,
    ) -> RpcResult<GetSystemInfoResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sync_status_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSyncStatusRequest,
    ) -> RpcResult<GetSyncStatusResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_current_network_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetCurrentNetworkRequest,
    ) -> RpcResult<GetCurrentNetworkResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn submit_block_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: SubmitBlockRequest,
    ) -> RpcResult<SubmitBlockResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_block_template_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetBlockTemplateRequest,
    ) -> RpcResult<GetBlockTemplateResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_peer_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetPeerAddressesRequest,
    ) -> RpcResult<GetPeerAddressesResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sink_call(&self, _connection: Option<&DynRpcConnection>, _request: GetSinkRequest) -> RpcResult<GetSinkResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_mempool_entry_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetMempoolEntryRequest,
    ) -> RpcResult<GetMempoolEntryResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_mempool_entries_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetMempoolEntriesRequest,
    ) -> RpcResult<GetMempoolEntriesResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_connected_peer_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetConnectedPeerInfoRequest,
    ) -> RpcResult<GetConnectedPeerInfoResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn submit_transaction_replacement_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: SubmitTransactionReplacementRequest,
    ) -> RpcResult<SubmitTransactionReplacementResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn add_peer_call(&self, _connection: Option<&DynRpcConnection>, _request: AddPeerRequest) -> RpcResult<AddPeerResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn submit_transaction_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: SubmitTransactionRequest,
    ) -> RpcResult<SubmitTransactionResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_block_call(&self, _connection: Option<&DynRpcConnection>, _request: GetBlockRequest) -> RpcResult<GetBlockResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_subnetwork_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSubnetworkRequest,
    ) -> RpcResult<GetSubnetworkResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_virtual_chain_from_block_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetVirtualChainFromBlockRequest,
    ) -> RpcResult<GetVirtualChainFromBlockResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_blocks_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetBlocksRequest,
    ) -> RpcResult<GetBlocksResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_block_count_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetBlockCountRequest,
    ) -> RpcResult<GetBlockCountResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sahyadri_dag_info_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSahyadriDagInfoRequest,
    ) -> RpcResult<GetSahyadriDagInfoResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn resolve_finality_conflict_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: ResolveFinalityConflictRequest,
    ) -> RpcResult<ResolveFinalityConflictResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn shutdown_call(&self, _connection: Option<&DynRpcConnection>, _request: ShutdownRequest) -> RpcResult<ShutdownResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_headers_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetHeadersRequest,
    ) -> RpcResult<GetHeadersResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_balance_by_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetBalanceByAddressRequest,
    ) -> RpcResult<GetBalanceByAddressResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_balances_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetBalancesByAddressesRequest,
    ) -> RpcResult<GetBalancesByAddressesResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_registry_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetRegistryByAddressesRequest,
    ) -> RpcResult<GetRegistryByAddressesResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_sink_blue_score_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetSinkBlueScoreRequest,
    ) -> RpcResult<GetSinkBlueScoreResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn ban_call(&self, _connection: Option<&DynRpcConnection>, _request: BanRequest) -> RpcResult<BanResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn unban_call(&self, _connection: Option<&DynRpcConnection>, _request: UnbanRequest) -> RpcResult<UnbanResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn estimate_network_hashes_per_second_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: EstimateNetworkHashesPerSecondRequest,
    ) -> RpcResult<EstimateNetworkHashesPerSecondResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_mempool_entries_by_addresses_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetMempoolEntriesByAddressesRequest,
    ) -> RpcResult<GetMempoolEntriesByAddressesResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_coin_supply_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetCoinSupplyRequest,
    ) -> RpcResult<GetCoinSupplyResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_daa_score_timestamp_estimate_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetDaaScoreTimestampEstimateRequest,
    ) -> RpcResult<GetDaaScoreTimestampEstimateResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_fee_estimate_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetFeeEstimateRequest,
    ) -> RpcResult<GetFeeEstimateResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_fee_estimate_experimental_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetFeeEstimateExperimentalRequest,
    ) -> RpcResult<GetFeeEstimateExperimentalResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_current_block_color_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetCurrentBlockColorRequest,
    ) -> RpcResult<GetCurrentBlockColorResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_registry_unit_return_address_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetRegistryUnitReturnAddressRequest,
    ) -> RpcResult<GetRegistryUnitReturnAddressResponse> {
        Err(RpcError::NotImplemented)
    }

    async fn get_virtual_chain_from_block_v2_call(
        &self,
        _connection: Option<&DynRpcConnection>,
        _request: GetVirtualChainFromBlockV2Request,
    ) -> RpcResult<GetVirtualChainFromBlockV2Response> {
        Err(RpcError::NotImplemented)
    }

    // ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    // Notification API

    fn register_new_listener(&self, connection: ChannelConnection) -> ListenerId {
        self.core_notifier.register_new_listener(connection, ListenerLifespan::Dynamic)
    }

    async fn unregister_listener(&self, id: ListenerId) -> RpcResult<()> {
        self.core_notifier.unregister_listener(id)?;
        Ok(())
    }

    async fn start_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()> {
        self.core_notifier.try_start_notify(id, scope)?;
        Ok(())
    }

    async fn stop_notify(&self, id: ListenerId, scope: Scope) -> RpcResult<()> {
        self.core_notifier.try_stop_notify(id, scope)?;
        Ok(())
    }
}
