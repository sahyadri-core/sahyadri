use std::sync::Arc;

use super::{
    handler::RequestHandler,
    handler_trait::Handler,
    interface::{Interface, SahyadridMethod, SahyadridRoutingPolicy},
    method::Method,
};
use crate::{
    connection::{Connection, IncomingRoute},
    connection_handler::ServerContext,
    error::GrpcServerError,
};
use sahyadri_grpc_core::protowire::{sahyadrid_request::Payload, *};
use sahyadri_grpc_core::{ops::SahyadridPayloadOps, protowire::NotifyFinalityConflictResponseMessage};
use sahyadri_notify::{scope::FinalityConflictResolvedScope, subscriber::SubscriptionManager};
use sahyadri_rpc_core::{SubmitBlockRejectReason, SubmitBlockReport, SubmitBlockResponse};
use sahyadri_rpc_macros::build_grpc_server_interface;

pub struct Factory {}

impl Factory {
    pub fn new_handler(
        rpc_op: SahyadridPayloadOps,
        incoming_route: IncomingRoute,
        server_context: ServerContext,
        interface: &Interface,
        connection: Connection,
    ) -> Box<dyn Handler> {
        Box::new(RequestHandler::new(rpc_op, incoming_route, server_context, interface, connection))
    }

    pub fn new_interface(server_ctx: ServerContext, network_bps: u64) -> Interface {
        // The array as last argument in the macro call below must exactly match the full set of
        // SahyadridPayloadOps variants.
        let mut interface = build_grpc_server_interface!(
            server_ctx.clone(),
            ServerContext,
            Connection,
            SahyadridRequest,
            SahyadridResponse,
            SahyadridPayloadOps,
            [
                SubmitBlock,
                GetBlockTemplate,
                GetCurrentNetwork,
                GetBlock,
                GetBlockProof,
                GetBlocks,
                GetInfo,
                Shutdown,
                GetPeerAddresses,
                GetSink,
                GetMempoolEntry,
                GetMempoolEntries,
                GetConnectedPeerInfo,
                AddPeer,
                SubmitTransaction,
                SubmitTransactionReplacement,
                GetSubnetwork,
                GetVirtualChainFromBlock,
                GetBlockCount,
                GetSahyadriDagInfo,
                ResolveFinalityConflict,
                GetHeaders,
                GetRegistryByAddresses,
                GetBalanceByAddress,
                GetDaaScore,
                GetBalancesByAddresses,
                GetSinkBlueScore,
                Ban,
                Unban,
                EstimateNetworkHashesPerSecond,
                GetMempoolEntriesByAddresses,
                GetCoinSupply,
                Ping,
                GetMetrics,
                GetConnections,
                GetSystemInfo,
                GetServerInfo,
                GetSyncStatus,
                GetDaaScoreTimestampEstimate,
                GetFeeEstimate,
                GetFeeEstimateExperimental,
                GetCurrentBlockColor,
                GetRegistryUnitReturnAddress,
                GetVirtualChainFromBlockV2,
                GetAccountProof,
                GetSyncWaveMetadata,
                DownloadSyncWaveChunk,
                NotifyBlockAdded,
                NotifyNewBlockTemplate,
                NotifyFinalityConflict,
                NotifyRegistryChanged,
                NotifySinkBlueScoreChanged,
                NotifyPruningPointRegistryUnitSetOverride,
                NotifyVirtualDaaScoreChanged,
                NotifyVirtualChainChanged,
                StopNotifyingRegistryChanged,
                StopNotifyingPruningPointRegistryUnitSetOverride,
                SubmitAccountTransaction,
                SubmitSalherTransaction,
                SubmitDidCreate,
                SubmitDidUpdate,
                SubmitDidDeactivate,
            ]
        );

        // Manually reimplementing the NotifyFinalityConflictRequest method so subscription
        // gets mirrored to FinalityConflictResolved notifications as well.
        let method: SahyadridMethod = Method::new(|server_ctx: ServerContext, connection: Connection, request: SahyadridRequest| {
            Box::pin(async move {
                let mut response: SahyadridResponse = match request.payload {
                    Some(Payload::NotifyFinalityConflictRequest(ref request)) => {
                        match sahyadri_rpc_core::NotifyFinalityConflictRequest::try_from(request) {
                            Ok(request) => {
                                let listener_id = connection.get_or_register_listener_id()?;
                                let command = request.command;
                                let result = server_ctx
                                    .notifier
                                    .clone()
                                    .execute_subscribe_command(listener_id, request.into(), command)
                                    .await
                                    .and(
                                        server_ctx
                                            .notifier
                                            .clone()
                                            .execute_subscribe_command(
                                                listener_id,
                                                FinalityConflictResolvedScope::default().into(),
                                                command,
                                            )
                                            .await,
                                    );
                                NotifyFinalityConflictResponseMessage::from(result).into()
                            }
                            Err(err) => NotifyFinalityConflictResponseMessage::from(err).into(),
                        }
                    }
                    _ => {
                        return Err(GrpcServerError::InvalidRequestPayload);
                    }
                };
                response.id = request.id;
                Ok(response)
            })
        });
        interface.replace_method(SahyadridPayloadOps::NotifyFinalityConflict, method);

        // GetBlockProof custom handler
        let method: SahyadridMethod = Method::new(|server_ctx: ServerContext, _connection: Connection, request: SahyadridRequest| {
            Box::pin(async move {
                let mut response: SahyadridResponse = match request.payload {
                    Some(Payload::GetBlockProofRequest(ref req)) => match sahyadri_rpc_core::GetBlockProofRequest::try_from(req) {
                        Ok(rpc_req) => match server_ctx.core_service.get_block_proof_call(None, rpc_req).await {
                            Ok(res) => GetBlockProofResponseMessage::from(Ok::<
                                &sahyadri_rpc_core::GetBlockProofResponse,
                                sahyadri_rpc_core::RpcError,
                            >(&res))
                            .into(),
                            Err(e) => GetBlockProofResponseMessage::from(Err::<
                                &sahyadri_rpc_core::GetBlockProofResponse,
                                sahyadri_rpc_core::RpcError,
                            >(e))
                            .into(),
                        },
                        Err(e) => GetBlockProofResponseMessage::from(e).into(),
                    },
                    _ => return Err(GrpcServerError::InvalidRequestPayload),
                };
                response.id = request.id;
                Ok(response)
            })
        });
        interface.replace_method(SahyadridPayloadOps::GetBlockProof, method);

        // DID custom handlers
        let _did_create_method: SahyadridMethod =
            Method::new(|server_ctx: ServerContext, _connection: Connection, request: SahyadridRequest| {
                Box::pin(async move {
                    let mut response: SahyadridResponse = match request.payload {
                        Some(Payload::SubmitDidCreateRequest(ref req)) => {
                            match sahyadri_rpc_core::SubmitDidCreateRequest::try_from(req) {
                                Ok(rpc_req) => match server_ctx.core_service.submit_did_create(rpc_req).await {
                                    Ok(res) => SubmitDidCreateResponseMessage::from(res).into(),
                                    Err(e) => SubmitDidCreateResponseMessage::from(e).into(),
                                },
                                Err(e) => SubmitDidCreateResponseMessage::from(e).into(),
                            }
                        }
                        _ => return Err(GrpcServerError::InvalidRequestPayload),
                    };
                    response.id = request.id;
                    Ok(response)
                })
            });

        let _did_update_method: SahyadridMethod =
            Method::new(|server_ctx: ServerContext, _connection: Connection, request: SahyadridRequest| {
                Box::pin(async move {
                    let mut response: SahyadridResponse = match request.payload {
                        Some(Payload::SubmitDidUpdateRequest(ref req)) => {
                            match sahyadri_rpc_core::SubmitDidUpdateRequest::try_from(req) {
                                Ok(rpc_req) => match server_ctx.core_service.submit_did_update(rpc_req).await {
                                    Ok(res) => SubmitDidUpdateResponseMessage::from(res).into(),
                                    Err(e) => SubmitDidUpdateResponseMessage::from(e).into(),
                                },
                                Err(e) => SubmitDidUpdateResponseMessage::from(e).into(),
                            }
                        }
                        _ => return Err(GrpcServerError::InvalidRequestPayload),
                    };
                    response.id = request.id;
                    Ok(response)
                })
            });

        let _did_deactivate_method: SahyadridMethod =
            Method::new(|server_ctx: ServerContext, _connection: Connection, request: SahyadridRequest| {
                Box::pin(async move {
                    let mut response: SahyadridResponse = match request.payload {
                        Some(Payload::SubmitDidDeactivateRequest(ref req)) => {
                            match sahyadri_rpc_core::SubmitDidDeactivateRequest::try_from(req) {
                                Ok(rpc_req) => match server_ctx.core_service.submit_did_deactivate(rpc_req).await {
                                    Ok(res) => SubmitDidDeactivateResponseMessage::from(res).into(),
                                    Err(e) => SubmitDidDeactivateResponseMessage::from(e).into(),
                                },
                                Err(e) => SubmitDidDeactivateResponseMessage::from(e).into(),
                            }
                        }
                        _ => return Err(GrpcServerError::InvalidRequestPayload),
                    };
                    response.id = request.id;
                    Ok(response)
                })
            });

        // SubmitAccountTransactionResponseMessage -> SahyadridResponse impl

        // Methods with special properties
        let network_bps = network_bps as usize;
        interface.set_method_properties(
            SahyadridPayloadOps::SubmitBlock,
            network_bps,
            10.max(network_bps * 2),
            SahyadridRoutingPolicy::DropIfFull(Arc::new(Box::new(|_: &SahyadridRequest| {
                Ok(Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::RouteIsFull) }).into())
            }))),
        );

        interface
    }
}
