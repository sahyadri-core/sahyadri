//! Conversions of sahyadri_rpc messages from and to rpc core counterparts.
//!
//! Response payloads in sahyadri_rpc do always contain an error field and generally a set of
//! fields providing the requested data.
//!
//! Responses in rpc core are expressed as `RpcResult<XxxResponse>`, where `Xxx` is the called
//! RPC method.
//!
//! The general conversion convention from sahyadri_rpc to rpc core is to consider the error
//! field first and, if present, to return a matching Err(RpcError). If absent, try to
//! convert the set of data fields into a matching XxxResponse rpc core response and, on
//! success, return Ok(XxxResponse), otherwise return a conversion error.
//!
//! Conversely, the general conversion convention from rpc core to sahyadri_rpc, depending on
//! a provided RpcResult is to either convert the Ok(XxxResponse) into the matching set
//! of data fields and provide no error or provide no data fields but an error field in case
//! of Err(RpcError).
//!
//! The SubmitBlockResponse is a notable exception to this general rule.

use crate::sahyadri_rpc::{self, submit_block_response_message::RejectReason};
use sahyadri_addresses::Address;
use sahyadri_consensus_core::{Hash, network::NetworkId};
use sahyadri_core::debug;
use sahyadri_notify::subscription::Command;
use sahyadri_rpc_core::{
    RpcContextualPeerAddress, RpcDataVerbosityLevel, RpcError, RpcExtraData, RpcHash, RpcIpAddress, RpcNetworkType, RpcPeerAddress,
    RpcResult, SubmitBlockRejectReason, SubmitBlockReport,
};
use sahyadri_utils::hex::*;
use std::{str::FromStr, sync::Arc};

macro_rules! from {
    // Response capture
    ($name:ident : RpcResult<&$from_type:ty>, $to_type:ty, $ctor:block) => {
        #[allow(non_local_definitions)]
        impl From<RpcResult<&$from_type>> for $to_type {
            fn from(item: RpcResult<&$from_type>) -> Self {
                match item {
                    Ok($name) => $ctor,
                    Err(err) => {
                        let mut message = Self::default();
                        message.error = Some(err.into());
                        message
                    }
                }
            }
        }
    };

    // Response without parameter capture
    (RpcResult<&$from_type:ty>, $to_type:ty) => {
        impl From<RpcResult<&$from_type>> for $to_type {
            fn from(item: RpcResult<&$from_type>) -> Self {
                Self { error: item.map_err(sahyadri_rpc::RpcError::from).err() }
            }
        }
    };

    // Request and other capture
    ($name:ident : $from_type:ty, $to_type:ty, $body:block) => {
        #[allow(non_local_definitions)]
        impl From<$from_type> for $to_type {
            fn from($name: $from_type) -> Self {
                $body
            }
        }
    };

    // Request and other without parameter capture
    ($from_type:ty, $to_type:ty) => {
        impl From<$from_type> for $to_type {
            fn from(_: $from_type) -> Self {
                Self {}
            }
        }
    };
}

#[allow(non_local_definitions)]
macro_rules! try_from {
    // Response capture
    ($name:ident : $from_type:ty, RpcResult<$to_type:ty>, $ctor:block) => {
        #[allow(non_local_definitions)]
        impl TryFrom<$from_type> for $to_type {
            type Error = RpcError;
            fn try_from($name: $from_type) -> RpcResult<Self> {
                if let Some(ref err) = $name.error {
                    Err(err.into())
                } else {
                    #[allow(unreachable_code)] // TODO: remove attribute when all converters are implemented
                    Ok($ctor)
                }
            }
        }
    };

    // Response without parameter capture
    ($from_type:ty, RpcResult<$to_type:ty>) => {
        #[allow(non_local_definitions)]
        impl TryFrom<$from_type> for $to_type {
            type Error = RpcError;
            fn try_from(item: $from_type) -> RpcResult<Self> {
                item.error.as_ref().map_or(Ok(Self {}), |x| Err(x.into()))
            }
        }
    };

    // Request and other capture
    ($name:ident : $from_type:ty, $to_type:ty, $body:block) => {
        impl TryFrom<$from_type> for $to_type {
            type Error = RpcError;
            fn try_from($name: $from_type) -> RpcResult<Self> {
                #[allow(unreachable_code)] // TODO: remove attribute when all converters are implemented
                Ok($body)
            }
        }
    };

    // Request and other without parameter capture
    ($from_type:ty, $to_type:ty) => {
        impl TryFrom<$from_type> for $to_type {
            type Error = RpcError;
            fn try_from(_: $from_type) -> RpcResult<Self> {
                Ok(Self {})
            }
        }
    };
}

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_rpc
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::SubmitBlockReport, RejectReason, {
    match item {
        sahyadri_rpc_core::SubmitBlockReport::Success => RejectReason::None,
        sahyadri_rpc_core::SubmitBlockReport::Reject(sahyadri_rpc_core::SubmitBlockRejectReason::BlockInvalid) => RejectReason::BlockInvalid,
        sahyadri_rpc_core::SubmitBlockReport::Reject(sahyadri_rpc_core::SubmitBlockRejectReason::IsInIBD) => RejectReason::IsInIbd,
        // The conversion of RouteIsFull falls back to None since there exist no such variant in the original sahyadri_rpc version
        // and we do not want to break backwards compatibility
        sahyadri_rpc_core::SubmitBlockReport::Reject(sahyadri_rpc_core::SubmitBlockRejectReason::RouteIsFull) => RejectReason::None,
    }
});

from!(item: &sahyadri_rpc_core::SubmitBlockRequest, sahyadri_rpc::SubmitBlockRequestMessage, {
    Self { block: Some((&item.block).into()), allow_non_daa_blocks: item.allow_non_daa_blocks }
});
// This conversion breaks the general conversion convention (see file header) since the message may
// contain both a non default reject_reason and a matching error message. In the RouteIsFull case
// reject_reason is None (because this reason has no variant in sahyadri_rpc) but a specific error
// message is provided.
from!(item: RpcResult<&sahyadri_rpc_core::SubmitBlockResponse>, sahyadri_rpc::SubmitBlockResponseMessage, {
    let error: Option<sahyadri_rpc::RpcError> = match item.report {
        sahyadri_rpc_core::SubmitBlockReport::Success => None,
        sahyadri_rpc_core::SubmitBlockReport::Reject(reason) => Some(RpcError::SubmitBlockError(reason).into())
    };
    Self { reject_reason: RejectReason::from(&item.report) as i32, error }
});

from!(item: &sahyadri_rpc_core::GetBlockTemplateRequest, sahyadri_rpc::GetBlockTemplateRequestMessage, {
    Self {
        pay_address: (&item.pay_address).into(),
        extra_data: String::from_utf8(item.extra_data.clone()).expect("extra data has to be valid UTF-8"),
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetBlockTemplateResponse>, sahyadri_rpc::GetBlockTemplateResponseMessage, {
    Self { block: Some((&item.block).into()), is_synced: item.is_synced, error: None }
});

from!(item: &sahyadri_rpc_core::GetBlockRequest, sahyadri_rpc::GetBlockRequestMessage, {
    Self { hash: item.hash.to_string(), include_transactions: item.include_transactions }
});
from!(item: &sahyadri_rpc_core::GetBlockProofRequest, sahyadri_rpc::GetBlockProofRequestMessage, {
    Self {
        block_hash: item.block_hash.to_string(),
    }
});

try_from!(item: &sahyadri_rpc::GetBlockProofRequestMessage, sahyadri_rpc_core::GetBlockProofRequest, {
    Self {
        block_hash: item.block_hash.parse()?,
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::GetBlockProofResponse>, sahyadri_rpc::GetBlockProofResponseMessage, {
    Self {
        block_hash: item.block_hash.to_string(),
        blue_score: item.blue_score.unwrap_or(0),
        aggregated_count: item.aggregated_count.unwrap_or(0),
        proof_bytes: item.proof_bytes.clone().unwrap_or_default(),
        has_proof: item.proof_bytes.is_some(),
        error: None,
    }
});

try_from!(item: &sahyadri_rpc::GetBlockProofResponseMessage, sahyadri_rpc_core::GetBlockProofResponse, {
    Self {
        block_hash: item.block_hash.parse()?,
        blue_score: if item.has_proof { Some(item.blue_score) } else { None },
        aggregated_count: if item.has_proof { Some(item.aggregated_count) } else { None },
        proof_bytes: if item.has_proof { Some(item.proof_bytes.clone()) } else { None },
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetBlockResponse>, sahyadri_rpc::GetBlockResponseMessage, {
    Self { block: Some((&item.block).into()), error: None }
});

from!(item: &sahyadri_rpc_core::NotifyBlockAddedRequest, sahyadri_rpc::NotifyBlockAddedRequestMessage, {
    Self { command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyBlockAddedResponse>, sahyadri_rpc::NotifyBlockAddedResponseMessage);

from!(&sahyadri_rpc_core::GetInfoRequest, sahyadri_rpc::GetInfoRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetInfoResponse>, sahyadri_rpc::GetInfoResponseMessage, {
    Self {
        p2p_id: item.p2p_id.clone(),
        mempool_size: item.mempool_size,
        server_version: item.server_version.clone(),
        is_registry_unit_indexed: item.is_registry_unit_indexed,
        is_synced: item.is_synced,
        has_notify_command: item.has_notify_command,
        has_message_id: item.has_message_id,
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::NotifyNewBlockTemplateRequest, sahyadri_rpc::NotifyNewBlockTemplateRequestMessage, {
    Self { command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyNewBlockTemplateResponse>, sahyadri_rpc::NotifyNewBlockTemplateResponseMessage);

// ~~~

from!(&sahyadri_rpc_core::GetCurrentNetworkRequest, sahyadri_rpc::GetCurrentNetworkRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetCurrentNetworkResponse>, sahyadri_rpc::GetCurrentNetworkResponseMessage, {
    Self { current_network: item.network.to_string(), error: None }
});

from!(&sahyadri_rpc_core::GetPeerAddressesRequest, sahyadri_rpc::GetPeerAddressesRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetPeerAddressesResponse>, sahyadri_rpc::GetPeerAddressesResponseMessage, {
    Self {
        addresses: item.known_addresses.iter().map(|x| x.into()).collect(),
        banned_addresses: item.banned_addresses.iter().map(|x| x.into()).collect(),
        error: None,
    }
});

from!(&sahyadri_rpc_core::GetSinkRequest, sahyadri_rpc::GetSinkRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetSinkResponse>, sahyadri_rpc::GetSinkResponseMessage, {
    Self { sink: item.sink.to_string(), error: None }
});

from!(item: &sahyadri_rpc_core::GetMempoolEntryRequest, sahyadri_rpc::GetMempoolEntryRequestMessage, {
    Self {
        tx_id: item.transaction_id.to_string(),
        include_orphan_pool: item.include_orphan_pool,
        filter_transaction_pool: item.filter_transaction_pool,
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetMempoolEntryResponse>, sahyadri_rpc::GetMempoolEntryResponseMessage, {
    Self { entry: Some((&item.mempool_entry).into()), error: None }
});

from!(item: &sahyadri_rpc_core::GetMempoolEntriesRequest, sahyadri_rpc::GetMempoolEntriesRequestMessage, {
    Self { include_orphan_pool: item.include_orphan_pool, filter_transaction_pool: item.filter_transaction_pool }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetMempoolEntriesResponse>, sahyadri_rpc::GetMempoolEntriesResponseMessage, {
    Self { entries: item.mempool_entries.iter().map(|x| x.into()).collect(), error: None }
});

from!(&sahyadri_rpc_core::GetConnectedPeerInfoRequest, sahyadri_rpc::GetConnectedPeerInfoRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetConnectedPeerInfoResponse>, sahyadri_rpc::GetConnectedPeerInfoResponseMessage, {
    Self { infos: item.peer_info.iter().map(|x| x.into()).collect(), error: None }
});

from!(item: &sahyadri_rpc_core::AddPeerRequest, sahyadri_rpc::AddPeerRequestMessage, {
    Self { address: item.peer_address.to_string(), is_permanent: item.is_permanent }
});
from!(RpcResult<&sahyadri_rpc_core::AddPeerResponse>, sahyadri_rpc::AddPeerResponseMessage);

from!(item: &sahyadri_rpc_core::SubmitTransactionRequest, sahyadri_rpc::SubmitTransactionRequestMessage, {
    Self { transaction: Some((&item.transaction).into()), allow_orphan: item.allow_orphan }
});
from!(item: RpcResult<&sahyadri_rpc_core::SubmitTransactionResponse>, sahyadri_rpc::SubmitTransactionResponseMessage, {
    Self { transaction_id: item.transaction_id.to_string(), error: None }
});

from!(item: &sahyadri_rpc_core::SubmitTransactionReplacementRequest, sahyadri_rpc::SubmitTransactionReplacementRequestMessage, {
    Self { transaction: Some((&item.transaction).into()) }
});

from!(item: RpcResult<&sahyadri_rpc_core::SubmitTransactionReplacementResponse>, sahyadri_rpc::SubmitTransactionReplacementResponseMessage, {
    Self { transaction_id: item.transaction_id.to_string(), replaced_transaction: Some((&item.replaced_transaction).into()), error: None }
});
from!(item: &sahyadri_rpc_core::SubmitFlashTransactionRequest, sahyadri_rpc::SubmitFlashTransactionRequestMessage, {
    Self { flash_hex: item.flash_hex.clone() }
});


from!(item: RpcResult<&sahyadri_rpc_core::SubmitFlashTransactionResponse>, sahyadri_rpc::SubmitFlashTransactionResponseMessage, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

from!(item: &sahyadri_rpc_core::SubmitDidCreateRequest, sahyadri_rpc::SubmitDidCreateRequestMessage, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        document: item.document.clone(),
        public_key_hex: item.public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        purposes: item.purposes.clone(),
        services: item.services.clone(),
        timestamp: item.timestamp,
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::SubmitDidCreateResponse>, sahyadri_rpc::SubmitDidCreateResponseMessage, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

from!(item: &sahyadri_rpc_core::SubmitDidUpdateRequest, sahyadri_rpc::SubmitDidUpdateRequestMessage, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        current_public_key_hex: item.current_public_key_hex.clone(),
        new_public_key_hex: item.new_public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        add_services: item.add_services.clone(),
        remove_services: item.remove_services.clone(),
        purposes: item.purposes.clone(),
        timestamp: item.timestamp,
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::SubmitDidUpdateResponse>, sahyadri_rpc::SubmitDidUpdateResponseMessage, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

from!(item: &sahyadri_rpc_core::SubmitDidDeactivateRequest, sahyadri_rpc::SubmitDidDeactivateRequestMessage, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        public_key_hex: item.public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        reason: item.reason.clone(),
        timestamp: item.timestamp,
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::SubmitDidDeactivateResponse>, sahyadri_rpc::SubmitDidDeactivateResponseMessage, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});
from!(item: &sahyadri_rpc_core::GetSubnetworkRequest, sahyadri_rpc::GetSubnetworkRequestMessage, {
    Self { subnetwork_id: item.subnetwork_id.to_string() }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetSubnetworkResponse>, sahyadri_rpc::GetSubnetworkResponseMessage, {
    Self { gas_limit: item.gas_limit, error: None }
});

from!(item: &sahyadri_rpc_core::GetVirtualChainFromBlockRequest, sahyadri_rpc::GetVirtualChainFromBlockRequestMessage, {
    Self { start_hash: item.start_hash.to_string(), include_accepted_transaction_ids: item.include_accepted_transaction_ids, min_confirmation_count: item.min_confirmation_count }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetVirtualChainFromBlockResponse>, sahyadri_rpc::GetVirtualChainFromBlockResponseMessage, {
    Self {
        removed_chain_block_hashes: item.removed_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        added_chain_block_hashes: item.added_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        accepted_transaction_ids: item.accepted_transaction_ids.iter().map(|x| x.into()).collect(),
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::GetBlocksRequest, sahyadri_rpc::GetBlocksRequestMessage, {
    Self {
        low_hash: item.low_hash.map_or(Default::default(), |x| x.to_string()),
        include_blocks: item.include_blocks,
        include_transactions: item.include_transactions,
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetBlocksResponse>, sahyadri_rpc::GetBlocksResponseMessage, {
    Self {
        block_hashes: item.block_hashes.iter().map(|x| x.to_string()).collect::<Vec<_>>(),
        blocks: item.blocks.iter().map(|x| x.into()).collect::<Vec<_>>(),
        error: None,
    }
});

from!(&sahyadri_rpc_core::GetBlockCountRequest, sahyadri_rpc::GetBlockCountRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetBlockCountResponse>, sahyadri_rpc::GetBlockCountResponseMessage, {
    Self { block_count: item.block_count, header_count: item.header_count, error: None }
});

from!(&sahyadri_rpc_core::GetSahyadriDagInfoRequest, sahyadri_rpc::GetSahyadriDagInfoRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetSahyadriDagInfoResponse>, sahyadri_rpc::GetSahyadriDagInfoResponseMessage, {
    Self {
        network_name: item.network.to_prefixed(),
        block_count: item.block_count,
        header_count: item.header_count,
        tip_hashes: item.tip_hashes.iter().map(|x| x.to_string()).collect(),
        difficulty: item.difficulty,
        past_median_time: item.past_median_time as i64,
        virtual_parent_hashes: item.virtual_parent_hashes.iter().map(|x| x.to_string()).collect(),
        pruning_point_hash: item.pruning_point_hash.to_string(),
        virtual_daa_score: item.virtual_daa_score,
        sink: item.sink.to_string(),
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::ResolveFinalityConflictRequest, sahyadri_rpc::ResolveFinalityConflictRequestMessage, {
    Self { finality_block_hash: item.finality_block_hash.to_string() }
});
from!(_item: RpcResult<&sahyadri_rpc_core::ResolveFinalityConflictResponse>, sahyadri_rpc::ResolveFinalityConflictResponseMessage, {
    Self { error: None }
});

from!(&sahyadri_rpc_core::ShutdownRequest, sahyadri_rpc::ShutdownRequestMessage);
from!(RpcResult<&sahyadri_rpc_core::ShutdownResponse>, sahyadri_rpc::ShutdownResponseMessage);

from!(item: &sahyadri_rpc_core::GetHeadersRequest, sahyadri_rpc::GetHeadersRequestMessage, {
    Self { start_hash: item.start_hash.to_string(), limit: item.limit, is_ascending: item.is_ascending }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetHeadersResponse>, sahyadri_rpc::GetHeadersResponseMessage, {
    Self { headers: item.headers.iter().map(|x| x.hash.to_string()).collect(), error: None }
});

from!(item: &sahyadri_rpc_core::GetRegistryByAddressesRequest, sahyadri_rpc::GetRegistryByAddressesRequestMessage, {
    Self { addresses: item.addresses.iter().map(|x| x.into()).collect() }
});

from!(item: &sahyadri_rpc_core::GetAccountProofRequest, sahyadri_rpc::GetAccountProofRequestMessage, {
    Self {
        address: item.address.to_string(),
        block_hash: item.block_hash.map(|h| h.to_string()),
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetAccountProofResponse>, sahyadri_rpc::GetAccountProofResponseMessage, {
    Self {
        proof: Some((&item.proof).into()),
        error: None,
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProof, sahyadri_rpc::RpcAccountProof, {
    Self {
        block_hash: item.block_hash.clone(),
        account_root: item.account_root.clone(),
        key: item.key.clone(),
        proof: Some((&item.proof).into()),
        state: item.state.as_ref().map(|s| s.into()),
        state_hash: item.state_hash.clone(),
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProofPayload, sahyadri_rpc::RpcAccountProofPayload, {
    Self {
        siblings: item.siblings.clone(),
        terminal: Some((&item.terminal).into()),
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProofTerminal, sahyadri_rpc::RpcAccountProofTerminal, {
    match item {
        sahyadri_rpc_core::RpcAccountProofTerminal::Empty => Self {
            kind: "Empty".to_string(), key: None, value: None,
        },
        sahyadri_rpc_core::RpcAccountProofTerminal::Leaf { key, value } => Self {
            kind: "Leaf".to_string(), key: Some(key.clone()), value: Some(value.clone()),
        },
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProofState, sahyadri_rpc::RpcAccountProofState, {
    Self {
        balance: item.balance,
        recent_flashes: item.recent_flashes.iter().map(|f| f.into()).collect(),
        saras_index: item.saras_index,
        saras_commitment: item.saras_commitment.clone(),
        saras_used_bitmap: item.saras_used_bitmap,
        pending_rewards: item.pending_rewards.iter().map(|r| r.into()).collect(),
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProofPendingReward, sahyadri_rpc::RpcAccountProofPendingReward, {
    Self {
        amount: item.amount,
        mature_daa_score: item.mature_daa_score,
    }
});
from!(item: &sahyadri_rpc_core::RpcAccountProofFlashEntry, sahyadri_rpc::RpcAccountProofFlashEntry, {
    Self {
        flash_id: item.flash_id.clone(),
        expiry_daa_score: item.expiry_daa_score,
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetRegistryByAddressesResponse>, sahyadri_rpc::GetRegistryByAddressesResponseMessage, {
    debug!("GRPC, Creating GetRegistryByAddresses message with {} entries", item.entries.len());
    Self { entries: item.entries.iter().map(|x| x.into()).collect(), error: None }
});

from!(item: &sahyadri_rpc_core::GetBalanceByAddressRequest, sahyadri_rpc::GetBalanceByAddressRequestMessage, {
    Self { address: (&item.address).into() }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetBalanceByAddressResponse>, sahyadri_rpc::GetBalanceByAddressResponseMessage, {
    debug!("GRPC, Creating GetBalanceByAddress messages");
    Self { balance: item.balance, error: None }
});
from!(_item: &sahyadri_rpc_core::GetDaaScoreRequest, sahyadri_rpc::GetDaaScoreRequestMessage, {
    Self {}
});
from!(item: RpcResult<&sahyadri_rpc_core::GetDaaScoreResponse>, sahyadri_rpc::GetDaaScoreResponseMessage, {
    debug!("GRPC, Creating GetDaaScore messages");
    Self { daa_score: item.daa_score, error: None }
});

from!(item: &sahyadri_rpc_core::GetBalancesByAddressesRequest, sahyadri_rpc::GetBalancesByAddressesRequestMessage, {
    Self { addresses: item.addresses.iter().map(|x| x.into()).collect() }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetBalancesByAddressesResponse>, sahyadri_rpc::GetBalancesByAddressesResponseMessage, {
    debug!("GRPC, Creating GetRegistryByAddresses message with {} entries", item.entries.len());
    Self { entries: item.entries.iter().map(|x| x.into()).collect(), error: None }
});

from!(&sahyadri_rpc_core::GetSinkBlueScoreRequest, sahyadri_rpc::GetSinkBlueScoreRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetSinkBlueScoreResponse>, sahyadri_rpc::GetSinkBlueScoreResponseMessage, {
    Self { blue_score: item.blue_score, error: None }
});

from!(item: &sahyadri_rpc_core::BanRequest, sahyadri_rpc::BanRequestMessage, { Self { ip: item.ip.to_string() } });
from!(_item: RpcResult<&sahyadri_rpc_core::BanResponse>, sahyadri_rpc::BanResponseMessage, { Self { error: None } });

from!(item: &sahyadri_rpc_core::UnbanRequest, sahyadri_rpc::UnbanRequestMessage, { Self { ip: item.ip.to_string() } });
from!(_item: RpcResult<&sahyadri_rpc_core::UnbanResponse>, sahyadri_rpc::UnbanResponseMessage, { Self { error: None } });

from!(item: &sahyadri_rpc_core::EstimateNetworkHashesPerSecondRequest, sahyadri_rpc::EstimateNetworkHashesPerSecondRequestMessage, {
    Self { window_size: item.window_size, start_hash: item.start_hash.map_or(Default::default(), |x| x.to_string()) }
});
from!(
    item: RpcResult<&sahyadri_rpc_core::EstimateNetworkHashesPerSecondResponse>,
    sahyadri_rpc::EstimateNetworkHashesPerSecondResponseMessage,
    { Self { network_hashes_per_second: item.network_hashes_per_second, error: None } }
);

from!(item: &sahyadri_rpc_core::GetMempoolEntriesByAddressesRequest, sahyadri_rpc::GetMempoolEntriesByAddressesRequestMessage, {
    Self {
        addresses: item.addresses.iter().map(|x| x.into()).collect(),
        include_orphan_pool: item.include_orphan_pool,
        filter_transaction_pool: item.filter_transaction_pool,
    }
});
from!(
    item: RpcResult<&sahyadri_rpc_core::GetMempoolEntriesByAddressesResponse>,
    sahyadri_rpc::GetMempoolEntriesByAddressesResponseMessage,
    { Self { entries: item.entries.iter().map(|x| x.into()).collect(), error: None } }
);

from!(&sahyadri_rpc_core::GetCoinSupplyRequest, sahyadri_rpc::GetCoinSupplyRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetCoinSupplyResponse>, sahyadri_rpc::GetCoinSupplyResponseMessage, {
    Self { max_kana: item.max_kana, circulating_kana: item.circulating_kana, error: None }
});

from!(item: &sahyadri_rpc_core::GetDaaScoreTimestampEstimateRequest, sahyadri_rpc::GetDaaScoreTimestampEstimateRequestMessage, {
    Self {
        daa_scores: item.daa_scores.clone()
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetDaaScoreTimestampEstimateResponse>, sahyadri_rpc::GetDaaScoreTimestampEstimateResponseMessage, {
    Self { timestamps: item.timestamps.clone(), error: None }
});

// Fee estimate API

from!(&sahyadri_rpc_core::GetFeeEstimateRequest, sahyadri_rpc::GetFeeEstimateRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetFeeEstimateResponse>, sahyadri_rpc::GetFeeEstimateResponseMessage, {
    Self { estimate: Some((&item.estimate).into()), error: None }
});
from!(item: &sahyadri_rpc_core::GetFeeEstimateExperimentalRequest, sahyadri_rpc::GetFeeEstimateExperimentalRequestMessage, {
    Self {
        verbose: item.verbose
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetFeeEstimateExperimentalResponse>, sahyadri_rpc::GetFeeEstimateExperimentalResponseMessage, {
    Self {
        estimate: Some((&item.estimate).into()),
        verbose: item.verbose.as_ref().map(|x| x.into()),
        error: None
    }
});

from!(item: &sahyadri_rpc_core::GetCurrentBlockColorRequest, sahyadri_rpc::GetCurrentBlockColorRequestMessage, {
    Self {
        hash: item.hash.to_string()
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetCurrentBlockColorResponse>, sahyadri_rpc::GetCurrentBlockColorResponseMessage, {
    Self { blue: item.blue, error: None }
});

from!(item: &sahyadri_rpc_core::GetRegistryUnitReturnAddressRequest, sahyadri_rpc::GetRegistryUnitReturnAddressRequestMessage, {
    Self {
        txid: item.txid.to_string(),
        accepting_block_daa_score: item.accepting_block_daa_score
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetRegistryUnitReturnAddressResponse>, sahyadri_rpc::GetRegistryUnitReturnAddressResponseMessage, {
    Self { return_address: item.return_address.address_to_string(), error: None }
});

from!(&sahyadri_rpc_core::PingRequest, sahyadri_rpc::PingRequestMessage);
from!(RpcResult<&sahyadri_rpc_core::PingResponse>, sahyadri_rpc::PingResponseMessage);

from!(item: &sahyadri_rpc_core::GetMetricsRequest, sahyadri_rpc::GetMetricsRequestMessage, {
    Self {
        process_metrics: item.process_metrics,
        connection_metrics: item.connection_metrics,
        bandwidth_metrics: item.bandwidth_metrics,
        consensus_metrics: item.consensus_metrics,
        storage_metrics: item.storage_metrics,
        custom_metrics: item.custom_metrics,
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetMetricsResponse>, sahyadri_rpc::GetMetricsResponseMessage, {
    Self {
        server_time: item.server_time,
        process_metrics: item.process_metrics.as_ref().map(|x| x.into()),
        connection_metrics: item.connection_metrics.as_ref().map(|x| x.into()),
        bandwidth_metrics: item.bandwidth_metrics.as_ref().map(|x| x.into()),
        consensus_metrics: item.consensus_metrics.as_ref().map(|x| x.into()),
        storage_metrics: item.storage_metrics.as_ref().map(|x| x.into()),
        // TODO
        // custom_metrics : None,
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::GetConnectionsRequest, sahyadri_rpc::GetConnectionsRequestMessage, {
    Self {
        include_profile_data : item.include_profile_data,
    }
});
from!(item: RpcResult<&sahyadri_rpc_core::GetConnectionsResponse>, sahyadri_rpc::GetConnectionsResponseMessage, {
    Self {
        clients: item.clients,
        peers: item.peers as u32,
        profile_data: item.profile_data.as_ref().map(|x| x.into()),
        error: None,
    }
});

from!(&sahyadri_rpc_core::GetSystemInfoRequest, sahyadri_rpc::GetSystemInfoRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetSystemInfoResponse>, sahyadri_rpc::GetSystemInfoResponseMessage, {
    Self {
        version : item.version.clone(),
        system_id : item.system_id.as_ref().map(|system_id|system_id.to_hex()).unwrap_or_default(),
        git_hash : item.git_hash.as_ref().map(|git_hash|git_hash.to_hex()).unwrap_or_default(),
        total_memory : item.total_memory,
        core_num : item.cpu_physical_cores as u32,
        fd_limit : item.fd_limit,
        proxy_socket_limit_per_cpu_core : item.proxy_socket_limit_per_cpu_core.unwrap_or_default(),
        error: None,
    }
});

from!(&sahyadri_rpc_core::GetServerInfoRequest, sahyadri_rpc::GetServerInfoRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetServerInfoResponse>, sahyadri_rpc::GetServerInfoResponseMessage, {
    Self {
        rpc_api_version: item.rpc_api_version as u32,
        rpc_api_revision: item.rpc_api_revision as u32,
        server_version: item.server_version.clone(),
        network_id: item.network_id.to_string(),
        has_registry_unit_index: item.has_registry_unit_index,
        is_synced: item.is_synced,
        virtual_daa_score: item.virtual_daa_score,
        error: None,
    }
});

from!(&sahyadri_rpc_core::GetSyncStatusRequest, sahyadri_rpc::GetSyncStatusRequestMessage);
from!(item: RpcResult<&sahyadri_rpc_core::GetSyncStatusResponse>, sahyadri_rpc::GetSyncStatusResponseMessage, {
    Self {
        is_synced: item.is_synced,
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::GetVirtualChainFromBlockV2Request, sahyadri_rpc::GetVirtualChainFromBlockV2RequestMessage, {
    Self {
        start_hash: item.start_hash.to_string(),
        data_verbosity_level: item.data_verbosity_level.map(|v| v as i32),
        min_confirmation_count: item.min_confirmation_count
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::GetVirtualChainFromBlockV2Response>, sahyadri_rpc::GetVirtualChainFromBlockV2ResponseMessage, {
    Self {
        removed_chain_block_hashes: item.removed_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        added_chain_block_hashes: item.added_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        chain_block_accepted_transactions: item.chain_block_accepted_transactions.iter().map(|x| x.into()).collect(),
        error: None,
    }
});

from!(item: &sahyadri_rpc_core::NotifyRegistryChangedRequest, sahyadri_rpc::NotifyRegistryChangedRequestMessage, {
    Self { addresses: item.addresses.iter().map(|x| x.into()).collect(), command: item.command.into() }
});
from!(item: &sahyadri_rpc_core::NotifyRegistryChangedRequest, sahyadri_rpc::StopNotifyingRegistryChangedRequestMessage, {
    Self { addresses: item.addresses.iter().map(|x| x.into()).collect() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyRegistryChangedResponse>, sahyadri_rpc::NotifyRegistryChangedResponseMessage);
from!(RpcResult<&sahyadri_rpc_core::NotifyRegistryChangedResponse>, sahyadri_rpc::StopNotifyingRegistryChangedResponseMessage);

from!(item: &sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideRequest, sahyadri_rpc::NotifyPruningPointRegistryUnitSetOverrideRequestMessage, {
    Self { command: item.command.into() }
});
from!(
    &sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideRequest,
    sahyadri_rpc::StopNotifyingPruningPointRegistryUnitSetOverrideRequestMessage
);
from!(
    RpcResult<&sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideResponse>,
    sahyadri_rpc::NotifyPruningPointRegistryUnitSetOverrideResponseMessage
);
from!(
    RpcResult<&sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideResponse>,
    sahyadri_rpc::StopNotifyingPruningPointRegistryUnitSetOverrideResponseMessage
);

from!(item: &sahyadri_rpc_core::NotifyFinalityConflictRequest, sahyadri_rpc::NotifyFinalityConflictRequestMessage, {
    Self { command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyFinalityConflictResponse>, sahyadri_rpc::NotifyFinalityConflictResponseMessage);

from!(item: &sahyadri_rpc_core::NotifyVirtualDaaScoreChangedRequest, sahyadri_rpc::NotifyVirtualDaaScoreChangedRequestMessage, {
    Self { command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyVirtualDaaScoreChangedResponse>, sahyadri_rpc::NotifyVirtualDaaScoreChangedResponseMessage);

from!(item: &sahyadri_rpc_core::NotifyVirtualChainChangedRequest, sahyadri_rpc::NotifyVirtualChainChangedRequestMessage, {
    Self { include_accepted_transaction_ids: item.include_accepted_transaction_ids, command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifyVirtualChainChangedResponse>, sahyadri_rpc::NotifyVirtualChainChangedResponseMessage);

from!(item: &sahyadri_rpc_core::NotifySinkBlueScoreChangedRequest, sahyadri_rpc::NotifySinkBlueScoreChangedRequestMessage, {
    Self { command: item.command.into() }
});
from!(RpcResult<&sahyadri_rpc_core::NotifySinkBlueScoreChangedResponse>, sahyadri_rpc::NotifySinkBlueScoreChangedResponseMessage);

// ----------------------------------------------------------------------------
// sahyadri_rpc to rpc_core
// ----------------------------------------------------------------------------

from!(item: RejectReason, sahyadri_rpc_core::SubmitBlockReport, {
    match item {
        RejectReason::None => sahyadri_rpc_core::SubmitBlockReport::Success,
        RejectReason::BlockInvalid => sahyadri_rpc_core::SubmitBlockReport::Reject(sahyadri_rpc_core::SubmitBlockRejectReason::BlockInvalid),
        RejectReason::IsInIbd => sahyadri_rpc_core::SubmitBlockReport::Reject(sahyadri_rpc_core::SubmitBlockRejectReason::IsInIBD),
    }
});

try_from!(item: &sahyadri_rpc::SubmitBlockRequestMessage, sahyadri_rpc_core::SubmitBlockRequest, {
    Self {
        block: item
            .block
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("SubmitBlockRequestMessage".to_string(), "block".to_string()))?
            .try_into()?,
        allow_non_daa_blocks: item.allow_non_daa_blocks,
    }
});
impl TryFrom<&sahyadri_rpc::SubmitBlockResponseMessage> for sahyadri_rpc_core::SubmitBlockResponse {
    type Error = RpcError;
    // This conversion breaks the general conversion convention (see file header) since the message may
    // contain both a non-None reject_reason and a matching error message. Things get even challenging
    // in the RouteIsFull case where reject_reason is None (because this reason has no variant in sahyadri_rpc)
    // but a specific error message is provided.
    fn try_from(item: &sahyadri_rpc::SubmitBlockResponseMessage) -> RpcResult<Self> {
        let report: SubmitBlockReport =
            RejectReason::try_from(item.reject_reason).map_err(|_| RpcError::PrimitiveToEnumConversionError)?.into();
        if let Some(ref err) = item.error {
            match report {
                SubmitBlockReport::Success => {
                    if err.message == RpcError::SubmitBlockError(SubmitBlockRejectReason::RouteIsFull).to_string() {
                        Ok(Self { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::RouteIsFull) })
                    } else {
                        Err(err.into())
                    }
                }
                SubmitBlockReport::Reject(_) => Ok(Self { report }),
            }
        } else {
            Ok(Self { report })
        }
    }
}

try_from!(item: &sahyadri_rpc::GetBlockTemplateRequestMessage, sahyadri_rpc_core::GetBlockTemplateRequest, {
    Self { pay_address: item.pay_address.clone().try_into()?, extra_data: RpcExtraData::from_iter(item.extra_data.bytes()) }
});
try_from!(item: &sahyadri_rpc::GetBlockTemplateResponseMessage, RpcResult<sahyadri_rpc_core::GetBlockTemplateResponse>, {
    Self {
        block: item
            .block
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("GetBlockTemplateResponseMessage".to_string(), "block".to_string()))?
            .try_into()?,
        is_synced: item.is_synced,
    }
});

try_from!(item: &sahyadri_rpc::GetBlockRequestMessage, sahyadri_rpc_core::GetBlockRequest, {
    Self { hash: RpcHash::from_str(&item.hash)?, include_transactions: item.include_transactions }
});
try_from!(item: &sahyadri_rpc::GetBlockResponseMessage, RpcResult<sahyadri_rpc_core::GetBlockResponse>, {
    Self {
        block: item
            .block
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("GetBlockResponseMessage".to_string(), "block".to_string()))?
            .try_into()?,
    }
});

try_from!(item: &sahyadri_rpc::NotifyBlockAddedRequestMessage, sahyadri_rpc_core::NotifyBlockAddedRequest, {
    Self { command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifyBlockAddedResponseMessage, RpcResult<sahyadri_rpc_core::NotifyBlockAddedResponse>);

try_from!(&sahyadri_rpc::GetInfoRequestMessage, sahyadri_rpc_core::GetInfoRequest);
try_from!(item: &sahyadri_rpc::GetInfoResponseMessage, RpcResult<sahyadri_rpc_core::GetInfoResponse>, {
    Self {
        p2p_id: item.p2p_id.clone(),
        mempool_size: item.mempool_size,
        server_version: item.server_version.clone(),
        is_registry_unit_indexed: item.is_registry_unit_indexed,
        is_synced: item.is_synced,
        has_notify_command: item.has_notify_command,
        has_message_id: item.has_message_id,
    }
});

try_from!(item: &sahyadri_rpc::NotifyNewBlockTemplateRequestMessage, sahyadri_rpc_core::NotifyNewBlockTemplateRequest, {
    Self { command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifyNewBlockTemplateResponseMessage, RpcResult<sahyadri_rpc_core::NotifyNewBlockTemplateResponse>);

// ~~~

try_from!(&sahyadri_rpc::GetCurrentNetworkRequestMessage, sahyadri_rpc_core::GetCurrentNetworkRequest);
try_from!(item: &sahyadri_rpc::GetCurrentNetworkResponseMessage, RpcResult<sahyadri_rpc_core::GetCurrentNetworkResponse>, {
    // Note that current_network is first converted to lowercase because the golang implementation
    // returns a "human readable" version with a capital first letter while the rusty version
    // is fully lowercase.
    Self { network: RpcNetworkType::from_str(&item.current_network.to_lowercase())? }
});

try_from!(&sahyadri_rpc::GetPeerAddressesRequestMessage, sahyadri_rpc_core::GetPeerAddressesRequest);
try_from!(item: &sahyadri_rpc::GetPeerAddressesResponseMessage, RpcResult<sahyadri_rpc_core::GetPeerAddressesResponse>, {
    Self {
        known_addresses: item.addresses.iter().map(RpcPeerAddress::try_from).collect::<Result<Vec<_>, _>>()?,
        banned_addresses: item.banned_addresses.iter().map(RpcIpAddress::try_from).collect::<Result<Vec<_>, _>>()?,
    }
});

try_from!(&sahyadri_rpc::GetSinkRequestMessage, sahyadri_rpc_core::GetSinkRequest);
try_from!(item: &sahyadri_rpc::GetSinkResponseMessage, RpcResult<sahyadri_rpc_core::GetSinkResponse>, {
    Self { sink: RpcHash::from_str(&item.sink)? }
});

try_from!(item: &sahyadri_rpc::GetMempoolEntryRequestMessage, sahyadri_rpc_core::GetMempoolEntryRequest, {
    Self {
        transaction_id: sahyadri_rpc_core::RpcTransactionId::from_str(&item.tx_id)?,
        include_orphan_pool: item.include_orphan_pool,
        filter_transaction_pool: item.filter_transaction_pool,
    }
});
try_from!(item: &sahyadri_rpc::GetMempoolEntryResponseMessage, RpcResult<sahyadri_rpc_core::GetMempoolEntryResponse>, {
    Self {
        mempool_entry: item
            .entry
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("GetMempoolEntryResponseMessage".to_string(), "entry".to_string()))?
            .try_into()?,
    }
});

try_from!(item: &sahyadri_rpc::GetMempoolEntriesRequestMessage, sahyadri_rpc_core::GetMempoolEntriesRequest, {
    Self { include_orphan_pool: item.include_orphan_pool, filter_transaction_pool: item.filter_transaction_pool }
});
try_from!(item: &sahyadri_rpc::GetMempoolEntriesResponseMessage, RpcResult<sahyadri_rpc_core::GetMempoolEntriesResponse>, {
    Self { mempool_entries: item.entries.iter().map(sahyadri_rpc_core::RpcMempoolEntry::try_from).collect::<Result<Vec<_>, _>>()? }
});

try_from!(&sahyadri_rpc::GetConnectedPeerInfoRequestMessage, sahyadri_rpc_core::GetConnectedPeerInfoRequest);
try_from!(item: &sahyadri_rpc::GetConnectedPeerInfoResponseMessage, RpcResult<sahyadri_rpc_core::GetConnectedPeerInfoResponse>, {
    Self { peer_info: item.infos.iter().map(sahyadri_rpc_core::RpcPeerInfo::try_from).collect::<Result<Vec<_>, _>>()? }
});

try_from!(item: &sahyadri_rpc::AddPeerRequestMessage, sahyadri_rpc_core::AddPeerRequest, {
    Self { peer_address: RpcContextualPeerAddress::from_str(&item.address)?, is_permanent: item.is_permanent }
});
try_from!(&sahyadri_rpc::AddPeerResponseMessage, RpcResult<sahyadri_rpc_core::AddPeerResponse>);

try_from!(item: &sahyadri_rpc::SubmitTransactionRequestMessage, sahyadri_rpc_core::SubmitTransactionRequest, {
    Self {
        transaction: item
            .transaction
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("SubmitTransactionRequestMessage".to_string(), "transaction".to_string()))?
            .try_into()?,
        allow_orphan: item.allow_orphan,
    }
});
try_from!(item: &sahyadri_rpc::SubmitTransactionResponseMessage, RpcResult<sahyadri_rpc_core::SubmitTransactionResponse>, {
    Self { transaction_id: RpcHash::from_str(&item.transaction_id)? }
});

try_from!(item: &sahyadri_rpc::SubmitTransactionReplacementRequestMessage, sahyadri_rpc_core::SubmitTransactionReplacementRequest, {
    Self {
        transaction: item
            .transaction
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("SubmitTransactionReplacementRequestMessage".to_string(), "transaction".to_string()))?
            .try_into()?,
    }
});
try_from!(item: &sahyadri_rpc::SubmitTransactionReplacementResponseMessage, RpcResult<sahyadri_rpc_core::SubmitTransactionReplacementResponse>, {
    Self {
        transaction_id: RpcHash::from_str(&item.transaction_id)?,
        replaced_transaction: item
            .replaced_transaction
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("SubmitTransactionReplacementRequestMessage".to_string(), "replaced_transaction".to_string()))?
            .try_into()?,
    }
});
try_from!(item: &sahyadri_rpc::SubmitFlashTransactionRequestMessage, sahyadri_rpc_core::SubmitFlashTransactionRequest, {
    Self { flash_hex: item.flash_hex.clone() }
});


try_from!(item: &sahyadri_rpc::SubmitFlashTransactionResponseMessage, RpcResult<sahyadri_rpc_core::SubmitFlashTransactionResponse>, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

try_from!(item: &sahyadri_rpc::SubmitDidCreateRequestMessage, sahyadri_rpc_core::SubmitDidCreateRequest, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        document: item.document.clone(),
        public_key_hex: item.public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        purposes: item.purposes.clone(),
        services: item.services.clone(),
        timestamp: item.timestamp,
    }
});

try_from!(item: &sahyadri_rpc::SubmitDidCreateResponseMessage, RpcResult<sahyadri_rpc_core::SubmitDidCreateResponse>, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

try_from!(item: &sahyadri_rpc::SubmitDidUpdateRequestMessage, sahyadri_rpc_core::SubmitDidUpdateRequest, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        current_public_key_hex: item.current_public_key_hex.clone(),
        new_public_key_hex: item.new_public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        add_services: item.add_services.clone(),
        remove_services: item.remove_services.clone(),
        purposes: item.purposes.clone(),
        timestamp: item.timestamp,
    }
});

try_from!(item: &sahyadri_rpc::SubmitDidUpdateResponseMessage, RpcResult<sahyadri_rpc_core::SubmitDidUpdateResponse>, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

try_from!(item: &sahyadri_rpc::SubmitDidDeactivateRequestMessage, sahyadri_rpc_core::SubmitDidDeactivateRequest, {
    Self {
        sender: item.sender.clone(),
        did: item.did.clone(),
        public_key_hex: item.public_key_hex.clone(),
        signature: item.signature.clone(),
        nonce: item.nonce,
        reason: item.reason.clone(),
        timestamp: item.timestamp,
    }
});

try_from!(item: &sahyadri_rpc::SubmitDidDeactivateResponseMessage, RpcResult<sahyadri_rpc_core::SubmitDidDeactivateResponse>, {
    Self { transaction_id: item.transaction_id.clone(), error: None }
});

try_from!(item: &sahyadri_rpc::GetSubnetworkRequestMessage, sahyadri_rpc_core::GetSubnetworkRequest, {
    Self { subnetwork_id: sahyadri_rpc_core::RpcSubnetworkId::from_str(&item.subnetwork_id)? }
});
try_from!(item: &sahyadri_rpc::GetSubnetworkResponseMessage, RpcResult<sahyadri_rpc_core::GetSubnetworkResponse>, {
    Self { gas_limit: item.gas_limit }
});

try_from!(item: &sahyadri_rpc::GetVirtualChainFromBlockRequestMessage, sahyadri_rpc_core::GetVirtualChainFromBlockRequest, {
    Self { start_hash: RpcHash::from_str(&item.start_hash)?, include_accepted_transaction_ids: item.include_accepted_transaction_ids, min_confirmation_count: item.min_confirmation_count }
});
try_from!(item: &sahyadri_rpc::GetVirtualChainFromBlockResponseMessage, RpcResult<sahyadri_rpc_core::GetVirtualChainFromBlockResponse>, {
    Self {
        removed_chain_block_hashes: item
            .removed_chain_block_hashes
            .iter()
            .map(|x| RpcHash::from_str(x))
            .collect::<Result<Vec<_>, _>>()?,
        added_chain_block_hashes: item.added_chain_block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        accepted_transaction_ids: item.accepted_transaction_ids.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?,
    }
});

try_from!(item: &sahyadri_rpc::GetVirtualChainFromBlockV2RequestMessage, sahyadri_rpc_core::GetVirtualChainFromBlockV2Request, {
    Self {
        start_hash: RpcHash::from_str(&item.start_hash)?,
        data_verbosity_level: item.data_verbosity_level.map(RpcDataVerbosityLevel::try_from).transpose()?,
        min_confirmation_count: item.min_confirmation_count
    }
});
try_from!(item: &sahyadri_rpc::GetVirtualChainFromBlockV2ResponseMessage, RpcResult<sahyadri_rpc_core::GetVirtualChainFromBlockV2Response>, {
    Self {
        removed_chain_block_hashes: Arc::new(item.removed_chain_block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?),
        added_chain_block_hashes: Arc::new(item.added_chain_block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?),
        chain_block_accepted_transactions: Arc::new(item.chain_block_accepted_transactions.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?),
    }
});

try_from!(item: &sahyadri_rpc::GetBlocksRequestMessage, sahyadri_rpc_core::GetBlocksRequest, {
    Self {
        low_hash: if item.low_hash.is_empty() { None } else { Some(RpcHash::from_str(&item.low_hash)?) },
        include_blocks: item.include_blocks,
        include_transactions: item.include_transactions,
    }
});
try_from!(item: &sahyadri_rpc::GetBlocksResponseMessage, RpcResult<sahyadri_rpc_core::GetBlocksResponse>, {
    Self {
        block_hashes: item.block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        blocks: item.blocks.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?,
    }
});

try_from!(&sahyadri_rpc::GetBlockCountRequestMessage, sahyadri_rpc_core::GetBlockCountRequest);
try_from!(item: &sahyadri_rpc::GetBlockCountResponseMessage, RpcResult<sahyadri_rpc_core::GetBlockCountResponse>, {
    Self { header_count: item.header_count, block_count: item.block_count }
});

try_from!(&sahyadri_rpc::GetSahyadriDagInfoRequestMessage, sahyadri_rpc_core::GetSahyadriDagInfoRequest);
try_from!(item: &sahyadri_rpc::GetSahyadriDagInfoResponseMessage, RpcResult<sahyadri_rpc_core::GetSahyadriDagInfoResponse>, {
    Self {
        network: sahyadri_rpc_core::RpcNetworkId::from_prefixed(&item.network_name)?,
        block_count: item.block_count,
        header_count: item.header_count,
        tip_hashes: item.tip_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        difficulty: item.difficulty,
        past_median_time: item.past_median_time as u64,
        virtual_parent_hashes: item.virtual_parent_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        pruning_point_hash: RpcHash::from_str(&item.pruning_point_hash)?,
        virtual_daa_score: item.virtual_daa_score,
        sink: item.sink.parse()?,
    }
});

try_from!(item: &sahyadri_rpc::ResolveFinalityConflictRequestMessage, sahyadri_rpc_core::ResolveFinalityConflictRequest, {
    Self { finality_block_hash: RpcHash::from_str(&item.finality_block_hash)? }
});
try_from!(&sahyadri_rpc::ResolveFinalityConflictResponseMessage, RpcResult<sahyadri_rpc_core::ResolveFinalityConflictResponse>);

try_from!(&sahyadri_rpc::ShutdownRequestMessage, sahyadri_rpc_core::ShutdownRequest);
try_from!(&sahyadri_rpc::ShutdownResponseMessage, RpcResult<sahyadri_rpc_core::ShutdownResponse>);

try_from!(item: &sahyadri_rpc::GetHeadersRequestMessage, sahyadri_rpc_core::GetHeadersRequest, {
    Self { start_hash: RpcHash::from_str(&item.start_hash)?, limit: item.limit, is_ascending: item.is_ascending }
});
try_from!(item: &sahyadri_rpc::GetHeadersResponseMessage, RpcResult<sahyadri_rpc_core::GetHeadersResponse>, {
    // TODO
    Self { headers: vec![] }
});

try_from!(item: &sahyadri_rpc::GetRegistryByAddressesRequestMessage, sahyadri_rpc_core::GetRegistryByAddressesRequest, {
    Self { addresses: item.addresses.iter().map(|x| x.as_str().try_into()).collect::<Result<Vec<_>, _>>()? }
});
try_from!(item: &sahyadri_rpc::GetRegistryByAddressesResponseMessage, RpcResult<sahyadri_rpc_core::GetRegistryByAddressesResponse>, {
    Self { entries: item.entries.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()? }
});

try_from!(item: &sahyadri_rpc::GetAccountProofRequestMessage, sahyadri_rpc_core::GetAccountProofRequest, {
    Self {
        address: item.address.as_str().try_into()?,
        block_hash: item.block_hash.as_ref().map(|h| RpcHash::from_str(h)).transpose()?,
    }
});

try_from!(item: &sahyadri_rpc::GetAccountProofResponseMessage, RpcResult<sahyadri_rpc_core::GetAccountProofResponse>, {
    Self {
        proof: item.proof.as_ref()
            .ok_or(RpcError::MissingRpcFieldError("GetAccountProofResponse".to_string(), "proof".to_string()))?
            .try_into()?,
    }
});

// ─── SyncWave conversions ───

from!(item: &sahyadri_rpc_core::GetSyncWaveMetadataRequest, sahyadri_rpc::GetSyncWaveMetadataRequestMessage, {
    Self { block_hash: item.block_hash.map(|h| h.to_string()) }
});
try_from!(item: &sahyadri_rpc::GetSyncWaveMetadataRequestMessage, sahyadri_rpc_core::GetSyncWaveMetadataRequest, {
    Self { block_hash: item.block_hash.as_ref().map(|h| RpcHash::from_str(h)).transpose()? }
});

from!(item: &sahyadri_rpc_core::RpcSyncWaveMetadata, sahyadri_rpc::RpcSyncWaveMetadata, {
    Self {
        block_hash: item.block_hash.to_string(),
        block_height: item.block_height,
        account_root: item.account_root.to_string(),
        total_smt_nodes: item.total_smt_nodes,
        total_accounts: item.total_accounts,
        total_did_states: item.total_did_states,
        chunk_size: item.chunk_size,
        total_chunks: item.total_chunks,
        chain_proof_wire: item.chain_proof_wire.clone(),
    }
});
try_from!(item: &sahyadri_rpc::RpcSyncWaveMetadata, sahyadri_rpc_core::RpcSyncWaveMetadata, {
    Self {
        block_hash: RpcHash::from_str(&item.block_hash)?,
        block_height: item.block_height,
        account_root: RpcHash::from_str(&item.account_root)?,
        total_smt_nodes: item.total_smt_nodes,
        total_accounts: item.total_accounts,
        total_did_states: item.total_did_states,
        chunk_size: item.chunk_size,
        total_chunks: item.total_chunks,
        chain_proof_wire: item.chain_proof_wire.clone(),
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::GetSyncWaveMetadataResponse>, sahyadri_rpc::GetSyncWaveMetadataResponseMessage, {
    Self {
        metadata: Some((&item.metadata).into()),
        error: None,
    }
});
try_from!(item: &sahyadri_rpc::GetSyncWaveMetadataResponseMessage, RpcResult<sahyadri_rpc_core::GetSyncWaveMetadataResponse>, {
    Self {
        metadata: item.metadata.as_ref()
            .ok_or(RpcError::MissingRpcFieldError("GetSyncWaveMetadataResponse".to_string(), "metadata".to_string()))?
            .try_into()?,
    }
});

from!(item: &sahyadri_rpc_core::DownloadSyncWaveChunkRequest, sahyadri_rpc::DownloadSyncWaveChunkRequestMessage, {
    Self {
        block_hash: item.block_hash.to_string(),
        chunk_index: item.chunk_index,
    }
});
try_from!(item: &sahyadri_rpc::DownloadSyncWaveChunkRequestMessage, sahyadri_rpc_core::DownloadSyncWaveChunkRequest, {
    Self {
        block_hash: RpcHash::from_str(&item.block_hash)?,
        chunk_index: item.chunk_index,
    }
});

from!(item: RpcResult<&sahyadri_rpc_core::DownloadSyncWaveChunkResponse>, sahyadri_rpc::DownloadSyncWaveChunkResponseMessage, {
    Self {
        data: item.data.clone(),
        chunk_index: item.chunk_index,
        total_chunks: item.total_chunks,
        error: None,
    }
});
try_from!(item: &sahyadri_rpc::DownloadSyncWaveChunkResponseMessage, RpcResult<sahyadri_rpc_core::DownloadSyncWaveChunkResponse>, {
    Self {
        data: item.data.clone(),
        chunk_index: item.chunk_index,
        total_chunks: item.total_chunks,
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProof, sahyadri_rpc_core::RpcAccountProof, {
    Self {
        block_hash: item.block_hash.clone(),
        account_root: item.account_root.clone(),
        key: item.key.clone(),
        proof: item.proof.as_ref()
            .ok_or(RpcError::MissingRpcFieldError("RpcAccountProof".to_string(), "proof".to_string()))?
            .try_into()?,
        state: item.state.as_ref().map(|s| s.try_into()).transpose()?,
        state_hash: item.state_hash.clone(),
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProofPayload, sahyadri_rpc_core::RpcAccountProofPayload, {
    Self {
        siblings: item.siblings.clone(),
        terminal: item.terminal.as_ref()
            .ok_or(RpcError::MissingRpcFieldError("RpcAccountProofPayload".to_string(), "terminal".to_string()))?
            .try_into()?,
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProofTerminal, sahyadri_rpc_core::RpcAccountProofTerminal, {
    match item.kind.as_str() {
        "Empty" => sahyadri_rpc_core::RpcAccountProofTerminal::Empty,
        "Leaf" => sahyadri_rpc_core::RpcAccountProofTerminal::Leaf {
            key: item.key.clone()
                .ok_or(RpcError::MissingRpcFieldError("RpcAccountProofTerminal".to_string(), "key".to_string()))?,
            value: item.value.clone()
                .ok_or(RpcError::MissingRpcFieldError("RpcAccountProofTerminal".to_string(), "value".to_string()))?,
        },
        other => return Err(RpcError::General(format!("unknown terminal kind: {other}"))),
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProofState, sahyadri_rpc_core::RpcAccountProofState, {
    Self {
        balance: item.balance,
        recent_flashes: item.recent_flashes.iter().map(|f| f.try_into()).collect::<Result<Vec<_>, _>>()?,
        saras_index: item.saras_index,
        saras_commitment: item.saras_commitment.clone(),
        saras_used_bitmap: item.saras_used_bitmap,
        pending_rewards: item.pending_rewards.iter().map(|r| r.try_into()).collect::<Result<Vec<_>, _>>()?,
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProofPendingReward, sahyadri_rpc_core::RpcAccountProofPendingReward, {
    Self {
        amount: item.amount,
        mature_daa_score: item.mature_daa_score,
    }
});
try_from!(item: &sahyadri_rpc::RpcAccountProofFlashEntry, sahyadri_rpc_core::RpcAccountProofFlashEntry, {
    Self {
        flash_id: item.flash_id.clone(),
        expiry_daa_score: item.expiry_daa_score,
    }
});
try_from!(item: &sahyadri_rpc::GetBalanceByAddressRequestMessage, sahyadri_rpc_core::GetBalanceByAddressRequest, {
    Self { address: item.address.as_str().try_into()? }
});
try_from!(item: &sahyadri_rpc::GetBalanceByAddressResponseMessage, RpcResult<sahyadri_rpc_core::GetBalanceByAddressResponse>, {
    Self { balance: item.balance }
});
try_from!(_item: &sahyadri_rpc::GetDaaScoreRequestMessage, sahyadri_rpc_core::GetDaaScoreRequest, {
    Self {}
});
try_from!(item: &sahyadri_rpc::GetDaaScoreResponseMessage, RpcResult<sahyadri_rpc_core::GetDaaScoreResponse>, {
    Self { daa_score: item.daa_score }
});
try_from!(item: &sahyadri_rpc::GetBalancesByAddressesRequestMessage, sahyadri_rpc_core::GetBalancesByAddressesRequest, {
    Self { addresses: item.addresses.iter().map(|x| x.as_str().try_into()).collect::<Result<Vec<_>, _>>()? }
});
try_from!(item: &sahyadri_rpc::GetBalancesByAddressesResponseMessage, RpcResult<sahyadri_rpc_core::GetBalancesByAddressesResponse>, {
    Self { entries: item.entries.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()? }
});

try_from!(&sahyadri_rpc::GetSinkBlueScoreRequestMessage, sahyadri_rpc_core::GetSinkBlueScoreRequest);
try_from!(item: &sahyadri_rpc::GetSinkBlueScoreResponseMessage, RpcResult<sahyadri_rpc_core::GetSinkBlueScoreResponse>, {
    Self { blue_score: item.blue_score }
});

try_from!(item: &sahyadri_rpc::BanRequestMessage, sahyadri_rpc_core::BanRequest, { Self { ip: RpcIpAddress::from_str(&item.ip)? } });
try_from!(&sahyadri_rpc::BanResponseMessage, RpcResult<sahyadri_rpc_core::BanResponse>);

try_from!(item: &sahyadri_rpc::UnbanRequestMessage, sahyadri_rpc_core::UnbanRequest, { Self { ip: RpcIpAddress::from_str(&item.ip)? } });
try_from!(&sahyadri_rpc::UnbanResponseMessage, RpcResult<sahyadri_rpc_core::UnbanResponse>);

try_from!(item: &sahyadri_rpc::EstimateNetworkHashesPerSecondRequestMessage, sahyadri_rpc_core::EstimateNetworkHashesPerSecondRequest, {
    Self {
        window_size: item.window_size,
        start_hash: if item.start_hash.is_empty() { None } else { Some(RpcHash::from_str(&item.start_hash)?) },
    }
});
try_from!(
    item: &sahyadri_rpc::EstimateNetworkHashesPerSecondResponseMessage,
    RpcResult<sahyadri_rpc_core::EstimateNetworkHashesPerSecondResponse>,
    { Self { network_hashes_per_second: item.network_hashes_per_second } }
);

try_from!(item: &sahyadri_rpc::GetMempoolEntriesByAddressesRequestMessage, sahyadri_rpc_core::GetMempoolEntriesByAddressesRequest, {
    Self {
        addresses: item.addresses.iter().map(|x| x.as_str().try_into()).collect::<Result<Vec<_>, _>>()?,
        include_orphan_pool: item.include_orphan_pool,
        filter_transaction_pool: item.filter_transaction_pool,
    }
});
try_from!(
    item: &sahyadri_rpc::GetMempoolEntriesByAddressesResponseMessage,
    RpcResult<sahyadri_rpc_core::GetMempoolEntriesByAddressesResponse>,
    { Self { entries: item.entries.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()? } }
);

try_from!(&sahyadri_rpc::GetCoinSupplyRequestMessage, sahyadri_rpc_core::GetCoinSupplyRequest);
try_from!(item: &sahyadri_rpc::GetCoinSupplyResponseMessage, RpcResult<sahyadri_rpc_core::GetCoinSupplyResponse>, {
    Self { max_kana: item.max_kana, circulating_kana: item.circulating_kana }
});

try_from!(item: &sahyadri_rpc::GetDaaScoreTimestampEstimateRequestMessage, sahyadri_rpc_core::GetDaaScoreTimestampEstimateRequest , {
    Self {
        daa_scores: item.daa_scores.clone()
    }
});
try_from!(item: &sahyadri_rpc::GetDaaScoreTimestampEstimateResponseMessage, RpcResult<sahyadri_rpc_core::GetDaaScoreTimestampEstimateResponse>, {
    Self { timestamps: item.timestamps.clone() }
});

try_from!(&sahyadri_rpc::GetFeeEstimateRequestMessage, sahyadri_rpc_core::GetFeeEstimateRequest);
try_from!(item: &sahyadri_rpc::GetFeeEstimateResponseMessage, RpcResult<sahyadri_rpc_core::GetFeeEstimateResponse>, {
    Self {
        estimate: item.estimate
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("GetFeeEstimateResponseMessage".to_string(), "estimate".to_string()))?
            .try_into()?
    }
});
try_from!(item: &sahyadri_rpc::GetFeeEstimateExperimentalRequestMessage, sahyadri_rpc_core::GetFeeEstimateExperimentalRequest, {
    Self {
        verbose: item.verbose
    }
});
try_from!(item: &sahyadri_rpc::GetFeeEstimateExperimentalResponseMessage, RpcResult<sahyadri_rpc_core::GetFeeEstimateExperimentalResponse>, {
    Self {
        estimate: item.estimate
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("GetFeeEstimateExperimentalResponseMessage".to_string(), "estimate".to_string()))?
            .try_into()?,
        verbose: item.verbose.as_ref().map(|x| x.try_into()).transpose()?
    }
});

try_from!(item: &sahyadri_rpc::GetCurrentBlockColorRequestMessage, sahyadri_rpc_core::GetCurrentBlockColorRequest, {
    Self {
        hash: RpcHash::from_str(&item.hash)?
    }
});
try_from!(item: &sahyadri_rpc::GetCurrentBlockColorResponseMessage, RpcResult<sahyadri_rpc_core::GetCurrentBlockColorResponse>, {
    Self {
        blue: item.blue
    }
});
try_from!(item: &sahyadri_rpc::GetRegistryUnitReturnAddressRequestMessage, sahyadri_rpc_core::GetRegistryUnitReturnAddressRequest , {
    Self {
        txid: Hash::from_str(&item.txid).unwrap_or_default(),
        accepting_block_daa_score: item.accepting_block_daa_score
    }
});
try_from!(item: &sahyadri_rpc::GetRegistryUnitReturnAddressResponseMessage, RpcResult<sahyadri_rpc_core::GetRegistryUnitReturnAddressResponse>, {
    Self { return_address: Address::try_from(item.return_address.clone())? }
});

try_from!(&sahyadri_rpc::PingRequestMessage, sahyadri_rpc_core::PingRequest);
try_from!(&sahyadri_rpc::PingResponseMessage, RpcResult<sahyadri_rpc_core::PingResponse>);

try_from!(item: &sahyadri_rpc::GetMetricsRequestMessage, sahyadri_rpc_core::GetMetricsRequest, {
    Self {
        process_metrics: item.process_metrics,
        connection_metrics: item.connection_metrics,
        bandwidth_metrics:item.bandwidth_metrics,
        consensus_metrics: item.consensus_metrics,
        storage_metrics: item.storage_metrics,
        custom_metrics : item.custom_metrics,
    }
});
try_from!(item: &sahyadri_rpc::GetMetricsResponseMessage, RpcResult<sahyadri_rpc_core::GetMetricsResponse>, {
    Self {
        server_time: item.server_time,
        process_metrics: item.process_metrics.as_ref().map(|x| x.try_into()).transpose()?,
        connection_metrics: item.connection_metrics.as_ref().map(|x| x.try_into()).transpose()?,
        bandwidth_metrics: item.bandwidth_metrics.as_ref().map(|x| x.try_into()).transpose()?,
        consensus_metrics: item.consensus_metrics.as_ref().map(|x| x.try_into()).transpose()?,
        storage_metrics: item.storage_metrics.as_ref().map(|x| x.try_into()).transpose()?,
        // TODO
        custom_metrics: None,
    }
});

try_from!(item: &sahyadri_rpc::GetConnectionsRequestMessage, sahyadri_rpc_core::GetConnectionsRequest, {
    Self { include_profile_data : item.include_profile_data }
});
try_from!(item: &sahyadri_rpc::GetConnectionsResponseMessage, RpcResult<sahyadri_rpc_core::GetConnectionsResponse>, {
    Self {
        clients: item.clients,
        peers: item.peers as u16,
        profile_data: item.profile_data.as_ref().map(|x| x.try_into()).transpose()?,
    }
});

try_from!(&sahyadri_rpc::GetSystemInfoRequestMessage, sahyadri_rpc_core::GetSystemInfoRequest);
try_from!(item: &sahyadri_rpc::GetSystemInfoResponseMessage, RpcResult<sahyadri_rpc_core::GetSystemInfoResponse>, {
    Self {
        version: item.version.clone(),
        system_id: (!item.system_id.is_empty()).then(|| FromHex::from_hex(&item.system_id)).transpose()?,
        git_hash: (!item.git_hash.is_empty()).then(|| FromHex::from_hex(&item.git_hash)).transpose()?,
        total_memory: item.total_memory,
        cpu_physical_cores: item.core_num as u16,
        fd_limit: item.fd_limit,
        proxy_socket_limit_per_cpu_core : (item.proxy_socket_limit_per_cpu_core > 0).then_some(item.proxy_socket_limit_per_cpu_core),
    }
});

try_from!(&sahyadri_rpc::GetServerInfoRequestMessage, sahyadri_rpc_core::GetServerInfoRequest);
try_from!(item: &sahyadri_rpc::GetServerInfoResponseMessage, RpcResult<sahyadri_rpc_core::GetServerInfoResponse>, {
    Self {
        rpc_api_version: item.rpc_api_version as u16,
        rpc_api_revision: item.rpc_api_revision as u16,
        server_version: item.server_version.clone(),
        network_id: NetworkId::from_str(&item.network_id)?,
        has_registry_unit_index: item.has_registry_unit_index,
        is_synced: item.is_synced,
        virtual_daa_score: item.virtual_daa_score,
    }
});

try_from!(&sahyadri_rpc::GetSyncStatusRequestMessage, sahyadri_rpc_core::GetSyncStatusRequest);
try_from!(item: &sahyadri_rpc::GetSyncStatusResponseMessage, RpcResult<sahyadri_rpc_core::GetSyncStatusResponse>, {
    Self {
        is_synced: item.is_synced,
    }
});

try_from!(item: &sahyadri_rpc::NotifyRegistryChangedRequestMessage, sahyadri_rpc_core::NotifyRegistryChangedRequest, {
    Self {
        addresses: item.addresses.iter().map(|x| x.as_str().try_into()).collect::<Result<Vec<_>, _>>()?,
        command: item.command.into(),
    }
});
try_from!(item: &sahyadri_rpc::StopNotifyingRegistryChangedRequestMessage, sahyadri_rpc_core::NotifyRegistryChangedRequest, {
    Self {
        addresses: item.addresses.iter().map(|x| x.as_str().try_into()).collect::<Result<Vec<_>, _>>()?,
        command: Command::Stop,
    }
});
try_from!(&sahyadri_rpc::NotifyRegistryChangedResponseMessage, RpcResult<sahyadri_rpc_core::NotifyRegistryChangedResponse>);
try_from!(&sahyadri_rpc::StopNotifyingRegistryChangedResponseMessage, RpcResult<sahyadri_rpc_core::NotifyRegistryChangedResponse>);

try_from!(
    item: &sahyadri_rpc::NotifyPruningPointRegistryUnitSetOverrideRequestMessage,
    sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideRequest,
    { Self { command: item.command.into() } }
);
try_from!(
    _item: &sahyadri_rpc::StopNotifyingPruningPointRegistryUnitSetOverrideRequestMessage,
    sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideRequest,
    { Self { command: Command::Stop } }
);
try_from!(
    &sahyadri_rpc::NotifyPruningPointRegistryUnitSetOverrideResponseMessage,
    RpcResult<sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideResponse>
);
try_from!(
    &sahyadri_rpc::StopNotifyingPruningPointRegistryUnitSetOverrideResponseMessage,
    RpcResult<sahyadri_rpc_core::NotifyPruningPointRegistryUnitSetOverrideResponse>
);

try_from!(item: &sahyadri_rpc::NotifyFinalityConflictRequestMessage, sahyadri_rpc_core::NotifyFinalityConflictRequest, {
    Self { command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifyFinalityConflictResponseMessage, RpcResult<sahyadri_rpc_core::NotifyFinalityConflictResponse>);

try_from!(item: &sahyadri_rpc::NotifyVirtualDaaScoreChangedRequestMessage, sahyadri_rpc_core::NotifyVirtualDaaScoreChangedRequest, {
    Self { command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifyVirtualDaaScoreChangedResponseMessage, RpcResult<sahyadri_rpc_core::NotifyVirtualDaaScoreChangedResponse>);

try_from!(item: &sahyadri_rpc::NotifyVirtualChainChangedRequestMessage, sahyadri_rpc_core::NotifyVirtualChainChangedRequest, {
    Self { include_accepted_transaction_ids: item.include_accepted_transaction_ids, command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifyVirtualChainChangedResponseMessage, RpcResult<sahyadri_rpc_core::NotifyVirtualChainChangedResponse>);

try_from!(item: &sahyadri_rpc::NotifySinkBlueScoreChangedRequestMessage, sahyadri_rpc_core::NotifySinkBlueScoreChangedRequest, {
    Self { command: item.command.into() }
});
try_from!(&sahyadri_rpc::NotifySinkBlueScoreChangedResponseMessage, RpcResult<sahyadri_rpc_core::NotifySinkBlueScoreChangedResponse>);

// ----------------------------------------------------------------------------
// Unit tests
// ----------------------------------------------------------------------------

// TODO: tests

#[cfg(test)]
mod tests {
    use sahyadri_rpc_core::{RpcError, RpcResult, SubmitBlockRejectReason, SubmitBlockReport, SubmitBlockResponse};

    use crate::sahyadri_rpc::{self, SubmitBlockResponseMessage, submit_block_response_message::RejectReason};

    #[test]
    fn test_submit_block_response() {
        struct Test {
            rpc_core: RpcResult<sahyadri_rpc_core::SubmitBlockResponse>,
            sahyadri_rpc: sahyadri_rpc::SubmitBlockResponseMessage,
        }
        impl Test {
            fn new(
                rpc_core: RpcResult<sahyadri_rpc_core::SubmitBlockResponse>,
                sahyadri_rpc: sahyadri_rpc::SubmitBlockResponseMessage,
            ) -> Self {
                Self { rpc_core, sahyadri_rpc }
            }
        }
        let tests = vec![
            Test::new(
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Success }),
                SubmitBlockResponseMessage { reject_reason: RejectReason::None as i32, error: None },
            ),
            Test::new(
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::BlockInvalid) }),
                SubmitBlockResponseMessage {
                    reject_reason: RejectReason::BlockInvalid as i32,
                    error: Some(sahyadri_rpc::RpcError {
                        message: RpcError::SubmitBlockError(SubmitBlockRejectReason::BlockInvalid).to_string(),
                    }),
                },
            ),
            Test::new(
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::IsInIBD) }),
                SubmitBlockResponseMessage {
                    reject_reason: RejectReason::IsInIbd as i32,
                    error: Some(sahyadri_rpc::RpcError {
                        message: RpcError::SubmitBlockError(SubmitBlockRejectReason::IsInIBD).to_string(),
                    }),
                },
            ),
            Test::new(
                Ok(SubmitBlockResponse { report: SubmitBlockReport::Reject(SubmitBlockRejectReason::RouteIsFull) }),
                SubmitBlockResponseMessage {
                    reject_reason: RejectReason::None as i32, // This rpc core reject reason has no matching sahyadri_rpc variant
                    error: Some(sahyadri_rpc::RpcError {
                        message: RpcError::SubmitBlockError(SubmitBlockRejectReason::RouteIsFull).to_string(),
                    }),
                },
            ),
        ];

        for test in tests {
            let cnv_wire: SubmitBlockResponseMessage = test.rpc_core.as_ref().map_err(|x| x.clone()).into();
            assert_eq!(cnv_wire.reject_reason, test.sahyadri_rpc.reject_reason);
            assert_eq!(cnv_wire.error.is_some(), test.sahyadri_rpc.error.is_some());
            assert_eq!(cnv_wire.error, test.sahyadri_rpc.error);

            let cnv_rpc_core: RpcResult<SubmitBlockResponse> = (&test.sahyadri_rpc).try_into();
            assert_eq!(cnv_rpc_core.is_ok(), test.rpc_core.is_ok());
            match cnv_rpc_core {
                Ok(ref cnv_response) => {
                    let Ok(ref response) = test.rpc_core else { panic!() };
                    assert_eq!(cnv_response.report, response.report);
                }
                Err(ref cnv_err) => {
                    let Err(ref err) = test.rpc_core else { panic!() };
                    assert_eq!(cnv_err.to_string(), err.to_string());
                }
            }
        }
    }
}
