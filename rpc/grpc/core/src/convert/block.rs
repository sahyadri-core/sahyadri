use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_rpc_core::{RpcError, RpcHash};
use std::str::FromStr;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcBlock, sahyadri_wire::RpcBlock, {
    Self {
        header: Some(sahyadri_wire::RpcBlockHeader::from(&item.header)),
        transactions: item.transactions.iter().map(sahyadri_wire::RpcTransaction::from).collect(),
        verbose_data: item.verbose_data.as_ref().map(|x| x.into()),
    }
});

from!(item: &sahyadri_rpc_core::RpcRawBlock, sahyadri_wire::RpcBlock, {
    Self {
        header: Some(sahyadri_wire::RpcBlockHeader::from(&item.header)),
        transactions: item.transactions.iter().map(sahyadri_wire::RpcTransaction::from).collect(),
        verbose_data: None,
    }
});

from!(item: &sahyadri_rpc_core::RpcBlockVerboseData, sahyadri_wire::RpcBlockVerboseData, {
    Self {
        hash: item.hash.to_string(),
        difficulty: item.difficulty,
        selected_parent_hash: item.selected_parent_hash.to_string(),
        transaction_ids: item.transaction_ids.iter().map(|x| x.to_string()).collect(),
        is_header_only: item.is_header_only,
        blue_score: item.blue_score,
        children_hashes: item.children_hashes.iter().map(|x| x.to_string()).collect(),
        merge_set_blues_hashes: item.merge_set_blues_hashes.iter().map(|x| x.to_string()).collect(),
        merge_set_reds_hashes: item.merge_set_reds_hashes.iter().map(|x| x.to_string()).collect(),
        is_chain_block: item.is_chain_block,
    }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcBlock, sahyadri_rpc_core::RpcOptionalBlock, {
    Self {
        header: item
            .header
            .as_ref()
            .map(sahyadri_rpc_core::RpcOptionalHeader::try_from)
            .transpose()?,
        transactions: item.transactions.iter().map(sahyadri_rpc_core::RpcOptionalTransaction::try_from).collect::<Result<Vec<_>, _>>()?,
        verbose_data: item.verbose_data.as_ref().map(sahyadri_rpc_core::RpcBlockVerboseData::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcBlock, sahyadri_rpc_core::RpcBlock, {
    Self {
        header: item
            .header
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("RpcBlock".to_string(), "header".to_string()))?
            .try_into()?,
        transactions: item.transactions.iter().map(sahyadri_rpc_core::RpcTransaction::try_from).collect::<Result<Vec<_>, _>>()?,
        verbose_data: item.verbose_data.as_ref().map(sahyadri_rpc_core::RpcBlockVerboseData::try_from).transpose()?,
    }
});

try_from!(item: &sahyadri_wire::RpcBlock, sahyadri_rpc_core::RpcRawBlock, {
    Self {
    header: sahyadri_rpc_core::RpcRawHeader::try_from(item.header.as_ref().ok_or(RpcError::MissingRpcFieldError("RpcBlock".to_string(), "header".to_string()))?)?,
    transactions: item.transactions.iter().map(sahyadri_rpc_core::RpcTransaction::try_from).collect::<Result<Vec<_>, _>>()?,
    }
});

try_from!(item: &sahyadri_wire::RpcBlockVerboseData, sahyadri_rpc_core::RpcBlockVerboseData, {
    Self {
        hash: RpcHash::from_str(&item.hash)?,
        difficulty: item.difficulty,
        selected_parent_hash: RpcHash::from_str(&item.selected_parent_hash)?,
        transaction_ids: item
            .transaction_ids
            .iter()
            .map(|x| RpcHash::from_str(x))
            .collect::<Result<Vec<sahyadri_rpc_core::RpcHash>, faster_hex::Error>>()?,
        is_header_only: item.is_header_only,
        blue_score: item.blue_score,
        children_hashes: item
            .children_hashes
            .iter()
            .map(|x| RpcHash::from_str(x))
            .collect::<Result<Vec<sahyadri_rpc_core::RpcHash>, faster_hex::Error>>()?,
        merge_set_blues_hashes: item
            .merge_set_blues_hashes
            .iter()
            .map(|x| RpcHash::from_str(x))
            .collect::<Result<Vec<sahyadri_rpc_core::RpcHash>, faster_hex::Error>>()?,
        merge_set_reds_hashes: item
            .merge_set_reds_hashes
            .iter()
            .map(|x| RpcHash::from_str(x))
            .collect::<Result<Vec<sahyadri_rpc_core::RpcHash>, faster_hex::Error>>()?,
        is_chain_block: item.is_chain_block,
    }
});
