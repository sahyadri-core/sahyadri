use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_rpc_core::RpcError;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcMempoolEntry, sahyadri_wire::RpcMempoolEntry, {
    Self { fee: item.fee, transaction: Some((&item.transaction).into()), is_orphan: item.is_orphan }
});

from!(item: &sahyadri_rpc_core::RpcMempoolEntryByAddress, sahyadri_wire::RpcMempoolEntryByAddress, {
    Self {
        address: (&item.address).into(),
        sending: item.sending.iter().map(|x| x.into()).collect::<Vec<_>>(),
        receiving: item.receiving.iter().map(|x| x.into()).collect::<Vec<_>>(),
    }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcMempoolEntry, sahyadri_rpc_core::RpcMempoolEntry, {
    Self::new(
        item.fee,
        item.transaction
            .as_ref()
            .ok_or_else(|| RpcError::MissingRpcFieldError("RpcMempoolEntry".to_string(), "transaction".to_string()))?
            .try_into()?,
        item.is_orphan,
    )
});

try_from!(item: &sahyadri_wire::RpcMempoolEntryByAddress, sahyadri_rpc_core::RpcMempoolEntryByAddress, {
    Self::new(
        item.address.as_str().try_into()?,
        item.sending.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?,
        item.receiving.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?,
    )
});
