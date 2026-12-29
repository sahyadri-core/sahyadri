use crate::sahyadri_rpc;
use crate::{from, try_from};
use sahyadri_rpc_core::RpcError;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_rpc
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcBalancesByAddressesEntry, sahyadri_rpc::RpcBalancesByAddressesEntry, {
    Self { address: (&item.address).into(), balance: item.balance.unwrap_or_default(), error: None }
});

// ----------------------------------------------------------------------------
// sahyadri_rpc to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_rpc::RpcBalancesByAddressesEntry, sahyadri_rpc_core::RpcBalancesByAddressesEntry, {
    let balance = if item.error.is_some() { None } else { Some(item.balance) };
    Self { address: item.address.as_str().try_into()?, balance }
});
