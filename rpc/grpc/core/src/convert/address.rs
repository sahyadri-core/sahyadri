use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_rpc_core::RpcError;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcBalancesByAddressesEntry, sahyadri_wire::RpcBalancesByAddressesEntry, {
    Self { address: (&item.address).into(), balance: item.balance.unwrap_or_default(), error: None }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcBalancesByAddressesEntry, sahyadri_rpc_core::RpcBalancesByAddressesEntry, {
    let balance = if item.error.is_some() { None } else { Some(item.balance) };
    Self { address: item.address.as_str().try_into()?, balance }
});
