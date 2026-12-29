use crate::sahyadri_wire::{self};
use crate::{from, try_from};
use sahyadri_rpc_core::RpcError;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcDataVerbosityLevel, sahyadri_wire::RpcDataVerbosityLevel, {
    match item {
        sahyadri_rpc_core::RpcDataVerbosityLevel::None => sahyadri_wire::RpcDataVerbosityLevel::None,
        sahyadri_rpc_core::RpcDataVerbosityLevel::Low => sahyadri_wire::RpcDataVerbosityLevel::Low,
        sahyadri_rpc_core::RpcDataVerbosityLevel::High => sahyadri_wire::RpcDataVerbosityLevel::High,
        sahyadri_rpc_core::RpcDataVerbosityLevel::Full => sahyadri_wire::RpcDataVerbosityLevel::Full,
    }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcDataVerbosityLevel, sahyadri_rpc_core::RpcDataVerbosityLevel,  {
    match item {
        sahyadri_wire::RpcDataVerbosityLevel::None => sahyadri_rpc_core::RpcDataVerbosityLevel::None,
        sahyadri_wire::RpcDataVerbosityLevel::Low => sahyadri_rpc_core::RpcDataVerbosityLevel::Low,
        sahyadri_wire::RpcDataVerbosityLevel::High => sahyadri_rpc_core::RpcDataVerbosityLevel::High,
        sahyadri_wire::RpcDataVerbosityLevel::Full => sahyadri_rpc_core::RpcDataVerbosityLevel::Full
    }
});
