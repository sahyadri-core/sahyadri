use crate::sahyadri_rpc::{self};
use crate::{from, try_from};
use sahyadri_rpc_core::RpcError;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_rpc
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcDataVerbosityLevel, sahyadri_rpc::RpcDataVerbosityLevel, {
    match item {
        sahyadri_rpc_core::RpcDataVerbosityLevel::None => sahyadri_rpc::RpcDataVerbosityLevel::None,
        sahyadri_rpc_core::RpcDataVerbosityLevel::Low => sahyadri_rpc::RpcDataVerbosityLevel::Low,
        sahyadri_rpc_core::RpcDataVerbosityLevel::High => sahyadri_rpc::RpcDataVerbosityLevel::High,
        sahyadri_rpc_core::RpcDataVerbosityLevel::Full => sahyadri_rpc::RpcDataVerbosityLevel::Full,
    }
});

// ----------------------------------------------------------------------------
// sahyadri_rpc to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_rpc::RpcDataVerbosityLevel, sahyadri_rpc_core::RpcDataVerbosityLevel,  {
    match item {
        sahyadri_rpc::RpcDataVerbosityLevel::None => sahyadri_rpc_core::RpcDataVerbosityLevel::None,
        sahyadri_rpc::RpcDataVerbosityLevel::Low => sahyadri_rpc_core::RpcDataVerbosityLevel::Low,
        sahyadri_rpc::RpcDataVerbosityLevel::High => sahyadri_rpc_core::RpcDataVerbosityLevel::High,
        sahyadri_rpc::RpcDataVerbosityLevel::Full => sahyadri_rpc_core::RpcDataVerbosityLevel::Full
    }
});
