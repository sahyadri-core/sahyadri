use crate::from;
use crate::sahyadri_rpc;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_rpc
// ----------------------------------------------------------------------------

from!(item: sahyadri_rpc_core::RpcError, sahyadri_rpc::RpcError, { Self { message: item.to_string() } });
from!(item: &sahyadri_rpc_core::RpcError, sahyadri_rpc::RpcError, { Self { message: item.to_string() } });

// ----------------------------------------------------------------------------
// sahyadri_rpc to rpc_core
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc::RpcError, sahyadri_rpc_core::RpcError, { sahyadri_rpc_core::RpcError::from(item.message.to_string()) });
