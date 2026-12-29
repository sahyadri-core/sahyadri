use crate::from;
use crate::sahyadri_wire;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: sahyadri_rpc_core::RpcError, sahyadri_wire::RpcError, { Self { message: item.to_string() } });
from!(item: &sahyadri_rpc_core::RpcError, sahyadri_wire::RpcError, { Self { message: item.to_string() } });

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

from!(item: &sahyadri_wire::RpcError, sahyadri_rpc_core::RpcError, { sahyadri_rpc_core::RpcError::from(item.message.to_string()) });
