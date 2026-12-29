use std::str::FromStr;

use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_rpc_core::{RpcError, RpcNodeId, RpcPeerAddress};

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcPeerInfo, sahyadri_wire::GetConnectedPeerInfoMessage, {
    Self {
        id: item.id.to_string(),
        address: item.address.to_string(),
        last_ping_duration: item.last_ping_duration as i64,
        is_outbound: item.is_outbound,
        time_offset: item.time_offset,
        user_agent: item.user_agent.clone(),
        advertised_protocol_version: item.advertised_protocol_version,
        time_connected: item.time_connected as i64,
        is_ibd_peer: item.is_ibd_peer,
    }
});

from!(item: &sahyadri_rpc_core::RpcPeerAddress, sahyadri_wire::GetPeerAddressesKnownAddressMessage, { Self { addr: item.to_string() } });
from!(item: &sahyadri_rpc_core::RpcIpAddress, sahyadri_wire::GetPeerAddressesKnownAddressMessage, { Self { addr: item.to_string() } });

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::GetConnectedPeerInfoMessage, sahyadri_rpc_core::RpcPeerInfo, {
    Self {
        id: RpcNodeId::from_str(&item.id)?,
        address: RpcPeerAddress::from_str(&item.address)?,
        last_ping_duration: item.last_ping_duration as u64,
        is_outbound: item.is_outbound,
        time_offset: item.time_offset,
        user_agent: item.user_agent.clone(),
        advertised_protocol_version: item.advertised_protocol_version,
        time_connected: item.time_connected as u64,
        is_ibd_peer: item.is_ibd_peer,
    }
});

try_from!(item: &sahyadri_wire::GetPeerAddressesKnownAddressMessage, sahyadri_rpc_core::RpcPeerAddress, { Self::from_str(&item.addr)? });
try_from!(item: &sahyadri_wire::GetPeerAddressesKnownAddressMessage, sahyadri_rpc_core::RpcIpAddress, { Self::from_str(&item.addr)? });
