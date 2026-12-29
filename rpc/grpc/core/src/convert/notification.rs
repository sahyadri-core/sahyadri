use crate::sahyadri_wire::{
    BlockAddedNotificationMessage, NewBlockTemplateNotificationMessage, RpcNotifyCommand, SahyadridResponse,
    sahyadrid_response::Payload,
};
use crate::sahyadri_wire::{
    FinalityConflictNotificationMessage, FinalityConflictResolvedNotificationMessage,
    NotifyPruningPointRegistryUnitSetOverrideRequestMessage, NotifyPruningPointRegistryUnitSetOverrideResponseMessage,
    NotifyRegistryChangedRequestMessage, NotifyRegistryChangedResponseMessage, PruningPointRegistryUnitSetOverrideNotificationMessage,
    RegistryChangedNotificationMessage, SinkBlueScoreChangedNotificationMessage,
    StopNotifyingPruningPointRegistryUnitSetOverrideRequestMessage, StopNotifyingPruningPointRegistryUnitSetOverrideResponseMessage,
    StopNotifyingRegistryChangedRequestMessage, StopNotifyingRegistryChangedResponseMessage, VirtualChainChangedNotificationMessage,
    VirtualDaaScoreChangedNotificationMessage,
};
use crate::{from, try_from};
use sahyadri_notify::subscription::Command;
use sahyadri_rpc_core::{Notification, RpcError, RpcHash};
use std::str::FromStr;
use std::sync::Arc;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::Notification, SahyadridResponse, { Self { id: 0, payload: Some(item.into()) } });

from!(item: &sahyadri_rpc_core::Notification, Payload, {
    match item {
        Notification::BlockAdded(notification) => Payload::BlockAddedNotification(notification.into()),
        Notification::NewBlockTemplate(notification) => Payload::NewBlockTemplateNotification(notification.into()),
        Notification::VirtualChainChanged(notification) => Payload::VirtualChainChangedNotification(notification.into()),
        Notification::FinalityConflict(notification) => Payload::FinalityConflictNotification(notification.into()),
        Notification::FinalityConflictResolved(notification) => Payload::FinalityConflictResolvedNotification(notification.into()),
        Notification::RegistryChanged(notification) => Payload::RegistryChangedNotification(notification.into()),
        Notification::SinkBlueScoreChanged(notification) => Payload::SinkBlueScoreChangedNotification(notification.into()),
        Notification::VirtualDaaScoreChanged(notification) => Payload::VirtualDaaScoreChangedNotification(notification.into()),
        Notification::PruningPointRegistryUnitSetOverride(notification) => {
            Payload::PruningPointRegistryUnitSetOverrideNotification(notification.into())
        },
    }
});

from!(item: &sahyadri_rpc_core::BlockAddedNotification, BlockAddedNotificationMessage, { Self { block: Some((&*item.block).into()) } });

from!(&sahyadri_rpc_core::NewBlockTemplateNotification, NewBlockTemplateNotificationMessage);

from!(item: &sahyadri_rpc_core::VirtualChainChangedNotification, VirtualChainChangedNotificationMessage, {
    Self {
        removed_chain_block_hashes: item.removed_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        added_chain_block_hashes: item.added_chain_block_hashes.iter().map(|x| x.to_string()).collect(),
        accepted_transaction_ids: item.accepted_transaction_ids.iter().map(|x| x.into()).collect(),
    }
});

from!(item: &sahyadri_rpc_core::FinalityConflictNotification, FinalityConflictNotificationMessage, {
    Self { violating_block_hash: item.violating_block_hash.to_string() }
});

from!(item: &sahyadri_rpc_core::FinalityConflictResolvedNotification, FinalityConflictResolvedNotificationMessage, {
    Self { finality_block_hash: item.finality_block_hash.to_string() }
});

from!(item: &sahyadri_rpc_core::RegistryChangedNotification, RegistryChangedNotificationMessage, {
    Self {
        added: item.added.iter().map(|x| x.into()).collect::<Vec<_>>(),
        removed: item.removed.iter().map(|x| x.into()).collect::<Vec<_>>(),
    }
});

from!(item: &sahyadri_rpc_core::SinkBlueScoreChangedNotification, SinkBlueScoreChangedNotificationMessage, {
    Self { sink_blue_score: item.sink_blue_score }
});

from!(item: &sahyadri_rpc_core::VirtualDaaScoreChangedNotification, VirtualDaaScoreChangedNotificationMessage, {
    Self { virtual_daa_score: item.virtual_daa_score }
});

from!(&sahyadri_rpc_core::PruningPointRegistryUnitSetOverrideNotification, PruningPointRegistryUnitSetOverrideNotificationMessage);

from!(item: Command, RpcNotifyCommand, {
    match item {
        Command::Start => RpcNotifyCommand::NotifyStart,
        Command::Stop => RpcNotifyCommand::NotifyStop,
    }
});

from!(item: &StopNotifyingRegistryChangedRequestMessage, NotifyRegistryChangedRequestMessage, {
    Self { addresses: item.addresses.clone(), command: Command::Stop.into() }
});

from!(_item: &StopNotifyingPruningPointRegistryUnitSetOverrideRequestMessage, NotifyPruningPointRegistryUnitSetOverrideRequestMessage, {
    Self { command: Command::Stop.into() }
});

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &SahyadridResponse, sahyadri_rpc_core::Notification, {
    item.payload
        .as_ref()
        .ok_or_else(|| RpcError::MissingRpcFieldError("SahyadridResponse".to_string(), "payload".to_string()))?
        .try_into()?
});

try_from!(item: &Payload, sahyadri_rpc_core::Notification, {
    match item {
        Payload::BlockAddedNotification(notification) => Notification::BlockAdded(notification.try_into()?),
        Payload::NewBlockTemplateNotification(notification) => Notification::NewBlockTemplate(notification.try_into()?),
        Payload::VirtualChainChangedNotification(notification) => Notification::VirtualChainChanged(notification.try_into()?),
        Payload::FinalityConflictNotification(notification) => Notification::FinalityConflict(notification.try_into()?),
        Payload::FinalityConflictResolvedNotification(notification) => {
            Notification::FinalityConflictResolved(notification.try_into()?)
        }
        Payload::RegistryChangedNotification(notification) => Notification::RegistryChanged(notification.try_into()?),
        Payload::SinkBlueScoreChangedNotification(notification) => Notification::SinkBlueScoreChanged(notification.try_into()?),
        Payload::VirtualDaaScoreChangedNotification(notification) => {
            Notification::VirtualDaaScoreChanged(notification.try_into()?)
        }
        Payload::PruningPointRegistryUnitSetOverrideNotification(notification) => {
            Notification::PruningPointRegistryUnitSetOverride(notification.try_into()?)
        }
        _ => Err(RpcError::UnsupportedFeature)?,
    }
});

try_from!(item: &BlockAddedNotificationMessage, sahyadri_rpc_core::BlockAddedNotification, {
    Self {
        block: Arc::new(
            item.block
                .as_ref()
                .ok_or_else(|| RpcError::MissingRpcFieldError("BlockAddedNotificationMessage".to_string(), "block".to_string()))?
                .try_into()?,
        ),
    }
});

try_from!(&NewBlockTemplateNotificationMessage, sahyadri_rpc_core::NewBlockTemplateNotification);

try_from!(item: &VirtualChainChangedNotificationMessage, sahyadri_rpc_core::VirtualChainChangedNotification, {
    Self {
        removed_chain_block_hashes: Arc::new(
            item.removed_chain_block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        ),
        added_chain_block_hashes: Arc::new(
            item.added_chain_block_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?,
        ),
        accepted_transaction_ids: Arc::new(item.accepted_transaction_ids.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?),
    }
});

try_from!(item: &FinalityConflictNotificationMessage, sahyadri_rpc_core::FinalityConflictNotification, {
    Self { violating_block_hash: RpcHash::from_str(&item.violating_block_hash)? }
});

try_from!(item: &FinalityConflictResolvedNotificationMessage, sahyadri_rpc_core::FinalityConflictResolvedNotification, {
    Self { finality_block_hash: RpcHash::from_str(&item.finality_block_hash)? }
});

try_from!(item: &RegistryChangedNotificationMessage, sahyadri_rpc_core::RegistryChangedNotification, {
    Self {
        added: Arc::new(item.added.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?),
        removed: Arc::new(item.removed.iter().map(|x| x.try_into()).collect::<Result<Vec<_>, _>>()?),
    }
});

try_from!(item: &SinkBlueScoreChangedNotificationMessage, sahyadri_rpc_core::SinkBlueScoreChangedNotification, {
    Self { sink_blue_score: item.sink_blue_score }
});

try_from!(item: &VirtualDaaScoreChangedNotificationMessage, sahyadri_rpc_core::VirtualDaaScoreChangedNotification, {
    Self { virtual_daa_score: item.virtual_daa_score }
});

try_from!(&PruningPointRegistryUnitSetOverrideNotificationMessage, sahyadri_rpc_core::PruningPointRegistryUnitSetOverrideNotification);

from!(item: RpcNotifyCommand, Command, {
    match item {
        RpcNotifyCommand::NotifyStart => Command::Start,
        RpcNotifyCommand::NotifyStop => Command::Stop,
    }
});

from!(item: NotifyRegistryChangedResponseMessage, StopNotifyingRegistryChangedResponseMessage, { Self { error: item.error } });

from!(item: NotifyPruningPointRegistryUnitSetOverrideResponseMessage, StopNotifyingPruningPointRegistryUnitSetOverrideResponseMessage, {
    Self { error: item.error }
});
