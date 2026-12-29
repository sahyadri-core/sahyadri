use sahyadri_notify::{scope::Scope, subscription::Command};

use crate::sahyadri_wire::{
    NotifyBlockAddedRequestMessage, NotifyFinalityConflictRequestMessage, NotifyNewBlockTemplateRequestMessage,
    NotifyPruningPointRegistryUnitSetOverrideRequestMessage, NotifyRegistryChangedRequestMessage,
    NotifySinkBlueScoreChangedRequestMessage, NotifyVirtualChainChangedRequestMessage, NotifyVirtualDaaScoreChangedRequestMessage,
    SahyadridRequest, SahyadridResponse, sahyadrid_request, sahyadrid_response,
};

impl SahyadridRequest {
    pub fn from_notification_type(scope: &Scope, command: Command) -> Self {
        SahyadridRequest { id: 0, payload: Some(sahyadrid_request::Payload::from_notification_type(scope, command)) }
    }

    pub fn is_subscription(&self) -> bool {
        self.payload.as_ref().is_some_and(|x| x.is_subscription())
    }
}

impl sahyadrid_request::Payload {
    pub fn from_notification_type(scope: &Scope, command: Command) -> Self {
        match scope {
            Scope::BlockAdded(_) => {
                sahyadrid_request::Payload::NotifyBlockAddedRequest(NotifyBlockAddedRequestMessage { command: command.into() })
            }
            Scope::NewBlockTemplate(_) => {
                sahyadrid_request::Payload::NotifyNewBlockTemplateRequest(NotifyNewBlockTemplateRequestMessage {
                    command: command.into(),
                })
            }

            Scope::VirtualChainChanged(scope) => {
                sahyadrid_request::Payload::NotifyVirtualChainChangedRequest(NotifyVirtualChainChangedRequestMessage {
                    command: command.into(),
                    include_accepted_transaction_ids: scope.include_accepted_transaction_ids,
                })
            }
            Scope::FinalityConflict(_) => {
                sahyadrid_request::Payload::NotifyFinalityConflictRequest(NotifyFinalityConflictRequestMessage {
                    command: command.into(),
                })
            }
            Scope::FinalityConflictResolved(_) => {
                sahyadrid_request::Payload::NotifyFinalityConflictRequest(NotifyFinalityConflictRequestMessage {
                    command: command.into(),
                })
            }
            Scope::RegistryChanged(scope) => {
                sahyadrid_request::Payload::NotifyRegistryChangedRequest(NotifyRegistryChangedRequestMessage {
                    addresses: scope.addresses.iter().map(|x| x.into()).collect::<Vec<String>>(),
                    command: command.into(),
                })
            }
            Scope::SinkBlueScoreChanged(_) => {
                sahyadrid_request::Payload::NotifySinkBlueScoreChangedRequest(NotifySinkBlueScoreChangedRequestMessage {
                    command: command.into(),
                })
            }
            Scope::VirtualDaaScoreChanged(_) => {
                sahyadrid_request::Payload::NotifyVirtualDaaScoreChangedRequest(NotifyVirtualDaaScoreChangedRequestMessage {
                    command: command.into(),
                })
            }
            Scope::PruningPointRegistryUnitSetOverride(_) => {
                sahyadrid_request::Payload::NotifyPruningPointRegistryUnitSetOverrideRequest(
                    NotifyPruningPointRegistryUnitSetOverrideRequestMessage { command: command.into() },
                )
            }
        }
    }

    pub fn is_subscription(&self) -> bool {
        use crate::sahyadri_wire::sahyadrid_request::Payload;
        matches!(
            self,
            Payload::NotifyBlockAddedRequest(_)
                | Payload::NotifyVirtualChainChangedRequest(_)
                | Payload::NotifyFinalityConflictRequest(_)
                | Payload::NotifyRegistryChangedRequest(_)
                | Payload::NotifySinkBlueScoreChangedRequest(_)
                | Payload::NotifyVirtualDaaScoreChangedRequest(_)
                | Payload::NotifyPruningPointRegistryUnitSetOverrideRequest(_)
                | Payload::NotifyNewBlockTemplateRequest(_)
                | Payload::StopNotifyingRegistryChangedRequest(_)
                | Payload::StopNotifyingPruningPointRegistryUnitSetOverrideRequest(_)
        )
    }
}

impl SahyadridResponse {
    pub fn is_notification(&self) -> bool {
        match self.payload {
            Some(ref payload) => payload.is_notification(),
            None => false,
        }
    }
}

#[allow(clippy::match_like_matches_macro)]
impl sahyadrid_response::Payload {
    pub fn is_notification(&self) -> bool {
        use crate::sahyadri_wire::sahyadrid_response::Payload;
        match self {
            Payload::BlockAddedNotification(_) => true,
            Payload::VirtualChainChangedNotification(_) => true,
            Payload::FinalityConflictNotification(_) => true,
            Payload::FinalityConflictResolvedNotification(_) => true,
            Payload::RegistryChangedNotification(_) => true,
            Payload::SinkBlueScoreChangedNotification(_) => true,
            Payload::VirtualDaaScoreChangedNotification(_) => true,
            Payload::PruningPointRegistryUnitSetOverrideNotification(_) => true,
            Payload::NewBlockTemplateNotification(_) => true,
            _ => false,
        }
    }
}
