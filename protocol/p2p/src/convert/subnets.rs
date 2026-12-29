use crate::pb as sahyadri_rpc;
use sahyadri_consensus_core::subnets::SubnetworkId;

use super::error::ConversionError;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_rpc
// ----------------------------------------------------------------------------

impl From<SubnetworkId> for sahyadri_rpc::SubnetworkId {
    fn from(item: SubnetworkId) -> Self {
        Self { bytes: <SubnetworkId as AsRef<[u8]>>::as_ref(&item).to_vec() }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_rpc to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<sahyadri_rpc::SubnetworkId> for SubnetworkId {
    type Error = ConversionError;

    fn try_from(value: sahyadri_rpc::SubnetworkId) -> Result<Self, Self::Error> {
        Ok(value.bytes.as_slice().try_into()?)
    }
}
