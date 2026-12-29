use crate::pb as sahyadri_wire;
use sahyadri_consensus_core::subnets::SubnetworkId;

use super::error::ConversionError;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<SubnetworkId> for sahyadri_wire::SubnetworkId {
    fn from(item: SubnetworkId) -> Self {
        Self { bytes: <SubnetworkId as AsRef<[u8]>>::as_ref(&item).to_vec() }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_wire to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<sahyadri_wire::SubnetworkId> for SubnetworkId {
    type Error = ConversionError;

    fn try_from(value: sahyadri_wire::SubnetworkId) -> Result<Self, Self::Error> {
        Ok(value.bytes.as_slice().try_into()?)
    }
}
