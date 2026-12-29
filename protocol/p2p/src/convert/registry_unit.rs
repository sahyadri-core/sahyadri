use crate::pb as sahyadri_wire;
use sahyadri_consensus_core::tx::{RegistryRef, RegistryUnit};

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<&RegistryUnit> for sahyadri_wire::RegistryUnit {
    fn from(entry: &RegistryUnit) -> Self {
        Self {
            amount: entry.amount,
            script_public_key: Some((&entry.script_public_key).into()),
            block_daa_score: entry.block_daa_score,
            is_coinbase: entry.is_coinbase,
        }
    }
}

impl From<(&RegistryRef, &RegistryUnit)> for sahyadri_wire::OutpointAndRegistryUnitPair {
    fn from((outpoint, entry): (&RegistryRef, &RegistryUnit)) -> Self {
        Self { outpoint: Some(outpoint.into()), registry_unit_entry: Some(entry.into()) }
    }
}
