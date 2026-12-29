use sahyadri_consensus_core::trusted::{ExternalAshwaConsensusData, TrustedHeader, TrustedSahyadriConsensusData};

use crate::convert::header::HeaderFormat;
use crate::pb as sahyadri_wire;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<(HeaderFormat, &TrustedHeader)> for sahyadri_wire::DaaBlockV4 {
    fn from(value: (HeaderFormat, &TrustedHeader)) -> Self {
        let (header_format, item) = value;
        Self {
            header: Some((header_format, &*item.header).into()),
            sahyadri_consensus_data: Some((&item.sahyadri_consensus).into()),
            ashwa_consensus_data: item.ashwa_consensus.as_ref().map(Into::into),
        }
    }
}

impl From<&ExternalAshwaConsensusData> for sahyadri_wire::AshwaConsensusData {
    fn from(item: &ExternalAshwaConsensusData) -> Self {
        Self { chain_parent: item.chain_parent.map(|hash| hash.into()) }
    }
}

impl From<&TrustedSahyadriConsensusData> for sahyadri_wire::BlockSahyadriConsensusDataHashPair {
    fn from(item: &TrustedSahyadriConsensusData) -> Self {
        Self { hash: Some(item.hash.into()), sahyadri_consensus_data: Some((&item.sahyadri_consensus).into()) }
    }
}
