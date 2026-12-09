use sahyadri_consensus_core::trusted::{ExternalAshwaConsensusData, TrustedHeader, TrustedSahyadriConsensusData};

use crate::convert::header::HeaderFormat;
use crate::pb as protowire;

// ----------------------------------------------------------------------------
// consensus_core to protowire
// ----------------------------------------------------------------------------

impl From<(HeaderFormat, &TrustedHeader)> for protowire::DaaBlockV4 {
    fn from(value: (HeaderFormat, &TrustedHeader)) -> Self {
        let (header_format, item) = value;
        Self {
            header: Some((header_format, &*item.header).into()),
            sahyadri_consensus_data: Some((&item.sahyadri_consensus).into()),
            ashwa_consensus_data: item.ashwa_consensus.as_ref().map(Into::into),
        }
    }
}

impl From<&ExternalAshwaConsensusData> for protowire::AshwaConsensusData {
    fn from(item: &ExternalAshwaConsensusData) -> Self {
        Self { chain_parent: item.chain_parent.map(|hash| hash.into()) }
    }
}

impl From<&TrustedSahyadriConsensusData> for protowire::BlockSahyadriConsensusDataHashPair {
    fn from(item: &TrustedSahyadriConsensusData) -> Self {
        Self { hash: Some(item.hash.into()), sahyadri_consensus_data: Some((&item.sahyadri_consensus).into()) }
    }
}
