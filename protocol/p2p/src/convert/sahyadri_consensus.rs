use super::{error::ConversionError, option::TryIntoOptionEx};
use crate::convert::header::Versioned;
use crate::pb as sahyadri_wire;
use sahyadri_consensus_core::{
    BlockHashMap, BlueWorkType, HashMapCustomHasher, KType,
    trusted::{ExternalAshwaConsensusData, ExternalSahyadriConsensusData, TrustedHeader, TrustedSahyadriConsensusData},
};
use sahyadri_hashes::Hash;
use std::sync::Arc;

// ----------------------------------------------------------------------------
// consensus_core to sahyadri_wire
// ----------------------------------------------------------------------------

impl From<&ExternalSahyadriConsensusData> for sahyadri_wire::SahyadriConsensusData {
    fn from(item: &ExternalSahyadriConsensusData) -> Self {
        Self {
            blue_score: item.blue_score,
            blue_work: item.blue_work.to_be_bytes_var(),
            selected_parent: Some(item.selected_parent.into()),
            merge_set_blues: item.mergeset_blues.iter().map(|h| h.into()).collect(),
            merge_set_reds: item.mergeset_reds.iter().map(|h| h.into()).collect(),
            blues_anticone_sizes: item
                .blues_anticone_sizes
                .iter()
                .map(|(h, &s)| sahyadri_wire::BluesAnticoneSizes { blue_hash: Some(h.into()), anticone_size: s.into() })
                .collect(),
        }
    }
}

// ----------------------------------------------------------------------------
// sahyadri_wire to consensus_core
// ----------------------------------------------------------------------------

impl TryFrom<sahyadri_wire::BluesAnticoneSizes> for (Hash, KType) {
    type Error = ConversionError;
    fn try_from(item: sahyadri_wire::BluesAnticoneSizes) -> Result<Self, Self::Error> {
        Ok((item.blue_hash.try_into_ex()?, item.anticone_size.try_into()?))
    }
}

impl TryFrom<sahyadri_wire::SahyadriConsensusData> for ExternalSahyadriConsensusData {
    type Error = ConversionError;
    fn try_from(item: sahyadri_wire::SahyadriConsensusData) -> Result<Self, Self::Error> {
        let mut blues_anticone_sizes = BlockHashMap::<KType>::with_capacity(item.blues_anticone_sizes.len());
        for res in item.blues_anticone_sizes.into_iter().map(<(Hash, KType)>::try_from) {
            let (k, v) = res?;
            blues_anticone_sizes.insert(k, v);
        }
        Ok(Self {
            blue_score: item.blue_score,
            blue_work: BlueWorkType::from_be_bytes_var(&item.blue_work)?,
            selected_parent: item.selected_parent.try_into_ex()?,
            mergeset_blues: item.merge_set_blues.into_iter().map(Hash::try_from).collect::<Result<Vec<Hash>, ConversionError>>()?,
            mergeset_reds: item.merge_set_reds.into_iter().map(Hash::try_from).collect::<Result<Vec<Hash>, ConversionError>>()?,
            blues_anticone_sizes,
        })
    }
}

impl TryFrom<sahyadri_wire::BlockSahyadriConsensusDataHashPair> for TrustedSahyadriConsensusData {
    type Error = ConversionError;
    fn try_from(pair: sahyadri_wire::BlockSahyadriConsensusDataHashPair) -> Result<Self, Self::Error> {
        Ok(Self::new(pair.hash.try_into_ex()?, pair.sahyadri_consensus_data.try_into_ex()?))
    }
}

impl TryFrom<Versioned<sahyadri_wire::DaaBlockV4>> for TrustedHeader {
    type Error = ConversionError;

    fn try_from(value: Versioned<sahyadri_wire::DaaBlockV4>) -> Result<Self, Self::Error> {
        let Versioned(header_format, b) = value;
        let header = b.header.ok_or(ConversionError::NoneValue)?;
        let header = Versioned(header_format, header).try_into().map(Arc::new)?;
        let sahyadri_consensus = b.sahyadri_consensus_data.try_into_ex()?;

        let ashwa_consensus = match b.ashwa_consensus_data {
            Some(data) => {
                let chain_parent = data.chain_parent.map(Hash::try_from).transpose()?;
                Some(ExternalAshwaConsensusData::new(chain_parent))
            }
            None => None,
        };

        Ok(TrustedHeader::new_with_ashwa(header, sahyadri_consensus, ashwa_consensus))
    }
}

#[cfg(test)]
mod ashwa_wire_roundtrip_tests {
    use super::*;
    use crate::convert::header::HeaderFormat;
    use prost::Message;
    use sahyadri_consensus_core::header::Header;

    fn sample_trusted_header(ashwa_consensus: Option<ExternalAshwaConsensusData>) -> TrustedHeader {
        let header = Header::new_finalized(
            1,
            vec![vec![1u64.into()]].try_into().expect("valid parent levels"),
            Default::default(),
            Default::default(),
            Default::default(),
            234,
            23,
            567,
            0,
            0u64.into(),
            0,
            Default::default(),
        );

        let sahyadri_consensus = ExternalSahyadriConsensusData {
            blue_score: 7,
            blue_work: 0u64.into(),
            selected_parent: 1u64.into(),
            mergeset_blues: vec![2u64.into()],
            mergeset_reds: vec![3u64.into()],
            blues_anticone_sizes: BlockHashMap::default(),
        };

        TrustedHeader::new_with_ashwa(Arc::new(header), sahyadri_consensus, ashwa_consensus)
    }

    fn protobuf_round_trip(message: sahyadri_wire::DaaBlockV4) -> sahyadri_wire::DaaBlockV4 {
        let encoded = message.encode_to_vec();

        sahyadri_wire::DaaBlockV4::decode(encoded.as_slice()).expect("DaaBlockV4 protobuf decode should succeed")
    }

    #[test]
    fn round_trips_non_genesis_ashwa_chain_parent() {
        let expected_parent: Hash = 42u64.into();

        let original = sample_trusted_header(Some(ExternalAshwaConsensusData::new(Some(expected_parent))));

        let wire: sahyadri_wire::DaaBlockV4 = (HeaderFormat::Compressed, &original).into();

        let decoded_wire = protobuf_round_trip(wire);

        assert!(decoded_wire.ashwa_consensus_data.is_some(), "Ashwa metadata must be present on the wire");

        let recovered =
            TrustedHeader::try_from(Versioned(HeaderFormat::Compressed, decoded_wire)).expect("valid Ashwa metadata should convert");

        assert_eq!(recovered.ashwa_consensus, original.ashwa_consensus);
        assert_eq!(recovered.header.hash, original.header.hash);
    }

    #[test]
    fn round_trips_synthetic_origin_with_no_chain_parent() {
        let original = sample_trusted_header(Some(ExternalAshwaConsensusData::new(None)));

        let wire: sahyadri_wire::DaaBlockV4 = (HeaderFormat::Compressed, &original).into();

        let decoded_wire = protobuf_round_trip(wire);

        let ashwa_wire = decoded_wire.ashwa_consensus_data.as_ref().expect("ORIGIN must carry an Ashwa metadata message");

        assert!(ashwa_wire.chain_parent.is_none(), "ORIGIN metadata must preserve an absent chain parent");

        let recovered =
            TrustedHeader::try_from(Versioned(HeaderFormat::Compressed, decoded_wire)).expect("ORIGIN metadata should convert");

        assert_eq!(recovered.ashwa_consensus, Some(ExternalAshwaConsensusData::new(None)),);
    }

    #[test]
    fn accepts_legacy_message_without_ashwa_metadata() {
        let original = sample_trusted_header(None);

        let wire: sahyadri_wire::DaaBlockV4 = (HeaderFormat::Legacy, &original).into();

        assert!(wire.ashwa_consensus_data.is_none(), "legacy message should omit the Ashwa metadata field");

        let decoded_wire = protobuf_round_trip(wire);

        assert!(decoded_wire.ashwa_consensus_data.is_none());

        let recovered = TrustedHeader::try_from(Versioned(HeaderFormat::Legacy, decoded_wire))
            .expect("legacy message without Ashwa metadata should convert");

        assert!(recovered.ashwa_consensus.is_none());
    }

    #[test]
    fn rejects_malformed_ashwa_chain_parent_hash() {
        let original = sample_trusted_header(None);

        let mut wire: sahyadri_wire::DaaBlockV4 = (HeaderFormat::Compressed, &original).into();

        wire.ashwa_consensus_data =
            Some(sahyadri_wire::AshwaConsensusData { chain_parent: Some(sahyadri_wire::Hash { bytes: vec![0u8; 31] }) });

        let decoded_wire = protobuf_round_trip(wire);

        let result = TrustedHeader::try_from(Versioned(HeaderFormat::Compressed, decoded_wire));

        assert!(result.is_err(), "a 31-byte chain-parent hash must be rejected");
    }
}
