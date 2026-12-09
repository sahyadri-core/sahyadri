//!
//! Model structures which are related to IBD pruning point syncing logic. These structures encode
//! a specific syncing protocol and thus do not belong within consensus core.
//!

use sahyadri_consensus_core::{
    BlockHashMap, BlockHashSet, HashMapCustomHasher,
    block::Block,
    trusted::{ExternalAshwaConsensusData, ExternalSahyadriConsensusData, TrustedBlock, TrustedHeader, TrustedSahyadriConsensusData},
};

use crate::common::ProtocolError;

/// A package of *semi-trusted data* used by a syncing node in order to build
/// the sub-DAG in the anticone and in the recent past of the synced pruning point
pub struct TrustedDataPackage {
    pub daa_window: Vec<TrustedHeader>,
    /// Deprecated wire-compatibility payload. Ashwa metadata is authoritative.
    pub sahyadri_consensus_window: Vec<TrustedSahyadriConsensusData>,
}

impl TrustedDataPackage {
    pub fn new(daa_window: Vec<TrustedHeader>, sahyadri_consensus_window: Vec<TrustedSahyadriConsensusData>) -> Self {
        Self { daa_window, sahyadri_consensus_window }
    }

    /// Returns the trusted set -- a sub-DAG in the anti-future of the pruning point which contains
    /// all the blocks and sahyadri_consensus data needed in order to validate the headers in the future of
    /// the pruning point
    pub fn build_trusted_subdag(self, entries: Vec<TrustedDataEntry>) -> Result<Vec<TrustedBlock>, ProtocolError> {
        let mut blocks = Vec::with_capacity(entries.len().saturating_add(self.daa_window.len()));
        let mut set = BlockHashSet::new();
        let mut ashwa_map = BlockHashMap::<ExternalAshwaConsensusData>::new();

        // All trusted headers in the DAA/context window must carry a verified
        // Ashwa chain-parent claim. Old peers without Ashwa metadata fail closed.
        for trusted_header in &self.daa_window {
            let ashwa = trusted_header
                .ashwa_consensus
                .clone()
                .ok_or(ProtocolError::Other("missing Ashwa consensus data for trusted DAA-window header"))?;
            ashwa_map.insert(trusted_header.header.hash, ashwa);
        }

        // Entry blocks are the anticone/body part of the trusted sub-DAG.
        // Their metadata comes from the Ashwa header cover above, never from
        // deprecated blue/red mergeset payloads.
        for entry in entries {
            let block = entry.block;
            let hash = block.hash();
            if set.insert(hash) {
                let ashwa = ashwa_map
                    .get(&hash)
                    .cloned()
                    .ok_or(ProtocolError::Other("missing Ashwa consensus data for trusted entry block"))?;
                blocks.push(TrustedBlock::new_with_ashwa(block, ExternalSahyadriConsensusData::default(), Some(ashwa)));
            }
        }

        // Include the full trusted Ashwa DAA and bounded chain-parent context.
        for trusted_header in self.daa_window {
            let hash = trusted_header.header.hash;
            if set.insert(hash) {
                let ashwa = ashwa_map
                    .get(&hash)
                    .cloned()
                    .ok_or(ProtocolError::Other("missing Ashwa consensus data for trusted context header"))?;
                blocks.push(TrustedBlock::new_with_ashwa(
                    Block::from_header_arc(trusted_header.header.clone()),
                    ExternalSahyadriConsensusData::default(),
                    Some(ashwa),
                ));
            }
        }

        Ok(blocks)
    }
}

/// A block with DAA/SahyadriConsensus indices corresponding to data location within a `TrustedDataPackage`
pub struct TrustedDataEntry {
    pub block: Block,
    pub daa_window_indices: Vec<u64>,
    pub sahyadri_consensus_window_indices: Vec<u64>,
    //
    // Rust rewrite note: the indices fields are no longer needed with the way the pruning point anti-future
    // is maintained now. Meaning we simply build this sub-DAG in a way that the usual traversal operations will
    // return the correct blocks/data without the need for explicitly provided indices.
    //
}

impl TrustedDataEntry {
    pub fn new(block: Block, daa_window_indices: Vec<u64>, sahyadri_consensus_window_indices: Vec<u64>) -> Self {
        Self { block, daa_window_indices, sahyadri_consensus_window_indices }
    }
}

#[cfg(test)]
mod trusted_data_package_ashwa_tests {
    use super::{TrustedDataEntry, TrustedDataPackage};
    use sahyadri_consensus_core::{
        block::Block,
        header::Header,
        trusted::{ExternalAshwaConsensusData, ExternalSahyadriConsensusData, TrustedHeader},
    };
    use std::sync::Arc;

    fn sample_sahyadri_consensus() -> ExternalSahyadriConsensusData {
        ExternalSahyadriConsensusData {
            blue_score: 7,
            blue_work: 0u64.into(),
            selected_parent: 1u64.into(),
            mergeset_blues: vec![2u64.into()],
            mergeset_reds: vec![3u64.into()],
            blues_anticone_sizes: Default::default(),
        }
    }

    fn sample_header(ashwa_consensus: Option<ExternalAshwaConsensusData>) -> TrustedHeader {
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

        TrustedHeader::new_with_ashwa(Arc::new(header), sample_sahyadri_consensus(), ashwa_consensus)
    }

    #[test]
    fn entry_block_preserves_ashwa_chain_parent() {
        let expected = Some(ExternalAshwaConsensusData::new(Some(42u64.into())));
        let trusted_header = sample_header(expected.clone());

        let entry = TrustedDataEntry::new(Block::from_header_arc(trusted_header.header.clone()), vec![], vec![]);

        let package = TrustedDataPackage::new(vec![trusted_header], vec![]);
        let blocks = package.build_trusted_subdag(vec![entry]).expect("trusted entry should build");

        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].ashwa_consensus, expected);
    }

    #[test]
    fn daa_window_block_preserves_synthetic_origin_metadata() {
        let expected = Some(ExternalAshwaConsensusData::new(None));
        let trusted_header = sample_header(expected.clone());

        let package = TrustedDataPackage::new(vec![trusted_header], vec![]);
        let blocks = package.build_trusted_subdag(vec![]).expect("DAA-window block should build");

        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].ashwa_consensus, expected);
        assert!(blocks[0].ashwa_consensus.as_ref().expect("ORIGIN metadata should be present").chain_parent.is_none());
    }

    #[test]
    fn entry_block_preserves_absence_of_ashwa_metadata() {
        let trusted_header = sample_header(None);

        let entry = TrustedDataEntry::new(Block::from_header_arc(trusted_header.header.clone()), vec![], vec![]);

        let package = TrustedDataPackage::new(vec![trusted_header], vec![]);
        let blocks = package.build_trusted_subdag(vec![entry]).expect("legacy trusted entry should build");

        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].ashwa_consensus.is_none());
    }

    #[test]
    fn daa_window_block_preserves_absence_of_ashwa_metadata() {
        let trusted_header = sample_header(None);

        let package = TrustedDataPackage::new(vec![trusted_header], vec![]);
        let blocks = package.build_trusted_subdag(vec![]).expect("legacy DAA-window block should build");

        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].ashwa_consensus.is_none());
    }
}
