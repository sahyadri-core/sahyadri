use crate::{
    header::Header,
    trusted::{TrustedHeader, TrustedSahyadriConsensusData},
};
use sahyadri_hashes::Hash;
use std::sync::Arc;

pub type PruningPointProof = Vec<Vec<Arc<Header>>>;

pub type PruningPointsList = Vec<Arc<Header>>;

pub struct PruningPointTrustedData {
    /// The pruning point anticone from virtual PoV
    pub anticone: Vec<Hash>,

    /// Union of DAA window data required to verify blocks in the future of the pruning point
    pub daa_window_blocks: Vec<TrustedHeader>,

    /// Union of SAHYADRI_CONSENSUS data required to verify blocks in the future of the pruning point
    pub sahyadri_consensus_blocks: Vec<TrustedSahyadriConsensusData>,
}

#[derive(Clone, Copy)]
pub struct PruningProofMetadata {
    /// Identifies the relay block whose Ashwa work is checked locally.
    pub relay_block_hash: sahyadri_hashes::Hash,
}

impl PruningProofMetadata {
    pub fn new(relay_block_hash: sahyadri_hashes::Hash) -> Self {
        Self { relay_block_hash }
    }
}
