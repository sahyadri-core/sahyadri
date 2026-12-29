use crate::{BlockHashMap, BlueWorkType, KType, block::Block, header::Header};
use sahyadri_hashes::Hash;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Deprecated legacy ordering compatibility payload retained temporarily for wire
/// compatibility. Ashwa metadata is authoritative; trusted proof construction
/// now emits this structure empty and proof import ignores peer-supplied values.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalSahyadriConsensusData {
    pub blue_score: u64,
    pub blue_work: BlueWorkType,
    pub selected_parent: Hash,
    pub mergeset_blues: Vec<Hash>,
    pub mergeset_reds: Vec<Hash>,
    pub blues_anticone_sizes: BlockHashMap<KType>,
}

/// Ashwa consensus metadata supplied for a trusted header during synchronization.
///
/// This metadata is independently validated against the original DAG topology.
/// It must never be inferred from legacy ordering metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalAshwaConsensusData {
    pub chain_parent: Option<Hash>,
}

impl ExternalAshwaConsensusData {
    pub fn new(chain_parent: Option<Hash>) -> Self {
        Self { chain_parent }
    }
}

/// Represents an externally provided block with associated SahyadriConsensus data which
/// is only partially validated by the consensus layer. Note there is no actual trust
/// but rather these blocks are indirectly validated through the PoW mined over them
#[derive(Clone)]
pub struct TrustedBlock {
    pub block: Block,
    pub sahyadri_consensus: ExternalSahyadriConsensusData,
    pub ashwa_consensus: Option<ExternalAshwaConsensusData>,
}

impl TrustedBlock {
    /// Backward-compatible constructor for blocks without Ashwa metadata.
    pub fn new(block: Block, sahyadri_consensus: ExternalSahyadriConsensusData) -> Self {
        Self { block, sahyadri_consensus, ashwa_consensus: None }
    }

    pub fn new_with_ashwa(
        block: Block,
        sahyadri_consensus: ExternalSahyadriConsensusData,
        ashwa_consensus: Option<ExternalAshwaConsensusData>,
    ) -> Self {
        Self { block, sahyadri_consensus, ashwa_consensus }
    }
}

/// Represents an externally provided header with associated SahyadriConsensus data which
/// is only partially validated by the consensus layer. Note there is no actual trust
/// but rather these headers are indirectly validated through the PoW mined over them
pub struct TrustedHeader {
    pub header: Arc<Header>,
    pub sahyadri_consensus: ExternalSahyadriConsensusData,
    pub ashwa_consensus: Option<ExternalAshwaConsensusData>,
}

impl TrustedHeader {
    /// Backward-compatible constructor for peers or fixtures without Ashwa metadata.
    pub fn new(header: Arc<Header>, sahyadri_consensus: ExternalSahyadriConsensusData) -> Self {
        Self { header, sahyadri_consensus, ashwa_consensus: None }
    }

    pub fn new_with_ashwa(
        header: Arc<Header>,
        sahyadri_consensus: ExternalSahyadriConsensusData,
        ashwa_consensus: Option<ExternalAshwaConsensusData>,
    ) -> Self {
        Self { header, sahyadri_consensus, ashwa_consensus }
    }
}

/// Represents externally provided SahyadriConsensus data associated with a block Hash
pub struct TrustedSahyadriConsensusData {
    pub hash: Hash,
    pub sahyadri_consensus: ExternalSahyadriConsensusData,
}

impl TrustedSahyadriConsensusData {
    pub fn new(hash: Hash, sahyadri_consensus: ExternalSahyadriConsensusData) -> Self {
        Self { hash, sahyadri_consensus }
    }
}
