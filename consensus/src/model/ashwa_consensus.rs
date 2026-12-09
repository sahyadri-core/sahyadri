//! Native per-block consensus metadata for Ashwa.
//!
//! This is intentionally separate from the legacy
//! Per-block consensus metadata produced by Ashwa ORDER-DAG.
//!
//! The chain parent is derived from a validated Ashwa/DAGKnight
//! ordering result. Context-wide data such as complete ordering,
//! conflict rounds and contextual ranks does not belong here.

use sahyadri_hashes::Hash;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};

/// Per-block consensus metadata produced by Ashwa.
///
/// `chain_parent` is:
/// - `None` for the unique DAG root/genesis.
/// - `Some(hash)` for the immediate chain parent selected by
///   the validated ORDER-DAG result.
///
/// This structure deliberately does not define a score, work,
/// finality metric or block height. Those require separate
/// protocol specifications.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AshwaConsensusData {
    pub chain_parent: Option<Hash>,
}

impl MemSizeEstimator for AshwaConsensusData {}

impl AshwaConsensusData {
    /// Creates metadata for the unique DAG root/genesis.
    pub fn genesis() -> Self {
        Self { chain_parent: None }
    }

    /// Creates metadata for a non-genesis block.
    pub fn from_chain_parent(chain_parent: Hash) -> Self {
        Self { chain_parent: Some(chain_parent) }
    }

    /// Returns the immediate chain parent, if this is not genesis.
    pub fn chain_parent(&self) -> Option<Hash> {
        self.chain_parent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn genesis_has_no_chain_parent() {
        let data = AshwaConsensusData::genesis();

        assert_eq!(data.chain_parent(), None);
    }

    #[test]
    fn non_genesis_stores_its_immediate_chain_parent() {
        let parent = Hash::from(42u64);
        let data = AshwaConsensusData::from_chain_parent(parent);

        assert_eq!(data.chain_parent(), Some(parent));
    }

    #[test]
    fn consensus_data_round_trips_through_serde() {
        let parent = Hash::from(42u64);
        let data = AshwaConsensusData::from_chain_parent(parent);

        let encoded = bincode::serialize(&data).expect("serialize Ashwa data");
        let decoded: AshwaConsensusData = bincode::deserialize(&encoded).expect("deserialize Ashwa data");

        assert_eq!(decoded, data);
    }
}
