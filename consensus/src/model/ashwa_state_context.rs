//! Independent state-execution context for Ashwa.
//!
//! This record is separate from AshwaConsensusData:
//! - AshwaConsensusData stores the authoritative full-DAG chain parent.
//! - AshwaStateContextData stores the parent and ordered mergeset used
//!   for state execution over the state-valid DAG projection.
//!
//! A record is intended to be persisted only after its block's state
//! transition and commitments have been successfully verified.

use sahyadri_hashes::Hash;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};

/// State-execution ancestry for one validated block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AshwaStateContextData {
    /// Immediate parent in the state-valid projection.
    ///
    /// This may be an ancestor rather than an original direct DAG parent
    /// when invalid intermediate blocks have been bypassed.
    pub state_parent: Option<Hash>,

    /// State-valid blocks merged by this block, in canonical projection order.
    ///
    /// Does not include `state_parent` or its state-parent history.
    pub state_mergeset: Vec<Hash>,
}

impl MemSizeEstimator for AshwaStateContextData {}

impl AshwaStateContextData {
    /// Metadata for the synthetic ORIGIN root.
    pub fn origin() -> Self {
        Self { state_parent: None, state_mergeset: Vec::new() }
    }

    /// Constructs a context derived from a validated state projection.
    pub fn from_projection(state_parent: Hash, state_mergeset: Vec<Hash>) -> Self {
        Self { state_parent: Some(state_parent), state_mergeset }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_has_no_state_parent_or_mergeset() {
        let data = AshwaStateContextData::origin();

        assert_eq!(data.state_parent, None);
        assert!(data.state_mergeset.is_empty());
    }

    #[test]
    fn projection_context_round_trips_without_reordering() {
        let expected =
            AshwaStateContextData::from_projection(Hash::from(10u64), vec![Hash::from(30u64), Hash::from(20u64), Hash::from(40u64)]);

        let encoded = bincode::serialize(&expected).expect("serialize state context");
        let decoded: AshwaStateContextData = bincode::deserialize(&encoded).expect("deserialize state context");

        assert_eq!(decoded, expected);
    }
}
