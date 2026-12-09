use sahyadri_hashes::Hash;

/// Ashwa depth configuration.
///
/// Depth points are calculated through the Ashwa chain-parent DAG.
/// This manager stores only protocol parameters; it does not retain
/// legacy GHOSTDAG stores, selected-parent traversal or blue/red helpers.
#[derive(Clone)]
pub struct BlockDepthManager {
    merge_depth: u64,
    finality_depth: u64,
    genesis_hash: Hash,
}

impl BlockDepthManager {
    pub fn new(merge_depth: u64, finality_depth: u64, genesis_hash: Hash) -> Self {
        Self { merge_depth, finality_depth, genesis_hash }
    }

    /// Configured merge-depth distance, in Ashwa DAG-score units.
    pub fn merge_depth(&self) -> u64 {
        self.merge_depth
    }

    /// Configured finality-depth distance, in Ashwa DAG-score units.
    pub fn finality_depth(&self) -> u64 {
        self.finality_depth
    }

    /// Genesis anchor used by Ashwa depth calculations.
    pub fn genesis_hash(&self) -> Hash {
        self.genesis_hash
    }
}
