pub mod acceptance_data;
pub mod account_roots;
pub mod account_states;
pub mod account_store;
pub mod ashwa_consensus;
pub mod ashwa_metrics;
pub mod ashwa_ordered_mergeset;
pub mod ashwa_relations;
pub mod ashwa_state_context;
pub mod block_transactions;
pub mod children;
pub mod daa;
pub mod depth;
pub mod did_states;
pub mod did_store;
pub mod gc;
pub mod headers;
pub mod headers_selected_tip;
pub mod past_pruning_points;
pub mod proof_roots;
pub mod pruning;
pub mod pruning_meta;
pub mod pruning_samples;
pub mod reachability;
pub mod relations;
pub mod selected_chain;
pub mod smt_nodes;
pub mod statuses;
pub mod sync_wave_checkpoint;
pub mod tips;
pub mod virtual_state;

pub use sahyadri_database;
pub use sahyadri_database::prelude::DB;
use std::fmt::Display;

#[derive(PartialEq, Eq, Clone, Copy, Hash)]
pub(crate) struct U64Key([u8; size_of::<u64>()]);

impl From<u64> for U64Key {
    fn from(value: u64) -> Self {
        Self(value.to_le_bytes()) // TODO: Consider using big-endian for future ordering.
    }
}

impl AsRef<[u8]> for U64Key {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Display for U64Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", u64::from_le_bytes(self.0))
    }
}
pub mod crest_model;
pub mod crest_operations;
