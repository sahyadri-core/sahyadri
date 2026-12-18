//! Proof of State Evolution (PoF) statement and witness definitions.
//!
//! Maps Sahyadri block state transitions (`Header.account_commitment` and
//! per-account `AccountState` updates) into fixed-shape CCS witness vectors
//! for SuperNeo folding.

pub mod circuit;
pub mod poseidon2_gadget;
pub mod ivc_verifier_gadget;
pub mod consensus_gadget;
pub mod augmented_circuit;
pub mod block_circuit;
pub mod epoch_circuit;
pub mod witness_builder;

use crate::ccs_reduce::CcsStructure;
use crate::field::Fp;

/// Single account state transition within a block.
pub struct AccountChange {
    /// Sparse Merkle Tree key (`account_key_hash(spk)`).
    pub key: [u8; 32],
    /// Previous leaf hash, or `None` if the account did not exist.
    pub old_leaf: Option<[u8; 32]>,
    /// Updated leaf hash, or `None` if the account was cleared.
    pub new_leaf: Option<[u8; 32]>,
    /// Sibling hashes along the SMT authentication path from leaf to root.
    pub siblings: Vec<[u8; 32]>,
    pub old_balance: u64,
    pub new_balance: u64,
    pub old_saras_index: u64,
    pub new_saras_index: u64,
    pub old_saras_bitmap: u64,
    pub new_saras_bitmap: u64,
}

/// Complete block-level witness for one PoF folding step.
pub struct PofWitness {
    /// Parent block `Header.account_commitment`.
    pub parent_root: [u8; 32],
    /// Current block `Header.account_commitment`.
    pub new_root: [u8; 32],
    pub daa_score: u64,
    pub changes: Vec<AccountChange>,
}

/// Fixed circuit dimensions for a PoF CCS instance.
pub struct PofShapeParams {
    pub max_changes_per_step: usize,
    pub smt_depth: usize,
}

/// Trait bridging a state-transition specification to its CCS structure and witness vector.
pub trait PofStatementSource {
    fn shape_params(&self) -> PofShapeParams;
    fn to_ccs_structure(&self, shape: &PofShapeParams) -> CcsStructure;
    fn to_witness_vector(&self, witness: &PofWitness, shape: &PofShapeParams) -> Vec<Fp>;
}
