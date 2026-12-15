// pose.rs
// Adapter boundary between Ashwa's block/state data and DHARA's CCS
// structure. This file defines the interface only — it does not assume
// Ashwa's actual header layout, because that layout has not been
// provided yet. PoseStatementSource must be implemented against the
// real Ashwa block and account-SMT types before any statement here is
// real; until then, build_statement below is intentionally unfinished.

use crate::ccs_reduce::CcsStructure;
use crate::field::Fp;

/// What one PoSE step needs to prove: that applying the block's
/// transactions to prev_state_root yields new_state_root, under Ashwa's
/// consensus rules. The exact shape of "transactions" and how they
/// constrain the SMT transition is still undefined — this struct names
/// the pieces without fixing their encoding.
pub struct PoseWitness {
    pub prev_state_root: [u8; 32],
    pub new_state_root: [u8; 32],
    pub block_header_fields: Vec<u8>, // placeholder: real field list needed
    pub account_updates: Vec<AccountUpdate>,
}

/// One account's state change within the block. Field list is a guess
/// at the minimum shape and must be checked against the real SMT
/// update format before use.
pub struct AccountUpdate {
    pub address: [u8; 32],
    pub old_leaf: [u8; 32],
    pub new_leaf: [u8; 32],
    pub merkle_path: Vec<[u8; 32]>, // Poseidon2 SMT path, depth unknown here
}

/// Implemented once Ashwa's real block/account types are available.
/// Converts one block's state transition into the CCS matrices build_q
/// needs (Definition 19) — i.e. this is where "prev_root + tx set ->
/// new_root is valid" becomes M_1..M_t and the combining polynomial f.
pub trait PoseStatementSource {
    fn to_ccs_structure(&self, witness: &PoseWitness) -> CcsStructure;

    /// The flattened native witness vector z = [x, w] matching the
    /// structure above — x is the public part (both roots), w is the
    /// private part (account updates + Merkle paths).
    fn to_witness_vector(&self, witness: &PoseWitness) -> Vec<Fp>;
}

// No implementation is provided here. Writing one against a guessed
// Ashwa layout would compile but prove the wrong statement — that is
// worse than not having this file, since it would look finished.
