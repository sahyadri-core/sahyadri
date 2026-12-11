//! chain commitment + recursive chain proofs (E v2).

use sahyadri_hashes::Hash;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use sahyadri_plonky3::smt_stark::chain_blob::{BatchStarkProof, ChainProofBlob, RecursionConfig};

use crate::model::stores::proof_roots::{DbProofRootsStore, ProofRootEntry, ProofRootsStoreReader};

pub const CHECKPOINT_INTERVAL: u32 = 500;

#[derive(Debug)]
pub enum ChainProofError {
    NoProofBytes,
    Serialize(String),
}

impl std::fmt::Display for ChainProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoProofBytes => write!(f, "proof bytes empty"),
            Self::Serialize(s) => write!(f, "serialize: {s}"),
        }
    }
}

pub fn compute_chain_commitment(
    this_proof_bytes: &[u8],
    parent_chain_commitment: Option<[u8; 32]>,
    parent_chain_depth: u32,
) -> Result<([u8; 32], u32), ChainProofError> {
    if this_proof_bytes.is_empty() {
        return Err(ChainProofError::NoProofBytes);
    }
    let mut inner = Sha256::new();
    inner.update(this_proof_bytes);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let commitment = match parent_chain_commitment {
        Some(parent) => {
            let mut outer = Sha256::new();
            outer.update(parent);
            outer.update(inner_hash);
            outer.finalize().into()
        }
        None => inner_hash,
    };

    Ok((commitment, parent_chain_depth + 1))
}

pub fn is_checkpoint(chain_depth: u32) -> bool {
    chain_depth == 1 || chain_depth % CHECKPOINT_INTERVAL == 0
}

/// Compute chain commitment for a pass-through (empty) block.
/// Empty blocks carry no STARK proof, but their chain_commitment hashes into
/// the chain so depth stays continuous and O(1) chain doesn't break on
/// 0-attestation blocks. Pass-through entries have `proof = []`.
pub fn compute_pass_through_commitment(parent_commitment: [u8; 32], block_hash: &Hash) -> [u8; 32] {
    let mut outer = Sha256::new();
    outer.update(parent_commitment);
    outer.update(block_hash.as_bytes());
    outer.finalize().into()
}

/// E v2: produce recursive chain proof for this block.
///
/// Skips gracefully for N=1 blocks (proof is not a BatchStarkProof).
pub fn maybe_produce_chain_proof(
    block_hash: Hash,
    parent_hash: Option<Hash>,
    this_txs_proof_bytes: &[u8],
    chain_depth: u32,
    chain_commitment: [u8; 32],
    store: &DbProofRootsStore,
) -> Result<(Vec<u8>, Option<Hash>), ChainProofError> {
    use sahyadri_plonky3::aggregate_cross::aggregate_two_chain_blobs;

    // Deserialize this block's txs proof. If it's not a BatchStarkProof
    // (e.g. N=1 case), skip chain proof silently — v1 chain_commitment
    // still provides tamper protection.
    let this_proof: BatchStarkProof<RecursionConfig> = match bincode::deserialize(this_txs_proof_bytes) {
        Ok(p) => p,
        Err(_) => return Ok((Vec::new(), None)),
    };

    let this_blob = ChainProofBlob { proof: this_proof, chain_depth, chain_commitment };

    // Fetch parent chain proof if it exists
    let parent_blob = match parent_hash {
        Some(ph) => match store.get(ph).ok().flatten() {
            Some(pe) if !pe.chain_proof.is_empty() => Some(
                ChainProofBlob::from_bytes(&pe.chain_proof).map_err(|e| ChainProofError::Serialize(format!("parent blob: {e}")))?,
            ),
            _ => None,
        },
        None => None,
    };

    let combined = match parent_blob {
        Some(parent) => {
            aggregate_two_chain_blobs(&parent, &this_blob).map_err(|e| ChainProofError::Serialize(format!("aggregate: {e}")))?
        }
        None => this_blob, // Genesis
    };

    Ok((combined.to_bytes(), Some(block_hash)))
}

// ── Linear chain verification (tamper-evident, O(N)) ─────────────────────────
//
// Per block this checks: (1) the stored aggregate STARK verifies (when the block has one) and
// (2) the hash commitment and depth link to a direct parent that was verified earlier.
// It is NOT a soundness guarantee against a malicious prover: leaf proofs are honest-prover and
// the circuit does not bind parent to child. Cost is one STARK verification per proof block.

#[derive(Debug, PartialEq, Eq)]
pub enum ChainVerifyError {
    ProofDecode(String),
    StarkInvalid(String),
    AggregatedCountMismatch,
    NoMatchingParent,
}

impl std::fmt::Display for ChainVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProofDecode(s) => write!(f, "proof decode: {s}"),
            Self::StarkInvalid(s) => write!(f, "stark invalid: {s}"),
            Self::AggregatedCountMismatch => write!(f, "pass-through entry has a non-zero aggregated count"),
            Self::NoMatchingParent => write!(f, "commitment/depth do not link to any direct parent or seed"),
        }
    }
}

/// Checks the commitment/depth link of one entry against candidate parents `(hash, depth, commitment)`.
/// Empty `proof_bytes` means a pass-through (empty) block.
/// Returns the linking parent, or `None` when the entry is a valid chain seed.
pub fn check_chain_link(
    block_hash: &Hash,
    proof_bytes: &[u8],
    commitment: [u8; 32],
    depth: u32,
    candidates: &[(Hash, u32, [u8; 32])],
) -> Result<Option<Hash>, ChainVerifyError> {
    let expected = |parent: Option<([u8; 32], u32)>| -> Option<([u8; 32], u32)> {
        if proof_bytes.is_empty() {
            let (pc, pd) = parent.unwrap_or(([0u8; 32], 0));
            Some((compute_pass_through_commitment(pc, block_hash), pd + 1))
        } else {
            let (pc, pd) = match parent {
                Some((c, d)) => (Some(c), d),
                None => (None, 0),
            };
            compute_chain_commitment(proof_bytes, pc, pd).ok()
        }
    };
    for (ph, pd, pc) in candidates {
        if *pd == 0 {
            continue;
        }
        if expected(Some((*pc, *pd))) == Some((commitment, depth)) {
            return Ok(Some(*ph));
        }
    }
    if expected(None) == Some((commitment, depth)) {
        return Ok(None);
    }
    Err(ChainVerifyError::NoMatchingParent)
}

/// STARK check (when present) plus link check for one stored entry.
pub fn verify_chain_entry(
    block_hash: &Hash,
    entry: &ProofRootEntry,
    candidates: &[(Hash, u32, [u8; 32])],
) -> Result<Option<Hash>, ChainVerifyError> {
    if sahyadri_plonky3::chain_recursion::is_chain_proof_archive(&entry.chain_proof) {
        return Err(ChainVerifyError::ProofDecode(
            "SAHYRCP1 recursive archive requires an independently pinned verifier; legacy linear verification is not applicable"
                .into(),
        ));
    }
    if entry.proof.is_empty() {
        if entry.aggregated_count != 0 {
            return Err(ChainVerifyError::AggregatedCountMismatch);
        }
    } else {
        let proof: BatchStarkProof<RecursionConfig> =
            bincode::deserialize(&entry.proof).map_err(|e| ChainVerifyError::ProofDecode(e.to_string()))?;
        sahyadri_plonky3::aggregate::verify_batch_stark_proof(&proof).map_err(|e| ChainVerifyError::StarkInvalid(format!("{e}")))?;
    }
    check_chain_link(block_hash, &entry.proof, entry.chain_commitment, entry.chain_depth, candidates)
}

/// Verifies entries given in topological order (parents before children).
/// Any already-verified direct parent may be the link. Returns how many blocks were verified,
/// or the first failing block.
pub fn verify_chain<'a, I>(blocks: I) -> Result<usize, (Hash, ChainVerifyError)>
where
    I: IntoIterator<Item = (Hash, &'a ProofRootEntry, Vec<Hash>)>,
{
    let mut seen: std::collections::HashMap<Hash, (u32, [u8; 32])> = std::collections::HashMap::new();
    let mut count = 0usize;
    for (hash, entry, parents) in blocks {
        let candidates: Vec<(Hash, u32, [u8; 32])> = parents.iter().filter_map(|p| seen.get(p).map(|(d, c)| (*p, *d, *c))).collect();
        verify_chain_entry(&hash, entry, &candidates).map_err(|e| (hash, e))?;
        seen.insert(hash, (entry.chain_depth, entry.chain_commitment));
        count += 1;
    }
    Ok(count)
}

// ── Deterministic DAG chain links (headers only) ─────────────────────────────
//
// link(B) = Poseidon2(order_tag, B, sorted parent links). It needs only block-parent relations,
// never proofs, so every node with the same headers computes the same value, whatever proofs it
// has finished. Not wired into the proof worker yet.

/// Ordering-rule tags mixed into every link, so links from different rules never mix.
pub const LINK_ORDER_GHOSTDAG: u8 = 0;
pub const LINK_ORDER_ASHWA: u8 = 1;

#[derive(Debug, PartialEq, Eq)]
pub enum LinkError {
    /// The parent relation contains a cycle through this block.
    Cycle(Hash),
    /// More new blocks had to be expanded than the configured limit allows.
    TooManyBlocks(usize),
}

fn hash_to_array(h: &Hash) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(h.as_bytes().as_ref());
    out
}

const DAG_ACCUMULATOR_STATE_MAGIC: &[u8; 8] = b"SAHYDAG1";
const DAG_ACCUMULATOR_STATE_VERSION: u16 = 1;
const DAG_ACCUMULATOR_RECORD_MAGIC: &[u8; 8] = b"SAHYDR01";

/// Load the fixed V32 verifier artifact from an operator-provisioned file.
/// The pin is deliberately supplied outside the proof archive; archives never
/// get to choose the verifier identity used by the consensus proof worker.
pub fn load_o1_trusted_verifier_pin(path: impl AsRef<std::path::Path>) -> Result<Vec<u8>, String> {
    const MAX_PIN_BYTES: u64 = 1024 * 1024;
    let path = path.as_ref();
    let metadata = std::fs::metadata(path).map_err(|e| format!("read O1 verifier pin metadata {}: {e}", path.display()))?;
    if metadata.len() == 0 || metadata.len() > MAX_PIN_BYTES {
        return Err(format!(
            "O1 verifier pin {} has invalid size {} bytes (expected 1..={MAX_PIN_BYTES})",
            path.display(),
            metadata.len()
        ));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("read O1 verifier pin {}: {e}", path.display()))?;
    if bytes.is_empty() {
        return Err(format!("O1 verifier pin {} is empty", path.display()));
    }
    Ok(bytes)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DagAccumulatorRecord {
    index: u32,
    block_link: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct DagAccumulatorState {
    version: u16,
    count: u32,
    root: [u8; 32],
    last_block_hash: Option<[u8; 32]>,
    frontier: sahyadri_plonky3::chain_recursion::ChainProofFrontierArchive,
}

impl DagAccumulatorState {
    fn empty() -> Self {
        Self {
            version: DAG_ACCUMULATOR_STATE_VERSION,
            count: 0,
            root: sahyadri_plonky3::chain_recursion::dag_accumulator_empty_root(),
            last_block_hash: None,
            frontier: sahyadri_plonky3::chain_recursion::ChainProofFrontierArchive::new(),
        }
    }

    fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let body = bincode::serialize(self).map_err(|e| format!("serialize DAG accumulator state: {e}"))?;
        let mut bytes = Vec::with_capacity(DAG_ACCUMULATOR_STATE_MAGIC.len() + body.len());
        bytes.extend_from_slice(DAG_ACCUMULATOR_STATE_MAGIC);
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if !bytes.starts_with(DAG_ACCUMULATOR_STATE_MAGIC) {
            return Err("DAG accumulator state magic mismatch".into());
        }
        let state: Self = bincode::deserialize(&bytes[DAG_ACCUMULATOR_STATE_MAGIC.len()..])
            .map_err(|e| format!("deserialize DAG accumulator state: {e}"))?;
        state.validate()?;
        Ok(state)
    }

    fn validate(&self) -> Result<(), String> {
        use sahyadri_plonky3::chain_recursion::{DAG_ACCUMULATOR_ORDER_TAG, dag_accumulator_empty_root};
        if self.version != DAG_ACCUMULATOR_STATE_VERSION {
            return Err(format!("unsupported DAG accumulator state version {}", self.version));
        }
        self.frontier.validate_envelope()?;
        if self.frontier.step_count() != self.count {
            return Err("DAG accumulator state count differs from recursive frontier count".into());
        }
        if self.count == 0 {
            if self.root != dag_accumulator_empty_root() || self.last_block_hash.is_some() || self.frontier.tip_statement().is_some() {
                return Err("empty DAG accumulator state is not canonical".into());
            }
        } else {
            let tip = self.frontier.tip_statement().ok_or_else(|| "non-empty DAG accumulator has no frontier tip".to_string())?;
            if tip.order_tag != DAG_ACCUMULATOR_ORDER_TAG
                || tip.depth_end != self.count
                || tip.step_count == 0
                || tip.depth_start.checked_add(tip.step_count) != Some(self.count)
                || tip.link_end != self.root
                || Some(tip.block_hash_end) != self.last_block_hash
            {
                return Err("DAG accumulator state disagrees with recursive frontier tip".into());
            }
        }
        Ok(())
    }
}

fn encode_dag_record(record: &DagAccumulatorRecord) -> Result<Vec<u8>, String> {
    let body = bincode::serialize(record).map_err(|e| format!("serialize DAG accumulator record: {e}"))?;
    let mut bytes = Vec::with_capacity(DAG_ACCUMULATOR_RECORD_MAGIC.len() + body.len());
    bytes.extend_from_slice(DAG_ACCUMULATOR_RECORD_MAGIC);
    bytes.extend_from_slice(&body);
    Ok(bytes)
}

fn decode_dag_record(bytes: &[u8]) -> Result<DagAccumulatorRecord, String> {
    if !bytes.starts_with(DAG_ACCUMULATOR_RECORD_MAGIC) {
        return Err("DAG accumulator record magic mismatch".into());
    }
    bincode::deserialize(&bytes[DAG_ACCUMULATOR_RECORD_MAGIC.len()..]).map_err(|e| format!("deserialize DAG accumulator record: {e}"))
}

/// Chain links and depths for a DAG, derived from block-parent relations only.
///
/// `parents_of(hash)` returns the direct parents of a block, or `None` when the block is unknown
/// (for example pruned). Unknown blocks are treated as seeds with no parents, so a link is relative
/// to the oldest block the node can still resolve. Results are memoised.
pub struct LinkResolver<F: FnMut(&Hash) -> Option<Vec<Hash>>> {
    order_tag: u8,
    parents_of: F,
    memo: std::collections::HashMap<Hash, ([u8; 32], u32)>,
    max_visits: usize,
}

impl<F: FnMut(&Hash) -> Option<Vec<Hash>>> LinkResolver<F> {
    /// `max_visits` bounds how many not-yet-memoised blocks one `link` call may expand.
    pub fn new(order_tag: u8, parents_of: F, max_visits: usize) -> Self {
        Self { order_tag, parents_of, memo: std::collections::HashMap::new(), max_visits }
    }

    /// Like `new`, but starts from a memo computed earlier (shared across calls).
    pub fn with_memo(order_tag: u8, parents_of: F, max_visits: usize, memo: std::collections::HashMap<Hash, ([u8; 32], u32)>) -> Self {
        Self { order_tag, parents_of, memo, max_visits }
    }

    /// Gives the memo back so the caller can keep it between calls.
    pub fn into_memo(self) -> std::collections::HashMap<Hash, ([u8; 32], u32)> {
        self.memo
    }

    /// Returns `(link, depth)` for `target`, where depth = 1 + max depth of its parents (seeds: 1).
    pub fn link(&mut self, target: Hash) -> Result<([u8; 32], u32), LinkError> {
        let mut stack: Vec<Hash> = vec![target];
        let mut pending: std::collections::HashMap<Hash, Vec<Hash>> = std::collections::HashMap::new();
        let mut visits = 0usize;

        while let Some(&h) = stack.last() {
            if self.memo.contains_key(&h) {
                stack.pop();
                continue;
            }
            if !pending.contains_key(&h) {
                visits += 1;
                if visits > self.max_visits {
                    return Err(LinkError::TooManyBlocks(self.max_visits));
                }
                let parents = (self.parents_of)(&h).unwrap_or_default();
                pending.insert(h, parents.clone());
                let mut unresolved = false;
                for p in &parents {
                    if self.memo.contains_key(p) {
                        continue;
                    }
                    // Expanded but not yet resolved means it is on the current dependency chain.
                    if pending.contains_key(p) {
                        return Err(LinkError::Cycle(*p));
                    }
                    stack.push(*p);
                    unresolved = true;
                }
                if unresolved {
                    continue;
                }
            }

            let parents = pending.get(&h).cloned().unwrap_or_default();
            let mut links: Vec<[u8; 32]> = Vec::with_capacity(parents.len());
            let mut max_depth = 0u32;
            for p in &parents {
                match self.memo.get(p) {
                    Some((l, d)) => {
                        links.push(*l);
                        max_depth = max_depth.max(*d);
                    }
                    None => return Err(LinkError::Cycle(*p)),
                }
            }
            let link = sahyadri_smt::hash_chain_link(self.order_tag, &hash_to_array(&h), &links);
            self.memo.insert(h, (link, max_depth.saturating_add(1)));
            stack.pop();
        }

        self.memo.get(&target).copied().ok_or(LinkError::Cycle(target))
    }
}

// ── Chain-step statement: native reference model (O(n)) ──────────────────────
//
// This is the exact statement an O(1) recursive proof must reproduce. A verifier that only sees
// the final `ChainStatement` and one proof is O(1); this model re-checks every step and is O(n),
// so it serves as the oracle for differential tests of the future circuit.
//
// Recursion runs along the SELECTED chain. `depth` is the selected-chain length (depth_prev + 1),
// not the DAG depth. Links of the other (merged) parents are committed through the link hash, but
// their own proofs are not recursively verified.

/// Public values of one step along the selected chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStepPublic {
    pub order_tag: u8,
    pub block_hash: [u8; 32],
    /// Link of the selected parent (the previous step's `link_new`). `None` for a seed block.
    pub link_prev: Option<[u8; 32]>,
    pub link_new: [u8; 32],
    pub depth_prev: u32,
    pub depth_new: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum StepError {
    DepthMismatch,
    LinkMismatch,
}

/// Checks one step. `other_parent_links` are the links of the merged (non-selected) parents.
pub fn check_chain_step(step: &ChainStepPublic, other_parent_links: &[[u8; 32]]) -> Result<(), StepError> {
    let mut parents: Vec<[u8; 32]> = Vec::with_capacity(1 + other_parent_links.len());
    match step.link_prev {
        Some(l) => {
            if step.depth_prev == 0 {
                return Err(StepError::DepthMismatch);
            }
            parents.push(l);
        }
        None => {
            if step.depth_prev != 0 {
                return Err(StepError::DepthMismatch);
            }
        }
    }
    if step.depth_prev.checked_add(1) != Some(step.depth_new) {
        return Err(StepError::DepthMismatch);
    }
    parents.extend_from_slice(other_parent_links);
    let expected = sahyadri_smt::hash_chain_link(step.order_tag, &step.block_hash, &parents);
    if expected != step.link_new {
        return Err(StepError::LinkMismatch);
    }
    Ok(())
}

/// What a single O(1) proof would expose for a whole selected chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainStatement {
    pub order_tag: u8,
    pub link_start: Option<[u8; 32]>,
    pub depth_start: u32,
    pub link_end: [u8; 32],
    pub depth_end: u32,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChainFoldError {
    Empty,
    Step(usize, StepError),
    TagMismatch(usize),
    Discontinuity(usize),
}

/// Folds consecutive steps into one statement, checking every step and every join.
pub fn fold_chain_steps(steps: &[(ChainStepPublic, Vec<[u8; 32]>)]) -> Result<ChainStatement, ChainFoldError> {
    let (first, _) = steps.first().ok_or(ChainFoldError::Empty)?;
    for (i, (step, others)) in steps.iter().enumerate() {
        check_chain_step(step, others).map_err(|e| ChainFoldError::Step(i, e))?;
        if i > 0 {
            let prev = &steps[i - 1].0;
            if step.order_tag != prev.order_tag {
                return Err(ChainFoldError::TagMismatch(i));
            }
            if step.link_prev != Some(prev.link_new) || step.depth_prev != prev.depth_new {
                return Err(ChainFoldError::Discontinuity(i));
            }
        }
    }
    let last = &steps[steps.len() - 1].0;
    Ok(ChainStatement {
        order_tag: first.order_tag,
        link_start: first.link_prev,
        depth_start: first.depth_prev,
        link_end: last.link_new,
        depth_end: last.depth_new,
    })
}

/// Mark the block's proof as ready (called after async proof lands).
pub fn mark_proof_ready(block_hash: Hash, store: &DbProofRootsStore) -> Result<(), ChainProofError> {
    if let Some(mut entry) = store.get(block_hash).map_err(|e| ChainProofError::Serialize(format!("{e}")))? {
        entry.proof_pending = false;
        store.insert_sync(block_hash, &entry).map_err(|e| ChainProofError::Serialize(format!("{e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pt_entry(commitment: [u8; 32], depth: u32) -> ProofRootEntry {
        ProofRootEntry {
            proof: Vec::new(),
            blue_score: 0,
            aggregated_count: 0,
            chain_commitment: commitment,
            chain_depth: depth,
            chain_proof: Vec::new(),
            nearest_checkpoint: None,
            proof_pending: false,
        }
    }

    #[test]
    fn link_accepts_seed_and_chain_of_proof_blocks() {
        let h1 = Hash::from_bytes([1u8; 32]);
        let h2 = Hash::from_bytes([2u8; 32]);
        let (c1, d1) = compute_chain_commitment(b"p1", None, 0).unwrap();
        assert_eq!(check_chain_link(&h1, b"p1", c1, d1, &[]), Ok(None));
        let (c2, d2) = compute_chain_commitment(b"p2", Some(c1), d1).unwrap();
        assert_eq!(check_chain_link(&h2, b"p2", c2, d2, &[(h1, d1, c1)]), Ok(Some(h1)));
    }

    #[test]
    fn link_rejects_tampered_commitment_depth_and_proof_bytes() {
        let h1 = Hash::from_bytes([1u8; 32]);
        let h2 = Hash::from_bytes([2u8; 32]);
        let (c1, d1) = compute_chain_commitment(b"p1", None, 0).unwrap();
        let (c2, d2) = compute_chain_commitment(b"p2", Some(c1), d1).unwrap();
        let cand = [(h1, d1, c1)];
        let mut bad = c2;
        bad[0] ^= 1;
        assert_eq!(check_chain_link(&h2, b"p2", bad, d2, &cand), Err(ChainVerifyError::NoMatchingParent));
        assert_eq!(check_chain_link(&h2, b"p2", c2, d2 + 1, &cand), Err(ChainVerifyError::NoMatchingParent));
        assert_eq!(check_chain_link(&h2, b"other", c2, d2, &cand), Err(ChainVerifyError::NoMatchingParent));
    }

    #[test]
    fn link_picks_the_matching_parent_among_several() {
        let ha = Hash::from_bytes([1u8; 32]);
        let hb = Hash::from_bytes([2u8; 32]);
        let hm = Hash::from_bytes([3u8; 32]);
        let (ca, da) = compute_chain_commitment(b"a", None, 0).unwrap();
        let (cb, db) = compute_chain_commitment(b"b", None, 0).unwrap();
        let (cm, dm) = compute_chain_commitment(b"m", Some(cb), db).unwrap();
        let cand = [(ha, da, ca), (hb, db, cb)];
        assert_eq!(check_chain_link(&hm, b"m", cm, dm, &cand), Ok(Some(hb)));
        // an unrelated parent set does not link
        assert_eq!(check_chain_link(&hm, b"m", cm, dm, &[(ha, da, ca)]), Err(ChainVerifyError::NoMatchingParent));
    }

    #[test]
    fn verify_chain_walks_a_dag_of_pass_through_blocks() {
        let g = Hash::from_bytes([10u8; 32]);
        let a = Hash::from_bytes([11u8; 32]);
        let b = Hash::from_bytes([12u8; 32]);
        let m = Hash::from_bytes([13u8; 32]);
        let cg = compute_pass_through_commitment([0u8; 32], &g);
        let ca = compute_pass_through_commitment(cg, &a);
        let cb = compute_pass_through_commitment(cg, &b);
        let cm = compute_pass_through_commitment(cb, &m);
        let (eg, ea, eb, em) = (pt_entry(cg, 1), pt_entry(ca, 2), pt_entry(cb, 2), pt_entry(cm, 3));
        let chain = vec![(g, &eg, vec![]), (a, &ea, vec![g]), (b, &eb, vec![g]), (m, &em, vec![a, b])];
        assert_eq!(verify_chain(chain), Ok(4));

        let em_bad = pt_entry(ca, 3);
        let chain = vec![(g, &eg, vec![]), (a, &ea, vec![g]), (b, &eb, vec![g]), (m, &em_bad, vec![a, b])];
        assert_eq!(verify_chain(chain), Err((m, ChainVerifyError::NoMatchingParent)));
    }

    #[test]
    fn entry_with_undecodable_proof_is_rejected_before_linking() {
        let h = Hash::from_bytes([7u8; 32]);
        let mut e = pt_entry([0u8; 32], 1);
        e.proof = vec![1, 2, 3];
        assert!(matches!(verify_chain_entry(&h, &e, &[]), Err(ChainVerifyError::ProofDecode(_))));
        let mut pt = pt_entry([0u8; 32], 1);
        pt.aggregated_count = 5;
        assert_eq!(verify_chain_entry(&h, &pt, &[]), Err(ChainVerifyError::AggregatedCountMismatch));
    }

    fn bh(n: u8) -> Hash {
        Hash::from_bytes([n; 32])
    }

    fn bh32(n: u32) -> Hash {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&n.to_le_bytes());
        Hash::from_bytes(b)
    }

    fn dag(edges: Vec<(u8, Vec<u8>)>) -> std::collections::HashMap<Hash, Vec<Hash>> {
        edges.into_iter().map(|(b, ps)| (bh(b), ps.into_iter().map(bh).collect())).collect()
    }

    fn arr(h: Hash) -> [u8; 32] {
        hash_to_array(&h)
    }

    #[test]
    fn links_follow_the_manual_formula_on_a_chain() {
        let m = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![2])]);
        let mut r = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        let l1 = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &arr(bh(1)), &[]);
        let l2 = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &arr(bh(2)), &[l1]);
        let l3 = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &arr(bh(3)), &[l2]);
        assert_eq!(r.link(bh(3)), Ok((l3, 3)));
        assert_eq!(r.link(bh(1)), Ok((l1, 1)));
    }

    #[test]
    fn merge_link_does_not_depend_on_parent_listing_order() {
        let m1 = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![1]), (4, vec![2, 3])]);
        let m2 = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![1]), (4, vec![3, 2])]);
        let mut r1 = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m1.get(h).cloned(), 100);
        let mut r2 = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m2.get(h).cloned(), 100);
        assert_eq!(r1.link(bh(4)), r2.link(bh(4)));
        assert_eq!(r1.link(bh(4)).unwrap().1, 3);
    }

    #[test]
    fn depth_is_one_plus_the_deepest_parent() {
        // long branch 1-2-3-4, short branch 1-5, merge 6 of (4, 5)
        let m = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![2]), (4, vec![3]), (5, vec![1]), (6, vec![4, 5])]);
        let mut r = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        assert_eq!(r.link(bh(6)).unwrap().1, 5);
        assert_eq!(r.link(bh(5)).unwrap().1, 2);
    }

    #[test]
    fn unknown_blocks_are_seeds() {
        // block 2 is not in the map (for example pruned)
        let m = dag(vec![(3, vec![2])]);
        let mut r = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        let l2 = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &arr(bh(2)), &[]);
        let l3 = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &arr(bh(3)), &[l2]);
        assert_eq!(r.link(bh(2)), Ok((l2, 1)));
        assert_eq!(r.link(bh(3)), Ok((l3, 2)));
    }

    #[test]
    fn cycles_and_self_loops_are_rejected() {
        let m = dag(vec![(1, vec![2]), (2, vec![1])]);
        let mut r = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        assert!(matches!(r.link(bh(1)), Err(LinkError::Cycle(_))));
        let s = dag(vec![(3, vec![3])]);
        let mut r2 = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| s.get(h).cloned(), 100);
        assert!(matches!(r2.link(bh(3)), Err(LinkError::Cycle(_))));
    }

    #[test]
    fn every_block_is_expanded_once() {
        let m = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![1]), (4, vec![2, 3]), (5, vec![4])]);
        let mut calls: std::collections::HashMap<Hash, usize> = std::collections::HashMap::new();
        {
            let mut r = LinkResolver::new(
                LINK_ORDER_GHOSTDAG,
                |h: &Hash| {
                    *calls.entry(*h).or_insert(0) += 1;
                    m.get(h).cloned()
                },
                100,
            );
            r.link(bh(4)).unwrap();
            r.link(bh(5)).unwrap();
            r.link(bh(2)).unwrap();
        }
        assert_eq!(calls.len(), 5);
        assert!(calls.values().all(|c| *c == 1), "each block must be expanded once: {calls:?}");
    }

    #[test]
    fn order_tag_changes_every_link() {
        let m = dag(vec![(1, vec![]), (2, vec![1])]);
        let mut a = LinkResolver::new(LINK_ORDER_GHOSTDAG, |h: &Hash| m.get(h).cloned(), 100);
        let mut b = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        assert_ne!(a.link(bh(1)).unwrap().0, b.link(bh(1)).unwrap().0);
        assert_ne!(a.link(bh(2)).unwrap().0, b.link(bh(2)).unwrap().0);
    }

    #[test]
    fn visit_limit_is_enforced() {
        let mut m: std::collections::HashMap<Hash, Vec<Hash>> = std::collections::HashMap::new();
        m.insert(bh(1), vec![]);
        for i in 2..=10u8 {
            m.insert(bh(i), vec![bh(i - 1)]);
        }
        let mut limited = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 3);
        assert_eq!(limited.link(bh(10)), Err(LinkError::TooManyBlocks(3)));
        let mut ok = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100);
        assert_eq!(ok.link(bh(10)).unwrap().1, 10);
    }

    #[test]
    fn wide_parallel_dag_resolves_in_any_parent_order() {
        // genesis 1, 200 parallel blocks 10..=209, merge block 250 of all of them
        let mut m: std::collections::HashMap<Hash, Vec<Hash>> = std::collections::HashMap::new();
        m.insert(bh(1), vec![]);
        for i in 10..=209u8 {
            m.insert(bh(i), vec![bh(1)]);
        }
        let all: Vec<Hash> = (10..=209u8).map(bh).collect();
        let mut rev = all.clone();
        rev.reverse();
        let mut m1 = m.clone();
        m1.insert(bh(250), all);
        let mut m2 = m;
        m2.insert(bh(250), rev);
        let mut r1 = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m1.get(h).cloned(), 1000);
        let mut r2 = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m2.get(h).cloned(), 1000);
        let (l1, d1) = r1.link(bh(250)).unwrap();
        let (l2, d2) = r2.link(bh(250)).unwrap();
        assert_eq!((l1, d1), (l2, d2));
        assert_eq!(d1, 3);
    }

    #[test]
    fn deep_chain_does_not_overflow_the_stack() {
        let n = 5_000u32;
        let mut m: std::collections::HashMap<Hash, Vec<Hash>> = std::collections::HashMap::new();
        m.insert(bh32(0), vec![]);
        for i in 1..n {
            m.insert(bh32(i), vec![bh32(i - 1)]);
        }
        let mut r = LinkResolver::new(LINK_ORDER_ASHWA, |h: &Hash| m.get(h).cloned(), 100_000);
        assert_eq!(r.link(bh32(n - 1)).unwrap().1, n);
    }

    #[test]
    fn memo_is_reusable_across_resolvers() {
        let m = dag(vec![(1, vec![]), (2, vec![1]), (3, vec![2])]);
        let mut first = LinkResolver::new(LINK_ORDER_GHOSTDAG, |h: &Hash| m.get(h).cloned(), 100);
        let expected = first.link(bh(3)).unwrap();
        let memo = first.into_memo();
        let mut calls = 0usize;
        {
            let mut second = LinkResolver::with_memo(
                LINK_ORDER_GHOSTDAG,
                |_h: &Hash| {
                    calls += 1;
                    None
                },
                100,
                memo,
            );
            assert_eq!(second.link(bh(3)).unwrap(), expected);
        }
        assert_eq!(calls, 0, "a warm memo must answer without touching headers");
    }

    fn mk_step(tag: u8, blk: [u8; 32], prev: Option<([u8; 32], u32)>, others: &[[u8; 32]]) -> (ChainStepPublic, Vec<[u8; 32]>) {
        let mut parents: Vec<[u8; 32]> = Vec::new();
        let (link_prev, depth_prev) = match prev {
            Some((l, d)) => {
                parents.push(l);
                (Some(l), d)
            }
            None => (None, 0),
        };
        parents.extend_from_slice(others);
        let link_new = sahyadri_smt::hash_chain_link(tag, &blk, &parents);
        (
            ChainStepPublic { order_tag: tag, block_hash: blk, link_prev, link_new, depth_prev, depth_new: depth_prev + 1 },
            others.to_vec(),
        )
    }

    #[test]
    fn step_accepts_a_seed_and_rejects_a_wrong_seed_depth() {
        let (s, o) = mk_step(LINK_ORDER_ASHWA, [1u8; 32], None, &[]);
        assert_eq!(check_chain_step(&s, &o), Ok(()));
        let mut bad = s.clone();
        bad.depth_prev = 1;
        bad.depth_new = 2;
        assert_eq!(check_chain_step(&bad, &o), Err(StepError::DepthMismatch));
    }

    #[test]
    fn step_rejects_wrong_link_depth_and_tampered_merged_parent() {
        let side = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &[50u8; 32], &[]);
        let (s1, _) = mk_step(LINK_ORDER_ASHWA, [1u8; 32], None, &[]);
        let (s2, o2) = mk_step(LINK_ORDER_ASHWA, [2u8; 32], Some((s1.link_new, s1.depth_new)), &[side]);
        assert_eq!(check_chain_step(&s2, &o2), Ok(()));

        let mut wrong_link = s2.clone();
        wrong_link.link_new[0] ^= 1;
        assert_eq!(check_chain_step(&wrong_link, &o2), Err(StepError::LinkMismatch));

        let mut wrong_depth = s2.clone();
        wrong_depth.depth_new += 1;
        assert_eq!(check_chain_step(&wrong_depth, &o2), Err(StepError::DepthMismatch));

        let other_side = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &[51u8; 32], &[]);
        assert_eq!(check_chain_step(&s2, &[other_side]), Err(StepError::LinkMismatch));
        assert_eq!(check_chain_step(&s2, &[]), Err(StepError::LinkMismatch));
    }

    #[test]
    fn step_does_not_depend_on_merged_parent_order() {
        let a = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &[50u8; 32], &[]);
        let b = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &[51u8; 32], &[]);
        let (s, o) = mk_step(LINK_ORDER_ASHWA, [2u8; 32], None, &[a, b]);
        assert_eq!(check_chain_step(&s, &o), Ok(()));
        assert_eq!(check_chain_step(&s, &[b, a]), Ok(()));
    }

    #[test]
    fn fold_accepts_a_selected_chain_with_merged_branches() {
        let side = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &[50u8; 32], &[]);
        let (s1, o1) = mk_step(LINK_ORDER_ASHWA, [1u8; 32], None, &[]);
        let (s2, o2) = mk_step(LINK_ORDER_ASHWA, [2u8; 32], Some((s1.link_new, s1.depth_new)), &[side]);
        let (s3, o3) = mk_step(LINK_ORDER_ASHWA, [3u8; 32], Some((s2.link_new, s2.depth_new)), &[]);
        let stmt = fold_chain_steps(&[(s1, o1), (s2, o2), (s3.clone(), o3)]).unwrap();
        assert_eq!(stmt.link_start, None);
        assert_eq!(stmt.depth_start, 0);
        assert_eq!(stmt.link_end, s3.link_new);
        assert_eq!(stmt.depth_end, 3);
        assert_eq!(fold_chain_steps(&[]), Err(ChainFoldError::Empty));
    }

    #[test]
    fn fold_rejects_gaps_swaps_and_mixed_ordering_rules() {
        let (s1, o1) = mk_step(LINK_ORDER_ASHWA, [1u8; 32], None, &[]);
        let (s2, o2) = mk_step(LINK_ORDER_ASHWA, [2u8; 32], Some((s1.link_new, s1.depth_new)), &[]);
        let (s3, o3) = mk_step(LINK_ORDER_ASHWA, [3u8; 32], Some((s2.link_new, s2.depth_new)), &[]);
        // a missing step is a discontinuity at the join
        assert_eq!(fold_chain_steps(&[(s1.clone(), o1.clone()), (s3.clone(), o3.clone())]), Err(ChainFoldError::Discontinuity(1)));
        // swapped steps
        assert_eq!(fold_chain_steps(&[(s2.clone(), o2.clone()), (s1.clone(), o1.clone())]).is_err(), true);
        // a self-consistent step from another ordering rule
        let (g2, go2) = mk_step(LINK_ORDER_GHOSTDAG, [2u8; 32], Some((s1.link_new, s1.depth_new)), &[]);
        assert_eq!(fold_chain_steps(&[(s1, o1), (g2, go2)]), Err(ChainFoldError::TagMismatch(1)));
    }

    #[test]
    fn fold_is_the_reference_oracle_on_a_long_chain() {
        let mut steps: Vec<(ChainStepPublic, Vec<[u8; 32]>)> = Vec::new();
        let mut prev: Option<([u8; 32], u32)> = None;
        for i in 0..2000u32 {
            let mut blk = [0u8; 32];
            blk[..4].copy_from_slice(&i.to_le_bytes());
            let (s, o) = mk_step(LINK_ORDER_ASHWA, blk, prev, &[]);
            prev = Some((s.link_new, s.depth_new));
            steps.push((s, o));
        }
        let stmt = fold_chain_steps(&steps).unwrap();
        assert_eq!(stmt.depth_end, 2000);
        assert_eq!(Some(stmt.link_end), prev.map(|p| p.0));
        // one flipped bit in the middle breaks the whole fold
        steps[1000].0.link_new[0] ^= 1;
        assert!(fold_chain_steps(&steps).is_err());
    }

    #[test]
    fn genesis_commitment() {
        let (c, d) = compute_chain_commitment(b"genesis", None, 0).unwrap();
        assert_eq!(d, 1);
        let _ = c;
    }

    #[test]
    fn chain_of_three() {
        let (c1, d1) = compute_chain_commitment(b"p1", None, 0).unwrap();
        let (c2, d2) = compute_chain_commitment(b"p2", Some(c1), d1).unwrap();
        let (c3, d3) = compute_chain_commitment(b"p3", Some(c2), d2).unwrap();
        assert_eq!((d1, d2, d3), (1, 2, 3));
        assert_ne!(c1, c2);
        assert_ne!(c2, c3);
    }

    #[test]
    fn tamper_breaks_chain() {
        let (c1, _) = compute_chain_commitment(b"p1", None, 0).unwrap();
        let (c2a, _) = compute_chain_commitment(b"p2", Some(c1), 1).unwrap();
        let (c2b, _) = compute_chain_commitment(b"p2-tampered", Some(c1), 1).unwrap();
        assert_ne!(c2a, c2b);
    }

    #[test]
    fn checkpoint_interval_500() {
        assert!(is_checkpoint(1));
        assert!(!is_checkpoint(499));
        assert!(is_checkpoint(500));
        assert!(is_checkpoint(1000));
    }
}

// ── Phase 2b-1: Tier-aware chain proof wrapper ──────────────────
//
// Node can call this instead of `maybe_produce_chain_proof` to get
// a `ChainProofBlobA2` (carries explicit SoundnessTier).
// Current behavior: identical to Path B, tier = PathB.
// Phase 2b-2: will add real A'2 tier.

/// Compute chain commitment from a ChainProofBlobA2.
pub fn compute_chain_commitment_a2(
    this_proof_bytes: &[u8],
    parent_chain_commitment: Option<[u8; 32]>,
    parent_chain_depth: u32,
) -> Result<([u8; 32], u32), ChainProofError> {
    // Reuse the same commitment scheme as Path B.
    // Future: A'2 may use different hash, but for compatibility we keep Sha256 chain.
    compute_chain_commitment(this_proof_bytes, parent_chain_commitment, parent_chain_depth)
}

/// Legacy helper retained for source compatibility. A block hash alone is not
/// sufficient to create the new header-bound proof; callers must use
/// [`produce_o1_chain_proof_wire_with_preimages`].
#[deprecated(note = "pass canonical header preimages to produce_o1_chain_proof_wire_with_preimages")]
pub fn produce_o1_chain_proof_wire(steps: &[(u8, Hash, Vec<[u8; 32]>)]) -> Result<(Vec<u8>, Vec<u8>, [u8; 32], u32), ChainProofError> {
    let _ = steps;
    Err(ChainProofError::Serialize(
        "header-bound O1 proof requires each canonical header preimage; use produce_o1_chain_proof_wire_with_preimages".into(),
    ))
}

/// Produce a recursive STARK `ChainProofWire` (plus its verifier pin) over
/// selected-chain steps. Each side parent is supplied as `(block_hash, link)`;
/// the canonical header preimage is mandatory and is checked in the leaf circuit.
///
/// The parent pair is deliberately explicit: a link commitment without the
/// block hash that produced it cannot be bound to the header's parent list.
pub fn produce_o1_chain_proof_wire_with_preimages(
    steps: &[(u8, Hash, Vec<([u8; 32], [u8; 32])>, Vec<u8>)],
) -> Result<(Vec<u8>, Vec<u8>, [u8; 32], u32), ChainProofError> {
    use sahyadri_plonky3::chain_recursion::ChainStepProver;

    let prover = ChainStepProver::new().map_err(ChainProofError::Serialize)?;
    produce_o1_chain_proof_wire_with_preimages_using_prover(&prover, steps)
}

/// Produce a chain proof using a long-lived prover.
///
/// Async workers should construct `ChainStepProver` once and reuse it for
/// successive blocks instead of rebuilding its circuits and prepared state.
pub fn produce_o1_chain_proof_wire_with_preimages_using_prover(
    prover: &sahyadri_plonky3::chain_recursion::ChainStepProver,
    steps: &[(u8, Hash, Vec<([u8; 32], [u8; 32])>, Vec<u8>)],
) -> Result<(Vec<u8>, Vec<u8>, [u8; 32], u32), ChainProofError> {
    use sahyadri_plonky3::chain_recursion::{ChainProofNode, ChainStepWitness, fold_chain_nodes};
    fn o1_bench_mem(tag: &str) {
        if std::env::var("SAHYADRI_O1_BENCH").is_ok() {
            let m: Vec<String> = std::fs::read_to_string("/proc/self/status")
                .unwrap_or_default()
                .lines()
                .filter(|l| l.starts_with("VmHWM") || l.starts_with("VmRSS"))
                .map(|l| l.replace('\t', ""))
                .collect();
            eprintln!("[o1-bench] {} {}", tag, m.join(" "));
        }
    }
    use sahyadri_smt::hash_chain_link;

    if steps.is_empty() {
        return Err(ChainProofError::NoProofBytes);
    }

    o1_bench_mem("prover_reused");
    let mut nodes: Vec<ChainProofNode> = Vec::with_capacity(steps.len());
    let mut link_prev: Option<[u8; 32]> = None;
    let mut block_hash_prev: Option<[u8; 32]> = None;

    for (idx, (order_tag, block_hash, other_parent_pairs, header_preimage)) in steps.iter().enumerate() {
        let mut all_parents: Vec<[u8; 32]> = Vec::with_capacity(1 + other_parent_pairs.len());
        if let Some(prev) = link_prev {
            all_parents.push(prev);
        }
        all_parents.extend(other_parent_pairs.iter().map(|(_parent_hash, parent_link)| *parent_link));

        let link_new = hash_chain_link(*order_tag, &block_hash.as_bytes(), &all_parents);
        let depth_prev = idx as u32;
        let depth_new = depth_prev + 1;

        let witness = ChainStepWitness {
            order_tag: *order_tag,
            block_hash: block_hash.as_bytes(),
            block_hash_prev,
            link_prev,
            link_new,
            depth_prev,
            depth_new,
            other_parent_links: other_parent_pairs.iter().map(|(_parent_hash, parent_link)| *parent_link).collect(),
            other_parent_hashes: other_parent_pairs.iter().map(|(parent_hash, _parent_link)| *parent_hash).collect(),
            direct_parent_hashes: {
                let mut hashes = Vec::with_capacity(other_parent_pairs.len() + if block_hash_prev.is_some() { 1 } else { 0 });
                if let Some(hash) = block_hash_prev {
                    hashes.push(hash);
                }
                hashes.extend(other_parent_pairs.iter().map(|(parent_hash, _parent_link)| *parent_hash));
                hashes
            },
            header_preimage: header_preimage.clone(),
            state_root_prev: [0u8; 32],
            state_root_new: if depth_prev == 0 {
                [0u8; 32]
            } else {
                sahyadri_plonky3::chain_recursion::parse_header_preimage_state_fields(header_preimage)
                    .map_err(ChainProofError::Serialize)?
                    .1
            },
            dag_auth: None,
        };
        let node = prover.prove_step(&witness).map_err(ChainProofError::Serialize)?;
        nodes.push(node);
        link_prev = Some(link_new);
        block_hash_prev = Some(block_hash.as_bytes());
    }

    o1_bench_mem("after_leaves");
    let root_node =
        if nodes.len() == 1 { nodes.pop().unwrap() } else { fold_chain_nodes(nodes).map_err(ChainProofError::Serialize)? };
    o1_bench_mem("after_fold");

    let pin = root_node.export_verifier_artifact().map_err(ChainProofError::Serialize)?;
    let wire = root_node.to_wire().map_err(ChainProofError::Serialize)?;
    let end_link = wire.statement.link_end;
    let end_depth = wire.statement.depth_end;
    Ok((wire.to_bytes(), pin, end_link, end_depth))
}

/// Prove exactly one selected-chain block using a reusable prover.
///
/// This is the async-worker entry point: it creates a leaf proof only.
/// The caller appends the returned node to its persistent
/// `ChainProofFrontierArchive`; it must not fold the entire history.
pub fn prove_o1_chain_step_node_using_prover(
    prover: &sahyadri_plonky3::chain_recursion::ChainStepProver,
    witness: &sahyadri_plonky3::chain_recursion::ChainStepWitness,
) -> Result<sahyadri_plonky3::chain_recursion::ChainProofNode, ChainProofError> {
    prover.prove_step(witness).map_err(ChainProofError::Serialize)
}

// ── Ashwa-authoritative recursive chain-step witness ────────────────────────
//
// Link commitments cover every direct DAG parent. The selected-chain edge and
// selected-chain depth come exclusively from persisted Ashwa consensus metadata.
// Do not use LinkResolver's max-parent DAG depth as selected-chain depth.

#[allow(dead_code)]
fn resolve_ashwa_selected_chain_depth<F>(
    start: Hash,
    depth_cache: &mut std::collections::HashMap<Hash, u32>,
    mut parent_of: F,
) -> Result<u32, String>
where
    F: FnMut(Hash) -> Result<Option<Hash>, String>,
{
    let mut path = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut current = start;

    let mut depth = loop {
        if let Some(cached) = depth_cache.get(&current).copied() {
            break cached;
        }

        if !seen.insert(current) {
            return Err(format!("cycle in Ashwa selected-parent chain while resolving {start}"));
        }

        match parent_of(current)? {
            Some(parent) => {
                path.push(current);
                current = parent;
            }
            None => {
                // The unique Ashwa root/genesis is selected-chain depth 1.
                depth_cache.insert(current, 1);
                break 1;
            }
        }
    };

    for block in path.into_iter().rev() {
        depth = depth.checked_add(1).ok_or_else(|| "Ashwa selected-chain depth overflow".to_string())?;
        depth_cache.insert(block, depth);
    }

    depth_cache.get(&start).copied().ok_or_else(|| format!("selected-chain depth cache missing {start}"))
}

/// Build a recursive chain witness using the persisted Ashwa chain-parent.
///
/// `link_memo` must be dedicated to `LINK_ORDER_ASHWA`; do not share it with
/// the diagnostic GHOSTDAG link cache.
pub fn build_ashwa_chain_step_witness(
    block_hash: Hash,
    ashwa_store: &crate::model::stores::ashwa_consensus::DbAshwaConsensusStore,
    headers_store: &crate::model::stores::headers::DbHeadersStore,
    proof_roots_store: &crate::model::stores::proof_roots::DbProofRootsStore,
    parent_root_verifier_pin: &[u8],
    link_memo: &mut std::collections::HashMap<Hash, ([u8; 32], u32)>,
    depth_memo: &mut std::collections::HashMap<Hash, u32>,
) -> Result<sahyadri_plonky3::chain_recursion::ChainStepWitness, ChainProofError> {
    use crate::model::stores::ashwa_consensus::AshwaConsensusStoreReader;
    use crate::model::stores::headers::HeaderStoreReader;
    use crate::model::stores::proof_roots::ProofRootsStoreReader;
    use sahyadri_plonky3::chain_recursion::{ChainProofArchive, ChainStepWitness, MAX_CHAIN_PARENTS};

    let ashwa_data = ashwa_store
        .get_data(block_hash)
        .map_err(|e| ChainProofError::Serialize(format!("Ashwa metadata lookup for {block_hash}: {e:?}")))?;

    let selected_parent = ashwa_data.chain_parent();

    let header = headers_store
        .get_header(block_hash)
        .map_err(|e| ChainProofError::Serialize(format!("header lookup for {block_hash}: {e:?}")))?;

    let direct_parents: Vec<Hash> = header.parents_by_level.get(0).map(|parents| parents.to_vec()).unwrap_or_default();

    if direct_parents.len() > MAX_CHAIN_PARENTS {
        return Err(ChainProofError::Serialize(format!(
            "block {block_hash} has {} direct parents; maximum is {MAX_CHAIN_PARENTS}",
            direct_parents.len()
        )));
    }

    let mut unique_parents = std::collections::HashSet::new();
    if direct_parents.iter().any(|parent| !unique_parents.insert(*parent)) {
        return Err(ChainProofError::Serialize(format!("block {block_hash} contains duplicate direct parents")));
    }

    match selected_parent {
        Some(parent) if !direct_parents.contains(&parent) => {
            return Err(ChainProofError::Serialize(format!(
                "Ashwa selected parent {parent} is not a direct header parent of {block_hash}"
            )));
        }
        None if !direct_parents.is_empty() => {
            return Err(ChainProofError::Serialize(format!("Ashwa root {block_hash} unexpectedly has direct header parents")));
        }
        _ => {}
    }

    // O1_PARENT_LINK_LOOKUP_V1:
    // Read each direct parent's already-persisted link commitment. Do not
    // traverse historical DAG ancestry in LinkResolver on a worker restart.
    // Missing metadata is a hard error: silently walking history would make
    // proving cost depend on the age/shape of the DAG.
    let mut parent_links: Vec<(Hash, [u8; 32])> = Vec::with_capacity(direct_parents.len());

    for parent in &direct_parents {
        let entry = proof_roots_store
            .get(*parent)
            .map_err(|e| ChainProofError::Serialize(format!("O1 parent commitment lookup failed for {parent}: {e:?}")))?
            .ok_or_else(|| {
                ChainProofError::Serialize(format!(
                    "O1 parent commitment missing for {parent}; parent must be indexed before child proving"
                ))
            })?;
        if entry.chain_depth == 0 {
            return Err(ChainProofError::Serialize(format!("O1 parent metadata for {parent} has zero chain depth")));
        }

        // A persisted link scalar is not an authentication proof. Require the
        // parent's archive to verify under the independently derived V32 pin,
        // and bind its public endpoint to the exact ProofRootEntry key/value.
        let parent_archive = ChainProofArchive::from_bytes(&entry.chain_proof)
            .map_err(|e| ChainProofError::Serialize(format!("O1 parent {parent} has no valid fixed-height proof archive: {e}")))?;
        parent_archive
            .verify_with_trusted_pin(parent_root_verifier_pin)
            .map_err(|e| ChainProofError::Serialize(format!("O1 parent {parent} V32 proof failed trusted-pin verification: {e}")))?;
        let parent_statement = &parent_archive.wire.statement;
        if parent_statement.order_tag != LINK_ORDER_ASHWA
            || parent_statement.block_hash_end != hash_to_array(parent)
            || parent_statement.link_end != entry.chain_commitment
            || parent_statement.depth_end != entry.chain_depth
            || parent_statement.step_count != entry.chain_depth
        {
            return Err(ChainProofError::Serialize(format!("O1 parent {parent} V32 statement disagrees with ProofRootEntry")));
        }

        let parent_link = entry.chain_commitment;
        if let Some((cached_link, cached_depth)) = link_memo.get(parent) {
            if *cached_link != parent_link || *cached_depth != entry.chain_depth {
                return Err(ChainProofError::Serialize(format!(
                    "O1 parent {parent} cached link/depth disagrees with its verified V32 archive"
                )));
            }
        } else {
            link_memo.insert(*parent, (parent_link, entry.chain_depth));
        }
        parent_links.push((*parent, parent_link));
    }

    let (link_prev, depth_prev) = match selected_parent {
        Some(parent) => {
            let parent_link = parent_links
                .iter()
                .find_map(|(hash, link)| (*hash == parent).then_some(*link))
                .ok_or_else(|| ChainProofError::Serialize(format!("resolved Ashwa selected-parent link missing for {parent}")))?;

            let parent_depth = match depth_memo.get(&parent).copied() {
                Some(depth) if depth > 0 => depth,
                _ => {
                    let entry = proof_roots_store
                        .get(parent)
                        .map_err(|e| {
                            ChainProofError::Serialize(format!("O1 selected-parent depth lookup failed for {parent}: {e:?}"))
                        })?
                        .ok_or_else(|| ChainProofError::Serialize(format!("O1 selected-parent metadata missing for {parent}")))?;
                    if entry.chain_depth == 0 {
                        return Err(ChainProofError::Serialize(format!("O1 selected-parent depth is zero for {parent}")));
                    }
                    entry.chain_depth
                }
            };
            (Some(parent_link), parent_depth)
        }
        None => (None, 0),
    };

    // hash_chain_link is parent-order independent. Sorting here mirrors the
    // canonical parent-link order used by the leaf circuit witness.
    let mut all_parent_links: Vec<[u8; 32]> = parent_links.iter().map(|(_, link)| *link).collect();
    all_parent_links.sort_unstable();
    let link_new = sahyadri_smt::hash_chain_link(LINK_ORDER_ASHWA, &hash_to_array(&block_hash), &all_parent_links);

    let depth_new =
        depth_prev.checked_add(1).ok_or_else(|| ChainProofError::Serialize("Ashwa selected-chain depth overflow".into()))?;

    depth_memo.insert(block_hash, depth_new);
    link_memo.insert(block_hash, (link_new, depth_new));

    let mut other_parent_pairs: Vec<([u8; 32], [u8; 32])> = parent_links
        .into_iter()
        .filter_map(|(parent, link)| (Some(parent) != selected_parent).then_some((hash_to_array(&parent), link)))
        .collect();
    other_parent_pairs.sort_by_key(|(_parent_hash, link)| *link);
    let other_parent_hashes: Vec<[u8; 32]> = other_parent_pairs.iter().map(|(hash, _link)| *hash).collect();
    let other_parent_links: Vec<[u8; 32]> = other_parent_pairs.iter().map(|(_hash, link)| *link).collect();
    let direct_parent_hashes: Vec<[u8; 32]> = direct_parents.iter().map(hash_to_array).collect();

    let header_preimage = sahyadri_consensus_core::hashing::header::serialize_header_preimage(&header, header.nonce, header.timestamp);

    Ok(ChainStepWitness {
        order_tag: LINK_ORDER_ASHWA,
        block_hash: hash_to_array(&block_hash),
        block_hash_prev: selected_parent.map(|parent| hash_to_array(&parent)),
        link_prev,
        link_new,
        depth_prev,
        depth_new,
        other_parent_links,
        other_parent_hashes,
        direct_parent_hashes,
        state_root_prev: [0u8; 32],
        state_root_new: if depth_prev == 0 {
            [0u8; 32]
        } else {
            sahyadri_plonky3::chain_recursion::parse_header_preimage_state_fields(&header_preimage)
                .map_err(ChainProofError::Serialize)?
                .1
        },
        header_preimage,
        dag_auth: None,
    })
}

/// Build and persist the Ashwa-selected binary chain-proof frontier for one committed block.
///
/// The manifest is per tip. Immutable segment proofs are stored once under keys
/// derived from (tree level, endpoint block hash).
///
/// Existing ProofRootEntry.chain_proof bytes are retained. SAHYRCP1 peer serving
/// remains separate until fixed-height root publication is integrated.
pub fn produce_o1_chain_archive_for_block(
    block_hash: Hash,
    ashwa_store: &crate::model::stores::ashwa_consensus::DbAshwaConsensusStore,
    headers_store: &crate::model::stores::headers::DbHeadersStore,
    proof_roots_store: &DbProofRootsStore,
    prover: &sahyadri_plonky3::chain_recursion::ChainStepProver,
    link_memo: &mut std::collections::HashMap<Hash, ([u8; 32], u32)>,
    depth_memo: &mut std::collections::HashMap<Hash, u32>,
) -> Result<Vec<u8>, String> {
    use crate::model::stores::ashwa_consensus::AshwaConsensusStoreReader;
    use crate::model::stores::headers::HeaderStoreReader;
    use crate::model::stores::proof_roots::{ChainProofFrontierManifest, chain_proof_frontier_segment_key};
    use sahyadri_plonky3::chain_recursion::{CHAIN_FRONTIER_LEVELS, ChainProofArchive, ChainProofFrontierArchive};

    let started = std::time::Instant::now();
    let recovery_started = std::time::Instant::now();
    let mut pending = Vec::<Hash>::new();
    let mut visited = std::collections::HashSet::<Hash>::new();
    let mut cursor = block_hash;
    let mut restored_frontier: Option<ChainProofFrontierArchive> = None;

    // Find the nearest restart-safe frontier manifest. Older SAHYRCP1-only
    // databases are backfilled from the Ashwa root on first migration.
    loop {
        if let Some(manifest_bytes) = proof_roots_store
            .get_frontier_manifest_sync(cursor)
            .map_err(|e| format!("frontier manifest lookup for {cursor}: {e:?}"))?
        {
            let manifest = ChainProofFrontierManifest::from_bytes(&manifest_bytes)?;
            if manifest.tip != cursor {
                return Err(format!("frontier manifest tip does not match database key {cursor}"));
            }

            let mut slots: Vec<Option<ChainProofArchive>> = (0..CHAIN_FRONTIER_LEVELS).map(|_| None).collect();

            for (level, reference) in manifest.slots.iter().enumerate() {
                let Some(segment_key) = reference else {
                    continue;
                };

                let segment_bytes = proof_roots_store
                    .get_frontier_segment_sync(*segment_key)
                    .map_err(|e| format!("frontier segment lookup at level {level}: {e:?}"))?
                    .ok_or_else(|| format!("frontier segment missing at level {level} for {cursor}"))?;

                let segment = ChainProofArchive::from_bytes(&segment_bytes)?;
                segment.verify_self_consistency().map_err(|e| format!("restored frontier segment at level {level}: {e}"))?;

                let statement = &segment.wire.statement;
                if u64::from(statement.step_count) != (1u64 << level) {
                    return Err(format!("restored frontier slot {level} has wrong segment size"));
                }

                let expected_key = chain_proof_frontier_segment_key(level, statement.block_hash_end)?;
                if expected_key != *segment_key {
                    return Err(format!("frontier segment key mismatch at level {level}"));
                }

                slots[level] = Some(segment);
            }

            let frontier = ChainProofFrontierArchive::from_slot_archives(manifest.step_count, slots)?;
            frontier.verify_self_consistency().map_err(|e| format!("restored frontier verification failed: {e}"))?;

            let tip = frontier.tip_statement().ok_or_else(|| "restored frontier has no tip".to_string())?;

            if Hash::from_bytes(tip.block_hash_end) != cursor || tip.depth_end != manifest.step_count {
                return Err(format!("restored frontier endpoint mismatch at {cursor}"));
            }

            if let Some(entry) = proof_roots_store.get(cursor).map_err(|e| format!("read restored ProofRootEntry {cursor}: {e:?}"))? {
                if entry.chain_depth != manifest.step_count || entry.chain_commitment != tip.link_end {
                    return Err(format!("ProofRootEntry disagrees with frontier manifest at {cursor}"));
                }
            }

            depth_memo.insert(cursor, tip.depth_end);
            link_memo.insert(cursor, (tip.link_end, tip.depth_end));
            restored_frontier = Some(frontier);
            break;
        }

        if !visited.insert(cursor) {
            return Err(format!("cycle in Ashwa selected-parent path for {block_hash}"));
        }

        pending.push(cursor);
        let data = ashwa_store.get_data(cursor).map_err(|e| format!("Ashwa metadata lookup for frontier backfill {cursor}: {e:?}"))?;

        match data.chain_parent() {
            Some(parent) => cursor = parent,
            None => break,
        }
    }

    log::info!(
        "SAHYADRI_O1_FRONTIER stage=recovery block={} elapsed_us={} backfill_blocks={} manifest_found={}",
        block_hash,
        recovery_started.elapsed().as_micros(),
        pending.len(),
        restored_frontier.is_some(),
    );

    let mut frontier = restored_frontier.unwrap_or_default();

    // An already-manifested target is an idempotent no-op.
    if pending.is_empty() {
        let tip = frontier.tip_statement().ok_or_else(|| "restored frontier is empty".to_string())?;

        if Hash::from_bytes(tip.block_hash_end) != block_hash {
            return Err("restored frontier belongs to another block".into());
        }

        let fixed_root = frontier.finalize_fixed_height(prover)?;
        let root_statement = &fixed_root.wire.statement;
        if Hash::from_bytes(root_statement.block_hash_end) != block_hash
            || root_statement.step_count != frontier.step_count()
            || root_statement.depth_end != frontier.step_count()
        {
            return Err("restored frontier produced a mismatched V32 root".into());
        }

        let root_bytes = fixed_root.to_bytes()?;
        let mut entry = proof_roots_store
            .get(block_hash)
            .map_err(|e| format!("read ProofRootEntry for cached V32 root {block_hash}: {e:?}"))?
            .ok_or_else(|| format!("ProofRootEntry missing for restored frontier tip {block_hash}"))?;

        entry.chain_depth = root_statement.depth_end;
        entry.chain_commitment = root_statement.link_end;
        entry.chain_proof = root_bytes.clone();

        proof_roots_store.insert_sync(block_hash, &entry).map_err(|e| format!("persist cached V32 root for {block_hash}: {e:?}"))?;

        return Ok(root_bytes);
    }

    let backfill_count = pending.len();
    let parent_root_verifier_pin = prover.fixed_v32_verifier_artifact()?;
    let mut final_v32_root_bytes: Option<Vec<u8>> = None;

    // Replay only the missing suffix, oldest block first.
    for current in pending.into_iter().rev() {
        let step_started = std::time::Instant::now();
        let data = ashwa_store.get_data(current).map_err(|e| format!("Ashwa metadata lookup for O1 block {current}: {e:?}"))?;
        let selected_parent = data.chain_parent();

        if let Some(parent) = selected_parent {
            let previous_tip = frontier.tip_statement().ok_or_else(|| format!("no frontier for selected parent {parent}"))?;
            if Hash::from_bytes(previous_tip.block_hash_end) != parent {
                return Err(format!("frontier tip does not match selected parent {parent}"));
            }
            depth_memo.insert(parent, previous_tip.depth_end);
            link_memo.insert(parent, (previous_tip.link_end, previous_tip.depth_end));

            // During a cold backfill the selected parent's V32 archive may not
            // yet have been materialized. Finalize the already-built prefix and
            // persist that exact endpoint before the child reads parent proofs.
            let parent_root = frontier.finalize_fixed_height(prover)?;
            let parent_statement = &parent_root.wire.statement;
            if Hash::from_bytes(parent_statement.block_hash_end) != parent
                || parent_statement.link_end != previous_tip.link_end
                || parent_statement.depth_end != previous_tip.depth_end
                || parent_statement.step_count != previous_tip.depth_end
            {
                return Err(format!("selected-parent V32 root does not match frontier tip {parent}"));
            }
            let mut parent_entry = proof_roots_store
                .get(parent)
                .map_err(|e| format!("read selected-parent ProofRootEntry {parent}: {e:?}"))?
                .ok_or_else(|| format!("selected-parent ProofRootEntry missing for {parent}"))?;
            parent_entry.chain_commitment = parent_statement.link_end;
            parent_entry.chain_depth = parent_statement.depth_end;
            parent_entry.chain_proof = parent_root.to_bytes()?;
            proof_roots_store
                .insert_sync(parent, &parent_entry)
                .map_err(|e| format!("persist selected-parent V32 archive for {parent}: {e:?}"))?;
        } else if frontier.step_count() != 0 {
            return Err(format!("Ashwa root {current} unexpectedly follows an existing frontier"));
        }

        let witness = build_ashwa_chain_step_witness(
            current,
            ashwa_store,
            headers_store,
            proof_roots_store,
            &parent_root_verifier_pin,
            link_memo,
            depth_memo,
        )
        .map_err(|e| format!("build Ashwa O1 witness for {current}: {e}"))?;

        if witness.block_hash_prev != selected_parent.map(|parent| hash_to_array(&parent)) {
            return Err(format!("Ashwa O1 selected-parent witness mismatch at {current}"));
        }

        let leaf = prover.prove_step(&witness).map_err(|e| format!("prove Ashwa O1 leaf for {current}: {e}"))?;

        let append_started = std::time::Instant::now();
        frontier.append_node(&leaf).map_err(|e| format!("append O1 frontier leaf at {current}: {e}"))?;

        let fixed_root_bytes = if current == block_hash {
            let fixed_root = frontier.finalize_fixed_height(prover)?;
            let root_statement = &fixed_root.wire.statement;

            if Hash::from_bytes(root_statement.block_hash_end) != current
                || root_statement.step_count != frontier.step_count()
                || root_statement.depth_start != 0
                || root_statement.depth_end != frontier.step_count()
            {
                return Err(format!("V32 root statement mismatch at {current}"));
            }

            let bytes = fixed_root.to_bytes()?;
            final_v32_root_bytes = Some(bytes.clone());
            Some(bytes)
        } else {
            None
        };

        let append_us = append_started.elapsed().as_micros();

        let tip = frontier.tip_statement().ok_or_else(|| "frontier append produced no tip".to_string())?;

        if Hash::from_bytes(tip.block_hash_end) != current || tip.depth_end != frontier.step_count() {
            return Err(format!("frontier endpoint/count mismatch at {current}"));
        }

        let mut manifest_slots: Vec<Option<Hash>> = (0..CHAIN_FRONTIER_LEVELS).map(|_| None).collect();
        let mut new_segments: Vec<(Hash, Vec<u8>)> = Vec::new();

        for (level, slot) in frontier.slot_archives().iter().enumerate() {
            let Some(segment) = slot else {
                continue;
            };
            let statement = &segment.wire.statement;
            if u64::from(statement.step_count) != (1u64 << level) {
                return Err(format!("non-canonical segment size in frontier slot {level}"));
            }

            let segment_key = chain_proof_frontier_segment_key(level, statement.block_hash_end)?;
            manifest_slots[level] = Some(segment_key);
            let encoded = segment.to_bytes()?;

            match proof_roots_store
                .get_frontier_segment_sync(segment_key)
                .map_err(|e| format!("existing frontier segment lookup: {e:?}"))?
            {
                Some(existing_bytes) => {
                    let existing = ChainProofArchive::from_bytes(&existing_bytes)?;
                    existing.verify_self_consistency().map_err(|e| format!("existing immutable segment invalid: {e}"))?;
                    if existing.wire.statement != segment.wire.statement || existing.verifier_artifact != segment.verifier_artifact {
                        return Err(format!("immutable frontier segment conflict at level {level}"));
                    }
                }
                None => new_segments.push((segment_key, encoded)),
            }
        }

        let manifest = ChainProofFrontierManifest::new(current, frontier.step_count(), manifest_slots)?;
        let manifest_bytes = manifest.to_bytes()?;

        let previous_entry = proof_roots_store.get(current).map_err(|e| format!("read ProofRootEntry for {current}: {e:?}"))?;
        let header = headers_store.get_header(current).map_err(|e| format!("header lookup for O1 frontier {current}: {e:?}"))?;
        let depth_end = tip.depth_end;

        let parent_checkpoint = match selected_parent {
            Some(parent) => proof_roots_store
                .get(parent)
                .map_err(|e| format!("read parent checkpoint for {current}: {e:?}"))?
                .and_then(|entry| entry.nearest_checkpoint),
            None => None,
        };
        let nearest_checkpoint =
            if depth_end == 1 || depth_end % CHECKPOINT_INTERVAL == 0 { Some(current) } else { parent_checkpoint };

        // Preserve the legacy peer-facing SAHYRCP1 payload byte-for-byte.
        let entry = ProofRootEntry {
            proof: previous_entry.as_ref().map(|entry| entry.proof.clone()).unwrap_or_default(),
            blue_score: header.blue_score,
            aggregated_count: previous_entry.as_ref().map(|entry| entry.aggregated_count).unwrap_or(0),
            chain_commitment: tip.link_end,
            chain_depth: depth_end,
            chain_proof: fixed_root_bytes
                .clone()
                .unwrap_or_else(|| previous_entry.as_ref().map(|entry| entry.chain_proof.clone()).unwrap_or_default()),
            nearest_checkpoint,
            proof_pending: previous_entry.as_ref().map(|entry| entry.proof_pending).unwrap_or(false),
        };

        let db_started = std::time::Instant::now();
        proof_roots_store
            .commit_frontier_state_sync(current, &entry, &manifest_bytes, &new_segments)
            .map_err(|e| format!("atomic frontier DB commit for {current}: {e:?}"))?;
        let db_us = db_started.elapsed().as_micros();

        depth_memo.insert(current, depth_end);
        link_memo.insert(current, (tip.link_end, depth_end));

        log::info!(
            "SAHYADRI_O1_FRONTIER stage=block block={} depth={} backfill_blocks={} occupied_slots={} new_segments={} append_us={} db_us={} step_total_us={}",
            current,
            depth_end,
            backfill_count,
            frontier.occupied_slots(),
            new_segments.len(),
            append_us,
            db_us,
            step_started.elapsed().as_micros(),
        );

        let _ = crate::PROOF_BROADCAST.0.try_send(current);
    }

    let final_tip = frontier.tip_statement().ok_or_else(|| "O1 frontier generation produced no tip".to_string())?;
    if Hash::from_bytes(final_tip.block_hash_end) != block_hash {
        return Err("final O1 frontier tip does not match requested block".into());
    }

    let root_bytes = final_v32_root_bytes.ok_or_else(|| "requested block did not produce a fixed-height V32 root".to_string())?;

    let root_archive = ChainProofArchive::from_bytes(&root_bytes)?;
    root_archive.verify_self_consistency()?;

    log::info!(
        "SAHYADRI_O1_FRONTIER stage=v32_root_complete block={} total_us={} root_archive_bytes={} depth={} occupied_slots={} verifier_bytes={}",
        block_hash,
        started.elapsed().as_micros(),
        root_bytes.len(),
        frontier.step_count(),
        frontier.occupied_slots(),
        root_archive.verifier_artifact.len(),
    );

    Ok(root_bytes)
}
fn dag_accumulator_path_for_index(store: &DbProofRootsStore, index: u32, count: u32) -> Result<Vec<[u8; 32]>, String> {
    use sahyadri_plonky3::chain_recursion::{DAG_ACCUMULATOR_DEPTH, dag_accumulator_empty_roots};
    let empty_roots = dag_accumulator_empty_roots();
    let mut path = Vec::with_capacity(DAG_ACCUMULATOR_DEPTH);
    for level in 0..DAG_ACCUMULATOR_DEPTH {
        let sibling_index = (index >> level) ^ 1;
        let sibling_start = (sibling_index as u64) << level;
        if sibling_start >= u64::from(count) {
            path.push(empty_roots[level]);
            continue;
        }
        let bytes = store
            .get_dag_accumulator_node_sync(level, sibling_index)
            .map_err(|e| format!("read DAG accumulator node level={level} index={sibling_index}: {e:?}"))?
            .ok_or_else(|| format!("DAG accumulator node missing at level={level} index={sibling_index} below count={count}"))?;
        let node: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| format!("DAG accumulator node at level={level} index={sibling_index} is not 32 bytes"))?;
        path.push(node);
    }
    Ok(path)
}

/// Produce a fixed-verifier V32 proof for the complete parent DAG.
///
/// Each leaf proves: (1) the canonical BlockHash preimage, (2) the exact direct
/// parent hash/link pairing, (3) membership of every direct parent in the prior
/// accumulator root, and (4) append-only insertion of this block into the new
/// accumulator root. The persisted sparse-Merkle tree is only a witness cache;
/// the resulting recursive proof verifies all paths inside the STARK circuit.
pub fn produce_o1_dag_archive_for_block(
    block_hash: Hash,
    headers_store: &crate::model::stores::headers::DbHeadersStore,
    proof_roots_store: &DbProofRootsStore,
    prover: &sahyadri_plonky3::chain_recursion::ChainStepProver,
    trusted_verifier_pin: &[u8],
) -> Result<Vec<u8>, String> {
    use crate::model::stores::headers::HeaderStoreReader;
    use sahyadri_plonky3::chain_recursion::{
        ChainProofArchive, ChainStepWitness, DAG_ACCUMULATOR_DEPTH, DAG_ACCUMULATOR_ORDER_TAG, DagAccumulatorWitness,
        DagParentMerklePath, MAX_CHAIN_PARENTS, block_hash_from_header_preimage, dag_accumulator_empty_root,
        dag_accumulator_empty_roots, dag_accumulator_leaf_hash, dag_accumulator_node_hash, dag_accumulator_root_from_path,
    };
    use sahyadri_smt::hash_chain_link;
    use std::collections::HashSet;

    let started = std::time::Instant::now();
    if trusted_verifier_pin.is_empty() {
        return Err("O1 DAG proof worker requires an externally provisioned V32 verifier pin".into());
    }

    // Fast path: a previously committed block has its own independently
    // verifiable fixed-height archive and a persistent accumulator record.
    if let Some(record_bytes) = proof_roots_store
        .get_dag_accumulator_record_sync(block_hash)
        .map_err(|e| format!("DAG record lookup for {block_hash}: {e:?}"))?
    {
        let record = decode_dag_record(&record_bytes)?;
        let entry = proof_roots_store
            .get(block_hash)
            .map_err(|e| format!("read existing DAG proof root {block_hash}: {e:?}"))?
            .ok_or_else(|| format!("DAG record exists without ProofRootEntry for {block_hash}"))?;
        let archive = ChainProofArchive::from_bytes(&entry.chain_proof)?;
        archive.verify_with_trusted_pin(trusted_verifier_pin)?;
        let statement = &archive.wire.statement;
        if statement.order_tag != DAG_ACCUMULATOR_ORDER_TAG
            || statement.depth_start != 0
            || statement.block_hash_start.is_some()
            || statement.link_start != Some(dag_accumulator_empty_root())
            || statement.block_hash_end != hash_to_array(&block_hash)
            || record.index.checked_add(1) != Some(statement.depth_end)
            || statement.step_count != statement.depth_end
            || entry.chain_depth != statement.depth_end
            || entry.chain_commitment != statement.link_end
        {
            return Err(format!("stored DAG archive/record/ProofRootEntry endpoint mismatch for {block_hash}"));
        }
        return Ok(entry.chain_proof);
    }

    // Restore the canonical global accumulator. The persisted frontier is
    // bounded to 32 slots; old per-selected-parent manifests are not consulted.
    let mut state =
        match proof_roots_store.get_dag_accumulator_state_sync().map_err(|e| format!("read DAG accumulator state: {e:?}"))? {
            Some(bytes) => DagAccumulatorState::from_bytes(&bytes)?,
            None => DagAccumulatorState::empty(),
        };

    // Normal live-block path: when every direct parent already has an
    // authenticated accumulator record, only this block needs to be appended.
    // Parent count is bounded by MAX_CHAIN_PARENTS, so this path does not grow
    // with total DAG history.
    let target_header =
        headers_store.get_header(block_hash).map_err(|e| format!("header lookup for DAG block {block_hash}: {e:?}"))?;
    let target_parents: Vec<Hash> =
        target_header.parents_by_level.get(0).map(|items| items.to_vec()).unwrap_or_default();

    if target_parents.len() > MAX_CHAIN_PARENTS {
        return Err(format!(
            "DAG block {block_hash} has {} direct parents; circuit limit is {MAX_CHAIN_PARENTS}",
            target_parents.len()
        ));
    }

    let mut target_unique = HashSet::with_capacity(target_parents.len());
    if target_parents.iter().any(|parent| !target_unique.insert(*parent)) {
        return Err(format!("DAG block {block_hash} contains duplicate direct parents"));
    }

    let mut parents_already_indexed = true;
    for parent in &target_parents {
        if proof_roots_store
            .get_dag_accumulator_record_sync(*parent)
            .map_err(|e| format!("DAG record lookup for direct parent {parent}: {e:?}"))?
            .is_none()
        {
            parents_already_indexed = false;
            break;
        }
    }

    let mut order = Vec::<Hash>::new();

    if parents_already_indexed {
        order.push(block_hash);
        log::info!(
            "SAHYADRI_O1_DAG stage=traversal_complete target={} nodes=1 ordered_blocks=1 steady_state_fast_path=1 direct_parents={}",
            block_hash,
            target_parents.len(),
        );
    } else {
        // Recovery path: build a topological suffix for ancestors not yet
        // committed. This is only needed for initial indexing or backlog recovery.
        let mut visiting = HashSet::<Hash>::new();
        let mut visited = HashSet::<Hash>::new();
        let mut stack = vec![(block_hash, false)];

        while let Some((current, leaving)) = stack.pop() {
            if proof_roots_store
                .get_dag_accumulator_record_sync(current)
                .map_err(|e| format!("DAG record lookup for ancestor {current}: {e:?}"))?
                .is_some()
            {
                visited.insert(current);
                continue;
            }

            if leaving {
                visiting.remove(&current);
                if visited.insert(current) {
                    order.push(current);
                }
                continue;
            }

            if visited.contains(&current) {
                continue;
            }

            if !visiting.insert(current) {
                return Err(format!("cycle detected while topologically indexing DAG block {current}"));
            }

            let header = if current == block_hash {
                target_header.clone()
            } else {
                headers_store.get_header(current).map_err(|e| format!("header lookup for DAG block {current}: {e:?}"))?
            };

            let parents = header.parents_by_level.get(0).map(|items| items.to_vec()).unwrap_or_default();

            if parents.len() > MAX_CHAIN_PARENTS {
                return Err(format!(
                    "DAG block {current} has {} direct parents; circuit limit is {MAX_CHAIN_PARENTS}",
                    parents.len()
                ));
            }

            let mut unique = HashSet::new();
            if parents.iter().any(|parent| !unique.insert(*parent)) {
                return Err(format!("DAG block {current} contains duplicate direct parents"));
            }

            stack.push((current, true));
            for parent in parents.into_iter().rev() {
                if !visited.contains(&parent) {
                    stack.push((parent, false));
                }
            }
        }

        if order.is_empty() {
            return Err(format!("DAG block {block_hash} is absent from the accumulator but produced no topological work"));
        }

        let dfs_stack_capacity = stack.capacity();
        let visited_nodes = visited.len();

        log::info!(
            "SAHYADRI_O1_DAG stage=traversal_complete target={} nodes={} ordered_blocks={} dfs_stack_capacity={} steady_state_fast_path=0",
            block_hash,
            visited_nodes,
            order.len(),
            dfs_stack_capacity,
        );

        drop(stack);
        drop(visiting);
        drop(visited);
    }

    // The worker must verify each produced archive against the operator-supplied
    // pin, not a verifier artifact copied out of that archive or regenerated here.
    let empty_roots = dag_accumulator_empty_roots();

    for current in order {
        let block_started = std::time::Instant::now();

        // Load only the header currently being proved; never retain the entire
        // historical suffix in RAM.
        let header = if current == block_hash {
            target_header.clone()
        } else {
            headers_store.get_header(current).map_err(|e| format!("header lookup for DAG block {current}: {e:?}"))?
        };
        let direct_parents: Vec<Hash> = if current == block_hash {
            target_parents.clone()
        } else {
            header.parents_by_level.get(0).map(|items| items.to_vec()).unwrap_or_default()
        };
        if direct_parents.len() > MAX_CHAIN_PARENTS {
            return Err(format!("DAG block {current} exceeds direct-parent circuit bound"));
        }

        let parent_lookup_started = std::time::Instant::now();
        let mut parent_paths = Vec::<DagParentMerklePath>::with_capacity(direct_parents.len());
        let mut parent_links = Vec::<([u8; 32], [u8; 32])>::with_capacity(direct_parents.len());
        for parent in &direct_parents {
            let record_bytes = proof_roots_store
                .get_dag_accumulator_record_sync(*parent)
                .map_err(|e| format!("read authenticated parent record {parent}: {e:?}"))?
                .ok_or_else(|| format!("direct parent {parent} has not been appended before child {current}"))?;
            let record = decode_dag_record(&record_bytes)?;
            if record.index >= state.count {
                return Err(format!("direct parent {parent} index {} is not below DAG count {}", record.index, state.count));
            }
            let parent_hash = hash_to_array(parent);
            let siblings = dag_accumulator_path_for_index(proof_roots_store, record.index, state.count)?;
            parent_paths.push(DagParentMerklePath { block_hash: parent_hash, index: record.index, siblings });
            parent_links.push((parent_hash, record.block_link));
        }

        let parent_lookup_us = parent_lookup_started.elapsed().as_micros();

        // The block-link relation is the existing Ashwa link (tag 1); tag 2
        // labels the recursive statement as a global accumulator transition.
        let mut sorted_links: Vec<[u8; 32]> = parent_links.iter().map(|(_, link)| *link).collect();
        sorted_links.sort_unstable();
        let current_hash = hash_to_array(&current);
        let block_link = hash_chain_link(LINK_ORDER_ASHWA, &current_hash, &sorted_links);

        let insert_siblings = dag_accumulator_path_for_index(proof_roots_store, state.count, state.count)?;
        let empty_old_root = dag_accumulator_root_from_path(empty_roots[0], state.count, &insert_siblings)?;
        if empty_old_root != state.root {
            return Err(format!("append-position witness for {current} does not reach persisted prior DAG root"));
        }
        for (level, sibling) in insert_siblings.iter().enumerate() {
            if ((state.count >> level) & 1) == 0 && *sibling != empty_roots[level] {
                return Err(format!("append-position path for {current} has non-empty right subtree at level {level}"));
            }
        }
        let new_leaf = dag_accumulator_leaf_hash(state.count, &current_hash, &block_link);
        let new_root = dag_accumulator_root_from_path(new_leaf, state.count, &insert_siblings)?;
        let depth_new = state.count.checked_add(1).ok_or_else(|| "DAG accumulator count overflow".to_string())?;

        let header_preimage =
            sahyadri_consensus_core::hashing::header::serialize_header_preimage(&header, header.nonce, header.timestamp);
        if block_hash_from_header_preimage(&header_preimage) != current_hash {
            return Err(format!("canonical header preimage does not hash to DAG key {current}"));
        }

        let witness = ChainStepWitness {
            order_tag: DAG_ACCUMULATOR_ORDER_TAG,
            block_hash: current_hash,
            block_hash_prev: state.last_block_hash,
            link_prev: Some(state.root),
            link_new: new_root,
            depth_prev: state.count,
            depth_new,
            other_parent_links: parent_links.iter().map(|(_, link)| *link).collect(),
            other_parent_hashes: parent_links.iter().map(|(hash, _)| *hash).collect(),
            direct_parent_hashes: direct_parents.iter().map(hash_to_array).collect(),
            state_root_prev: state.frontier.tip_statement().map(|t| t.state_root_end).unwrap_or([0u8; 32]),
            state_root_new: if state.count == 0 {
                [0u8; 32]
            } else {
                sahyadri_plonky3::chain_recursion::parse_header_preimage_state_fields(&header_preimage)?.1
            },
            header_preimage,
            dag_auth: Some(DagAccumulatorWitness { block_link, parent_paths, insert_siblings: insert_siblings.clone() }),
        };

        let prove_started = std::time::Instant::now();
        let leaf = prover.prove_step(&witness).map_err(|e| format!("prove authenticated DAG leaf {current}: {e}"))?;
        let prove_us = prove_started.elapsed().as_micros();

        let append_started = std::time::Instant::now();
        state.frontier.append_node(&leaf).map_err(|e| format!("append authenticated DAG leaf {current}: {e}"))?;
        let append_us = append_started.elapsed().as_micros();
        state.count = depth_new;
        state.root = new_root;
        state.last_block_hash = Some(current_hash);
        state.validate()?;

        // Independently pinned, fixed-height root for this block. Each stored
        // entry can be verified without trusting the database's parent records.
        let finalize_started = std::time::Instant::now();
        let root_archive = state.frontier.finalize_fixed_height(prover)?;
        let finalize_us = finalize_started.elapsed().as_micros();

        let verify_started = std::time::Instant::now();
        root_archive.verify_with_trusted_pin(trusted_verifier_pin)?;
        let verify_us = verify_started.elapsed().as_micros();
        let statement = &root_archive.wire.statement;
        if statement.order_tag != DAG_ACCUMULATOR_ORDER_TAG
            || statement.depth_start != 0
            || statement.block_hash_start.is_some()
            || statement.link_start != Some(dag_accumulator_empty_root())
            || statement.block_hash_end != current_hash
            || statement.link_end != state.root
            || statement.depth_end != state.count
            || statement.step_count != state.count
        {
            return Err(format!("fixed V32 DAG accumulator statement mismatch at {current}"));
        }
        let serialize_started = std::time::Instant::now();
        let archive_bytes = root_archive.to_bytes()?;
        let archive_serialize_us = serialize_started.elapsed().as_micros();

        // Materialize all changed sparse-tree nodes. The node store is a
        // witness cache; every membership relation is still checked in-circuit.
        let mut node_updates = Vec::<(usize, u32, [u8; 32])>::with_capacity(DAG_ACCUMULATOR_DEPTH + 1);
        node_updates.push((0, state.count - 1, new_leaf));
        let mut node = new_leaf;
        for level in 0..DAG_ACCUMULATOR_DEPTH {
            let sibling = insert_siblings[level];
            node = if ((state.count - 1) >> level) & 1 == 0 {
                dag_accumulator_node_hash(level, &node, &sibling)
            } else {
                dag_accumulator_node_hash(level, &sibling, &node)
            };
            let parent_index = if level + 1 == DAG_ACCUMULATOR_DEPTH { 0 } else { (state.count - 1) >> (level + 1) };
            node_updates.push((level + 1, parent_index, node));
        }
        if node != state.root {
            return Err(format!("native DAG node update root mismatch after inserting {current}"));
        }

        let previous_entry =
            proof_roots_store.get(current).map_err(|e| format!("read existing ProofRootEntry for {current}: {e:?}"))?;
        let nearest_checkpoint = if state.count == 1 || state.count % CHECKPOINT_INTERVAL == 0 {
            Some(current)
        } else {
            previous_entry.as_ref().and_then(|entry| entry.nearest_checkpoint)
        };
        let entry = ProofRootEntry {
            proof: previous_entry.as_ref().map(|entry| entry.proof.clone()).unwrap_or_default(),
            blue_score: header.blue_score,
            aggregated_count: previous_entry.as_ref().map(|entry| entry.aggregated_count).unwrap_or(0),
            // In DAG-accumulator mode these legacy columns carry the public
            // accumulator endpoint; the block's Ashwa link is in the immutable record.
            chain_commitment: state.root,
            chain_depth: state.count,
            chain_proof: archive_bytes,
            nearest_checkpoint,
            proof_pending: previous_entry.as_ref().map(|entry| entry.proof_pending).unwrap_or(false),
        };
        let record = DagAccumulatorRecord { index: state.count - 1, block_link };
        let record_bytes = encode_dag_record(&record)?;
        let state_bytes = state.to_bytes()?;
        let commit_started = std::time::Instant::now();
        proof_roots_store
            .commit_dag_accumulator_state_sync(current, &entry, &state_bytes, &record_bytes, &node_updates)
            .map_err(|e| format!("atomic DAG accumulator commit for {current}: {e:?}"))?;
        let commit_us = commit_started.elapsed().as_micros();

        log::info!(
            "SAHYADRI_O1_DAG stage=block block={} index={} count={} direct_parents={} root={} archive_bytes={} parent_lookup_us={} prove_us={} append_us={} finalize_us={} verify_us={} archive_serialize_us={} commit_us={} block_elapsed_us={} worker_elapsed_us={}",
            current,
            record.index,
            state.count,
            direct_parents.len(),
            state.root.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(""),
            entry.chain_proof.len(),
            parent_lookup_us,
            prove_us,
            append_us,
            finalize_us,
            verify_us,
            archive_serialize_us,
            commit_us,
            block_started.elapsed().as_micros(),
            started.elapsed().as_micros(),
        );
        let _ = crate::PROOF_BROADCAST.0.try_send(current);
    }

    let entry = proof_roots_store
        .get(block_hash)
        .map_err(|e| format!("read final DAG ProofRootEntry for {block_hash}: {e:?}"))?
        .ok_or_else(|| format!("DAG accumulator did not persist requested block {block_hash}"))?;
    let record_bytes = proof_roots_store
        .get_dag_accumulator_record_sync(block_hash)
        .map_err(|e| format!("read final DAG record for {block_hash}: {e:?}"))?
        .ok_or_else(|| format!("DAG accumulator did not persist requested block record {block_hash}"))?;
    let record = decode_dag_record(&record_bytes)?;
    let archive = ChainProofArchive::from_bytes(&entry.chain_proof)?;
    archive.verify_with_trusted_pin(trusted_verifier_pin)?;
    let statement = &archive.wire.statement;
    if statement.order_tag != DAG_ACCUMULATOR_ORDER_TAG
        || statement.block_hash_end != hash_to_array(&block_hash)
        || statement.link_start != Some(dag_accumulator_empty_root())
        || statement.block_hash_start.is_some()
        || statement.depth_start != 0
        || statement.depth_end != state.count
        || statement.step_count != state.count
        || record.index.checked_add(1) != Some(state.count)
        || entry.chain_depth != state.count
        || entry.chain_commitment != state.root
        || statement.link_end != state.root
    {
        return Err(format!("final DAG archive does not match persisted record/state for {block_hash}"));
    }
    Ok(entry.chain_proof)
}

/// Convert the node-local archive stored in ProofRootEntry into the peer-facing wire payload.
/// Legacy blobs are omitted instead of being mislabeled as ChainProofWire.
pub fn chain_proof_wire_for_sync_wave(bytes: &[u8]) -> Result<Option<Vec<u8>>, String> {
    use sahyadri_plonky3::chain_recursion::{ChainProofArchive, is_chain_proof_archive};
    if bytes.is_empty() || !is_chain_proof_archive(bytes) {
        return Ok(None);
    }
    let archive = ChainProofArchive::from_bytes(bytes)?;
    archive.validate_envelope()?;
    Ok(Some(archive.wire.to_bytes()))
}

#[cfg(test)]
mod ashwa_o1_depth_tests {
    use super::*;

    #[test]
    fn ashwa_selected_depth_follows_consensus_parent_not_max_dag_depth() {
        let genesis = Hash::from(1u64);
        let selected_1 = Hash::from(2u64);
        let selected_2 = Hash::from(3u64);
        let tip = Hash::from(4u64);

        // A deeper side branch exists in the DAG. It must not determine the
        // selected-chain depth of `tip`.
        let side_0 = Hash::from(10u64);
        let side_1 = Hash::from(11u64);
        let side_2 = Hash::from(12u64);
        let side_3 = Hash::from(13u64);
        let side_4 = Hash::from(14u64);

        let selected_parents = std::collections::HashMap::from([
            (genesis, None),
            (selected_1, Some(genesis)),
            (selected_2, Some(selected_1)),
            (tip, Some(selected_2)),
            (side_0, None),
            (side_1, Some(side_0)),
            (side_2, Some(side_1)),
            (side_3, Some(side_2)),
            (side_4, Some(side_3)),
        ]);

        let mut cache = std::collections::HashMap::new();

        let depth = resolve_ashwa_selected_chain_depth(tip, &mut cache, |hash| {
            selected_parents.get(&hash).copied().ok_or_else(|| format!("unknown test block {hash}"))
        })
        .expect("resolve Ashwa selected depth");

        assert_eq!(depth, 4);
        assert_eq!(cache.get(&genesis), Some(&1));
        assert_eq!(cache.get(&selected_1), Some(&2));
        assert_eq!(cache.get(&selected_2), Some(&3));
        assert_eq!(cache.get(&tip), Some(&4));
    }

    #[test]
    fn ashwa_selected_depth_rejects_parent_cycles() {
        let a = Hash::from(100u64);
        let b = Hash::from(101u64);

        let parents = std::collections::HashMap::from([(a, Some(b)), (b, Some(a))]);

        let mut cache = std::collections::HashMap::new();

        let result = resolve_ashwa_selected_chain_depth(a, &mut cache, |hash| {
            parents.get(&hash).copied().ok_or_else(|| format!("unknown test block {hash}"))
        });

        assert!(result.is_err());
    }
}
