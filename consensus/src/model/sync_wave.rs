//! SyncWave — exporter, verifier, loader.
//!
//! A fresh node can bootstrap by:
//! 1. Discovering the highest checkpoint from peers
//! 2. Exporting (on the serving side) or downloading (on the receiving side)
//! a `SyncWaveSnapshot` at that checkpoint
//! 3. Verifying: rebuild SMT root from snapshot nodes, compare against the
//! checkpoint header's `account_commitment`
//! 4. Loading: atomically insert all nodes and states into local stores
//!
//! Snapshots are UNTRUSTED — verification is what binds them to consensus.

use std::collections::HashMap;
use std::sync::Arc;

use sahyadri_consensus_core::model::sync_wave::{
    SyncWaveDidState, SyncWaveFlashEntry, SyncWaveMetadata, SyncWaveNode, SyncWaveSnapshot, SyncWaveState,
};
use sahyadri_consensus_core::{Hash, tx::ScriptPublicKey};
use sahyadri_database::prelude::StoreError;
use sahyadri_smt::EMPTY as SMT_EMPTY;
use sahyadri_smt::{H256, Node as SmtNode, NodeStore as SmtNodeStoreTrait};

use crate::model::stores::account_roots::AccountRootsStore;
use crate::model::stores::account_states::{AccountStatesStore, AccountStatesStoreReader, DbAccountStatesStore};
use crate::model::stores::account_store::{AccountState, AccountStore, DbAccountStore, FlashEntry};
use crate::model::stores::did_states::{DbDidStatesStore, DidStatesStore, DidStatesStoreReader};
use crate::model::stores::did_store::DidDocument;
use crate::model::stores::headers::{DbHeadersStore, HeaderStoreReader};
use crate::model::stores::proof_roots::{DbProofRootsStore, ProofRootsStoreReader};
use crate::model::stores::smt_nodes::{DbSmtNodeStore, DbSmtNodeStoreBase, SmtNodeStore, h256_to_hash, hash_to_h256};
use crate::pipeline::virtual_processor::did_changes::{did_content_hash, did_key_hash};

// ═══════════════════════════════════════════════════════════════
// Errors
// ═══════════════════════════════════════════════════════════════

pub use sahyadri_consensus_core::model::sync_wave::SyncWaveError;
pub type SyncWaveResult<T> = Result<T, SyncWaveError>;

/// Local helper: convert a `StoreError` into a `SyncWaveError`.
///
/// Can't use `From` here — both types are external to this crate
/// (orphan rule).
#[inline]
fn store_err(e: StoreError) -> SyncWaveError {
    SyncWaveError::Store(format!("{e:?}"))
}

// ═══════════════════════════════════════════════════════════════
// Default chunk size for wire transport
// ═══════════════════════════════════════════════════════════════

pub const DEFAULT_CHUNK_SIZE: u32 = 2048;

// ═══════════════════════════════════════════════════════════════
// Exporter / Verifier / Loader
// ═══════════════════════════════════════════════════════════════

pub struct SyncWaveExporter {
    pub smt_nodes_store: Arc<DbSmtNodeStore>,
    pub account_states_store: Arc<DbAccountStatesStore>,
    pub account_store: Arc<DbAccountStore>,
    pub did_states_store: Arc<DbDidStatesStore>,
    pub account_roots_store: Arc<crate::model::stores::account_roots::DbAccountRootsStore>,
    pub headers_store: Arc<DbHeadersStore>,
    pub proof_roots_store: Option<Arc<DbProofRootsStore>>,
}

fn consume_leaf_value(remaining: &mut HashMap<H256, u64>, state_hash: Hash) -> SyncWaveResult<()> {
    let leaf_hash = hash_to_h256(state_hash);
    match remaining.get_mut(&leaf_hash) {
        Some(count) if *count > 0 => {
            *count -= 1;
            if *count == 0 {
                remaining.remove(&leaf_hash);
            }
            Ok(())
        }
        _ => Err(SyncWaveError::StateHashMismatch(state_hash)),
    }
}

impl SyncWaveExporter {
    pub fn new(
        smt_nodes_store: Arc<DbSmtNodeStore>,
        account_states_store: Arc<DbAccountStatesStore>,
        account_store: Arc<DbAccountStore>,
        did_states_store: Arc<DbDidStatesStore>,
        account_roots_store: Arc<crate::model::stores::account_roots::DbAccountRootsStore>,
        headers_store: Arc<DbHeadersStore>,
    ) -> Self {
        Self {
            smt_nodes_store,
            account_states_store,
            account_store,
            did_states_store,
            account_roots_store,
            headers_store,
            proof_roots_store: None,
        }
    }

    pub fn with_proof_roots_store(mut self, proof_roots_store: Arc<DbProofRootsStore>) -> Self {
        self.proof_roots_store = Some(proof_roots_store);
        self
    }

    /// Verify the optional O(1) `ChainProofWire` attached to `metadata` against a locally pinned
    /// trusted verifier artifact.
    pub fn verify_chain_proof(
        metadata: &SyncWaveMetadata,
        pinned_verifier_artifact: &[u8],
    ) -> SyncWaveResult<sahyadri_plonky3::chain_recursion::RecursiveChainStatement> {
        let bytes = metadata
            .chain_proof_wire
            .as_deref()
            .ok_or_else(|| SyncWaveError::ChainProofInvalid("metadata missing O(1) chain_proof_wire".into()))?;
        let wire = sahyadri_plonky3::chain_recursion::ChainProofWire::from_bytes(bytes).map_err(SyncWaveError::ChainProofInvalid)?;
        wire.verify_against_pinned(pinned_verifier_artifact).map_err(SyncWaveError::ChainProofInvalid)?;
        if Hash::from_bytes(wire.statement.block_hash_end) != metadata.block_hash {
            return Err(SyncWaveError::ChainProofInvalid("chain proof tip block hash does not match SyncWave metadata".into()));
        }
        if wire.statement.depth_start.checked_add(wire.statement.step_count) != Some(wire.statement.depth_end) {
            return Err(SyncWaveError::ChainProofInvalid("chain proof depth_start + step_count does not equal depth_end".into()));
        }
        if wire.statement.order_tag != crate::pipeline::virtual_processor::chain_proof::LINK_ORDER_ASHWA {
            return Err(SyncWaveError::ChainProofInvalid("chain proof uses the wrong selected-chain order tag".into()));
        }
        if wire.statement.block_hash_end != metadata.block_hash.as_bytes() {
            return Err(SyncWaveError::ChainProofInvalid("chain proof tip block hash does not match SyncWave metadata".into()));
        }
        if wire.statement.step_count == 0
            || wire.statement.depth_end == 0
            || wire.statement.depth_start.checked_add(wire.statement.step_count) != Some(wire.statement.depth_end)
        {
            return Err(SyncWaveError::ChainProofInvalid("chain proof has invalid depth/step_count endpoints".into()));
        }
        Ok(wire.statement)
    }

    // ─────────────────────────────────────────────────────────────
    // export — build a snapshot at a given block
    // ─────────────────────────────────────────────────────────────

    pub fn export(&self, block_hash: Hash) -> SyncWaveResult<SyncWaveSnapshot> {
        let header = self.headers_store.get_header(block_hash).map_err(|_| SyncWaveError::HeaderNotFound(block_hash))?;
        let root = hash_to_h256(header.account_commitment);

        // 1. Walk SMT from root, collect all nodes
        let base = DbSmtNodeStoreBase::new(&self.smt_nodes_store);
        let mut nodes: HashMap<H256, SyncWaveNode> = HashMap::new();
        self.collect_smt_nodes(&base, root, &mut nodes)?;

        // 2. For each leaf, fetch its state — account first, then DID.
        let mut states: Vec<(Hash, SyncWaveState)> = Vec::new();
        let mut did_states: Vec<(Hash, SyncWaveDidState)> = Vec::new();

        for node in nodes.values() {
            if let SyncWaveNode::Leaf { key, value } = node {
                let state_hash = h256_to_hash(*value);

                if let Ok(state) = self.account_states_store.get(state_hash) {
                    let account_key_hash = h256_to_hash(*key);

                    let script_public_key = self.account_store.get_script_public_key(account_key_hash).map_err(store_err)?;

                    let recomputed_key = crate::pipeline::virtual_processor::account_changes::account_key_hash(&script_public_key);

                    if recomputed_key != *key {
                        return Err(SyncWaveError::Store(format!("account key index mismatch for state {state_hash}")));
                    }

                    states.push((state_hash, to_sync_state(&state, &script_public_key)));
                    continue;
                }

                if let Ok(doc) = self.did_states_store.get(state_hash) {
                    did_states.push((state_hash, to_sync_did_state(&doc)));
                    continue;
                }

                return Err(SyncWaveError::MissingNode(*value));
            }
        }

        let total_smt_nodes = nodes.len() as u64;
        let total_accounts = states.len() as u64;
        let total_did_states = did_states.len() as u64;
        let chunk_size = DEFAULT_CHUNK_SIZE;
        let total_chunks = ((total_smt_nodes + total_accounts + total_did_states) as u32).div_ceil(chunk_size);

        let chain_proof_wire = match self.proof_roots_store.as_ref() {
            Some(store) => match store.get(block_hash).map_err(store_err)? {
                Some(entry) => crate::pipeline::virtual_processor::chain_proof::chain_proof_wire_for_sync_wave(&entry.chain_proof)
                    .map_err(SyncWaveError::ChainProofInvalid)?,
                None => None,
            },
            None => None,
        };

        let metadata = SyncWaveMetadata {
            block_hash,
            block_height: header.blue_score,
            account_root: header.account_commitment,
            total_smt_nodes,
            total_accounts,
            total_did_states,
            chunk_size,
            total_chunks,
            chain_proof_wire,
        };

        let smt_nodes: Vec<(H256, SyncWaveNode)> = nodes.into_iter().collect();

        Ok(SyncWaveSnapshot { metadata, smt_nodes, account_states: states, did_states })
    }

    /// DFS over the SMT, collecting every reachable node into `out`.
    fn collect_smt_nodes<S: SmtNodeStoreTrait>(
        &self,
        store: &S,
        hash: H256,
        out: &mut HashMap<H256, SyncWaveNode>,
    ) -> SyncWaveResult<()> {
        if hash == SMT_EMPTY {
            return Ok(());
        }
        if out.contains_key(&hash) {
            return Ok(());
        }
        let node = store.get(&hash).ok_or(SyncWaveError::MissingNode(hash))?;
        match node {
            SmtNode::Leaf { key, value } => {
                out.insert(hash, SyncWaveNode::Leaf { key, value });
            }
            SmtNode::Branch { left, right } => {
                out.insert(hash, SyncWaveNode::Branch { left, right });
                self.collect_smt_nodes(store, left, out)?;
                self.collect_smt_nodes(store, right, out)?;
            }
        }
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────
    // verify — self-contained: no store access, only the snapshot
    // ─────────────────────────────────────────────────────────────

    pub fn verify(snapshot: &SyncWaveSnapshot) -> SyncWaveResult<()> {
        if snapshot.account_states.len() as u64 != snapshot.metadata.total_accounts {
            return Err(SyncWaveError::AccountCountMismatch {
                declared: snapshot.metadata.total_accounts,
                actual: snapshot.account_states.len() as u64,
            });
        }

        if snapshot.did_states.len() as u64 != snapshot.metadata.total_did_states {
            return Err(SyncWaveError::DidStateCountMismatch {
                declared: snapshot.metadata.total_did_states,
                actual: snapshot.did_states.len() as u64,
            });
        }

        let root = hash_to_h256(snapshot.metadata.account_root);

        let mut index: HashMap<H256, &SyncWaveNode> = HashMap::with_capacity(snapshot.smt_nodes.len());
        for (h, node) in &snapshot.smt_nodes {
            if node.hash() != *h {
                return Err(SyncWaveError::NodeHashMismatch(*h));
            }
            index.insert(*h, node);
        }

        let mut visited: HashMap<H256, ()> = HashMap::new();
        Self::walk_and_check(root, &index, &mut visited)?;

        if visited.len() as u64 != snapshot.metadata.total_smt_nodes {
            return Err(SyncWaveError::NodeCountMismatch {
                declared: snapshot.metadata.total_smt_nodes,
                actual: visited.len() as u64,
            });
        }

        // NOTE: the previous version compared
        // `computed = root` against `metadata.account_root` — comparing the
        // same value to itself, an unreachable branch. Removed.
        //
        // `walk_and_check` above validates internal consistency: every node
        // hash matches its content, the tree is reachable from `metadata.account_root`,
        // and node counts agree. That's the maximum this function can prove —
        // it has no access to any PoW-verified header.
        //
        // External anchoring (snapshot.metadata.block_hash == locally-trusted
        // checkpoint, and account_root == trusted root) MUST be enforced by the
        // caller: see `sync_wave_bootstrap::bootstrap_from_peer`.

        // Every reachable SMT leaf must have exactly one corresponding
        // account or DID state. Use counts because content-addressed values
        // may legitimately appear in more than one leaf.
        let mut remaining_leaf_values: HashMap<H256, u64> = HashMap::new();
        let mut leaf_key_values: HashMap<H256, H256> = HashMap::new();

        for node_hash in visited.keys() {
            if let Some(SyncWaveNode::Leaf { key, value }) = index.get(node_hash) {
                *remaining_leaf_values.entry(*value).or_insert(0) += 1;
                leaf_key_values.insert(*key, *value);
            }
        }

        // Account states
        for (state_hash, state) in &snapshot.account_states {
            let account_state = from_sync_state(state);

            if account_state.content_hash() != *state_hash {
                return Err(SyncWaveError::StateHashMismatch(*state_hash));
            }

            let script_public_key = ScriptPublicKey::from_vec(state.script_public_key_version, state.script_public_key.clone());

            let expected_key = crate::pipeline::virtual_processor::account_changes::account_key_hash(&script_public_key);

            let expected_value = hash_to_h256(*state_hash);

            if leaf_key_values.get(&expected_key) != Some(&expected_value) {
                return Err(SyncWaveError::StateHashMismatch(*state_hash));
            }

            consume_leaf_value(&mut remaining_leaf_values, *state_hash)?;
        }

        // DID states
        for (state_hash, did_state) in &snapshot.did_states {
            let doc = from_sync_did_state(did_state);
            if did_content_hash(&doc) != *state_hash {
                return Err(SyncWaveError::StateHashMismatch(*state_hash));
            }

            // Bind the DID document identity to its authenticated SMT leaf.
            let expected_key = did_key_hash(&doc.did);
            let expected_value = hash_to_h256(*state_hash);

            if leaf_key_values.get(&expected_key) != Some(&expected_value) {
                return Err(SyncWaveError::StateHashMismatch(*state_hash));
            }

            consume_leaf_value(&mut remaining_leaf_values, *state_hash)?;
        }

        if let Some((unmatched_leaf, _)) = remaining_leaf_values.into_iter().next() {
            return Err(SyncWaveError::StateHashMismatch(h256_to_hash(unmatched_leaf)));
        }

        Ok(())
    }

    fn walk_and_check(hash: H256, index: &HashMap<H256, &SyncWaveNode>, visited: &mut HashMap<H256, ()>) -> SyncWaveResult<()> {
        if hash == SMT_EMPTY {
            return Ok(());
        }
        if visited.contains_key(&hash) {
            return Ok(());
        }
        let node = index.get(&hash).ok_or(SyncWaveError::DanglingReference(hash))?;
        visited.insert(hash, ());
        if let SyncWaveNode::Branch { left, right } = node {
            Self::walk_and_check(*left, index, visited)?;
            Self::walk_and_check(*right, index, visited)?;
        }
        Ok(())
    }

    // ─────────────────────────────────────────────────────────────
    // load — atomic persist into local stores
    // ─────────────────────────────────────────────────────────────

    pub fn load(&self, snapshot: &SyncWaveSnapshot) -> SyncWaveResult<()> {
        // Stage all snapshot records in one RocksDB batch.
        let mut batch = rocksdb::WriteBatch::default();

        // The in-memory SMT pool is updated only after the DB commit.
        let mut smt_nodes_for_cache = Vec::with_capacity(snapshot.smt_nodes.len());

        // 1. SMT nodes
        for (hash, node) in &snapshot.smt_nodes {
            let smt_node = match node {
                SyncWaveNode::Leaf { key, value } => SmtNode::Leaf { key: *key, value: *value },
                SyncWaveNode::Branch { left, right } => SmtNode::Branch { left: *left, right: *right },
            };

            self.smt_nodes_store.insert_batch(&mut batch, *hash, smt_node.clone()).map_err(store_err)?;

            smt_nodes_for_cache.push((*hash, smt_node));
        }

        // 2. Account states and account-key identity index
        for (state_hash, state) in &snapshot.account_states {
            let account_state = from_sync_state(state);

            self.account_states_store.insert_batch(&mut batch, *state_hash, &account_state).map_err(store_err)?;

            let script_public_key = ScriptPublicKey::from_vec(state.script_public_key_version, state.script_public_key.clone());

            self.account_store.set_batch(&mut batch, &script_public_key, account_state).map_err(store_err)?;
        }

        // 3. DID states
        for (state_hash, did_state) in &snapshot.did_states {
            let doc = from_sync_did_state(did_state);

            self.did_states_store.insert_batch(&mut batch, *state_hash, &doc).map_err(store_err)?;
        }

        // 4. Checkpoint account root
        self.account_roots_store
            .insert_batch(&mut batch, snapshot.metadata.block_hash, hash_to_h256(snapshot.metadata.account_root))
            .map_err(store_err)?;

        // 5. Commit every snapshot record in one DB write.
        self.account_roots_store.commit_batch(batch).map_err(store_err)?;

        // 6. Publish imported SMT nodes to the in-memory pool after commit.
        for (hash, node) in smt_nodes_for_cache {
            self.smt_nodes_store.mem_put(hash, node);
        }

        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════
// Conversions
// ═══════════════════════════════════════════════════════════════

fn to_sync_state(s: &AccountState, spk: &ScriptPublicKey) -> SyncWaveState {
    SyncWaveState {
        balance: s.balance,
        recent_flashes: s
            .recent_flashes
            .iter()
            .map(|f| SyncWaveFlashEntry { flash_id: f.flash_id, expiry_daa_score: f.expiry_daa_score })
            .collect(),
        script_public_key_version: spk.version(),
        script_public_key: spk.script().to_vec(),
    }
}

fn from_sync_state(s: &SyncWaveState) -> AccountState {
    AccountState {
        balance: s.balance,
        // block_hash is reorg-local and not part of the content hash.
        // A fresh sync has no reorg history, so we set it to default.
        recent_flashes: s
            .recent_flashes
            .iter()
            .map(|f| FlashEntry { flash_id: f.flash_id, expiry_daa_score: f.expiry_daa_score, block_hash: Hash::default() })
            .collect(),
    }
}

fn to_sync_did_state(d: &DidDocument) -> SyncWaveDidState {
    SyncWaveDidState {
        did: d.did.clone(),
        csm_address: d.csm_address.clone(),
        public_key: d.public_key.clone(),
        document: d.document.clone(),
        purposes: d.purposes.clone(),
        services: d.services.clone(),
        active: d.active,
        created_at: d.created_at,
        updated_at: d.updated_at,
        version: d.version,
    }
}

fn from_sync_did_state(s: &SyncWaveDidState) -> DidDocument {
    DidDocument {
        did: s.did.clone(),
        csm_address: s.csm_address.clone(),
        public_key: s.public_key.clone(),
        document: s.document.clone(),
        purposes: s.purposes.clone(),
        services: s.services.clone(),
        active: s.active,
        created_at: s.created_at,
        updated_at: s.updated_at,
        version: s.version,
    }
}

// ═══════════════════════════════════════════════════════════════
// Tests
// ═══════════════════════════════════════════════════════════════

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_consensus_core::model::sync_wave::SyncWaveNode;
    use sahyadri_smt::{EMPTY, MemStore, update};

    /// Build an in-memory SMT, return (store, root, snapshot).
    fn build_snapshot(num_leaves: u8) -> (MemStore, H256, SyncWaveSnapshot) {
        let mut smt = MemStore::default();
        let mut root = EMPTY;
        let mut states_by_hash: HashMap<Hash, SyncWaveState> = HashMap::new();

        for i in 0..num_leaves {
            // Real AccountState → real content-hash → real SMT leaf value.
            let state = AccountState { balance: (i as u64) + 1, recent_flashes: vec![] };
            let state_hash = state.content_hash();
            let value: H256 = state_hash.as_bytes();

            // Use a real ScriptPublicKey so the test snapshot's SMT key
            // is cryptographically bound to the identity carried in SyncWaveState.
            let script_public_key = ScriptPublicKey::from_vec(0, vec![i]);
            let account_key = crate::pipeline::virtual_processor::account_changes::account_key_hash(&script_public_key);

            root = update(&mut smt, root, &account_key, Some(value)).unwrap();
            states_by_hash.insert(state_hash, to_sync_state(&state, &script_public_key));
        }

        // Walk the SMT
        let mut nodes: HashMap<H256, SyncWaveNode> = HashMap::new();
        collect_mem(&smt, root, &mut nodes).unwrap();

        let states: Vec<(Hash, SyncWaveState)> = states_by_hash.into_iter().collect();

        let smt_nodes: Vec<(H256, SyncWaveNode)> = nodes.into_iter().collect();

        let snapshot = SyncWaveSnapshot {
            metadata: SyncWaveMetadata {
                block_hash: Hash::default(),
                block_height: 0,
                account_root: h256_to_hash(root),
                total_smt_nodes: smt_nodes.len() as u64,
                total_accounts: states.len() as u64,
                total_did_states: 0,
                chunk_size: 2048,
                total_chunks: 1,
                chain_proof_wire: None,
            },
            smt_nodes,
            account_states: states,
            did_states: vec![],
        };
        (smt, root, snapshot)
    }

    fn collect_mem<S: SmtNodeStoreTrait>(store: &S, hash: H256, out: &mut HashMap<H256, SyncWaveNode>) -> SyncWaveResult<()> {
        if hash == EMPTY {
            return Ok(());
        }
        if out.contains_key(&hash) {
            return Ok(());
        }
        let node = store.get(&hash).ok_or(SyncWaveError::MissingNode(hash))?;
        match node {
            SmtNode::Leaf { key, value } => {
                out.insert(hash, SyncWaveNode::Leaf { key, value });
            }
            SmtNode::Branch { left, right } => {
                out.insert(hash, SyncWaveNode::Branch { left, right });
                collect_mem(store, left, out)?;
                collect_mem(store, right, out)?;
            }
        }
        Ok(())
    }

    #[test]
    fn test_snapshot_verify_ok() {
        let (_smt, _root, snapshot) = build_snapshot(8);
        SyncWaveExporter::verify(&snapshot).expect("verify should pass");
    }

    #[test]
    fn test_snapshot_verify_detects_bad_node_hash() {
        let (_smt, _root, mut snapshot) = build_snapshot(4);
        // Corrupt the first node's declared hash
        snapshot.smt_nodes[0].0 = [0xff; 32];
        // Verify should fail with a mismatch
        assert!(SyncWaveExporter::verify(&snapshot).is_err());
    }

    #[test]
    fn test_snapshot_verify_detects_truncated_set() {
        let (_smt, _root, mut snapshot) = build_snapshot(8);
        // Drop the last node — declared count now exceeds actual
        snapshot.smt_nodes.pop();
        let r = SyncWaveExporter::verify(&snapshot);
        assert!(matches!(r, Err(SyncWaveError::NodeCountMismatch { .. }) | Err(SyncWaveError::DanglingReference(_))));
    }

    #[test]
    fn test_snapshot_verify_rejects_did_leaf_key_mismatch() {
        let mut smt = MemStore::default();

        let doc = DidDocument {
            did: "did:sahyadri:document-b".to_string(),
            csm_address: "test-address".to_string(),
            public_key: "test-public-key".to_string(),
            document: "{}".to_string(),
            purposes: vec![],
            services: vec![],
            active: true,
            created_at: 1,
            updated_at: 1,
            version: 1,
        };

        let state_hash = did_content_hash(&doc);

        // Deliberately store the valid document hash under another DID's key.
        let wrong_key = did_key_hash("did:sahyadri:document-a");
        let root = update(&mut smt, EMPTY, &wrong_key, Some(state_hash.as_bytes())).unwrap();

        let mut nodes = HashMap::new();
        collect_mem(&smt, root, &mut nodes).unwrap();
        let smt_nodes: Vec<_> = nodes.into_iter().collect();

        let snapshot = SyncWaveSnapshot {
            metadata: SyncWaveMetadata {
                block_hash: Hash::default(),
                block_height: 0,
                account_root: h256_to_hash(root),
                total_smt_nodes: smt_nodes.len() as u64,
                total_accounts: 0,
                total_did_states: 1,
                chunk_size: 2048,
                total_chunks: 1,
                chain_proof_wire: None,
            },
            smt_nodes,
            account_states: vec![],
            did_states: vec![(state_hash, to_sync_did_state(&doc))],
        };

        assert!(
            matches!(
                SyncWaveExporter::verify(&snapshot),
                Err(SyncWaveError::StateHashMismatch(hash)) if hash == state_hash
            ),
            "verifier must reject a DID state stored under another DID's SMT key"
        );
    }

    #[test]
    fn test_sync_wave_o1_chain_proof_wire_pinned_verification() {
        use crate::pipeline::virtual_processor::chain_proof::produce_o1_chain_proof_wire_with_preimages;
        use sahyadri_plonky3::chain_recursion::block_hash_from_header_preimage;

        // Canonical-layout preimage: block hash is derived from it, never invented.
        fn preimage(seed: u8, parents: &[[u8; 32]]) -> Vec<u8> {
            let s = [seed; 32];
            let mut b = Vec::new();
            b.extend_from_slice(&1u16.to_le_bytes());
            b.extend_from_slice(&(u64::from(!parents.is_empty())).to_le_bytes());
            if !parents.is_empty() {
                b.extend_from_slice(&(parents.len() as u64).to_le_bytes());
                for p in parents {
                    b.extend_from_slice(p);
                }
            }
            for _ in 0..3 {
                b.extend_from_slice(&s);
            }
            b.extend_from_slice(&7u64.to_le_bytes());
            b.extend_from_slice(&0x1d00ffffu32.to_le_bytes());
            b.extend_from_slice(&9u64.to_le_bytes());
            b.extend_from_slice(&11u64.to_le_bytes());
            b.extend_from_slice(&13u64.to_le_bytes());
            b.extend_from_slice(&0u64.to_le_bytes());
            b.extend_from_slice(&s);
            b
        }
        let p1 = preimage(0x11, &[]);
        let h1 = block_hash_from_header_preimage(&p1);
        let p2 = preimage(0x22, &[h1]);
        let h2 = block_hash_from_header_preimage(&p2);
        let b1 = Hash::from_bytes(h1);
        let b2 = Hash::from_bytes(h2);
        let t_prove = std::time::Instant::now();
        let (wire_bytes, pin, end_link, end_depth) =
            produce_o1_chain_proof_wire_with_preimages(&[(1u8, b1, Vec::new(), p1), (1u8, b2, Vec::new(), p2)])
                .expect("produce_o1_chain_proof_wire_with_preimages");
        eprintln!(
            "[o1-bench] prove_secs={:.2} wire_bytes={} pin_bytes={}",
            t_prove.elapsed().as_secs_f64(),
            wire_bytes.len(),
            pin.len()
        );
        assert_eq!(end_depth, 2);
        let archive_wire =
            sahyadri_plonky3::chain_recursion::ChainProofWire::from_bytes(&wire_bytes).expect("decode chain wire for local archive");
        let archive = sahyadri_plonky3::chain_recursion::ChainProofArchive {
            format_version: 1,
            wire: archive_wire,
            verifier_artifact: pin.clone(),
        };
        let archive_bytes = archive.to_bytes().expect("serialize local archive");
        assert_eq!(
            crate::pipeline::virtual_processor::chain_proof::chain_proof_wire_for_sync_wave(&archive_bytes)
                .expect("convert local archive to peer wire"),
            Some(wire_bytes.clone()),
        );
        assert_eq!(
            crate::pipeline::virtual_processor::chain_proof::chain_proof_wire_for_sync_wave(b"legacy blob")
                .expect("legacy blob is not an O1 archive"),
            None,
        );

        let meta = SyncWaveMetadata {
            block_hash: b2,
            block_height: 2,
            account_root: Hash::default(),
            total_smt_nodes: 0,
            total_accounts: 0,
            total_did_states: 0,
            chunk_size: 2048,
            total_chunks: 0,
            chain_proof_wire: Some(wire_bytes.clone()),
        };

        // 1. Valid pin succeeds and matches statement
        let t_ver = std::time::Instant::now();
        let stmt = SyncWaveExporter::verify_chain_proof(&meta, &pin).expect("valid pin should pass");
        eprintln!("[o1-bench] verify_first_ms={:.2}", t_ver.elapsed().as_secs_f64() * 1000.0);
        let t_v5 = std::time::Instant::now();
        for _ in 0..5 {
            SyncWaveExporter::verify_chain_proof(&meta, &pin).expect("repeat verify");
        }
        eprintln!("[o1-bench] verify_avg5_ms={:.2}", t_v5.elapsed().as_secs_f64() * 1000.0 / 5.0);
        assert_eq!(stmt.step_count, 2);
        assert_eq!(stmt.depth_end, 2);
        assert_eq!(stmt.link_end, end_link);
        assert_eq!(stmt.block_hash_end, b2.as_bytes());

        // 2. Wrong pin must fail
        let mut wrong_pin = pin.clone();
        wrong_pin[0] ^= 0xff;
        assert!(SyncWaveExporter::verify_chain_proof(&meta, &wrong_pin).is_err());

        // 3. Tampered proof bytes must fail
        let mut tampered_wire = wire_bytes;
        let last = tampered_wire.len() - 1;
        tampered_wire[last] ^= 0x55;
        let bad_meta = SyncWaveMetadata { chain_proof_wire: Some(tampered_wire), ..meta.clone() };
        assert!(SyncWaveExporter::verify_chain_proof(&bad_meta, &pin).is_err());

        let wrong_tip_meta = SyncWaveMetadata { block_hash: b1, ..meta };
        assert!(SyncWaveExporter::verify_chain_proof(&wrong_tip_meta, &pin).is_err());
    }
}
