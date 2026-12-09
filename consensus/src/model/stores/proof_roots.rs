//! Per-block recursively-aggregated root STARK proofs, keyed by block hash.
//!
//! Analogous to `account_roots.rs`: stores an opaque byte blob (the serialized
//! `RecursionOutput` root proof) alongside lightweight metadata. Root proofs
//! are auxiliary — they do not affect consensus rules — and are served to
//! light clients via RPC.

use rocksdb::WriteBatch;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DirectDbWriter, StoreResult};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;

const CHAIN_FRONTIER_MANIFEST_MAGIC: &[u8; 8] = b"SAHYRFM1";
const CHAIN_FRONTIER_MANIFEST_VERSION: u16 = 1;
const CHAIN_FRONTIER_SLOT_COUNT: usize = 32;

/// Stable immutable segment key derived from tree level and endpoint block hash.
/// Including the level avoids collisions between binary-carry intermediates.
pub fn chain_proof_frontier_segment_key(level: usize, endpoint: [u8; 32]) -> Result<Hash, String> {
    if level >= CHAIN_FRONTIER_SLOT_COUNT {
        return Err(format!("invalid frontier segment level: {}", level));
    }

    let mut preimage = Vec::with_capacity(64);
    preimage.extend_from_slice(b"SAHYADRI_CHAIN_FRONTIER_SEGMENT_V1");
    preimage.push(level as u8);
    preimage.extend_from_slice(&endpoint);

    let digest = Sha3_256::digest(&preimage);
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    Ok(Hash::from_bytes(key))
}

/// Compact per-tip manifest. Proofs are stored separately in the segment keyspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainProofFrontierManifest {
    pub format_version: u16,
    pub tip: Hash,
    pub step_count: u32,
    pub slots: Vec<Option<Hash>>,
}

impl ChainProofFrontierManifest {
    pub fn new(tip: Hash, step_count: u32, slots: Vec<Option<Hash>>) -> Result<Self, String> {
        let manifest = Self { format_version: CHAIN_FRONTIER_MANIFEST_VERSION, tip, step_count, slots };
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format_version != CHAIN_FRONTIER_MANIFEST_VERSION {
            return Err(format!("unsupported frontier manifest version: {}", self.format_version));
        }
        if self.slots.len() != CHAIN_FRONTIER_SLOT_COUNT {
            return Err(format!("frontier manifest requires {} slots, got {}", CHAIN_FRONTIER_SLOT_COUNT, self.slots.len()));
        }
        if self.step_count == 0 {
            return Err("empty frontier manifest must not be persisted".into());
        }

        let mut covered = 0u64;
        let mut seen = Vec::<Hash>::new();
        for (level, slot) in self.slots.iter().enumerate() {
            if let Some(segment_key) = slot {
                covered = covered.checked_add(1u64 << level).ok_or_else(|| "frontier manifest count overflow".to_string())?;
                if seen.iter().any(|previous| previous == segment_key) {
                    return Err(format!("duplicate segment reference at frontier level {}", level));
                }
                seen.push(*segment_key);
            }
        }

        if covered != u64::from(self.step_count) {
            return Err(format!("frontier manifest covers {} steps, declares {}", covered, self.step_count));
        }
        if !self.slots.iter().any(|slot| slot.is_some()) {
            return Err("non-empty frontier manifest has no segment references".into());
        }

        // The manifest tip is a block hash. Slot entries are storage keys;
        // endpoint/key consistency is checked when each segment is restored.
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        self.validate()?;
        let body = bincode::serialize(self).map_err(|e| format!("serialize frontier manifest: {e}"))?;
        let mut bytes = Vec::with_capacity(CHAIN_FRONTIER_MANIFEST_MAGIC.len() + body.len());
        bytes.extend_from_slice(CHAIN_FRONTIER_MANIFEST_MAGIC);
        bytes.extend_from_slice(&body);
        Ok(bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if !bytes.starts_with(CHAIN_FRONTIER_MANIFEST_MAGIC) {
            return Err("frontier manifest magic mismatch".into());
        }
        let manifest: Self = bincode::deserialize(&bytes[CHAIN_FRONTIER_MANIFEST_MAGIC.len()..])
            .map_err(|e| format!("deserialize frontier manifest: {e}"))?;
        manifest.validate()?;
        Ok(manifest)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofRootEntry {
    pub proof: Vec<u8>,
    pub blue_score: u64,
    pub aggregated_count: u32,
    /// Legacy selected-chain commitment, or the DAG accumulator root when
    /// `chain_proof` contains a DAG_ACCUMULATOR_ORDER_TAG fixed-height archive.
    #[serde(default)]
    pub chain_commitment: [u8; 32],
    /// Legacy selected-chain depth, or the DAG accumulator leaf count in DAG mode.
    #[serde(default)]
    pub chain_depth: u32,
    /// SAHYRCP1 local ChainProofArchive bytes or legacy ChainProofBlob bytes.
    /// This reuses the existing byte column to keep persisted bincode records compatible.
    #[serde(default)]
    pub chain_proof: Vec<u8>,
    #[serde(default)]
    pub nearest_checkpoint: Option<Hash>,
    #[serde(default)]
    pub proof_pending: bool,
}
/// Metadata + serialized proof stored per block.

pub trait ProofRootsStoreReader {
    fn get(&self, block_hash: Hash) -> StoreResult<Option<ProofRootEntry>>;
    fn has(&self, block_hash: Hash) -> StoreResult<bool>;
}

pub trait ProofRootsStore: ProofRootsStoreReader {
    fn insert_batch(&self, batch: &mut WriteBatch, block_hash: Hash, entry: &ProofRootEntry) -> StoreResult<()>;
    fn delete_batch(&self, batch: &mut WriteBatch, block_hash: Hash) -> StoreResult<()>;
}

fn dag_storage_key(domain: &[u8], suffix: &[u8]) -> Hash {
    let mut hasher = Sha3_256::new();
    hasher.update(domain);
    hasher.update(suffix);
    let mut key = [0u8; 32];
    key.copy_from_slice(&hasher.finalize());
    Hash::from_bytes(key)
}

fn dag_accumulator_state_key() -> Hash {
    dag_storage_key(b"SAHYADRI_DAG_ACC_STATE_V1", &[])
}

fn dag_accumulator_record_key(block_hash: Hash) -> Hash {
    dag_storage_key(b"SAHYADRI_DAG_ACC_RECORD_V1", block_hash.as_bytes().as_ref())
}

fn dag_accumulator_node_key(level: usize, index: u32) -> Hash {
    let mut suffix = [0u8; 5];
    suffix[0] = level as u8;
    suffix[1..].copy_from_slice(&index.to_le_bytes());
    dag_storage_key(b"SAHYADRI_DAG_ACC_NODE_V1", &suffix)
}

#[derive(Clone)]
pub struct DbProofRootsStore {
    db: Arc<sahyadri_database::prelude::DB>,
    access: CachedDbAccess<Hash, Vec<u8>>,
    frontier_segments: CachedDbAccess<Hash, Vec<u8>>,
    frontier_manifests: CachedDbAccess<Hash, Vec<u8>>,
}

impl DbProofRootsStore {
    pub fn new(db: Arc<sahyadri_database::prelude::DB>, cache_size: u64) -> Self {
        Self {
            db: db.clone(),
            access: CachedDbAccess::new(db.clone(), CachePolicy::Count(cache_size as usize), DatabaseStorePrefixes::ProofRoots.into()),
            frontier_segments: CachedDbAccess::new(
                db.clone(),
                CachePolicy::Count(16),
                DatabaseStorePrefixes::ChainProofFrontierSegments.into(),
            ),
            frontier_manifests: CachedDbAccess::new(
                db,
                CachePolicy::Count(cache_size as usize),
                DatabaseStorePrefixes::ChainProofFrontierManifests.into(),
            ),
        }
    }

    /// SAHYADRI GC: iterate all block hashes with a stored proof.
    pub fn iter_block_hashes(&self) -> impl Iterator<Item = Hash> + '_ {
        self.access
            .iterator()
            .filter_map(|res| res.ok().and_then(|(k, _v)| if k.len() == 32 { Some(Hash::from_slice(&k)) } else { None }))
    }

    /// Synchronously persist a single proof root, bypassing a batch.
    pub fn insert_sync(&self, block_hash: Hash, entry: &ProofRootEntry) -> StoreResult<()> {
        let bytes = bincode::serialize(entry).expect("proof_roots: bincode serialize infallible");
        self.access.write(DirectDbWriter::new(&self.db), block_hash, bytes)
    }

    /// Load the frontier manifest for a selected-chain tip.
    pub fn get_frontier_manifest_sync(&self, tip: Hash) -> StoreResult<Option<Vec<u8>>> {
        match self.frontier_manifests.read(tip) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Load one immutable segment archive.
    pub fn get_frontier_segment_sync(&self, segment_key: Hash) -> StoreResult<Option<Vec<u8>>> {
        match self.frontier_segments.read(segment_key) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Atomically persist ProofRootEntry, new immutable segments and manifest.
    pub fn commit_frontier_state_sync(
        &self,
        block_hash: Hash,
        entry: &ProofRootEntry,
        manifest_bytes: &[u8],
        new_segments: &[(Hash, Vec<u8>)],
    ) -> StoreResult<()> {
        let mut batch = WriteBatch::default();
        let entry_bytes = bincode::serialize(entry).expect("proof_roots: bincode serialize infallible");

        self.access.write(BatchDbWriter::new(&mut batch), block_hash, entry_bytes)?;

        for (segment_key, segment_bytes) in new_segments {
            self.frontier_segments.write(BatchDbWriter::new(&mut batch), *segment_key, segment_bytes.clone())?;
        }

        self.frontier_manifests.write(BatchDbWriter::new(&mut batch), block_hash, manifest_bytes.to_vec())?;

        self.db.write(batch)?;
        Ok(())
    }

    /// Read the singleton authenticated DAG-accumulator state.
    pub fn get_dag_accumulator_state_sync(&self) -> StoreResult<Option<Vec<u8>>> {
        match self.frontier_manifests.read(dag_accumulator_state_key()) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read the immutable (append index, Ashwa link) record for one block.
    pub fn get_dag_accumulator_record_sync(&self, block_hash: Hash) -> StoreResult<Option<Vec<u8>>> {
        match self.frontier_segments.read(dag_accumulator_record_key(block_hash)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read a sparse-Merkle subtree root. `level == 0` addresses leaves.
    pub fn get_dag_accumulator_node_sync(&self, level: usize, index: u32) -> StoreResult<Option<Vec<u8>>> {
        match self.frontier_segments.read(dag_accumulator_node_key(level, index)) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Atomically commit the DAG root, per-block parent record, changed tree nodes and
    /// the corresponding fixed-height proof archive. A crash cannot expose a record
    /// whose nodes or global root were not committed with it.
    pub fn commit_dag_accumulator_state_sync(
        &self,
        block_hash: Hash,
        entry: &ProofRootEntry,
        state_bytes: &[u8],
        record_bytes: &[u8],
        node_updates: &[(usize, u32, [u8; 32])],
    ) -> StoreResult<()> {
        let mut batch = WriteBatch::default();
        let entry_bytes = bincode::serialize(entry).expect("proof_roots: bincode serialize infallible");
        self.access.write(BatchDbWriter::new(&mut batch), block_hash, entry_bytes)?;
        self.frontier_manifests.write(
            BatchDbWriter::new(&mut batch),
            dag_accumulator_state_key(),
            state_bytes.to_vec(),
        )?;
        self.frontier_segments.write(
            BatchDbWriter::new(&mut batch),
            dag_accumulator_record_key(block_hash),
            record_bytes.to_vec(),
        )?;
        for (level, index, node) in node_updates {
            self.frontier_segments.write(
                BatchDbWriter::new(&mut batch),
                dag_accumulator_node_key(*level, *index),
                node.to_vec(),
            )?;
        }
        self.db.write(batch)?;
        Ok(())
    }

    /// SAHYADRI GC: batch-delete proofs for pruned blocks.
    pub fn delete_many_sync(&self, block_hashes: &[Hash]) -> StoreResult<()> {
        if block_hashes.is_empty() {
            return Ok(());
        }
        let mut batch = rocksdb::WriteBatch::default();
        for h in block_hashes {
            self.access.delete(BatchDbWriter::new(&mut batch), *h)?;
            self.frontier_manifests.delete(BatchDbWriter::new(&mut batch), *h)?;
        }
        self.db.write(batch)?;
        Ok(())
    }
}

impl ProofRootsStoreReader for DbProofRootsStore {
    fn get(&self, block_hash: Hash) -> StoreResult<Option<ProofRootEntry>> {
        match self.access.read(block_hash) {
            Ok(bytes) => {
                let entry = bincode::deserialize(&bytes).expect("proof_roots: bincode deserialize corrupt");
                Ok(Some(entry))
            }
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn has(&self, block_hash: Hash) -> StoreResult<bool> {
        Ok(self.access.read(block_hash).is_ok())
    }
}

impl ProofRootsStore for DbProofRootsStore {
    fn insert_batch(&self, batch: &mut WriteBatch, block_hash: Hash, entry: &ProofRootEntry) -> StoreResult<()> {
        let bytes = bincode::serialize(entry).expect("proof_roots: bincode serialize infallible");
        self.access.write(BatchDbWriter::new(batch), block_hash, bytes)
    }

    fn delete_batch(&self, batch: &mut WriteBatch, block_hash: Hash) -> StoreResult<()> {
        self.access.delete(BatchDbWriter::new(batch), block_hash)?;
        self.frontier_manifests.delete(BatchDbWriter::new(batch), block_hash)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_database::create_temp_db;
    use sahyadri_database::prelude::ConnBuilder;
    use sahyadri_hashes::Hash;

    /// Full DB roundtrip: insert, read, has, overwrite, batch, delete.
    /// Uses a real temp RocksDB — auto-deleted on lifetime drop.

    #[test]
    fn test_chain_proof_archive_bytes_roundtrip_in_existing_field() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbProofRootsStore::new(db.clone(), 1024);
        let block_hash = Hash::from_bytes([0x42u8; 32]);
        let archive_marker = b"SAHYRCP1test-archive-payload".to_vec();
        let entry = ProofRootEntry {
            proof: Vec::new(),
            blue_score: 7,
            aggregated_count: 0,
            chain_commitment: [9u8; 32],
            chain_depth: 1,
            chain_proof: archive_marker.clone(),
            nearest_checkpoint: Some(block_hash),
            proof_pending: false,
        };
        store.insert_sync(block_hash, &entry).expect("persist archive bytes");
        let restored = store.get(block_hash).expect("read archive bytes").expect("entry exists");
        assert_eq!(restored.chain_proof, archive_marker);
        assert_eq!(restored.chain_depth, 1);
    }

    #[test]
    fn test_frontier_sidecar_commit_restore_and_batch_prune() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbProofRootsStore::new(db.clone(), 1024);

        let tip = Hash::from_bytes([0x91; 32]);
        let endpoint = [0x91; 32];

        let segment_key = chain_proof_frontier_segment_key(0, endpoint).expect("derive immutable segment key");

        let mut slots = vec![None; CHAIN_FRONTIER_SLOT_COUNT];
        slots[0] = Some(segment_key);

        let manifest = ChainProofFrontierManifest::new(tip, 1, slots).expect("construct frontier manifest");

        let manifest_bytes = manifest.to_bytes().expect("serialize frontier manifest");

        let segment_bytes = b"frontier-segment-test-payload".to_vec();

        let entry = ProofRootEntry {
            proof: Vec::new(),
            blue_score: 123,
            aggregated_count: 0,
            chain_commitment: [0xA2; 32],
            chain_depth: 1,
            chain_proof: Vec::new(),
            nearest_checkpoint: Some(tip),
            proof_pending: false,
        };

        // Entry, immutable segment and manifest are committed in one batch.
        store
            .commit_frontier_state_sync(tip, &entry, &manifest_bytes, &[(segment_key, segment_bytes.clone())])
            .expect("atomic frontier state commit");

        let restored_entry = store.get(tip).expect("read proof root").expect("proof root exists");

        assert_eq!(restored_entry.chain_depth, 1);

        let restored_manifest_bytes = store.get_frontier_manifest_sync(tip).expect("read manifest").expect("manifest exists");

        let restored_manifest = ChainProofFrontierManifest::from_bytes(&restored_manifest_bytes).expect("decode stored manifest");

        assert_eq!(restored_manifest, manifest);

        let restored_segment = store.get_frontier_segment_sync(segment_key).expect("read segment").expect("segment exists");

        assert_eq!(restored_segment, segment_bytes);

        // Exercise the batch-pruning path used by ProofRootsStore.
        let mut batch = WriteBatch::default();

        store.delete_batch(&mut batch, tip).expect("stage proof-root and manifest deletion");

        db.write(batch).expect("commit pruning batch");

        assert!(store.get(tip).expect("read pruned proof root").is_none(), "proof root must be deleted");

        assert!(
            store.get_frontier_manifest_sync(tip).expect("read pruned manifest").is_none(),
            "frontier manifest must be deleted with proof root"
        );

        // Immutable segments are intentionally retained. Other tip manifests
        // may still reference them; reference-safe GC is a separate operation.
        assert_eq!(
            store.get_frontier_segment_sync(segment_key).expect("read retained immutable segment").expect("shared segment remains"),
            segment_bytes
        );
    }

    #[test]
    fn test_dag_accumulator_state_record_and_nodes_commit_atomically() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbProofRootsStore::new(db.clone(), 1024);
        let block_hash = Hash::from_bytes([0x73; 32]);
        let entry = ProofRootEntry {
            proof: Vec::new(),
            blue_score: 9,
            aggregated_count: 0,
            chain_commitment: [0x44; 32],
            chain_depth: 1,
            chain_proof: b"fixed-v32-proof".to_vec(),
            nearest_checkpoint: Some(block_hash),
            proof_pending: false,
        };
        let state = b"state-v1";
        let record = b"record-v1";
        let node = [0x55; 32];
        store
            .commit_dag_accumulator_state_sync(block_hash, &entry, state, record, &[(0, 0, node)])
            .expect("atomic DAG accumulator commit");
        assert_eq!(store.get(block_hash).expect("read entry").unwrap().chain_proof, entry.chain_proof);
        assert_eq!(store.get_dag_accumulator_state_sync().expect("read state").as_deref(), Some(state.as_slice()));
        assert_eq!(store.get_dag_accumulator_record_sync(block_hash).expect("read record").as_deref(), Some(record.as_slice()));
        assert_eq!(store.get_dag_accumulator_node_sync(0, 0).expect("read node").as_deref(), Some(node.as_slice()));
    }

    #[test]
    fn test_proof_roots_store_real_db() {
        // Temp DB — auto-cleanup on `_lifetime` drop
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbProofRootsStore::new(db.clone(), 1024);

        let block_hash = Hash::from_bytes([7u8; 32]);
        let entry = ProofRootEntry {
            proof: vec![1, 2, 3, 4, 5],
            blue_score: 12345,
            aggregated_count: 8,
            chain_commitment: [0u8; 32],
            chain_depth: 0,
            chain_proof: Vec::new(),
            proof_pending: false,
            nearest_checkpoint: None,
        };

        // ── 1. Insert ───────────────────────────────────────
        store.insert_sync(block_hash, &entry).expect("insert");

        // ── 2. Read back ────────────────────────────────────
        let read = store.get(block_hash).expect("get").expect("some");
        assert_eq!(read.proof, vec![1, 2, 3, 4, 5]);
        assert_eq!(read.blue_score, 12345);
        assert_eq!(read.aggregated_count, 8);

        // ── 3. has() ────────────────────────────────────────
        assert!(store.has(block_hash).expect("has"));

        // ── 4. Non-existent key returns None ────────────────
        let other = Hash::from_bytes([8u8; 32]);
        assert!(store.get(other).expect("get").is_none());
        assert!(!store.has(other).expect("has"));

        // ── 5. Overwrite ────────────────────────────────────
        let updated = ProofRootEntry {
            proof: vec![9, 9, 9],
            blue_score: 99999,
            aggregated_count: 16,
            chain_commitment: [1u8; 32],
            chain_depth: 5,
            chain_proof: Vec::new(),
            proof_pending: false,
            nearest_checkpoint: None,
        };
        store.insert_sync(block_hash, &updated).expect("re-insert");
        let read2 = store.get(block_hash).expect("get").expect("some");
        assert_eq!(read2.proof, vec![9, 9, 9]);
        assert_eq!(read2.blue_score, 99999);
        assert_eq!(read2.aggregated_count, 16);

        // ── 6. Batch insert path ────────────────────────────
        let mut batch = rocksdb::WriteBatch::default();
        let batch_hash = Hash::from_bytes([10u8; 32]);
        store.insert_batch(&mut batch, batch_hash, &entry).expect("batch insert");
        db.write(batch).expect("db write");
        assert!(store.has(batch_hash).expect("has batch"));

        // ── 7. Delete batch path ────────────────────────────
        let mut del_batch = rocksdb::WriteBatch::default();
        store.delete_batch(&mut del_batch, batch_hash).expect("delete");
        db.write(del_batch).expect("db write delete");
        assert!(!store.has(batch_hash).expect("has after delete"));

        println!("proof_roots_store real DB roundtrip OK");
        // `_lifetime` drop = temp DB auto-deleted
    }
}
