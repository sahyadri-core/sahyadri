//! Legacy per-block proof records, keyed by block hash.
//!
//! The store remains available to read and prune records written by older nodes.
//! Current nodes do not generate or verify proof payloads through this store.

use rocksdb::WriteBatch;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DirectDbWriter, StoreResult};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

<<<<<<< Updated upstream
=======
/// Persisted legacy proof metadata. Fields are retained to preserve decoding of
/// existing database records; new nodes do not create proof entries.
>>>>>>> Stashed changes
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProofRootEntry {
    pub proof: Vec<u8>,
    pub blue_score: u64,
    pub aggregated_count: u32,
    #[serde(default)]
    pub chain_commitment: [u8; 32],
    #[serde(default)]
    pub chain_depth: u32,
    #[serde(default)]
    pub chain_proof: Vec<u8>,
    #[serde(default)]
    pub nearest_checkpoint: Option<Hash>,
    #[serde(default)]
    pub proof_pending: bool,
<<<<<<< Updated upstream
}/// Metadata + serialized proof stored per block.
=======
}
>>>>>>> Stashed changes

pub trait ProofRootsStoreReader {
    fn get(&self, block_hash: Hash) -> StoreResult<Option<ProofRootEntry>>;
    fn has(&self, block_hash: Hash) -> StoreResult<bool>;
}

pub trait ProofRootsStore: ProofRootsStoreReader {
    fn insert_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        entry: &ProofRootEntry,
    ) -> StoreResult<()>;
    fn delete_batch(&self, batch: &mut WriteBatch, block_hash: Hash) -> StoreResult<()>;
}

#[derive(Clone)]
pub struct DbProofRootsStore {
    db: Arc<sahyadri_database::prelude::DB>,
    access: CachedDbAccess<Hash, Vec<u8>>,
}

impl DbProofRootsStore {
    pub fn new(db: Arc<sahyadri_database::prelude::DB>, cache_size: u64) -> Self {
        Self {
            db: db.clone(),
<<<<<<< Updated upstream
            access: CachedDbAccess::new(
                db,
                CachePolicy::Count(cache_size as usize),
                DatabaseStorePrefixes::ProofRoots.into(),
            ),
=======
            access: CachedDbAccess::new(db, CachePolicy::Count(cache_size as usize), DatabaseStorePrefixes::ProofRoots.into()),
>>>>>>> Stashed changes
        }
    }

    /// Iterate block hashes with a legacy proof record.
    pub fn iter_block_hashes(&self) -> impl Iterator<Item = Hash> + '_ {
        self.access.iterator().filter_map(|res| {
            res.ok().and_then(|(k, _v)| {
                if k.len() == 32 {
                    Some(Hash::from_slice(&k))
                } else {
                    None
                }
            })
        })
    }

    /// Persist a legacy proof record. Kept for database compatibility only.
    pub fn insert_sync(&self, block_hash: Hash, entry: &ProofRootEntry) -> StoreResult<()> {
        let bytes = bincode::serialize(entry)
            .expect("proof_roots: bincode serialize infallible");
        self.access.write(DirectDbWriter::new(&self.db), block_hash, bytes)
    }

<<<<<<< Updated upstream
    /// SAHYADRI GC: batch-delete proofs for pruned blocks.
=======
    /// Batch-delete legacy proof records for pruned blocks.
>>>>>>> Stashed changes
    pub fn delete_many_sync(&self, block_hashes: &[Hash]) -> StoreResult<()> {
        if block_hashes.is_empty() {
            return Ok(());
        }
<<<<<<< Updated upstream
        let mut batch = rocksdb::WriteBatch::default();
        for h in block_hashes {
            self.access.delete(BatchDbWriter::new(&mut batch), *h)?;
=======
        let mut batch = WriteBatch::default();
        for block_hash in block_hashes {
            self.access.delete(BatchDbWriter::new(&mut batch), *block_hash)?;
>>>>>>> Stashed changes
        }
        self.db.write(batch)?;
        Ok(())
    }
}

impl ProofRootsStoreReader for DbProofRootsStore {
    fn get(&self, block_hash: Hash) -> StoreResult<Option<ProofRootEntry>> {
        match self.access.read(block_hash) {
            Ok(bytes) => {
                let entry = bincode::deserialize(&bytes)
                    .expect("proof_roots: bincode deserialize corrupt");
                Ok(Some(entry))
            }
            Err(sahyadri_database::prelude::StoreError::KeyNotFound(_)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn has(&self, block_hash: Hash) -> StoreResult<bool> {
        Ok(self.access.read(block_hash).is_ok())
    }
}

impl ProofRootsStore for DbProofRootsStore {
    fn insert_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        entry: &ProofRootEntry,
    ) -> StoreResult<()> {
        let bytes = bincode::serialize(entry)
            .expect("proof_roots: bincode serialize infallible");
        self.access.write(BatchDbWriter::new(batch), block_hash, bytes)
    }

    fn delete_batch(&self, batch: &mut WriteBatch, block_hash: Hash) -> StoreResult<()> {
        self.access.delete(BatchDbWriter::new(batch), block_hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_database::create_temp_db;
    use sahyadri_database::prelude::ConnBuilder;
<<<<<<< Updated upstream
    use sahyadri_hashes::Hash;

    /// Full DB roundtrip: insert, read, has, overwrite, batch, delete.
    /// Uses a real temp RocksDB — auto-deleted on lifetime drop.
=======

>>>>>>> Stashed changes
    #[test]
    fn test_proof_roots_store_real_db() {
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

        store.insert_sync(block_hash, &entry).expect("insert");
        let read = store.get(block_hash).expect("get").expect("some");
        assert_eq!(read.proof, vec![1, 2, 3, 4, 5]);
        assert_eq!(read.blue_score, 12345);
        assert_eq!(read.aggregated_count, 8);
        assert!(store.has(block_hash).expect("has"));

        let other = Hash::from_bytes([8u8; 32]);
        assert!(store.get(other).expect("get").is_none());
        assert!(!store.has(other).expect("has"));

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

        let mut batch = WriteBatch::default();
        let batch_hash = Hash::from_bytes([10u8; 32]);
        store.insert_batch(&mut batch, batch_hash, &entry).expect("batch insert");
        db.write(batch).expect("db write");
        assert!(store.has(batch_hash).expect("has batch"));

        let mut del_batch = WriteBatch::default();
        store.delete_batch(&mut del_batch, batch_hash).expect("delete");
        db.write(del_batch).expect("db write delete");
        assert!(!store.has(batch_hash).expect("has after delete"));

        println!("legacy proof_roots_store DB roundtrip OK");
    }
}
