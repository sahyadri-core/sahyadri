//! Append-only storage for Ashwa's canonical DAGKnight ordered mergesets.

use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::{BlockHasher, blockhash::BlockHashes};
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;

/// Read API for canonical Ashwa ordered mergesets.
pub trait AshwaOrderedMergesetStoreReader {
    fn get_ordered_mergeset(&self, hash: Hash) -> Result<BlockHashes, StoreError>;
    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

/// Append-only RocksDB store for per-block ORDER-DAG mergeset order.
///
/// The vector preserves the exact relative order returned by DAGKnight.
/// There is intentionally no update method: consensus history is immutable.
#[derive(Clone)]
pub struct DbAshwaOrderedMergesetStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, BlockHashes, BlockHasher>,
}

impl DbAshwaOrderedMergesetStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::AshwaOrderedMergeset.into();

        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Adds an ordered mergeset to a caller-owned RocksDB batch.
    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, ordered_mergeset: BlockHashes) -> Result<(), StoreError> {
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }

        self.access.write(BatchDbWriter::new(batch), hash, ordered_mergeset)
    }

    /// Persists one canonical ordered mergeset.
    pub fn insert(&self, hash: Hash, ordered_mergeset: BlockHashes) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.insert_batch(&mut batch, hash, ordered_mergeset)?;
        self.db.write(batch)?;
        Ok(())
    }

    /// Creates an independent cache handle over the same database prefix.
    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self::new(Arc::clone(&self.db), cache_policy)
    }
}

impl AshwaOrderedMergesetStoreReader for DbAshwaOrderedMergesetStore {
    fn get_ordered_mergeset(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
        self.access.read(hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        self.access.has(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    #[test]
    fn persists_ordered_mergeset_without_reordering() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaOrderedMergesetStore::new(db, CachePolicy::Empty);

        let block = Hash::from(100u64);
        let expected: BlockHashes = Arc::new(vec![Hash::from(30u64), Hash::from(10u64), Hash::from(20u64)]);

        store.insert(block, expected.clone()).unwrap();

        assert_eq!(store.get_ordered_mergeset(block).unwrap(), expected);
        assert!(store.has(block).unwrap());
    }

    #[test]
    fn supports_atomic_caller_owned_batch_writes() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaOrderedMergesetStore::new(db.clone(), CachePolicy::Empty);

        let block = Hash::from(101u64);
        let expected: BlockHashes = Arc::new(vec![Hash::from(11u64), Hash::from(12u64)]);

        let mut batch = WriteBatch::default();
        store.insert_batch(&mut batch, block, expected.clone()).unwrap();
        db.write(batch).unwrap();

        let reader = DbAshwaOrderedMergesetStore::new(db, CachePolicy::Empty);
        assert_eq!(reader.get_ordered_mergeset(block).unwrap(), expected);
    }

    #[test]
    fn rejects_duplicate_hash_instead_of_overwriting_consensus_order() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaOrderedMergesetStore::new(db, CachePolicy::Empty);

        let block = Hash::from(102u64);
        let original: BlockHashes = Arc::new(vec![Hash::from(12u64)]);
        let replacement: BlockHashes = Arc::new(vec![Hash::from(13u64)]);

        store.insert(block, original.clone()).unwrap();

        assert!(matches!(
            store.insert(block, replacement),
            Err(StoreError::HashAlreadyExists(hash)) if hash == block
        ));

        assert_eq!(store.get_ordered_mergeset(block).unwrap(), original);
    }

    #[test]
    fn persists_empty_mergeset_for_root_blocks() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaOrderedMergesetStore::new(db, CachePolicy::Empty);

        let origin = Hash::from(0u64);
        let empty: BlockHashes = Arc::new(Vec::new());

        store.insert(origin, empty.clone()).unwrap();

        assert_eq!(store.get_ordered_mergeset(origin).unwrap(), empty);
    }
}
