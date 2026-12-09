//! Append-only storage for Ashwa's original DAG parent topology.
//!
//! Unlike the mutable level-specific RelationsStore, this store preserves
//! the parent hashes recorded for a block. Normal DAG pruning must not
//! rewrite or delete these historical entries.

use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::{BlockHasher, blockhash::BlockHashes};
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;

/// Read-only API for Ashwa's original parent topology.
pub trait AshwaRelationsStoreReader {
    /// Returns the original direct-parent hashes recorded for `hash`.
    fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError>;

    /// Checks whether the original parent record exists.
    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

/// Append-only RocksDB store for original Ashwa parent relationships.
///
/// There is deliberately no delete or update method. Historical topology
/// must not be modified by level-0 DAG pruning.
#[derive(Clone)]
pub struct DbAshwaRelationsStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, BlockHashes, BlockHasher>,
}

impl DbAshwaRelationsStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::AshwaRelations.into();

        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Adds an original-parent record to a caller-owned batch.
    ///
    /// Existing records are rejected rather than silently overwritten.
    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, parents: BlockHashes) -> Result<(), StoreError> {
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }

        self.access.write(BatchDbWriter::new(batch), hash, parents)
    }

    /// Creates another handle over the same database and prefix,
    /// with an independent cache policy.
    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self::new(Arc::clone(&self.db), cache_policy)
    }

    /// Persists one original-parent record.
    pub fn insert(&self, hash: Hash, parents: BlockHashes) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.insert_batch(&mut batch, hash, parents)?;
        self.db.write(batch)?;
        Ok(())
    }
}

impl AshwaRelationsStoreReader for DbAshwaRelationsStore {
    fn get_parents(&self, hash: Hash) -> Result<BlockHashes, StoreError> {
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
    fn persists_original_parents_without_reordering_them() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaRelationsStore::new(db, CachePolicy::Empty);

        let block = Hash::from(100u64);
        let parent_a = Hash::from(10u64);
        let parent_b = Hash::from(20u64);
        let expected: BlockHashes = Arc::new(vec![parent_b, parent_a]);

        store.insert(block, expected.clone()).unwrap();

        assert_eq!(store.get_parents(block).unwrap(), expected);
        assert!(store.has(block).unwrap());
    }

    #[test]
    fn supports_atomic_caller_owned_batch_writes() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaRelationsStore::new(db.clone(), CachePolicy::Empty);

        let block = Hash::from(101u64);
        let parent = Hash::from(11u64);
        let expected: BlockHashes = Arc::new(vec![parent]);

        let mut batch = WriteBatch::default();
        store.insert_batch(&mut batch, block, expected.clone()).unwrap();
        db.write(batch).unwrap();

        // Read through a fresh handle to verify the committed database value.
        let reader = DbAshwaRelationsStore::new(db, CachePolicy::Empty);
        assert_eq!(reader.get_parents(block).unwrap(), expected);
    }

    #[test]
    fn rejects_duplicate_hash_instead_of_overwriting_original_parents() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaRelationsStore::new(db, CachePolicy::Empty);

        let block = Hash::from(102u64);
        let original_parent = Hash::from(12u64);
        let replacement_parent = Hash::from(13u64);

        store.insert(block, Arc::new(vec![original_parent])).unwrap();

        assert!(matches!(
            store.insert(block, Arc::new(vec![replacement_parent])),
            Err(StoreError::HashAlreadyExists(hash)) if hash == block
        ));

        assert_eq!(
            store.get_parents(block).unwrap().as_slice(),
            [original_parent],
            "A duplicate insertion must not rewrite historical parent topology."
        );
    }

    #[test]
    fn supports_an_empty_parent_list_for_the_origin_record() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaRelationsStore::new(db, CachePolicy::Empty);

        store.insert(Hash::from(0u64), Arc::new(Vec::new())).unwrap();

        assert!(store.get_parents(Hash::from(0u64)).unwrap().is_empty());
    }
}
