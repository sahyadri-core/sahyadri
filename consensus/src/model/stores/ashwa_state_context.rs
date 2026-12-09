//! Append-only persistence for Ashwa state-execution contexts.

use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;

use crate::model::ashwa_state_context::AshwaStateContextData;

/// Read API for validated Ashwa state-execution contexts.
pub trait AshwaStateContextStoreReader {
    fn get_state_context(&self, hash: Hash) -> Result<AshwaStateContextData, StoreError>;

    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

/// Append-only RocksDB store for independent state-execution metadata.
#[derive(Clone)]
pub struct DbAshwaStateContextStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, AshwaStateContextData, BlockHasher>,
}

impl DbAshwaStateContextStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::AshwaStateContext.into();

        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Add a context to a caller-owned batch.
    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, data: AshwaStateContextData) -> Result<(), StoreError> {
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }

        self.access.write(BatchDbWriter::new(batch), hash, data)
    }

    /// Persist one context.
    pub fn insert(&self, hash: Hash, data: AshwaStateContextData) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.insert_batch(&mut batch, hash, data)?;
        self.db.write(batch)?;
        Ok(())
    }

    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self::new(Arc::clone(&self.db), cache_policy)
    }
}

impl AshwaStateContextStoreReader for DbAshwaStateContextStore {
    fn get_state_context(&self, hash: Hash) -> Result<AshwaStateContextData, StoreError> {
        self.access.read(hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        self.access.has(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::model::ashwa_state_context::AshwaStateContextData;
    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    #[test]
    fn persists_state_context_and_rejects_overwrite() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbAshwaStateContextStore::new(db, CachePolicy::Empty);
        let block = Hash::from(9001u64);

        let expected = AshwaStateContextData::from_projection(Hash::from(100u64), vec![Hash::from(300u64), Hash::from(200u64)]);

        store.insert(block, expected.clone()).unwrap();

        assert_eq!(store.get_state_context(block).unwrap(), expected);
        assert!(store.has(block).unwrap());

        assert!(matches!(
            store.insert(block, AshwaStateContextData::origin()),
            Err(StoreError::HashAlreadyExists(hash)) if hash == block
        ));
    }

    #[test]
    fn persists_context_in_a_caller_owned_batch() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbAshwaStateContextStore::new(db.clone(), CachePolicy::Empty);
        let block = Hash::from(9002u64);

        let expected = AshwaStateContextData::from_projection(Hash::from(101u64), vec![Hash::from(102u64)]);

        let mut batch = WriteBatch::default();
        store.insert_batch(&mut batch, block, expected.clone()).unwrap();
        db.write(batch).unwrap();

        let reader = DbAshwaStateContextStore::new(db, CachePolicy::Empty);
        assert_eq!(reader.get_state_context(block).unwrap(), expected);
    }
}
