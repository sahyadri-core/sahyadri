//! Persistent storage for Ashwa per-block consensus metadata.
//!
//! This store is deliberately independent of the legacy
//! legacy-ordering `SahyadriConsensusStore`.
//!
//! Ashwa currently persists only the chain parent selected by its
//! validated ordering result. Additional consensus metadata must be
//! added only after its protocol semantics are specified.

use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;

use crate::model::ashwa_consensus::AshwaConsensusData;

/// Read-only API for persistent Ashwa consensus metadata.
pub trait AshwaConsensusStoreReader {
    /// Returns the consensus metadata associated with `hash`.
    fn get_data(&self, hash: Hash) -> Result<AshwaConsensusData, StoreError>;

    /// Checks whether metadata for `hash` exists.
    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

/// Write API for Ashwa consensus metadata.
///
/// Entries are append-only during normal consensus processing.
/// Deletion is exposed for controlled cleanup and reorganisation handling.
pub trait AshwaConsensusStore: AshwaConsensusStoreReader {
    fn insert(&self, hash: Hash, data: AshwaConsensusData) -> Result<(), StoreError>;
    fn delete(&self, hash: Hash) -> Result<(), StoreError>;
}

/// RocksDB-backed Ashwa store with the repository's typed cache layer.
#[derive(Clone)]
pub struct DbAshwaConsensusStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, AshwaConsensusData, BlockHasher>,
}

impl DbAshwaConsensusStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::AshwaConsensus.into();

        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Adds an entry to a caller-owned batch.
    ///
    /// This allows Ashwa metadata to be committed atomically with other
    /// block data by the caller.
    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, data: AshwaConsensusData) -> Result<(), StoreError> {
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }

        self.access.write(BatchDbWriter::new(batch), hash, data)
    }

    /// Deletes an entry using a caller-owned batch.
    pub fn delete_batch(&self, batch: &mut WriteBatch, hash: Hash) -> Result<(), StoreError> {
        self.access.delete(BatchDbWriter::new(batch), hash)
    }

    /// Creates another handle over the same database and prefix,
    /// but with an independent cache policy.
    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self::new(Arc::clone(&self.db), cache_policy)
    }
}

impl AshwaConsensusStoreReader for DbAshwaConsensusStore {
    fn get_data(&self, hash: Hash) -> Result<AshwaConsensusData, StoreError> {
        self.access.read(hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        self.access.has(hash)
    }
}

impl AshwaConsensusStore for DbAshwaConsensusStore {
    fn insert(&self, hash: Hash, data: AshwaConsensusData) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.insert_batch(&mut batch, hash, data)?;
        self.db.write(batch)?;
        Ok(())
    }

    fn delete(&self, hash: Hash) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.delete_batch(&mut batch, hash)?;
        self.db.write(batch)?;
        Ok(())
    }
}
