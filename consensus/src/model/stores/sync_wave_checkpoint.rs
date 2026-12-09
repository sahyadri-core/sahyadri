//! Persistent marker for the active trusted SyncWave checkpoint.
//!
//! This marker is installed only after the bootstrap caller authenticates
//! the checkpoint header, verifies its state commitment, verifies the
//! complete snapshot, and successfully loads that snapshot.

use sahyadri_utils::mem_size::MemSizeEstimator;
use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, DirectDbWriter, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;
use serde::{Deserialize, Serialize};

/// Authenticated account-state checkpoint imported through SyncWave.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncWaveCheckpoint {
    pub block_hash: Hash,
    pub account_root: Hash,
    pub block_height: u64,
}

/// Persistence for the currently active SyncWave checkpoint.
impl MemSizeEstimator for SyncWaveCheckpoint {}

#[derive(Clone)]
pub struct DbSyncWaveCheckpointStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, SyncWaveCheckpoint, BlockHasher>,
}

impl DbSyncWaveCheckpointStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::SyncWaveCheckpoint.into();

        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Replace the active checkpoint in one database write.
    ///
    /// The key is a fixed singleton key inside this dedicated prefix.
    pub fn set_active_checkpoint(&self, checkpoint: SyncWaveCheckpoint) -> Result<(), StoreError> {
        self.access.write(DirectDbWriter::new(&self.db), Self::active_key(), checkpoint)
    }

    /// Stage activation of a trusted checkpoint in a caller-owned batch.
    ///
    /// This lets the checkpoint marker become visible atomically with its
    /// authenticated header, status and original-parent anchor.
    pub fn set_active_checkpoint_batch(&self, batch: &mut WriteBatch, checkpoint: SyncWaveCheckpoint) -> Result<(), StoreError> {
        self.access.write(BatchDbWriter::new(batch), Self::active_key(), checkpoint)
    }

    /// Return the active checkpoint, if a trusted bootstrap installed one.
    pub fn get_active_checkpoint(&self) -> Result<Option<SyncWaveCheckpoint>, StoreError> {
        let key = Self::active_key();

        if !self.access.has(key)? {
            return Ok(None);
        }

        self.access.read(key).map(Some)
    }

    /// Clear the marker without deleting imported content-addressed state.
    pub fn clear_active_checkpoint(&self) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();

        self.access.delete(BatchDbWriter::new(&mut batch), Self::active_key())?;

        self.db.write(batch)?;
        Ok(())
    }

    fn active_key() -> Hash {
        Hash::from_bytes([0xff; 32])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    fn checkpoint(block: u64, root: u64, height: u64) -> SyncWaveCheckpoint {
        SyncWaveCheckpoint { block_hash: Hash::from(block), account_root: Hash::from(root), block_height: height }
    }

    #[test]
    fn persists_active_checkpoint_across_store_reopen() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let expected = checkpoint(1001, 2002, 3003);

        {
            let store = DbSyncWaveCheckpointStore::new(db.clone(), CachePolicy::Empty);

            assert!(store.get_active_checkpoint().unwrap().is_none());

            store.set_active_checkpoint(expected.clone()).unwrap();

            assert_eq!(store.get_active_checkpoint().unwrap(), Some(expected.clone()),);
        }

        let reopened = DbSyncWaveCheckpointStore::new(db, CachePolicy::Empty);

        assert_eq!(reopened.get_active_checkpoint().unwrap(), Some(expected),);
    }

    #[test]
    fn replaces_the_active_checkpoint() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbSyncWaveCheckpointStore::new(db, CachePolicy::Empty);

        let first = checkpoint(11, 21, 100);
        let second = checkpoint(12, 22, 200);

        store.set_active_checkpoint(first).unwrap();
        store.set_active_checkpoint(second.clone()).unwrap();

        assert_eq!(store.get_active_checkpoint().unwrap(), Some(second),);
    }

    #[test]
    fn clears_only_the_active_checkpoint_marker() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbSyncWaveCheckpointStore::new(db, CachePolicy::Empty);

        store.set_active_checkpoint(checkpoint(31, 41, 500)).unwrap();
        store.clear_active_checkpoint().unwrap();

        assert!(store.get_active_checkpoint().unwrap().is_none());
    }
}
