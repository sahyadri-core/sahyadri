//! Append-only persistence for Ashwa DAG score and work metrics.

use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, StoreError};
use sahyadri_database::registry::DatabaseStorePrefixes;
use sahyadri_hashes::Hash;

use crate::model::ashwa_metrics::AshwaMetricsData;

pub trait AshwaMetricsStoreReader {
    fn get_metrics(&self, hash: Hash) -> Result<AshwaMetricsData, StoreError>;
    fn has(&self, hash: Hash) -> Result<bool, StoreError>;
}

pub trait AshwaMetricsStore: AshwaMetricsStoreReader {
    fn insert(&self, hash: Hash, data: AshwaMetricsData) -> Result<(), StoreError>;
}

#[derive(Clone)]
pub struct DbAshwaMetricsStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, AshwaMetricsData, BlockHasher>,
}

impl DbAshwaMetricsStore {
    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        let prefix: Vec<u8> = DatabaseStorePrefixes::AshwaMetrics.into();
        Self { db: Arc::clone(&db), access: CachedDbAccess::new(db, cache_policy, prefix) }
    }

    /// Adds metrics to a caller-owned batch so they can be committed atomically
    /// with the corresponding header, Ashwa metadata and ordered mergeset.
    pub fn insert_batch(&self, batch: &mut WriteBatch, hash: Hash, data: AshwaMetricsData) -> Result<(), StoreError> {
        if self.access.has(hash)? {
            return Err(StoreError::HashAlreadyExists(hash));
        }
        self.access.write(BatchDbWriter::new(batch), hash, data)
    }

    pub fn clone_with_new_cache(&self, cache_policy: CachePolicy) -> Self {
        Self::new(Arc::clone(&self.db), cache_policy)
    }
}

impl AshwaMetricsStoreReader for DbAshwaMetricsStore {
    fn get_metrics(&self, hash: Hash) -> Result<AshwaMetricsData, StoreError> {
        self.access.read(hash)
    }

    fn has(&self, hash: Hash) -> Result<bool, StoreError> {
        self.access.has(hash)
    }
}

impl AshwaMetricsStore for DbAshwaMetricsStore {
    fn insert(&self, hash: Hash, data: AshwaMetricsData) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        self.insert_batch(&mut batch, hash, data)?;
        self.db.write(batch)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    #[test]
    fn persists_metrics_and_rejects_overwrite() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaMetricsStore::new(db, CachePolicy::Empty);
        let hash = Hash::from(9001u64);
        let metrics = AshwaMetricsData {
            dag_score: 21,
            cumulative_work: sahyadri_consensus_core::BlueWorkType::from_u64(99),
            block_work: sahyadri_consensus_core::BlueWorkType::from_u64(7),
        };

        store.insert(hash, metrics).unwrap();
        assert_eq!(store.get_metrics(hash).unwrap(), metrics);
        assert!(matches!(store.insert(hash, metrics), Err(StoreError::HashAlreadyExists(h)) if h == hash));
    }

    #[test]
    fn metrics_can_be_committed_in_a_caller_owned_batch() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbAshwaMetricsStore::new(db.clone(), CachePolicy::Empty);
        let hash = Hash::from(9002u64);
        let metrics = AshwaMetricsData::genesis();

        let mut batch = WriteBatch::default();
        store.insert_batch(&mut batch, hash, metrics).unwrap();
        db.write(batch).unwrap();

        let reader = DbAshwaMetricsStore::new(db, CachePolicy::Empty);
        assert_eq!(reader.get_metrics(hash).unwrap(), metrics);
    }
}
