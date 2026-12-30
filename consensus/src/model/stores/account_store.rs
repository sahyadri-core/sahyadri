use sahyadri_consensus_core::tx::ScriptPublicKey;
// Changed cache::CachePolicy to prelude::CachePolicy
use rocksdb::WriteBatch;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, StoreError, StoreResult};
use sahyadri_hashes::Hash;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A single flash-tx entry in an account's recent history.
/// Block_hash tracking enables per-block reorg unwind.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FlashEntry {
    pub flash_id: sahyadri_hashes::Hash,
    pub expiry_daa_score: u64,
    pub block_hash: sahyadri_hashes::Hash,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingReward {
    pub amount: u64,
    pub mature_daa_score: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AccountState {
    pub balance: u64,
    pub recent_flashes: Vec<FlashEntry>,
    #[serde(default)]
    pub saras_index: u64,
    #[serde(default)]
    pub saras_commitment: Option<[u8; 32]>,
    #[serde(default)]
    pub saras_used_bitmap: u64,
    #[serde(default)]
    pub pending_rewards: Vec<PendingReward>,
}

impl AccountState {
    pub fn new(balance: u64) -> Self {
        Self {
            balance,
            recent_flashes: Vec::new(),
            saras_index: 0,
            saras_commitment: None,
            saras_used_bitmap: 0,
            pending_rewards: Vec::new(),
        }
    }

    /// Balance spendable at `current_daa_score` (matured balance + pending rewards
    /// whose `mature_daa_score <= current_daa_score`).
    pub fn spendable_balance(&self, current_daa_score: u64) -> u64 {
        let mut total = self.balance;
        for r in &self.pending_rewards {
            if r.mature_daa_score <= current_daa_score {
                total = total.saturating_add(r.amount);
            }
        }
        total
    }

    /// Total balance including immature coinbase rewards.
    pub fn total_balance(&self) -> u64 {
        let mut total = self.balance;
        for r in &self.pending_rewards {
            total = total.saturating_add(r.amount);
        }
        total
    }

    /// Record an immature coinbase reward, coalescing entries with the same maturity DAA score.
    pub fn add_pending_reward(&mut self, amount: u64, mature_daa_score: u64) -> Result<(), ()> {
        if amount == 0 {
            return Ok(());
        }
        if let Some(existing) = self.pending_rewards.iter_mut().find(|r| r.mature_daa_score == mature_daa_score) {
            existing.amount = existing.amount.checked_add(amount).ok_or(())?;
        } else {
            self.pending_rewards.push(PendingReward { amount, mature_daa_score });
            self.pending_rewards.sort_by_key(|r| r.mature_daa_score);
        }
        Ok(())
    }

    /// Promote all pending rewards with `mature_daa_score <= current_daa_score` into `balance`.
    pub fn mature_pending_rewards(&mut self, current_daa_score: u64) -> Result<(), ()> {
        if self.pending_rewards.is_empty() {
            return Ok(());
        }
        let mut remaining = Vec::with_capacity(self.pending_rewards.len());
        for r in self.pending_rewards.drain(..) {
            if r.mature_daa_score <= current_daa_score {
                self.balance = self.balance.checked_add(r.amount).ok_or(())?;
            } else {
                remaining.push(r);
            }
        }
        self.pending_rewards = remaining;
        Ok(())
    }

    /// Canonical byte encoding — deterministic, order-independent for flashes and pending rewards.
    /// `block_hash` excluded — it is reorg-local, not committed state.
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.recent_flashes.len() * 40 + self.pending_rewards.len() * 16);
        out.extend_from_slice(&self.balance.to_le_bytes());
        let mut flashes: Vec<&FlashEntry> = self.recent_flashes.iter().collect();
        flashes.sort_by(|a, b| a.flash_id.as_bytes().cmp(&b.flash_id.as_bytes()));
        out.extend_from_slice(&(flashes.len() as u32).to_le_bytes());
        for f in flashes {
            out.extend_from_slice(&f.flash_id.as_bytes());
            out.extend_from_slice(&f.expiry_daa_score.to_le_bytes());
        }
        out.extend_from_slice(&self.saras_index.to_le_bytes());
        match &self.saras_commitment {
            Some(comm) => {
                out.push(1);
                out.extend_from_slice(comm);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.saras_used_bitmap.to_le_bytes());
        if !self.pending_rewards.is_empty() {
            let mut rewards: Vec<&PendingReward> = self.pending_rewards.iter().collect();
            rewards.sort_by_key(|r| (r.mature_daa_score, r.amount));
            out.extend_from_slice(&(rewards.len() as u32).to_le_bytes());
            for r in rewards {
                out.extend_from_slice(&r.mature_daa_score.to_le_bytes());
                out.extend_from_slice(&r.amount.to_le_bytes());
            }
        }
        out
    }

    /// Content-addressable hash of this state.
    pub fn content_hash(&self) -> sahyadri_hashes::Hash {
        use sha3::{Digest, Sha3_256};
        let mut h = Sha3_256::new();
        h.update(b"SAHYADRI_ACCOUNT_STATE_V1");
        h.update(&self.to_canonical_bytes());
        sahyadri_hashes::Hash::from_slice(&h.finalize())
    }

    /// Empty state must be absent from the SMT, not a zero-leaf.
    pub fn is_empty(&self) -> bool {
        self.balance == 0
            && self.recent_flashes.is_empty()
            && self.saras_index == 0
            && self.saras_commitment.is_none()
            && self.saras_used_bitmap == 0
            && self.pending_rewards.is_empty()
    }
}

// RocksDB needs to know how much memory this struct takes for caching
impl MemSizeEstimator for AccountState {
    fn estimate_mem_bytes(&self) -> usize {
        // 64 bytes base + 40 bytes per recent_flash entry + 16 bytes per pending reward
        64 + self.recent_flashes.len() * 40 + self.pending_rewards.len() * 16
    }
}

/// A wrapper to make ScriptPublicKey compatible with RocksDB keys
#[derive(Clone, Eq, Hash, PartialEq)] // <-- ADDED Eq, Hash, PartialEq HERE
pub struct AccountKey(Vec<u8>);

impl AccountKey {
    pub fn new(spk: &ScriptPublicKey) -> Self {
        // Use getter methods .version() and .script() instead of direct property access
        let mut bytes = spk.version().to_le_bytes().to_vec();
        bytes.extend(spk.script().iter());
        Self(bytes)
    }
}

// Required trait for RocksDB keys
impl AsRef<[u8]> for AccountKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

// Required trait for RocksDB error logging
impl std::fmt::Display for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "AccountKey({} bytes)", self.0.len())
    }
}

/// Trait defining the interface for the Account Store.
pub trait AccountStoreReader {
    fn get(&self, script_public_key: &ScriptPublicKey) -> StoreResult<AccountState>;
    fn get_balance(&self, script_public_key: &ScriptPublicKey) -> StoreResult<u64>;
    fn get_last_tx_id(&self, script_public_key: &ScriptPublicKey) -> StoreResult<[u8; 32]>;
}

pub trait AccountStore: AccountStoreReader {
    fn set_batch(&self, batch: &mut WriteBatch, script_public_key: &ScriptPublicKey, state: AccountState) -> StoreResult<()>;
    fn update_balance_batch(
        &self,
        batch: &mut WriteBatch,
        script_public_key: &ScriptPublicKey,
        balance_change: i64,
    ) -> StoreResult<()>;
    fn set_last_tx_id_batch(&self, batch: &mut WriteBatch, script_public_key: &ScriptPublicKey, tx_id: [u8; 32]) -> StoreResult<()>;
}

const STORE_PREFIX: &[u8] = b"accounts-store";

/// Statistics returned by the legacy account-index migration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountKeyIndexBackfillStats {
    pub scanned_records: u64,
    pub inserted_entries: u64,
    pub already_indexed_entries: u64,
}

#[derive(Clone)]
pub struct DbAccountStore {
    db: Arc<sahyadri_database::prelude::DB>,
    access: CachedDbAccess<AccountKey, AccountState>,
    // Reverse index: authenticated SMT account key -> ScriptPublicKey bytes.
    key_index_access: CachedDbAccess<Hash, Vec<u8>>,
}

impl DbAccountStore {
    pub fn new(db: Arc<sahyadri_database::prelude::DB>, cache_size: u64) -> Self {
        let access = CachedDbAccess::new(db.clone(), CachePolicy::Count(cache_size as usize), STORE_PREFIX.to_vec());

        let key_index_access = CachedDbAccess::new(db.clone(), CachePolicy::Empty, b"accounts-key-index".to_vec());

        Self { db, access, key_index_access }
    }

    fn account_key_index_entry(spk: &ScriptPublicKey) -> (Hash, Vec<u8>) {
        let mut bytes = spk.version().to_le_bytes().to_vec();
        bytes.extend_from_slice(spk.script());

        let key_hash = Hash::from_bytes(sahyadri_smt::hash_key(&bytes));
        (key_hash, bytes)
    }

    /// Rebuild the reverse ScriptPublicKey index from existing account records.
    ///
    /// Safe to rerun after an interrupted migration:
    /// - Existing matching entries are preserved.
    /// - Conflicting entries cause an error.
    /// - Account state and balances are never modified.
    /// - Writes are committed in bounded batches.
    ///
    /// Run during database migration/startup before relying on reverse-index
    /// lookups for legacy account records.
    pub fn backfill_key_index(&self) -> StoreResult<AccountKeyIndexBackfillStats> {
        const BATCH_SIZE: usize = 1024;

        let mut stats = AccountKeyIndexBackfillStats::default();
        let mut batch = WriteBatch::default();
        let mut pending_entries = 0usize;

        // Detect duplicate hashes within the current uncommitted batch.
        let mut pending_by_hash: std::collections::HashMap<Hash, Vec<u8>> = std::collections::HashMap::new();

        for item in self.access.iterator() {
            let (raw_key, _state) = item.map_err(|error| {
                StoreError::DataInconsistency(format!("account-store iteration failed during reverse-index backfill: {error}"))
            })?;

            stats.scanned_records = stats.scanned_records.saturating_add(1);

            let raw_key = raw_key.as_ref().to_vec();

            if raw_key.len() < 2 {
                return Err(StoreError::DataInconsistency(
                    "legacy account key is shorter than its two-byte version prefix".to_string(),
                ));
            }

            let version = u16::from_le_bytes([raw_key[0], raw_key[1]]);
            let script_public_key = ScriptPublicKey::from_vec(version, raw_key[2..].to_vec());

            let (key_hash, index_bytes) = Self::account_key_index_entry(&script_public_key);

            // Ensure decoding and re-encoding preserves the exact DB key.
            if index_bytes.as_slice() != raw_key.as_slice() {
                return Err(StoreError::DataInconsistency(format!("account key reconstruction mismatch for index hash {key_hash}")));
            }

            // Detect same-batch hash collisions before writing anything.
            if let Some(previous_bytes) = pending_by_hash.get(&key_hash) {
                if previous_bytes != &index_bytes {
                    return Err(StoreError::DataInconsistency(format!("reverse-index hash collision detected for {key_hash}")));
                }

                continue;
            }

            match self.key_index_access.read(key_hash.clone()) {
                Ok(existing_bytes) => {
                    if existing_bytes != index_bytes {
                        return Err(StoreError::DataInconsistency(format!(
                            "existing reverse-index entry conflicts with account key {key_hash}"
                        )));
                    }

                    stats.already_indexed_entries = stats.already_indexed_entries.saturating_add(1);
                }

                Err(StoreError::KeyNotFound(_)) => {
                    self.key_index_access.write(BatchDbWriter::new(&mut batch), key_hash.clone(), index_bytes.clone())?;

                    pending_by_hash.insert(key_hash, index_bytes);
                    pending_entries += 1;

                    stats.inserted_entries = stats.inserted_entries.saturating_add(1);

                    if pending_entries >= BATCH_SIZE {
                        self.db.write(batch)?;
                        batch = WriteBatch::default();
                        pending_entries = 0;
                        pending_by_hash.clear();
                    }
                }

                Err(error) => return Err(error),
            }
        }

        if pending_entries > 0 {
            self.db.write(batch)?;
        }

        Ok(stats)
    }

    /// Run the account reverse-index migration once per database.
    ///
    /// The marker is committed only after the complete backfill succeeds.
    /// If the process stops during backfill, the next startup reruns it:
    /// already-written entries are verified and preserved.
    pub fn backfill_key_index_once(&self) -> StoreResult<AccountKeyIndexBackfillStats> {
        const MARKER_KEY: &[u8] = b"__sahyadri_migrations/accounts-key-index-backfill-v1";

        let mut marker = sahyadri_database::prelude::CachedDbItem::<u8>::new(self.db.clone(), MARKER_KEY.to_vec());

        match marker.read() {
            Ok(1) => {
                // Migration already completed successfully.
                return Ok(AccountKeyIndexBackfillStats::default());
            }
            Ok(version) => {
                return Err(StoreError::DataInconsistency(format!(
                    "unsupported account key-index migration marker version: {version}"
                )));
            }
            Err(StoreError::KeyNotFound(_)) => {
                // No completion marker: run or resume the backfill.
            }
            Err(error) => return Err(error),
        }

        // This method commits account-index entries in bounded batches.
        // It never modifies account balances or account-state values.
        let stats = self.backfill_key_index()?;

        // Persist completion only after every backfill batch has committed.
        let mut batch = WriteBatch::default();
        marker.write(BatchDbWriter::new(&mut batch), &1u8)?;
        self.db.write(batch)?;

        Ok(stats)
    }

    /// Resolve an SMT account key to its original ScriptPublicKey.
    ///
    /// This mapping is essential because the SMT key is one-way hashed.
    pub fn get_script_public_key(&self, account_key_hash: Hash) -> StoreResult<ScriptPublicKey> {
        let bytes = self.key_index_access.read(account_key_hash)?;

        if bytes.len() < 2 {
            return Err(StoreError::DataInconsistency("account key index entry is shorter than version prefix".to_string()));
        }

        let version = u16::from_le_bytes([bytes[0], bytes[1]]);

        Ok(ScriptPublicKey::from_vec(version, bytes[2..].to_vec()))
    }

    /// Import a verified account state into the live account store.
    pub fn set_sync(&self, script_public_key: &ScriptPublicKey, state: AccountState) -> StoreResult<()> {
        let mut batch = WriteBatch::default();
        self.set_batch(&mut batch, script_public_key, state)?;
        self.db.write(batch)?;
        Ok(())
    }
}

impl AccountStoreReader for DbAccountStore {
    fn get(&self, script_public_key: &ScriptPublicKey) -> StoreResult<AccountState> {
        match self.access.read(AccountKey::new(script_public_key)) {
            Ok(state) => Ok(state),
            Err(StoreError::KeyNotFound(_)) => Ok(AccountState::default()),
            Err(e) => Err(e),
        }
    }

    fn get_balance(&self, script_public_key: &ScriptPublicKey) -> StoreResult<u64> {
        self.get(script_public_key).map(|state| state.balance)
    }

    fn get_last_tx_id(&self, _script_public_key: &ScriptPublicKey) -> StoreResult<[u8; 32]> {
        Ok([0u8; 32])
    }
}

impl AccountStore for DbAccountStore {
    fn set_batch(&self, batch: &mut WriteBatch, script_public_key: &ScriptPublicKey, state: AccountState) -> StoreResult<()> {
        // State and its reversible identity index share the same DB batch.
        self.access.write(BatchDbWriter::new(batch), AccountKey::new(script_public_key), state)?;

        let (key_hash, key_bytes) = Self::account_key_index_entry(script_public_key);

        self.key_index_access.write(BatchDbWriter::new(batch), key_hash, key_bytes)
    }

    fn update_balance_batch(
        &self,
        batch: &mut WriteBatch,
        script_public_key: &ScriptPublicKey,
        balance_change: i64,
    ) -> StoreResult<()> {
        let mut state = self.get(script_public_key).unwrap_or_default();

        if balance_change >= 0 {
            state.balance = state
                .balance
                .checked_add(balance_change as u64)
                .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("balance overflow".to_string()))?;
        } else {
            state.balance = state
                .balance
                .checked_sub(balance_change.unsigned_abs())
                .ok_or_else(|| sahyadri_database::prelude::StoreError::DataInconsistency("balance underflow".to_string()))?;
        }

        self.set_batch(batch, script_public_key, state)
    }

    fn set_last_tx_id_batch(
        &self,
        _batch: &mut WriteBatch,
        _script_public_key: &ScriptPublicKey,
        _tx_id: [u8; 32],
    ) -> StoreResult<()> {
        Ok(())
    }
}

// ═══════════════════════════════════════════════════════════════
// FLASH TRANSACTION HELPERS (SFT)
// ═══════════════════════════════════════════════════════════════

/// Prune window — must be > FLASH_EXPIRY_BLOCKS to avoid edge-case replay
pub const FLASH_EXPIRY_BLOCKS: u64 = 100;
pub const FLASH_PRUNE_BUFFER: u64 = 50;
pub const FLASH_PRUNE_WINDOW: u64 = FLASH_EXPIRY_BLOCKS + FLASH_PRUNE_BUFFER; // 150

impl AccountState {
    /// Check if this flash_id is a replay (already applied within window)
    pub fn is_flash_replay(&self, flash_id: &sahyadri_hashes::Hash) -> bool {
        self.recent_flashes.iter().any(|e| &e.flash_id == flash_id)
    }

    /// Record a flash entry with block_hash (for per-block reorg tracking)
    pub fn record_flash(&mut self, flash_id: sahyadri_hashes::Hash, expiry_daa_score: u64, block_hash: sahyadri_hashes::Hash) {
        self.recent_flashes.push(FlashEntry { flash_id, expiry_daa_score, block_hash });
    }

    /// Prune expired flash entries — call after each block commit
    pub fn prune_recent_flashes(&mut self, current_daa_score: u64) {
        let cutoff = current_daa_score.saturating_sub(FLASH_PRUNE_BUFFER);
        self.recent_flashes.retain(|e| e.expiry_daa_score > cutoff);
    }

    /// Reorg: remove all flash entries that came from the given block_hash.
    /// Returns true if any entry was removed.
    ///
    /// Note: this is the safe unwind — we only remove entries that this
    /// specific block added. Parallel flash-txs from other blocks are
    /// untouched, so they remain valid and replay-protected.
    pub fn reorg_block_flashes(&mut self, block_hash: &sahyadri_hashes::Hash) -> bool {
        let before = self.recent_flashes.len();
        self.recent_flashes.retain(|e| &e.block_hash != block_hash);
        self.recent_flashes.len() < before
    }
}

#[cfg(test)]
mod account_key_index_migration_tests {
    use super::*;
    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    const MIGRATION_MARKER: &[u8] = b"__sahyadri_migrations/accounts-key-index-backfill-v1";

    #[test]
    fn migration_recovers_after_interrupted_backfill_and_persists_marker() {
        const ACCOUNT_COUNT: u16 = 1025;

        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbAccountStore::new(db.clone(), 128);

        // Create legacy account records without reverse-index entries.
        let mut legacy_records: Vec<(Vec<u8>, ScriptPublicKey, u64)> = (0..ACCOUNT_COUNT)
            .map(|i| {
                let script = vec![(i & 0xff) as u8, (i >> 8) as u8];
                let spk = ScriptPublicKey::from_vec(0, script);
                let raw_key = AccountKey::new(&spk).as_ref().to_vec();
                let balance = u64::from(i) + 1;

                (raw_key, spk, balance)
            })
            .collect();

        // Backfill iterates RocksDB keys in bytewise order.
        legacy_records.sort_by(|a, b| a.0.cmp(&b.0));

        let mut account_batch = WriteBatch::default();

        for (_, spk, balance) in &legacy_records {
            store.access.write(BatchDbWriter::new(&mut account_batch), AccountKey::new(spk), AccountState::new(*balance)).unwrap();
        }

        db.write(account_batch).unwrap();

        // Seed a conflicting reverse-index record for the final key.
        // This forces failure only after the first 1024-entry batch commits.
        let failing_spk = &legacy_records.last().unwrap().1;
        let (failing_hash, _) = DbAccountStore::account_key_index_entry(failing_spk);

        let mut conflict_batch = WriteBatch::default();

        store.key_index_access.write(BatchDbWriter::new(&mut conflict_batch), failing_hash.clone(), vec![0xff; 64]).unwrap();

        db.write(conflict_batch).unwrap();

        // First attempt must fail on the deliberately conflicting final key.
        assert!(store.backfill_key_index_once().is_err(), "migration must reject a conflicting reverse-index record");

        // Completion marker must NOT exist after the interrupted migration.
        let marker = sahyadri_database::prelude::CachedDbItem::<u8>::new(db.clone(), MIGRATION_MARKER.to_vec());

        assert!(marker.read().is_err(), "completion marker must not be written after a failed backfill");

        drop(store);

        // Recreate the store against the same database, simulating restart.
        let resumed_store = DbAccountStore::new(db.clone(), 128);

        // Verify the first 1024 entries really were committed before failure.
        for (_, spk, _) in legacy_records.iter().take(1024) {
            let (key_hash, expected) = DbAccountStore::account_key_index_entry(spk);

            assert_eq!(
                resumed_store.key_index_access.read(key_hash).unwrap(),
                expected,
                "committed first batch entry must survive restart"
            );
        }

        // Repair the injected conflict by deleting only that reverse-index key.
        let mut repair_batch = WriteBatch::default();

        resumed_store.key_index_access.delete(BatchDbWriter::new(&mut repair_batch), failing_hash.clone()).unwrap();

        db.write(repair_batch).unwrap();

        // Resume: 1024 existing mappings are preserved, final mapping inserted.
        let resumed_stats = resumed_store.backfill_key_index_once().unwrap();

        assert_eq!(resumed_stats.scanned_records, 1025);
        assert_eq!(resumed_stats.already_indexed_entries, 1024);
        assert_eq!(resumed_stats.inserted_entries, 1);

        // Completion marker must now be durable.
        let completed_marker = sahyadri_database::prelude::CachedDbItem::<u8>::new(db.clone(), MIGRATION_MARKER.to_vec());

        assert_eq!(completed_marker.read().unwrap(), 1);

        // Recreate the store again and verify the marker skips the full scan.
        drop(resumed_store);

        let restarted_store = DbAccountStore::new(db.clone(), 128);
        let second_startup = restarted_store.backfill_key_index_once().unwrap();

        assert_eq!(second_startup, AccountKeyIndexBackfillStats::default(), "completed migration must skip the account-store scan");

        // All account balances and reverse mappings must remain unchanged.
        for (_, spk, expected_balance) in &legacy_records {
            let state = restarted_store.get(spk).unwrap();

            assert_eq!(state.balance, *expected_balance);

            let (key_hash, expected_bytes) = DbAccountStore::account_key_index_entry(spk);

            let mapped_bytes = restarted_store.key_index_access.read(key_hash).unwrap();

            assert_eq!(mapped_bytes, expected_bytes);

            let resolved = restarted_store.get_script_public_key(DbAccountStore::account_key_index_entry(spk).0).unwrap();

            assert_eq!(resolved.version(), spk.version());
            assert_eq!(resolved.script(), spk.script());
        }
    }

    #[test]
    fn new_account_writes_keep_reverse_index_after_legacy_migration() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let store = DbAccountStore::new(db.clone(), 128);

        // Complete migration on an initially empty legacy account store.
        let first_stats = store.backfill_key_index_once().unwrap();
        assert_eq!(first_stats, AccountKeyIndexBackfillStats::default());

        // A new account written after migration must still receive
        // its reverse index in the same caller-owned RocksDB batch.
        let spk = ScriptPublicKey::from_vec(0, vec![0x51, 0x21, 0x42]);
        let state = AccountState::new(777);

        let mut batch = WriteBatch::default();
        store.set_batch(&mut batch, &spk, state).unwrap();
        db.write(batch).unwrap();

        let (key_hash, expected_bytes) = DbAccountStore::account_key_index_entry(&spk);

        assert_eq!(store.key_index_access.read(key_hash.clone()).unwrap(), expected_bytes);

        drop(store);

        // Recreate the store to simulate another startup.
        let restarted = DbAccountStore::new(db.clone(), 128);

        // Marker skips legacy scan, but does not affect new account mappings.
        let restart_stats = restarted.backfill_key_index_once().unwrap();
        assert_eq!(restart_stats, AccountKeyIndexBackfillStats::default());

        assert_eq!(restarted.get_balance(&spk).unwrap(), 777);

        let recovered_spk = restarted.get_script_public_key(key_hash).unwrap();

        assert_eq!(recovered_spk.version(), spk.version());
        assert_eq!(recovered_spk.script(), spk.script());
    }

    #[test]
    fn coinbase_maturity_pending_rewards_lifecycle() {
        let mut st = AccountState::new(0);
        assert!(st.is_empty());

        // Reward mined at DAA 10 with maturity 100 -> matures at DAA 110
        st.add_pending_reward(8_318_123, 110).unwrap();
        assert!(!st.is_empty());
        assert_eq!(st.balance, 0);
        assert_eq!(st.total_balance(), 8_318_123);
        assert_eq!(st.spendable_balance(10), 0);
        assert_eq!(st.spendable_balance(109), 0);
        assert_eq!(st.spendable_balance(110), 8_318_123);

        // Coalescing same-maturity rewards + deterministic content_hash
        st.add_pending_reward(1_000, 110).unwrap();
        st.add_pending_reward(500, 210).unwrap();
        assert_eq!(st.pending_rewards.len(), 2);
        assert_eq!(st.spendable_balance(110), 8_319_123);
        assert_eq!(st.total_balance(), 8_319_623);

        // Promote matured rewards at DAA 110
        st.mature_pending_rewards(110).unwrap();
        assert_eq!(st.balance, 8_319_123);
        assert_eq!(st.pending_rewards.len(), 1);
        assert_eq!(st.pending_rewards[0].mature_daa_score, 210);
        assert_eq!(st.spendable_balance(209), 8_319_123);
        assert_eq!(st.spendable_balance(210), 8_319_623);

        // Promote remaining at DAA 210 -> canonical bytes match plain AccountState::new
        st.mature_pending_rewards(210).unwrap();
        assert!(st.pending_rewards.is_empty());
        assert_eq!(st.content_hash(), AccountState::new(8_319_623).content_hash());
    }
}
