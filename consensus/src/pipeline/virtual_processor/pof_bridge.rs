use std::collections::HashMap;
use std::sync::Arc;

use rocksdb::WriteBatch;
use sahyadri_consensus_core::tx::ScriptPublicKey;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{BatchDbWriter, CachePolicy, CachedDbAccess, DB, DirectDbWriter, StoreError};
use sahyadri_dhara::engine::{PofProver, PofVerifier};
use sahyadri_dhara::field::Fp;
use sahyadri_dhara::merkle::{hash_account_state, Digest, IndexedMerkleTree};
use sahyadri_dhara::pof::circuit::{PofAccountTransition, PofBlockWitness};
use sahyadri_dhara::poseidon2::{bytes32_to_fp4, fp4_to_bytes32};
use sahyadri_hashes::Hash;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};

use crate::model::stores::account_store::AccountState;

pub const DEFAULT_STEP_MAX_CHANGES: usize = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct AccountSnapshot {
    exists: bool,
    balance: u64,
    saras_index: u64,
    saras_bitmap: u64,
    saras_commitment: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PofStepPacket {
    pub parent_root: [u8; 32],
    pub new_root: [u8; 32],
    pub daa_score: u64,
    pub supply_delta: i64,
    pub proof_bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PofBlockReceipt {
    pub parent_root: [u8; 32],
    pub new_root: [u8; 32],
    pub daa_score: u64,
    pub supply_delta: i64,
    pub steps: Vec<PofStepPacket>,
    pub batch_proof: Option<Vec<u8>>,
}

impl PofBlockReceipt {
    pub fn to_bytes(&self) -> Result<Vec<u8>, &'static str> {
        bincode::serialize(self).map_err(|_| "failed to serialize PofBlockReceipt")
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, &'static str> {
        bincode::deserialize(bytes).map_err(|_| "failed to deserialize PofBlockReceipt")
    }
}

/// Authenticated DHARA PoF checkpoint paired with SyncWave / Pruning checkpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncWavePoseCheckpoint {
    pub block_hash: Hash,
    pub pof_root: [u8; 32],
    pub daa_score: u64,
    pub step_max_changes: usize,
    pub verifier_acc_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedPoseRuntime {
    step_max_changes: usize,
    last_block_hash: Hash,
    last_daa_score: u64,
    blocks_proved: u64,
    next_index: u32,
    spk_entries: Vec<(ScriptPublicKey, u32)>,
    snapshots: Vec<(u32, AccountSnapshot)>,
    prover_acc_bytes: Option<Vec<u8>>,
    verifier_acc_bytes: Option<Vec<u8>>,
    pof_root: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PofBlob(Vec<u8>);

impl MemSizeEstimator for PofBlob {
    fn estimate_mem_bytes(&self) -> usize {
        self.0.len() + std::mem::size_of::<Self>()
    }
}

/// How long a per-block receipt is kept. Receipts are only needed while a block is fresh,
/// so older ones are dropped to keep the node light.
pub const RECEIPT_RETENTION_MS: u64 = 60_000;

/// Maximum number of per-block SyncWave PoF checkpoints kept on disk (~18 MB at 274.5 KB each).
pub const MAX_RETAINED_CHECKPOINTS: usize = 64;

/// Maximum number of queued blocks folded into a single DHARA parallel proof pass.
pub const MAX_ADAPTIVE_BATCH_BLOCKS: usize = 48;

/// Default time window (ms) to accumulate queued blocks before flushing a single batch proof.
/// Override via `SAHYADRI_DHARA_BATCH_MS`.
pub const DEFAULT_BATCH_FLUSH_WINDOW_MS: u64 = 2_500;

const RECEIPT_ALIAS_MAGIC: &[u8; 8] = b"POFREF01";

/// How often the proof worker sweeps expired receipts.
const RECEIPT_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ReceiptRecord {
    saved_ms: u64,
    bytes: Vec<u8>,
}

impl MemSizeEstimator for ReceiptRecord {
    fn estimate_mem_bytes(&self) -> usize {
        self.bytes.len() + std::mem::size_of::<Self>()
    }
}

/// RocksDB-backed persistence for DHARA PoF runtime state and SyncWave/Pruning checkpoints.
#[derive(Clone)]
pub struct DbPoseStore {
    db: Arc<DB>,
    access: CachedDbAccess<Hash, PofBlob, BlockHasher>,
    receipts: CachedDbAccess<Hash, ReceiptRecord, BlockHasher>,
}

impl DbPoseStore {
    const PREFIX: &'static [u8] = b"dhara-pof-state";
    const RECEIPT_PREFIX: &'static [u8] = b"dhara-pof-receipt";

    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        Self {
            db: Arc::clone(&db),
            access: CachedDbAccess::new(Arc::clone(&db), cache_policy, Self::PREFIX.to_vec()),
            receipts: CachedDbAccess::new(db, cache_policy, Self::RECEIPT_PREFIX.to_vec()),
        }
    }

    pub fn save_receipt_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        receipt_bytes: Vec<u8>,
    ) -> Result<(), StoreError> {
        self.receipts.write(BatchDbWriter::new(batch), block_hash, ReceiptRecord { saved_ms: now_ms(), bytes: receipt_bytes })
    }

    /// Stores a compact 40-byte pointer from a non-tip batch member to the batch tip's receipt.
    pub fn save_receipt_alias_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        tip_hash: Hash,
    ) -> Result<(), StoreError> {
        let mut ptr = Vec::with_capacity(40);
        ptr.extend_from_slice(RECEIPT_ALIAS_MAGIC);
        ptr.extend_from_slice(&tip_hash.as_bytes());
        self.receipts.write(BatchDbWriter::new(batch), block_hash, ReceiptRecord { saved_ms: now_ms(), bytes: ptr })
    }

    pub fn save_receipt(&self, block_hash: Hash, receipt_bytes: Vec<u8>) -> Result<(), StoreError> {
        self.receipts.write(DirectDbWriter::new(&self.db), block_hash, ReceiptRecord { saved_ms: now_ms(), bytes: receipt_bytes })
    }

    /// Returns the receipt of a block (resolving batch-member aliases) while within retention.
    pub fn get_receipt(&self, block_hash: Hash) -> Result<Option<Vec<u8>>, StoreError> {
        if !self.receipts.has(block_hash)? {
            return Ok(None);
        }
        let record = self.receipts.read(block_hash)?;
        if now_ms().saturating_sub(record.saved_ms) > RECEIPT_RETENTION_MS {
            return Ok(None);
        }
        if record.bytes.len() == 40 && &record.bytes[..8] == RECEIPT_ALIAS_MAGIC {
            let tip_hash = Hash::from_slice(&record.bytes[8..40]);
            if tip_hash == block_hash || !self.receipts.has(tip_hash)? {
                return Ok(None);
            }
            let tip_rec = self.receipts.read(tip_hash)?;
            if now_ms().saturating_sub(tip_rec.saved_ms) > RECEIPT_RETENTION_MS {
                return Ok(None);
            }
            return Ok(Some(tip_rec.bytes));
        }
        Ok(Some(record.bytes))
    }

    /// Deletes every receipt older than the retention period. Returns how many were removed.
    pub fn prune_expired_receipts(&self) -> Result<usize, StoreError> {
        let now = now_ms();
        let mut expired = Vec::new();
        for entry in self.receipts.iterator() {
            let (key, record) = entry.map_err(|e| StoreError::DataInconsistency(format!("pof receipt scan: {e}")))?;
            if now.saturating_sub(record.saved_ms) > RECEIPT_RETENTION_MS {
                expired.push(Hash::from_slice(&key));
            }
        }
        if expired.is_empty() {
            return Ok(0);
        }
        let count = expired.len();
        let mut batch = WriteBatch::default();
        self.receipts.delete_many(BatchDbWriter::new(&mut batch), &mut expired.into_iter())?;
        self.db.write(batch)?;
        Ok(count)
    }

    fn runtime_key() -> Hash {
        Hash::from_bytes([0xD0; 32])
    }

    const CHECKPOINT_ALIAS_MAGIC: &'static [u8; 8] = b"SWCPAL01";

    fn active_sync_wave_key() -> Hash {
        Hash::from_bytes([0xD1; 32])
    }

    fn checkpoint_index_key() -> Hash {
        Hash::from_bytes([0xD2; 32])
    }

    pub fn save_checkpoint_alias_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        tip_hash: Hash,
    ) -> Result<(), StoreError> {
        let mut ptr = Vec::with_capacity(40);
        ptr.extend_from_slice(Self::CHECKPOINT_ALIAS_MAGIC);
        ptr.extend_from_slice(&tip_hash.as_bytes());
        self.access.write(BatchDbWriter::new(batch), block_hash, PofBlob(ptr))
    }

    pub fn save_checkpoint_index_batch(
        &self,
        batch: &mut WriteBatch,
        entries: &[(Hash, Vec<Hash>)],
    ) -> Result<(), StoreError> {
        let bytes = bincode::serialize(entries)
            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint index encode: {e}")))?;
        self.access.write(BatchDbWriter::new(batch), Self::checkpoint_index_key(), PofBlob(bytes))
    }

    pub fn load_or_rebuild_checkpoint_index(&self) -> Result<Vec<(Hash, Vec<Hash>)>, StoreError> {
        let key = Self::checkpoint_index_key();
        if self.access.has(key)? {
            let blob = self.access.read(key)?;
            if let Ok(entries) = bincode::deserialize::<Vec<(Hash, Vec<Hash>)>>(&blob.0) {
                return Ok(entries);
            }
        }
        let mut tips: Vec<(u64, Hash)> = Vec::new();
        let mut aliases: HashMap<Hash, Vec<Hash>> = HashMap::new();
        let rt_key = Self::runtime_key();
        let act_key = Self::active_sync_wave_key();
        for entry in self.access.iterator() {
            let (raw_key, blob) =
                entry.map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint scan: {e}")))?;
            if raw_key.len() != 32 {
                continue;
            }
            let h = Hash::from_slice(&raw_key);
            if h == rt_key || h == act_key || h == key {
                continue;
            }
            if blob.0.len() == 40 && &blob.0[..8] == Self::CHECKPOINT_ALIAS_MAGIC {
                let tip = Hash::from_slice(&blob.0[8..40]);
                aliases.entry(tip).or_default().push(h);
            } else if let Ok(cp) = bincode::deserialize::<SyncWavePoseCheckpoint>(&blob.0) {
                tips.push((cp.daa_score, cp.block_hash));
            }
        }
        tips.sort_by_key(|&(daa, _)| daa);
        Ok(tips
            .into_iter()
            .map(|(_, tip)| {
                let members = aliases.remove(&tip).unwrap_or_default();
                (tip, members)
            })
            .collect())
    }

    fn save_runtime_batch(
        &self,
        batch: &mut WriteBatch,
        snap: &PersistedPoseRuntime,
    ) -> Result<(), StoreError> {
        let bytes = bincode::serialize(snap)
            .map_err(|e| StoreError::DataInconsistency(format!("pof runtime encode: {e}")))?;
        self.access
            .write(BatchDbWriter::new(batch), Self::runtime_key(), PofBlob(bytes))
    }

    fn load_runtime(&self) -> Result<Option<PersistedPoseRuntime>, StoreError> {
        let key = Self::runtime_key();
        if !self.access.has(key)? {
            return Ok(None);
        }
        let blob = self.access.read(key)?;
        let snap = bincode::deserialize(&blob.0)
            .map_err(|e| StoreError::DataInconsistency(format!("pof runtime decode: {e}")))?;
        Ok(Some(snap))
    }

    pub fn save_sync_wave_checkpoint_batch(
        &self,
        batch: &mut WriteBatch,
        checkpoint: &SyncWavePoseCheckpoint,
    ) -> Result<(), StoreError> {
        let bytes = bincode::serialize(checkpoint)
            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint encode: {e}")))?;
        self.access.write(
            BatchDbWriter::new(batch),
            checkpoint.block_hash,
            PofBlob(bytes.clone()),
        )?;
        self.access.write(
            BatchDbWriter::new(batch),
            Self::active_sync_wave_key(),
            PofBlob(bytes),
        )
    }

    pub fn save_sync_wave_checkpoint(
        &self,
        checkpoint: &SyncWavePoseCheckpoint,
    ) -> Result<(), StoreError> {
        let bytes = bincode::serialize(checkpoint)
            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint encode: {e}")))?;
        self.access
            .write(DirectDbWriter::new(&self.db), checkpoint.block_hash, PofBlob(bytes.clone()))?;
        self.access.write(
            DirectDbWriter::new(&self.db),
            Self::active_sync_wave_key(),
            PofBlob(bytes),
        )
    }

    pub fn delete_sync_wave_checkpoint_batch(
        &self,
        batch: &mut WriteBatch,
        block_hash: Hash,
    ) -> Result<(), StoreError> {
        self.access.delete(BatchDbWriter::new(batch), block_hash)
    }

    pub fn get_sync_wave_checkpoint(
        &self,
        block_hash: Hash,
    ) -> Result<Option<SyncWavePoseCheckpoint>, StoreError> {
        if !self.access.has(block_hash)? {
            if self.receipts.has(block_hash)? {
                let rec = self.receipts.read(block_hash)?;
                if rec.bytes.len() == 40 && &rec.bytes[..8] == RECEIPT_ALIAS_MAGIC {
                    let tip_hash = Hash::from_slice(&rec.bytes[8..40]);
                    if tip_hash != block_hash && self.access.has(tip_hash)? {
                        let tip_blob = self.access.read(tip_hash)?;
                        let cp = bincode::deserialize(&tip_blob.0)
                            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint decode: {e}")))?;
                        return Ok(Some(cp));
                    }
                }
            }
            return Ok(None);
        }
        let blob = self.access.read(block_hash)?;
        if blob.0.len() == 40 && &blob.0[..8] == Self::CHECKPOINT_ALIAS_MAGIC {
            let tip_hash = Hash::from_slice(&blob.0[8..40]);
            if tip_hash == block_hash || !self.access.has(tip_hash)? {
                return Ok(None);
            }
            let tip_blob = self.access.read(tip_hash)?;
            let cp = bincode::deserialize(&tip_blob.0)
                .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint decode: {e}")))?;
            return Ok(Some(cp));
        }
        let cp = bincode::deserialize(&blob.0)
            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint decode: {e}")))?;
        Ok(Some(cp))
    }

    pub fn get_active_sync_wave_checkpoint(&self) -> Result<Option<SyncWavePoseCheckpoint>, StoreError> {
        let key = Self::active_sync_wave_key();
        if !self.access.has(key)? {
            return Ok(None);
        }
        let blob = self.access.read(key)?;
        let cp = bincode::deserialize(&blob.0)
            .map_err(|e| StoreError::DataInconsistency(format!("pof checkpoint decode: {e}")))?;
        Ok(Some(cp))
    }

    /// Pin an existing block's PoF checkpoint as the active pruning / SyncWave checkpoint.
    pub fn pin_pruning_checkpoint(&self, pruning_point: Hash) -> Result<bool, StoreError> {
        if let Some(cp) = self.get_sync_wave_checkpoint(pruning_point)? {
            self.save_sync_wave_checkpoint(&cp)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

pub struct PofStateEngine {
    step_max_changes: usize,
    tree: IndexedMerkleTree,
    spk_to_index: HashMap<ScriptPublicKey, u32>,
    snapshots: HashMap<u32, AccountSnapshot>,
    next_index: u32,
    prover: PofProver,
}

impl PofStateEngine {
    pub fn new(step_max_changes: usize) -> Self {
        Self {
            step_max_changes,
            tree: IndexedMerkleTree::new(),
            spk_to_index: HashMap::new(),
            snapshots: HashMap::new(),
            next_index: 0,
            prover: PofProver::new(step_max_changes),
        }
    }

    fn from_persisted(snap: &PersistedPoseRuntime) -> Result<Self, &'static str> {
        let mut tree = IndexedMerkleTree::new();
        let mut spk_to_index = HashMap::with_capacity(snap.spk_entries.len());
        for (spk, idx) in &snap.spk_entries {
            spk_to_index.insert(spk.clone(), *idx);
        }
        let mut snapshots = HashMap::with_capacity(snap.snapshots.len());
        for &(idx, acct) in &snap.snapshots {
            snapshots.insert(idx, acct);
            if acct.exists {
                let leaf = hash_account_state(
                    acct.balance,
                    acct.saras_index,
                    acct.saras_bitmap,
                    &acct.saras_commitment,
                );
                tree.update(idx, leaf);
            }
        }
        if tree.root_bytes() != snap.pof_root {
            return Err("persisted DHARA PoF root mismatch during recovery");
        }
        let mut prover = PofProver::new(snap.step_max_changes);
        if let Some(ref acc_bytes) = snap.prover_acc_bytes {
            prover.import_accumulator(acc_bytes)?;
        }
        Ok(Self {
            step_max_changes: snap.step_max_changes,
            tree,
            spk_to_index,
            snapshots,
            next_index: snap.next_index,
            prover,
        })
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        self.tree.root_bytes()
    }

    fn get_or_assign_index(&mut self, spk: &ScriptPublicKey) -> u32 {
        if let Some(&idx) = self.spk_to_index.get(spk) {
            return idx;
        }
        let idx = self.next_index;
        self.next_index = self.next_index.checked_add(1).expect("account index overflow");
        self.spk_to_index.insert(spk.clone(), idx);
        idx
    }

    pub fn apply_and_prove_block(
        &mut self,
        daa_score: u64,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<PofBlockReceipt, &'static str> {
        let block_parent_root = self.tree.root_bytes();

        let mut sorted: Vec<(&ScriptPublicKey, &AccountState)> =
            changes.iter().map(|(s, a)| (s, a)).collect();
        sorted.sort_by(|(a, _), (b, _)| {
            a.version().cmp(&b.version()).then_with(|| a.script().cmp(b.script()))
        });

        let mut all_transitions = Vec::with_capacity(sorted.len());
        let mut total_delta: i64 = 0;

        for (spk, new_state) in sorted {
            let idx = self.get_or_assign_index(spk);
            let old_snap = self.snapshots.get(&idx).copied().unwrap_or_default();
            let siblings = self.tree.prove(idx);

            let new_exists = !new_state.is_empty();
            let new_sc = new_state.saras_commitment.unwrap_or([0u8; 32]);
            let new_leaf: Digest = if new_exists {
                hash_account_state(
                    new_state.balance,
                    new_state.saras_index,
                    new_state.saras_used_bitmap,
                    &new_sc,
                )
            } else {
                [Fp::ZERO; 4]
            };

            self.tree.update(idx, new_leaf);
            self.snapshots.insert(
                idx,
                AccountSnapshot {
                    exists: new_exists,
                    balance: new_state.balance,
                    saras_index: new_state.saras_index,
                    saras_bitmap: new_state.saras_used_bitmap,
                    saras_commitment: new_sc,
                },
            );

            let delta = (new_state.balance as i128) - (old_snap.balance as i128);
            total_delta = total_delta
                .checked_add(delta as i64)
                .ok_or("supply delta overflow")?;

            all_transitions.push((
                PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists: old_snap.exists,
                    new_exists,
                    old_balance: old_snap.balance,
                    new_balance: new_state.balance,
                    old_saras_index: old_snap.saras_index,
                    new_saras_index: new_state.saras_index,
                    old_saras_bitmap: old_snap.saras_bitmap,
                    new_saras_bitmap: new_state.saras_used_bitmap,
                    old_saras_commitment: old_snap.saras_commitment,
                    new_saras_commitment: new_sc,
                    siblings,
                },
                delta as i64,
            ));
        }

        let mut steps = Vec::new();
        if all_transitions.is_empty() {
            let root = self.tree.root();
            let witness = PofBlockWitness {
                parent_root: root,
                new_root: root,
                daa_score,
                supply_delta: 0,
                transitions: vec![],
            };
            let proof_bytes = self.prover.prove_block(&witness)?;
            steps.push(PofStepPacket {
                parent_root: block_parent_root,
                new_root: block_parent_root,
                daa_score,
                supply_delta: 0,
                proof_bytes,
            });
        } else {
            let mut cur_parent = bytes32_to_fp4(&block_parent_root);
            for chunk in all_transitions.chunks(self.step_max_changes) {
                let mut step_transitions = Vec::with_capacity(chunk.len());
                let mut step_delta: i64 = 0;
                let mut step_new_root = cur_parent;

                for (tr, d) in chunk {
                    step_delta += *d;
                    let leaf = if tr.new_exists {
                        hash_account_state(
                            tr.new_balance,
                            tr.new_saras_index,
                            tr.new_saras_bitmap,
                            &tr.new_saras_commitment,
                        )
                    } else {
                        [Fp::ZERO; 4]
                    };
                    step_new_root = compute_root_from_path(tr.index, &leaf, &tr.siblings);
                    step_transitions.push(tr.clone());
                }

                let witness = PofBlockWitness {
                    parent_root: cur_parent,
                    new_root: step_new_root,
                    daa_score,
                    supply_delta: step_delta,
                    transitions: step_transitions,
                };
                let proof_bytes = self.prover.prove_block(&witness)?;
                steps.push(PofStepPacket {
                    parent_root: fp4_to_bytes32(&cur_parent),
                    new_root: fp4_to_bytes32(&step_new_root),
                    daa_score,
                    supply_delta: step_delta,
                    proof_bytes,
                });
                cur_parent = step_new_root;
            }
            if fp4_to_bytes32(&cur_parent) != self.tree.root_bytes() {
                return Err("PoF step root mismatch with local tree root");
            }
        }

        Ok(PofBlockReceipt {
            parent_root: block_parent_root,
            new_root: self.tree.root_bytes(),
            daa_score,
            supply_delta: total_delta,
            steps,
            batch_proof: None,
        })
    }

    /// Applies and proves a batch of sequential blocks in a single DHARA parallel fold pass.
    /// For a single 1-step block, falls back to `apply_and_prove_block`.
    pub fn apply_and_prove_batch(
        &mut self,
        blocks: &[(u64, Vec<(ScriptPublicKey, AccountState)>)],
    ) -> Result<PofBlockReceipt, &'static str> {
        if blocks.is_empty() {
            return Err("empty PoF batch");
        }
        if blocks.len() == 1 {
            return self.apply_and_prove_block(blocks[0].0, &blocks[0].1);
        }

        let batch_parent_root = self.root_bytes();
        let mut witnesses: Vec<PofBlockWitness> = Vec::new();
        let mut steps: Vec<PofStepPacket> = Vec::new();
        let mut total_delta: i64 = 0;
        let mut last_daa_score: u64 = 0;

        for (daa_score, changes) in blocks {
            last_daa_score = *daa_score;
            let block_parent_root = self.root_bytes();
            let mut all_transitions: Vec<(PofAccountTransition, i64)> = Vec::new();

            for (spk, new_state) in changes {
                let idx = self.get_or_assign_index(spk);
                let old_snap = self.snapshots.get(&idx).copied();
                let old_exists = old_snap.is_some();
                let old_balance = old_snap.map(|s| s.balance).unwrap_or(0);
                let old_saras_index = old_snap.map(|s| s.saras_index).unwrap_or(0);
                let old_saras_bitmap = old_snap.map(|s| s.saras_bitmap).unwrap_or(0);
                let old_saras_commitment = old_snap.map(|s| s.saras_commitment).unwrap_or([0u8; 32]);

                let new_commitment = new_state.saras_commitment.unwrap_or([0u8; 32]);
                let new_snap = AccountSnapshot {
                    exists: true,
                    balance: new_state.balance,
                    saras_index: new_state.saras_index,
                    saras_bitmap: new_state.saras_used_bitmap,
                    saras_commitment: new_commitment,
                };
                if old_snap == Some(new_snap) {
                    continue;
                }

                let siblings = self.tree.prove(idx);
                let new_leaf = hash_account_state(
                    new_snap.balance,
                    new_snap.saras_index,
                    new_snap.saras_bitmap,
                    &new_snap.saras_commitment,
                );
                self.tree.update(idx, new_leaf);
                self.snapshots.insert(idx, new_snap);

                let delta = (new_snap.balance as i128) - (old_balance as i128);
                total_delta = total_delta
                    .checked_add(delta as i64)
                    .ok_or("PoF batch supply delta overflow")?;

                all_transitions.push((
                    PofAccountTransition {
                        index: idx,
                        is_active: true,
                        old_exists,
                        new_exists: true,
                        old_balance,
                        new_balance: new_snap.balance,
                        old_saras_index,
                        new_saras_index: new_snap.saras_index,
                        old_saras_bitmap,
                        new_saras_bitmap: new_snap.saras_bitmap,
                        old_saras_commitment,
                        new_saras_commitment: new_snap.saras_commitment,
                        siblings,
                    },
                    delta as i64,
                ));
            }

            if all_transitions.is_empty() {
                let root = self.tree.root();
                witnesses.push(PofBlockWitness {
                    parent_root: root,
                    new_root: root,
                    daa_score: *daa_score,
                    supply_delta: 0,
                    transitions: vec![],
                });
                steps.push(PofStepPacket {
                    parent_root: block_parent_root,
                    new_root: block_parent_root,
                    daa_score: *daa_score,
                    supply_delta: 0,
                    proof_bytes: Vec::new(),
                });
            } else {
                let mut cur_parent = bytes32_to_fp4(&block_parent_root);
                for chunk in all_transitions.chunks(self.step_max_changes) {
                    let mut step_transitions = Vec::with_capacity(chunk.len());
                    let mut step_delta: i64 = 0;
                    let mut step_new_root = cur_parent;

                    for (tr, d) in chunk {
                        step_delta += *d;
                        let leaf = if tr.new_exists {
                            hash_account_state(
                                tr.new_balance,
                                tr.new_saras_index,
                                tr.new_saras_bitmap,
                                &tr.new_saras_commitment,
                            )
                        } else {
                            [Fp::ZERO; 4]
                        };
                        step_new_root = compute_root_from_path(tr.index, &leaf, &tr.siblings);
                        step_transitions.push(tr.clone());
                    }

                    witnesses.push(PofBlockWitness {
                        parent_root: cur_parent,
                        new_root: step_new_root,
                        daa_score: *daa_score,
                        supply_delta: step_delta,
                        transitions: step_transitions,
                    });
                    steps.push(PofStepPacket {
                        parent_root: fp4_to_bytes32(&cur_parent),
                        new_root: fp4_to_bytes32(&step_new_root),
                        daa_score: *daa_score,
                        supply_delta: step_delta,
                        proof_bytes: Vec::new(),
                    });
                    cur_parent = step_new_root;
                }
            }
        }

        let batch_new_root = self.root_bytes();
        let pkt = self.prover.prove_parallel_blocks(&witnesses)?;
        Ok(PofBlockReceipt {
            parent_root: batch_parent_root,
            new_root: batch_new_root,
            daa_score: last_daa_score,
            supply_delta: total_delta,
            steps,
            batch_proof: Some(pkt),
        })
    }

}

fn compute_root_from_path(
    index: u32,
    leaf: &Digest,
    siblings: &[Digest; sahyadri_dhara::merkle::TREE_DEPTH],
) -> Digest {
    let mut cur_idx = index;
    let mut cur = *leaf;
    for sib in siblings.iter() {
        cur = if cur_idx & 1 == 0 {
            sahyadri_dhara::poseidon2::compress(&cur, sib)
        } else {
            sahyadri_dhara::poseidon2::compress(sib, &cur)
        };
        cur_idx >>= 1;
    }
    cur
}

pub fn validate_receipt_structure(receipt: &PofBlockReceipt) -> Result<(), &'static str> {
    if receipt.steps.is_empty() {
        return Err("empty PoF receipt");
    }
    let mut cur_root = receipt.parent_root;
    let mut sum_delta: i64 = 0;
    for step in &receipt.steps {
        if step.parent_root != cur_root {
            return Err("PoF step root chain broken");
        }
        if receipt.batch_proof.is_none() && step.proof_bytes.is_empty() {
            return Err("empty PoF step proof");
        }
        cur_root = step.new_root;
        sum_delta = sum_delta
            .checked_add(step.supply_delta)
            .ok_or("PoF supply delta overflow")?;
    }
    if cur_root != receipt.new_root {
        return Err("PoF final root mismatch");
    }
    if sum_delta != receipt.supply_delta {
        return Err("PoF supply delta mismatch");
    }
    Ok(())
}

pub struct PofChainVerifier {
    verifier: PofVerifier,
    expected_root: [u8; 32],
}

impl PofChainVerifier {
    pub fn new(step_max_changes: usize) -> Self {
        Self {
            verifier: PofVerifier::new(step_max_changes),
            expected_root: IndexedMerkleTree::new().root_bytes(),
        }
    }

    pub fn from_sync_wave_checkpoint(cp: &SyncWavePoseCheckpoint) -> Result<Self, &'static str> {
        let mut verifier = PofVerifier::new(cp.step_max_changes);
        verifier.import_accumulator(&cp.verifier_acc_bytes)?;
        Ok(Self {
            verifier,
            expected_root: cp.pof_root,
        })
    }

    pub fn current_root(&self) -> [u8; 32] {
        self.expected_root
    }

    pub fn export_accumulator(&self) -> Option<Vec<u8>> {
        self.verifier.export_accumulator()
    }

    pub fn verify_block_receipt(&mut self, receipt: &PofBlockReceipt) -> Result<(), &'static str> {
        if receipt.steps.is_empty() {
            return Err("empty PoF receipt");
        }
        if receipt.parent_root != self.expected_root {
            return Err("PoF parent root mismatch");
        }

        let mut cur_root = receipt.parent_root;
        let mut sum_delta: i64 = 0;
        for step in &receipt.steps {
            if step.parent_root != cur_root {
                return Err("PoF step root chain broken");
            }
            cur_root = step.new_root;
            sum_delta = sum_delta
                .checked_add(step.supply_delta)
                .ok_or("PoF supply delta overflow")?;
        }
        if cur_root != receipt.new_root {
            return Err("PoF final root mismatch");
        }
        if sum_delta != receipt.supply_delta {
            return Err("PoF supply delta mismatch");
        }

        let saved_acc = self.verifier.accumulator().cloned();
        if let Some(ref pkt) = receipt.batch_proof {
            let headers: Vec<([Fp; 4], [Fp; 4], u64, i64)> = receipt
                .steps
                .iter()
                .map(|step| {
                    (
                        bytes32_to_fp4(&step.parent_root),
                        bytes32_to_fp4(&step.new_root),
                        step.daa_score,
                        step.supply_delta,
                    )
                })
                .collect();
            if let Err(e) = self.verifier.verify_parallel_blocks(&headers, pkt) {
                self.verifier.set_accumulator(saved_acc);
                return Err(e);
            }
        } else {
            for step in &receipt.steps {
                if let Err(e) = self.verifier.verify_block(
                    bytes32_to_fp4(&step.parent_root),
                    bytes32_to_fp4(&step.new_root),
                    step.daa_score,
                    step.supply_delta,
                    &step.proof_bytes,
                ) {
                    self.verifier.set_accumulator(saved_acc);
                    return Err(e);
                }
            }
        }

        self.expected_root = receipt.new_root;
        Ok(())
    }
}

pub struct DharaPoseRuntime {
    engine: PofStateEngine,
    verifier: PofChainVerifier,
    store: Option<DbPoseStore>,
    last_receipt: Option<(Hash, PofBlockReceipt)>,
    last_block_hash: Hash,
    last_daa_score: u64,
    blocks_proved: u64,
}

impl DharaPoseRuntime {
    pub fn new(step_max_changes: usize) -> Self {
        Self {
            engine: PofStateEngine::new(step_max_changes),
            verifier: PofChainVerifier::new(step_max_changes),
            store: None,
            last_receipt: None,
            last_block_hash: Hash::default(),
            last_daa_score: 0,
            blocks_proved: 0,
        }
    }

    /// Open a RocksDB-backed runtime, automatically recovering prior PoF state on node restart.
    pub fn open_or_new(db: Arc<DB>, step_max_changes: usize) -> Self {
        let store = DbPoseStore::new(db, CachePolicy::Empty);
        match store.load_runtime() {
            Ok(Some(snap)) if snap.step_max_changes == step_max_changes => {
                match PofStateEngine::from_persisted(&snap) {
                    Ok(engine) => {
                        let mut verifier = PofChainVerifier::new(step_max_changes);
                        let mut ok = true;
                        if let Some(ref v_bytes) = snap.verifier_acc_bytes {
                            if verifier.verifier.import_accumulator(v_bytes).is_err() {
                                ok = false;
                            }
                        }
                        if ok {
                            verifier.expected_root = snap.pof_root;
                            log::info!(
                                "DHARA PoF: recovered from RocksDB at block={} daa={} blocks_proved={}",
                                snap.last_block_hash,
                                snap.last_daa_score,
                                snap.blocks_proved,
                            );
                            return Self {
                                engine,
                                verifier,
                                store: Some(store),
                                last_receipt: None,
                                last_block_hash: snap.last_block_hash,
                                last_daa_score: snap.last_daa_score,
                                blocks_proved: snap.blocks_proved,
                            };
                        }
                    }
                    Err(e) => {
                        log::warn!("DHARA PoF: RocksDB recovery failed ({}), starting fresh", e);
                    }
                }
            }
            Ok(_) => {}
            Err(e) => {
                log::warn!("DHARA PoF: RocksDB load error ({:?}), starting fresh", e);
            }
        }
        Self {
            engine: PofStateEngine::new(step_max_changes),
            verifier: PofChainVerifier::new(step_max_changes),
            store: Some(store),
            last_receipt: None,
            last_block_hash: Hash::default(),
            last_daa_score: 0,
            blocks_proved: 0,
        }
    }

    pub fn on_block_committed(
        &mut self,
        block_hash: Hash,
        daa_score: u64,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<&PofBlockReceipt, &'static str> {
        let receipt = self.engine.apply_and_prove_block(daa_score, changes)?;
        self.verifier.verify_block_receipt(&receipt)?;
        self.blocks_proved += 1;
        self.last_block_hash = block_hash;
        self.last_daa_score = daa_score;
        self.last_receipt = Some((block_hash, receipt));
        Ok(&self.last_receipt.as_ref().unwrap().1)
    }

    pub fn on_block_committed_with_batch(
        &mut self,
        batch: &mut WriteBatch,
        block_hash: Hash,
        daa_score: u64,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<&PofBlockReceipt, &'static str> {
        self.on_block_committed(block_hash, daa_score, changes)?;
        if let Some(ref store) = self.store {
            if let Some((_, ref rcpt)) = self.last_receipt {
                let rcpt_bytes = rcpt.to_bytes()?;
                store
                    .save_receipt_batch(batch, block_hash, rcpt_bytes)
                    .map_err(|_| "failed to stage DHARA PoF receipt in RocksDB batch")?;
            }
            let persisted = self.build_persisted_runtime();
            store
                .save_runtime_batch(batch, &persisted)
                .map_err(|_| "failed to stage DHARA PoF runtime in RocksDB batch")?;
            if let Some(cp) = self.export_sync_wave_checkpoint() {
                store
                    .save_sync_wave_checkpoint_batch(batch, &cp)
                    .map_err(|_| "failed to stage SyncWave PoF checkpoint in RocksDB batch")?;
            }
        }
        Ok(&self.last_receipt.as_ref().unwrap().1)
    }

    fn build_persisted_runtime(&self) -> PersistedPoseRuntime {
        PersistedPoseRuntime {
            step_max_changes: self.engine.step_max_changes,
            last_block_hash: self.last_block_hash,
            last_daa_score: self.last_daa_score,
            blocks_proved: self.blocks_proved,
            next_index: self.engine.next_index,
            spk_entries: self
                .engine
                .spk_to_index
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect(),
            snapshots: self
                .engine
                .snapshots
                .iter()
                .map(|(&k, &v)| (k, v))
                .collect(),
            prover_acc_bytes: self.engine.prover.export_accumulator(),
            verifier_acc_bytes: self.verifier.export_accumulator(),
            pof_root: self.engine.root_bytes(),
        }
    }

    pub fn export_sync_wave_checkpoint(&self) -> Option<SyncWavePoseCheckpoint> {
        let verifier_acc_bytes = self.verifier.export_accumulator()?;
        Some(SyncWavePoseCheckpoint {
            block_hash: self.last_block_hash,
            pof_root: self.engine.root_bytes(),
            daa_score: self.last_daa_score,
            step_max_changes: self.engine.step_max_changes,
            verifier_acc_bytes,
        })
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        self.engine.root_bytes()
    }

    pub fn last_receipt(&self) -> Option<(Hash, PofBlockReceipt)> {
        self.last_receipt.clone()
    }

    pub fn blocks_proved(&self) -> u64 {
        self.blocks_proved
    }

    /// Returns `Ok(true)` when cryptographically verified against the local accumulator,
    /// `Ok(false)` when structurally valid but rooted at a different state (must not be stored/relayed).
    pub fn verify_peer_receipt(&mut self, receipt: &PofBlockReceipt) -> Result<bool, &'static str> {
        if self.verifier.current_root() == receipt.parent_root {
            self.verifier.verify_block_receipt(receipt)?;
            Ok(true)
        } else {
            validate_receipt_structure(receipt)?;
            Ok(false)
        }
    }
}


/// Non-blocking async wrapper around `DharaPoseRuntime`.
/// `virtual_processor` enqueues via `try_send` (0ms hot-path stall) while a dedicated
/// background thread proves, verifies, and commits RocksDB batches independently.
pub const DEFAULT_POSE_CHANNEL_CAP: usize = 512;

#[derive(Clone)]
struct PoseJob {
    block_hash: Hash,
    daa_score: u64,
    changes: Vec<(ScriptPublicKey, AccountState)>,
}

struct SharedPoseState {
    peer_verifier: PofChainVerifier,
    verify_only: bool,
    last_receipt: Option<(Hash, PofBlockReceipt)>,
    last_checkpoint: Option<SyncWavePoseCheckpoint>,
    pof_root: [u8; 32],
    blocks_proved: u64,
}

pub struct AsyncDharaPoseRuntime {
    tx: std::sync::mpsc::SyncSender<PoseJob>,
    shared: Arc<std::sync::Mutex<SharedPoseState>>,
}

impl AsyncDharaPoseRuntime {
    pub fn open_or_new(db: Arc<DB>, step_max_changes: usize) -> Self {
        let mut rt = DharaPoseRuntime::open_or_new(Arc::clone(&db), step_max_changes);
        if rt.blocks_proved() > 0 {
            if let Some(ref store) = rt.store {
                if store.get_active_sync_wave_checkpoint().ok().flatten().is_none() {
                    if let Some(cp) = rt.export_sync_wave_checkpoint() {
                        let _ = store.save_sync_wave_checkpoint(&cp);
                    }
                }
            }
        }

        let mut peer_verifier = PofChainVerifier::new(step_max_changes);
        if let Some(v_bytes) = rt.verifier.export_accumulator() {
            let _ = peer_verifier.verifier.import_accumulator(&v_bytes);
        }
        peer_verifier.expected_root = rt.root_bytes();

        let shared = Arc::new(std::sync::Mutex::new(SharedPoseState {
            peer_verifier,
            verify_only: false,
            last_receipt: rt.last_receipt(),
            last_checkpoint: rt.export_sync_wave_checkpoint(),
            pof_root: rt.root_bytes(),
            blocks_proved: rt.blocks_proved(),
        }));

        let (tx, rx) = std::sync::mpsc::sync_channel::<PoseJob>(DEFAULT_POSE_CHANNEL_CAP);
        let shared_worker = Arc::clone(&shared);
        let db_worker = Arc::clone(&db);

        let pof_threads: usize = std::env::var("SAHYADRI_DHARA_POF_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| (n.get() / 2).clamp(1, 4))
                    .unwrap_or(2)
            });
        let pof_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(pof_threads)
            .thread_name(|i| format!("dhara-pof-rayon-{i}"))
            .build()
            .expect("failed to build dedicated DHARA PoF rayon pool");

        std::thread::Builder::new()
            .name("dhara-pof-worker".to_string())
            .spawn(move || {
                let mut last_sweep = std::time::Instant::now() - RECEIPT_SWEEP_INTERVAL;
                let mut recent_checkpoints: std::collections::VecDeque<(Hash, Vec<Hash>)> = rt
                    .store
                    .as_ref()
                    .and_then(|s| s.load_or_rebuild_checkpoint_index().ok())
                    .unwrap_or_default()
                    .into();
                loop {
                    let job = match rx.recv_timeout(RECEIPT_SWEEP_INTERVAL) {
                        Ok(job) => Some(job),
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => None,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    };
                    if last_sweep.elapsed() >= RECEIPT_SWEEP_INTERVAL {
                        last_sweep = std::time::Instant::now();
                        if let Some(ref store) = rt.store {
                            match store.prune_expired_receipts() {
                                Ok(0) => {}
                                Ok(n) => log::debug!("DHARA PoF: pruned {} expired receipts", n),
                                Err(e) => log::warn!("DHARA PoF: receipt prune failed: {:?}", e),
                            }
                        }
                    }
                    let Some(first_job) = job else { continue };
                    if shared_worker.lock().map(|st| st.verify_only).unwrap_or(false) {
                        continue;
                    }
                    let batch_window_ms: u64 = std::env::var("SAHYADRI_DHARA_BATCH_MS")
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok())
                        .unwrap_or(if cfg!(test) { 0 } else { DEFAULT_BATCH_FLUSH_WINDOW_MS });
                    let batch_deadline =
                        std::time::Instant::now() + std::time::Duration::from_millis(batch_window_ms);
                    let mut batch_jobs: Vec<PoseJob> = Vec::with_capacity(MAX_ADAPTIVE_BATCH_BLOCKS);
                    let mut candidate_jobs = vec![first_job];
                    while candidate_jobs.len() < MAX_ADAPTIVE_BATCH_BLOCKS {
                        match rx.try_recv() {
                            Ok(next_job) => candidate_jobs.push(next_job),
                            Err(std::sync::mpsc::TryRecvError::Empty) => {
                                let Some(rem) =
                                    batch_deadline.checked_duration_since(std::time::Instant::now())
                                else {
                                    break;
                                };
                                if rem.is_zero() {
                                    break;
                                }
                                match rx.recv_timeout(rem) {
                                    Ok(next_job) => candidate_jobs.push(next_job),
                                    Err(_) => break,
                                }
                            }
                            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
                        }
                    }
                    for cand in candidate_jobs {
                        if cand.block_hash == rt.last_block_hash
                            || batch_jobs.iter().any(|j| j.block_hash == cand.block_hash)
                        {
                            continue;
                        }
                        if let Some(ref store) = rt.store {
                            if store.get_receipt(cand.block_hash).ok().flatten().is_some() {
                                continue;
                            }
                        }
                        batch_jobs.push(cand);
                    }
                    if batch_jobs.is_empty() {
                        continue;
                    }
                    let batch_len = batch_jobs.len();
                    let batch_hashes: Vec<Hash> = batch_jobs.iter().map(|j| j.block_hash).collect();
                    let job = batch_jobs.last().unwrap().clone();
                    let batch_inputs: Vec<(u64, Vec<(ScriptPublicKey, AccountState)>)> =
                        batch_jobs.into_iter().map(|j| (j.daa_score, j.changes)).collect();

                    let t_total = std::time::Instant::now();
                    let t_prove = std::time::Instant::now();
                    let receipt = match pof_pool.install(|| rt.engine.apply_and_prove_batch(&batch_inputs)) {
                        Ok(r) => r,
                        Err(e) => {
                            log::error!("DHARA PoF (async): prove failed for {} (batch={}): {}; reloading runtime from DB", job.block_hash, batch_len, e);
                            rt = DharaPoseRuntime::open_or_new(Arc::clone(&db_worker), step_max_changes);
                            continue;
                        }
                    };
                    let prove_ms = t_prove.elapsed().as_secs_f64() * 1000.0;

                    let t_verify = std::time::Instant::now();
                    if let Err(e) = pof_pool.install(|| rt.verifier.verify_block_receipt(&receipt)) {
                        log::error!("DHARA PoF (async): verify failed for {} (batch={}): {}; reloading runtime from DB", job.block_hash, batch_len, e);
                        rt = DharaPoseRuntime::open_or_new(Arc::clone(&db_worker), step_max_changes);
                        continue;
                    }
                    let verify_ms = t_verify.elapsed().as_secs_f64() * 1000.0;

                    rt.blocks_proved += batch_len as u64;
                    rt.last_block_hash = job.block_hash;
                    rt.last_daa_score = job.daa_score;
                    let steps = receipt.steps.len();
                    let wire_bytes: usize = receipt
                        .batch_proof
                        .as_ref()
                        .map(|b| b.len())
                        .unwrap_or_else(|| receipt.steps.iter().map(|s| s.proof_bytes.len()).sum());
                    let new_root = receipt.new_root;
                    rt.last_receipt = Some((job.block_hash, receipt));

                    let t_persist = std::time::Instant::now();
                    let mut batch = WriteBatch::default();
                    let mut persist_ok = true;
                    if let Some(ref store) = rt.store {
                        if let Some((_, ref rcpt)) = rt.last_receipt {
                            if let Ok(rcpt_bytes) = rcpt.to_bytes() {
                                if store.save_receipt_batch(&mut batch, job.block_hash, rcpt_bytes).is_err() {
                                    persist_ok = false;
                                } else {
                                    for &bh in &batch_hashes {
                                        if bh != job.block_hash
                                            && store.save_receipt_alias_batch(&mut batch, bh, job.block_hash).is_err()
                                        {
                                            persist_ok = false;
                                        }
                                    }
                                }
                            }
                        }
                        let persisted = rt.build_persisted_runtime();
                        if store.save_runtime_batch(&mut batch, &persisted).is_err() {
                            persist_ok = false;
                        }
                        if let Some(cp) = rt.export_sync_wave_checkpoint() {
                            if store.save_sync_wave_checkpoint_batch(&mut batch, &cp).is_err() {
                                persist_ok = false;
                            } else {
                                let mut alias_members = Vec::new();
                                for &bh in &batch_hashes {
                                    if bh != cp.block_hash {
                                        if store.save_checkpoint_alias_batch(&mut batch, bh, cp.block_hash).is_err() {
                                            persist_ok = false;
                                        } else {
                                            alias_members.push(bh);
                                        }
                                    }
                                }
                                recent_checkpoints.push_back((cp.block_hash, alias_members));
                                while recent_checkpoints.len() > MAX_RETAINED_CHECKPOINTS {
                                    if let Some((old_hash, old_members)) = recent_checkpoints.pop_front() {
                                        let _ = store.delete_sync_wave_checkpoint_batch(&mut batch, old_hash);
                                        for m in old_members {
                                            let _ = store.delete_sync_wave_checkpoint_batch(&mut batch, m);
                                        }
                                    }
                                }
                                let index_snapshot: Vec<(Hash, Vec<Hash>)> = recent_checkpoints.iter().cloned().collect();
                                if store.save_checkpoint_index_batch(&mut batch, &index_snapshot).is_err() {
                                    persist_ok = false;
                                }
                            }
                        }
                    }

                    // Hold shared_worker lock across verify_only check, DB write, and state update
                    // so import_sync_wave_checkpoint cannot race with an in-flight proof persist.
                    let persist_ms = {
                        let Ok(mut st) = shared_worker.lock() else {
                            log::error!("DHARA PoF (async): shared state poisoned for {}", job.block_hash);
                            continue;
                        };
                        if st.verify_only {
                            log::info!(
                                "DHARA PoF (async): dropping in-flight proof for {} (verify-only mode active)",
                                job.block_hash
                            );
                            continue;
                        }
                        if !persist_ok || db_worker.write(batch).is_err() {
                            log::error!("DHARA PoF (async): RocksDB persist failed for {}", job.block_hash);
                            continue;
                        }
                        let ms = t_persist.elapsed().as_secs_f64() * 1000.0;
                        st.last_receipt = rt.last_receipt();
                        st.last_checkpoint = rt.export_sync_wave_checkpoint();
                        st.pof_root = rt.root_bytes();
                        st.blocks_proved = rt.blocks_proved();
                        st.peer_verifier.expected_root = rt.root_bytes();
                        if let Some(v_bytes) = rt.verifier.export_accumulator() {
                            let _ = st.peer_verifier.verifier.import_accumulator(&v_bytes);
                        }
                        ms
                    };
                    log::info!(
                        "DHARA PoF (async): block {} daa={} steps={} wire={:.1}KB total={:.1}ms (prove={:.1}ms verify={:.1}ms persist={:.1}ms) root={}",
                        job.block_hash,
                        job.daa_score,
                        steps,
                        wire_bytes as f64 / 1024.0,
                        t_total.elapsed().as_secs_f64() * 1000.0,
                        prove_ms,
                        verify_ms,
                        persist_ms,
                        faster_hex::hex_string(&new_root),
                    );
                }
            })
            .expect("failed to spawn dhara-pof-worker thread");

        Self { tx, shared }
    }

    pub fn enqueue_block(
        &self,
        block_hash: Hash,
        daa_score: u64,
        changes: Vec<(ScriptPublicKey, AccountState)>,
    ) -> Result<(), &'static str> {
        if self.is_verify_only() {
            return Ok(());
        }
        self.tx
            .try_send(PoseJob { block_hash, daa_score, changes })
            .map_err(|_| "DHARA PoF async queue full or disconnected")
    }

    pub fn export_sync_wave_checkpoint(&self) -> Option<SyncWavePoseCheckpoint> {
        self.shared.lock().ok().and_then(|s| s.last_checkpoint.clone())
    }

    /// Returns true when the runtime was bootstrapped from a SyncWave checkpoint
    /// and therefore only verifies peer receipts without generating local proofs.
    pub fn is_verify_only(&self) -> bool {
        self.shared.lock().map(|s| s.verify_only).unwrap_or(false)
    }

    /// Restores the peer verifier and active checkpoint from a verified SyncWave snapshot,
    /// switching the async prover worker into verify-only mode so stale prover state
    /// can never overwrite the imported checkpoint.
    pub fn import_sync_wave_checkpoint(&self, cp: &SyncWavePoseCheckpoint) -> Result<(), &'static str> {
        let verified = PofChainVerifier::from_sync_wave_checkpoint(cp)?;
        let mut st = self.shared.lock().map_err(|_| "DHARA PoF shared state poisoned")?;
        st.verify_only = true;
        st.peer_verifier = verified;
        st.last_checkpoint = Some(cp.clone());
        st.pof_root = cp.pof_root;
        Ok(())
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        self.shared.lock().map(|s| s.pof_root).unwrap_or([0u8; 32])
    }

    pub fn last_receipt(&self) -> Option<(Hash, PofBlockReceipt)> {
        self.shared.lock().ok().and_then(|s| s.last_receipt.clone())
    }

    pub fn blocks_proved(&self) -> u64 {
        self.shared.lock().map(|s| s.blocks_proved).unwrap_or(0)
    }

    /// Returns `Ok(true)` when cryptographically verified against the local accumulator,
    /// `Ok(false)` when structurally valid but rooted at a different state (must not be stored/relayed).
    pub fn verify_peer_receipt(&mut self, receipt: &PofBlockReceipt) -> Result<bool, &'static str> {
        let mut st = self.shared.lock().map_err(|_| "DHARA PoF shared state poisoned")?;
        if st.peer_verifier.current_root() == receipt.parent_root {
            st.peer_verifier.verify_block_receipt(receipt)?;
            Ok(true)
        } else {
            validate_receipt_structure(receipt)?;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sahyadri_database::{create_temp_db, prelude::ConnBuilder};

    fn spk(seed: u8) -> ScriptPublicKey {
        ScriptPublicKey::from_vec(0, vec![seed; 20])
    }

    fn acct(balance: u64, saras_index: u64, bitmap: u64, sc: Option<[u8; 32]>) -> AccountState {
        AccountState {
            balance,
            recent_flashes: vec![],
            saras_index,
            saras_commitment: sc,
            saras_used_bitmap: bitmap,
            pending_rewards: vec![],
        }
    }

    #[test]
    fn test_consensus_pose_bridge_multi_block_and_chunking() {
        let mut engine = PofStateEngine::new(2);
        let mut verifier = PofChainVerifier::new(2);

        let b1_changes = vec![
            (spk(1), acct(1_000, 0, 0, Some([1u8; 32]))),
            (spk(2), acct(2_000, 0, 0, Some([2u8; 32]))),
            (spk(3), acct(500, 0, 0, None)),
        ];
        let r1 = engine.apply_and_prove_block(1, &b1_changes).expect("block 1 prove failed");
        assert_eq!(r1.steps.len(), 2);
        assert_eq!(r1.supply_delta, 3_500);
        verifier.verify_block_receipt(&r1).expect("block 1 verify failed");
        assert_eq!(verifier.current_root(), engine.root_bytes());

        let b2_changes = vec![
            (spk(1), acct(700, 1, 1, Some([1u8; 32]))),
            (spk(2), acct(2_300, 0, 0, Some([2u8; 32]))),
        ];
        let r2 = engine.apply_and_prove_block(2, &b2_changes).expect("block 2 prove failed");
        assert_eq!(r2.steps.len(), 1);
        assert_eq!(r2.supply_delta, 0);

        let mut forged_header = r2.clone();
        forged_header.new_root[0] ^= 1;
        assert!(verifier.verify_block_receipt(&forged_header).is_err());

        let mut forged_step = r2.clone();
        forged_step.steps[0].new_root[0] ^= 1;
        forged_step.new_root[0] ^= 1;
        assert!(verifier.verify_block_receipt(&forged_step).is_err());

        verifier.verify_block_receipt(&r2).expect("block 2 verify failed");
        assert_eq!(verifier.current_root(), engine.root_bytes());
    }

    #[test]
    fn test_batch_receipt_aliases_cover_all_blocks_and_prune() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbPoseStore::new(db.clone(), CachePolicy::Empty);
        let hashes: Vec<Hash> = (10u64..15).map(Hash::from).collect();
        let tip = *hashes.last().unwrap();
        let payload = vec![0xABu8; 4096];

        let mut batch = WriteBatch::default();
        store.save_receipt_batch(&mut batch, tip, payload.clone()).unwrap();
        for &h in &hashes[..hashes.len() - 1] {
            store.save_receipt_alias_batch(&mut batch, h, tip).unwrap();
        }
        db.write(batch).unwrap();

        // Every block in the batch resolves to the exact tip receipt, while non-tip rows are 40B pointers.
        for &h in &hashes {
            assert_eq!(store.get_receipt(h).unwrap().as_deref(), Some(payload.as_slice()));
            let raw = store.receipts.read(h).unwrap();
            if h == tip {
                assert_eq!(raw.bytes.len(), payload.len());
            } else {
                assert_eq!(raw.bytes.len(), 40);
            }
        }

        // Backdate all 5 records past retention and confirm a single prune removes tip + all aliases.
        let expired_ts = now_ms() - RECEIPT_RETENTION_MS - 1;
        for &h in &hashes {
            let mut rec = store.receipts.read(h).unwrap();
            rec.saved_ms = expired_ts;
            store.receipts.write(DirectDbWriter::new(&db), h, rec).unwrap();
        }
        for &h in &hashes {
            assert_eq!(store.get_receipt(h).unwrap(), None);
        }
        assert_eq!(store.prune_expired_receipts().unwrap(), hashes.len());
    }

    #[test]
    fn expired_receipts_are_hidden_and_pruned() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let store = DbPoseStore::new(db.clone(), CachePolicy::Empty);
        let fresh = Hash::from(1u64);
        let stale = Hash::from(2u64);

        store.save_receipt(fresh, vec![1, 2, 3]).unwrap();
        store
            .receipts
            .write(
                DirectDbWriter::new(&db),
                stale,
                ReceiptRecord { saved_ms: now_ms() - RECEIPT_RETENTION_MS - 1, bytes: vec![9] },
            )
            .unwrap();

        assert_eq!(store.get_receipt(fresh).unwrap(), Some(vec![1, 2, 3]));
        assert_eq!(store.get_receipt(stale).unwrap(), None);

        assert_eq!(store.prune_expired_receipts().unwrap(), 1);
        assert!(!store.receipts.has(stale).unwrap());
        assert!(store.receipts.has(fresh).unwrap());
        assert_eq!(store.prune_expired_receipts().unwrap(), 0);
    }

    #[test]
    fn test_rocksdb_restart_recovery_and_sync_wave_pruning_checkpoint() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));

        let b1_hash = Hash::from(101u64);
        let b2_hash = Hash::from(102u64);
        let b3_hash = Hash::from(103u64);
        let b4_hash = Hash::from(104u64);

        let root_after_b2;
        {
            let mut rt = DharaPoseRuntime::open_or_new(db.clone(), 2);
            let mut batch1 = WriteBatch::default();
            rt.on_block_committed_with_batch(
                &mut batch1,
                b1_hash,
                1,
                &[(spk(1), acct(1_000, 0, 0, Some([1u8; 32])))],
            )
            .expect("b1 failed");
            db.write(batch1).expect("db write b1 failed");

            let mut batch2 = WriteBatch::default();
            rt.on_block_committed_with_batch(
                &mut batch2,
                b2_hash,
                2,
                &[
                    (spk(1), acct(800, 1, 1, Some([1u8; 32]))),
                    (spk(2), acct(200, 0, 0, Some([2u8; 32]))),
                ],
            )
            .expect("b2 failed");
            db.write(batch2).expect("db write b2 failed");
            root_after_b2 = rt.root_bytes();
            assert_eq!(rt.blocks_proved(), 2);
        }

        // Simulate full node restart from RocksDB (zero genesis replay)
        let mut restarted = DharaPoseRuntime::open_or_new(db.clone(), 2);
        assert_eq!(restarted.root_bytes(), root_after_b2);
        assert_eq!(restarted.blocks_proved(), 2);

        let mut batch3 = WriteBatch::default();
        restarted
            .on_block_committed_with_batch(
                &mut batch3,
                b3_hash,
                3,
                &[(spk(2), acct(350, 0, 0, Some([2u8; 32])))],
            )
            .expect("b3 after restart failed");
        db.write(batch3).expect("db write b3 failed");

        // Pin Block 3 as SyncWave / Pruning checkpoint
        let pof_store = DbPoseStore::new(db.clone(), CachePolicy::Empty);
        assert!(pof_store.pin_pruning_checkpoint(b3_hash).expect("pin failed"));
        let cp = pof_store
            .get_active_sync_wave_checkpoint()
            .expect("read active cp")
            .expect("active cp must exist");
        assert_eq!(cp.block_hash, b3_hash);
        assert_eq!(cp.pof_root, restarted.root_bytes());

        // Cold pruned peer loads SyncWave checkpoint and verifies Block 4 via P2P bincode wire
        let mut pruned_peer =
            PofChainVerifier::from_sync_wave_checkpoint(&cp).expect("pruned peer init failed");

        let mut batch4 = WriteBatch::default();
        let r4 = restarted
            .on_block_committed_with_batch(
                &mut batch4,
                b4_hash,
                4,
                &[(spk(3), acct(500, 0, 0, None))],
            )
            .expect("b4 failed")
            .clone();
        db.write(batch4).expect("db write b4 failed");

        let wire = r4.to_bytes().expect("p2p receipt encode failed");
        let decoded = PofBlockReceipt::from_bytes(&wire).expect("p2p receipt decode failed");
        pruned_peer
            .verify_block_receipt(&decoded)
            .expect("pruned peer failed to verify Block 4");
        assert_eq!(pruned_peer.current_root(), restarted.root_bytes());
    }

    #[test]
    fn test_sync_wave_import_verify_only_and_peer_receipt() {
        let dir_a = std::env::temp_dir().join(format!("dhara_pof_vo_a_{}", std::process::id()));
        let dir_b = std::env::temp_dir().join(format!("dhara_pof_vo_b_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);

        let db_a = sahyadri_database::prelude::ConnBuilder::default()
            .with_db_path(dir_a.clone())
            .with_files_limit(10)
            .build()
            .expect("open db_a");
        let db_b = sahyadri_database::prelude::ConnBuilder::default()
            .with_db_path(dir_b.clone())
            .with_files_limit(10)
            .build()
            .expect("open db_b");

        // Node A proves block 1 and exports a SyncWave checkpoint
        let mut node_a = DharaPoseRuntime::open_or_new(db_a, 4);
        let spk = ScriptPublicKey::from_vec(0, vec![0x11; 32]);
        let b1_hash = Hash::from_bytes([1u8; 32]);
        let b1_changes = vec![(spk.clone(), AccountState::new(1_000))];
        node_a.on_block_committed(b1_hash, 1, &b1_changes).expect("node_a block 1 prove");
        let cp = node_a.export_sync_wave_checkpoint().expect("node_a checkpoint");

        // Node B (async runtime) imports the SyncWave checkpoint -> enters verify-only mode
        let mut node_b = AsyncDharaPoseRuntime::open_or_new(db_b, 4);
        assert!(!node_b.is_verify_only());
        node_b.import_sync_wave_checkpoint(&cp).expect("node_b import checkpoint");
        assert!(node_b.is_verify_only());
        assert_eq!(node_b.root_bytes(), cp.pof_root);

        // Enqueuing a local block on Node B must be a no-op and never overwrite imported root
        let dummy_hash = Hash::from_bytes([9u8; 32]);
        node_b.enqueue_block(dummy_hash, 2, b1_changes.clone()).expect("enqueue no-op");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(node_b.root_bytes(), cp.pof_root);
        assert_eq!(node_b.blocks_proved(), 0);

        // Node A proves block 2 -> Node B cryptographically verifies Node A's peer receipt
        let b2_hash = Hash::from_bytes([2u8; 32]);
        let b2_changes = vec![(spk, AccountState::new(2_500))];
        let r2 = node_a.on_block_committed(b2_hash, 2, &b2_changes).expect("node_a block 2 prove").clone();
        assert_eq!(node_b.verify_peer_receipt(&r2).expect("node_b verify peer receipt"), true);

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }


    #[test]
    fn test_adaptive_batch_12_blocks_prove_and_verify() {
        let mut engine = PofStateEngine::new(4);
        let mut verifier = PofChainVerifier::new(4);

        let mut blocks = Vec::with_capacity(12);
        for i in 1u64..=12 {
            let spk = ScriptPublicKey::from_vec(0, vec![i as u8; 32]);
            blocks.push((i, vec![(spk, AccountState::new(i * 100))]));
        }

        let receipt = engine.apply_and_prove_batch(&blocks).expect("12-block batch prove");
        assert!(receipt.batch_proof.is_some());
        assert_eq!(receipt.steps.len(), 12);
        assert_eq!(receipt.daa_score, 12);

        let wire = receipt.to_bytes().expect("serialize batch receipt");
        let decoded = PofBlockReceipt::from_bytes(&wire).expect("deserialize batch receipt");
        verifier.verify_block_receipt(&decoded).expect("verify 12-block batch receipt");
        assert_eq!(verifier.current_root(), engine.root_bytes());
    }

    #[test]
    #[ignore]
    fn test_async_burst_drain_48_96_144_and_all_receipts() {
        for &count in &[48usize, 96, 144] {
            let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(20));
            let rt = AsyncDharaPoseRuntime::open_or_new(db.clone(), 4);
            let store = DbPoseStore::new(db.clone(), CachePolicy::Empty);

            let t0 = std::time::Instant::now();
            let mut hashes = Vec::with_capacity(count);
            for i in 1..=count {
                let h = Hash::from((count as u64) * 1000 + i as u64);
                let spk = ScriptPublicKey::from_vec(0, vec![(i & 0xff) as u8; 32]);
                rt.enqueue_block(h, i as u64, vec![(spk, AccountState::new((i as u64) * 100))])
                    .expect("enqueue_block must not drop under burst");
                hashes.push(h);
            }

            let last_hash = *hashes.last().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
            while store.get_receipt(last_hash).unwrap().is_none() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "timed out waiting for burst drain of {count} blocks"
                );
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            let elapsed = t0.elapsed().as_secs_f64();

            let mut full_rows = 0usize;
            let mut alias_rows = 0usize;
            let mut total_disk_bytes = 0usize;
            for &h in &hashes {
                let resolved = store
                    .get_receipt(h)
                    .unwrap()
                    .unwrap_or_else(|| panic!("missing receipt for block {h} in burst={count}"));
                let decoded = PofBlockReceipt::from_bytes(&resolved).expect("valid receipt bytes");
                assert!(decoded.batch_proof.is_some());

                let raw = store.receipts.read(h).unwrap();
                total_disk_bytes += raw.bytes.len();
                if raw.bytes.len() == 40 && &raw.bytes[..8] == RECEIPT_ALIAS_MAGIC {
                    alias_rows += 1;
                } else {
                    full_rows += 1;
                }
            }

            let bps = count as f64 / elapsed;
            let kb_per_blk = (total_disk_bytes as f64 / 1024.0) / count as f64;
            println!(
                "BURST={count:3} | drain={elapsed:5.2}s | rate={bps:5.1} BPS | full={full_rows} alias={alias_rows} | disk={:.1}KB ({kb_per_blk:.1} KB/blk)",
                total_disk_bytes as f64 / 1024.0
            );
        }
    }


    #[test]
    fn test_sync_wave_mid_batch_fallback_restart_rebuild_and_export_load() {
        let (_lt, db) = sahyadri_database::create_temp_db!(
            sahyadri_database::prelude::ConnBuilder::default().with_files_limit(64)
        );
        let store = DbPoseStore::new(Arc::clone(&db), CachePolicy::Empty);

        // 1. Prove a 2-block chain synchronously and write a mid-batch checkpoint alias
        let mut rt = DharaPoseRuntime::open_or_new(Arc::clone(&db), 8);
        let spk1 = ScriptPublicKey::from_vec(0, vec![0xA1; 33]);
        let spk2 = ScriptPublicKey::from_vec(0, vec![0xA2; 33]);
        let b1 = Hash::from_bytes([0x11; 32]);
        let b2_tip = Hash::from_bytes([0x22; 32]);

        let mut wb1 = WriteBatch::default();
        rt.on_block_committed_with_batch(
            &mut wb1,
            b2_tip,
            10,
            &[
                (spk1.clone(), AccountState::new(100)),
                (spk2.clone(), AccountState::new(200)),
            ],
        )
        .expect("prove batch tip");
        // Alias mid-batch member b1 -> b2_tip
        store.save_checkpoint_alias_batch(&mut wb1, b1, b2_tip).expect("save alias");
        db.write(wb1).expect("commit wb1");

        // Gap 1: mid-batch lookup & pin_pruning_checkpoint resolve to b2_tip
        let cp_from_mid = store.get_sync_wave_checkpoint(b1).expect("mid read").expect("mid alias hit");
        assert_eq!(cp_from_mid.block_hash, b2_tip);
        assert!(store.pin_pruning_checkpoint(b1).expect("pin mid"));

        // Gap 2: delete checkpoint index + active key, then verify rebuild & restart recovery
        let mut wb_del = WriteBatch::default();
        let _ = store.delete_sync_wave_checkpoint_batch(&mut wb_del, DbPoseStore::active_sync_wave_key());
        let _ = store.delete_sync_wave_checkpoint_batch(&mut wb_del, DbPoseStore::checkpoint_index_key());
        db.write(wb_del).expect("clear active+index");

        let rebuilt = store.load_or_rebuild_checkpoint_index().expect("rebuild index");
        assert_eq!(rebuilt.len(), 1);
        assert_eq!(rebuilt[0].0, b2_tip);
        assert_eq!(rebuilt[0].1, vec![b1]);

        let restarted = AsyncDharaPoseRuntime::open_or_new(Arc::clone(&db), 8);
        assert!(store.get_active_sync_wave_checkpoint().expect("active read").is_some());
        let exported_cp = restarted.export_sync_wave_checkpoint().expect("export after restart");
        assert_eq!(exported_cp.block_hash, b2_tip);

        // Gap 3: full wire export -> deserialize -> verify -> load on fresh node + follow-up receipt
        let wire = bincode::serialize(&exported_cp).expect("serialize wire");
        let decoded_cp: SyncWavePoseCheckpoint = bincode::deserialize(&wire).expect("deserialize wire");
        assert_eq!(decoded_cp.block_hash, b2_tip);

        let (_lt2, db2) = sahyadri_database::create_temp_db!(
            sahyadri_database::prelude::ConnBuilder::default().with_files_limit(64)
        );
        let mut fresh_node = AsyncDharaPoseRuntime::open_or_new(db2, 8);
        fresh_node.import_sync_wave_checkpoint(&decoded_cp).expect("import verified checkpoint");
        assert!(fresh_node.is_verify_only());
        assert_eq!(fresh_node.root_bytes(), decoded_cp.pof_root);

        // Prove next block on source runtime and verify receipt on the SyncWave-bootstrapped node
        let b3 = Hash::from_bytes([0x33; 32]);
        let next_rcpt = rt
            .on_block_committed(b3, 11, &[(spk1, AccountState::new(150))])
            .expect("prove b3")
            .clone();
        assert_eq!(fresh_node.verify_peer_receipt(&next_rcpt), Ok(true));
    }
}
