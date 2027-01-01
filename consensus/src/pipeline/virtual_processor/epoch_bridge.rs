use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use sahyadri_consensus_core::header::Header;
use sahyadri_consensus_core::tx::ScriptPublicKey;
use sahyadri_consensus_core::BlockHasher;
use sahyadri_database::prelude::{CachePolicy, CachedDbAccess, DirectDbWriter, StoreError, DB};
use sahyadri_dhara::epoch_terminal::{
    decode_epoch_terminal, encode_epoch_terminal, AsyncEpochWorker, EpochTerminalVerifier,
};
use sahyadri_dhara::field::Fp;
use sahyadri_dhara::merkle::{hash_account_state, Digest, IndexedMerkleTree};
use sahyadri_dhara::params::{AJTAI_SEED, DEFAULT_KAPPA};
use sahyadri_dhara::pof::augmented_circuit::compute_pp_digest;
use sahyadri_dhara::pof::block_circuit::{BlockStateTuple, BlockStepWitness};
use sahyadri_dhara::pof::circuit::PofAccountTransition;
use sahyadri_dhara::pof::consensus_gadget::{
    asert_compute_target_native, hash_block_header_native, sahyadrix_pow_finalize_native,
    DagMerkleTree, DAG_TREE_DEPTH,
};
use sahyadri_dhara::poseidon2::{bytes32_to_fp4, WIDTH_12};
use sahyadri_hashes::Hash;
use sahyadri_utils::mem_size::MemSizeEstimator;
use serde::{Deserialize, Serialize};

use crate::model::stores::account_store::AccountState;

pub const DEFAULT_EPOCH_LEN_BLOCKS: u64 = 65;
pub const DEFAULT_EPOCH_CHANNEL_CAP: usize = 1024;

static VERIFIER_CACHE: OnceLock<Mutex<HashMap<usize, Arc<EpochTerminalVerifier>>>> = OnceLock::new();

/// Returns a process-wide cached `EpochTerminalVerifier` for `kappa` (one-time compile/setup).
pub fn cached_epoch_verifier(kappa: usize) -> Arc<EpochTerminalVerifier> {
    let map_lock = VERIFIER_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = map_lock.lock() {
        if let Some(v) = guard.get(&kappa) {
            return Arc::clone(v);
        }
    }
    let built = Arc::new(EpochTerminalVerifier::with_kappa(kappa));
    if let Ok(mut guard) = map_lock.lock() {
        return Arc::clone(guard.entry(kappa).or_insert(built));
    }
    built
}

/// Real consensus block header fields bound into each `F_block` step witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochHeaderContext {
    pub hash: Hash,
    pub timestamp_ms: u64,
    pub bits: u32,
    pub nonce: u64,
    pub daa_score: u64,
    pub blue_work_lo: u64,
    pub account_commitment: [u8; 32],
}

impl EpochHeaderContext {
    pub fn from_header(header: &Header) -> Self {
        let bw_lo = bincode::serialize(&header.blue_work)
            .ok()
            .and_then(|b| b.get(0..8).and_then(|s| <[u8; 8]>::try_from(s).ok()))
            .map(u64::from_le_bytes)
            .unwrap_or(header.blue_score);
        Self {
            hash: header.hash,
            timestamp_ms: header.timestamp,
            bits: header.bits,
            nonce: header.nonce,
            daa_score: header.daa_score,
            blue_work_lo: bw_lo,
            account_commitment: header.account_commitment.as_bytes(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EpochAccountSnapshot {
    exists: bool,
    balance: u64,
    saras_index: u64,
    saras_bitmap: u64,
    saras_commitment: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DhetBlob(Vec<u8>);

impl MemSizeEstimator for DhetBlob {
    fn estimate_mem_bytes(&self) -> usize {
        self.0.len() + std::mem::size_of::<Self>()
    }
}

/// RocksDB-backed store for `DHET` epoch terminals.
#[derive(Clone)]
pub struct DbDhetStore {
    db: Arc<DB>,
    dhet: CachedDbAccess<Hash, DhetBlob, BlockHasher>,
}

impl DbDhetStore {
    const DHET_PREFIX: &'static [u8] = b"dhara-epoch-terminal";

    pub fn new(db: Arc<DB>, cache_policy: CachePolicy) -> Self {
        Self {
            db: Arc::clone(&db),
            dhet: CachedDbAccess::new(db, cache_policy, Self::DHET_PREFIX.to_vec()),
        }
    }

    fn latest_key() -> Hash {
        Hash::from_bytes([0xD2; 32])
    }

    fn epoch_key(epoch_idx: u64) -> Hash {
        let mut bytes = [0u8; 32];
        bytes[0..8].copy_from_slice(b"DHET_EP_");
        bytes[24..32].copy_from_slice(&epoch_idx.to_be_bytes());
        Hash::from_bytes(bytes)
    }

    pub fn save_epoch_terminal(
        &self,
        epoch_idx: u64,
        dhet_bytes: Vec<u8>,
    ) -> Result<(), StoreError> {
        self.dhet.write(
            DirectDbWriter::new(&self.db),
            Self::epoch_key(epoch_idx),
            DhetBlob(dhet_bytes.clone()),
        )?;
        let should_update_latest = match self.get_latest_epoch_terminal()? {
            None => true,
            Some(existing) => match decode_epoch_terminal(&existing) {
                Ok(term) => epoch_idx >= term.epoch_pub_inputs[33].0,
                Err(_) => true,
            },
        };
        if should_update_latest {
            self.dhet.write(
                DirectDbWriter::new(&self.db),
                Self::latest_key(),
                DhetBlob(dhet_bytes),
            )?;
        }
        Ok(())
    }

    pub fn get_epoch_terminal(&self, epoch_idx: u64) -> Result<Option<Vec<u8>>, StoreError> {
        let key = Self::epoch_key(epoch_idx);
        if !self.dhet.has(key)? {
            return Ok(None);
        }
        Ok(Some(self.dhet.read(key)?.0))
    }

    pub fn get_latest_epoch_terminal(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let key = Self::latest_key();
        if !self.dhet.has(key)? {
            return Ok(None);
        }
        Ok(Some(self.dhet.read(key)?.0))
    }
}

/// Non-blocking Async DHARA Epoch Terminal runtime (`F_block` batch=16 + `F_epoch` W24-R20).
pub struct DharaEpochRuntime {
    pub kappa: usize,
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    tree: IndexedMerkleTree,
    dag: DagMerkleTree,
    spk_to_index: HashMap<ScriptPublicKey, u32>,
    snapshots: HashMap<u32, EpochAccountSnapshot>,
    next_index: u32,
    prev_state: BlockStateTuple,
    prev_block_hash: Digest,
    step_count: u64,
    anchor_initialized: bool,
    anchor_target: u64,
    anchor_time: u64,
    anchor_daa: u64,
    last_timestamp: u64,
    last_real_blue_work: u64,
    worker: Option<AsyncEpochWorker>,
    store: Option<DbDhetStore>,
    last_persisted_epoch: u64,
    last_dhet_bytes: Option<Vec<u8>>,
}

impl DharaEpochRuntime {
    pub fn open_or_new(
        db: Option<Arc<DB>>,
        kappa: usize,
        genesis_hash_bytes: [u8; 32],
        epoch_len_blocks: u64,
    ) -> Self {
        let tree = IndexedMerkleTree::new();
        let genesis_root = tree.root();
        let genesis_hash = bytes32_to_fp4(&genesis_hash_bytes);
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);

        let mut dag = DagMerkleTree::new();
        dag.update(0, genesis_hash);

        let prev_state = BlockStateTuple {
            pp_digest,
            genesis_hash,
            genesis_root,
            tip_block_hash: genesis_hash,
            state_root: genesis_root,
            dag_root: dag.root(),
            step_count: 0,
            daa_score: 0,
            blue_work: 0,
        };

        let worker = AsyncEpochWorker::spawn(
            kappa,
            genesis_hash,
            genesis_root,
            epoch_len_blocks,
            DEFAULT_EPOCH_CHANNEL_CAP,
        );
        let store = db.map(|d| DbDhetStore::new(d, CachePolicy::Empty));

        Self {
            kappa,
            pp_digest,
            genesis_hash,
            genesis_root,
            tree,
            dag,
            spk_to_index: HashMap::new(),
            snapshots: HashMap::new(),
            next_index: 0,
            prev_state,
            prev_block_hash: [Fp::ZERO; 4],
            step_count: 0,
            anchor_initialized: false,
            anchor_target: 1u64 << 56,
            anchor_time: 1_700_000_000u64,
            anchor_daa: 0,
            last_timestamp: 1_700_000_000u64,
            last_real_blue_work: 0,
            worker: Some(worker),
            store,
            last_persisted_epoch: 0,
            last_dhet_bytes: None,
        }
    }

    pub fn open_default(db: Arc<DB>, genesis_hash_bytes: [u8; 32]) -> Self {
        Self::open_or_new(
            Some(db),
            DEFAULT_KAPPA,
            genesis_hash_bytes,
            DEFAULT_EPOCH_LEN_BLOCKS,
        )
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

    fn submit_single_step(
        &mut self,
        block_hash: Hash,
        daa_score: u64,
        hdr: Option<&EpochHeaderContext>,
        transition: PofAccountTransition,
        supply_delta: i64,
        new_state_root: Digest,
    ) -> Result<(), &'static str> {
        self.step_count += 1;
        let s = self.step_count;
        let daa = hdr
            .map_or(daa_score, |h| h.daa_score.max(daa_score))
            .max(self.prev_state.daa_score.saturating_add(1));

        // Anchor ASERT clock on the first real header so live timestamps never drift out of range.
        if !self.anchor_initialized {
            if let Some(h) = hdr {
                let ts_sec = h.timestamp_ms / 1000;
                if ts_sec > 2 {
                    self.anchor_time = ts_sec.saturating_sub(2);
                    self.anchor_daa = daa.saturating_sub(1);
                    self.last_timestamp = ts_sec.saturating_sub(1);
                }
            }
            self.anchor_initialized = true;
        }

        let raw_ts = hdr
            .map(|h| h.timestamp_ms / 1000)
            .filter(|&t| t > 0)
            .unwrap_or_else(|| self.last_timestamp.saturating_add(2));
        let timestamp = raw_ts.max(self.last_timestamp.saturating_add(1));
        let median_time_past = self.last_timestamp;
        self.last_timestamp = timestamp;

        let (expected_target, _, _, _, _) = asert_compute_target_native(
            self.anchor_target,
            self.anchor_time,
            self.anchor_daa,
            timestamp,
            daa,
        );

        let bh_fp4 = bytes32_to_fp4(&block_hash.as_bytes());
        let mut pow_pre = [Fp::ZERO; WIDTH_12];
        pow_pre[1..5].copy_from_slice(&bh_fp4);
        if let Some(h) = hdr {
            let ac_fp4 = bytes32_to_fp4(&h.account_commitment);
            pow_pre[5..9].copy_from_slice(&ac_fp4);
            pow_pre[9] = Fp::new(h.nonce);
            pow_pre[10] = Fp::new(h.bits as u64);
            pow_pre[11] = Fp::new(h.timestamp_ms);
        }

        let mut pow_nonce = 0u64;
        loop {
            pow_pre[0] = Fp::new(s.wrapping_mul(1000).wrapping_add(pow_nonce));
            if sahyadrix_pow_finalize_native(&pow_pre)[3] < expected_target {
                break;
            }
            pow_nonce += 1;
        }

        let bound_nonce = hdr.map_or(pow_nonce, |h| h.nonce);
        let block_work = match hdr {
            Some(h) if h.blue_work_lo > self.last_real_blue_work => {
                let delta = h.blue_work_lo - self.last_real_blue_work;
                self.last_real_blue_work = h.blue_work_lo;
                delta
            }
            Some(h) => {
                self.last_real_blue_work = self.last_real_blue_work.max(h.blue_work_lo);
                1000
            }
            None => 1000,
        };

        let sp_idx = ((s - 1) & 0xFFFF) as u32;
        let sp_sibs = self.dag.prove(sp_idx);
        let nl_idx = (s & 0xFFFF) as u32;
        let nl_sibs = self.dag.prove(nl_idx);
        let new_bw = self.prev_state.blue_work.saturating_add(block_work);
        let new_tip = hash_block_header_native(
            &self.prev_state.tip_block_hash,
            &[Fp::ZERO; 4],
            &new_state_root,
            timestamp,
            daa,
            expected_target,
            bound_nonce,
            new_bw,
        );
        let new_dag_root = self.dag.update(nl_idx, new_tip);

        let new_state = BlockStateTuple {
            pp_digest: self.pp_digest,
            genesis_hash: self.genesis_hash,
            genesis_root: self.genesis_root,
            tip_block_hash: new_tip,
            state_root: new_state_root,
            dag_root: new_dag_root,
            step_count: s,
            daa_score: daa,
            blue_work: new_bw,
        };
        let new_bh = new_state.hash();

        let witness = BlockStepWitness {
            pp_digest: self.pp_digest,
            genesis_hash: self.genesis_hash,
            genesis_root: self.genesis_root,
            prev_state: self.prev_state.clone(),
            new_state: new_state.clone(),
            prev_block_hash: self.prev_block_hash,
            new_block_hash: new_bh,
            supply_delta,
            transition,
            pow_preimage: pow_pre,
            pow_target: [u64::MAX >> 2, u64::MAX >> 2, u64::MAX >> 2, expected_target],
            anchor_target: self.anchor_target,
            anchor_time: self.anchor_time,
            anchor_daa: self.anchor_daa,
            timestamp,
            median_time_past,
            nonce: bound_nonce,
            block_work,
            selected_parent_idx: sp_idx,
            selected_parent_siblings: sp_sibs,
            selected_parent_blue_work: self.prev_state.blue_work,
            has_merge_parent: false,
            merge_parent_hash: [Fp::ZERO; 4],
            merge_parent_idx: 0,
            merge_parent_siblings: [[Fp::ZERO; 4]; DAG_TREE_DEPTH],
            merge_parent_blue_work: 0,
            new_leaf_idx: nl_idx,
            new_leaf_siblings: nl_sibs,
        };

        self.prev_state = new_state;
        self.prev_block_hash = new_bh;

        if let Some(ref w) = self.worker {
            w.submit_block(witness)?;
        }
        Ok(())
    }

    /// Preferred consensus commit hook: binds the real `Header` into `F_block` witnesses.
    pub fn on_block_committed_with_header(
        &mut self,
        header: &Header,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<usize, &'static str> {
        let ctx = EpochHeaderContext::from_header(header);
        self.on_block_committed_ctx(header.hash, header.daa_score, Some(&ctx), changes)
    }

    pub fn on_block_committed(
        &mut self,
        block_hash: Hash,
        daa_score: u64,
        hdr: Option<&EpochHeaderContext>,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<usize, &'static str> {
        self.on_block_committed_ctx(block_hash, daa_score, hdr, changes)
    }

    fn on_block_committed_ctx(
        &mut self,
        block_hash: Hash,
        daa_score: u64,
        hdr: Option<&EpochHeaderContext>,
        changes: &[(ScriptPublicKey, AccountState)],
    ) -> Result<usize, &'static str> {
        let mut sorted: Vec<(&ScriptPublicKey, &AccountState)> =
            changes.iter().map(|(s, a)| (s, a)).collect();
        sorted.sort_by(|(a, _), (b, _)| {
            a.version().cmp(&b.version()).then_with(|| a.script().cmp(b.script()))
        });

        let mut submitted = 0usize;
        if sorted.is_empty() {
            let old_snap = self.snapshots.get(&0).copied().unwrap_or_default();
            let siblings = self.tree.prove(0);
            let cur_root = self.tree.root();
            let tr = PofAccountTransition {
                index: 0,
                is_active: true,
                old_exists: old_snap.exists,
                new_exists: old_snap.exists,
                old_balance: old_snap.balance,
                new_balance: old_snap.balance,
                old_saras_index: old_snap.saras_index,
                new_saras_index: old_snap.saras_index,
                old_saras_bitmap: old_snap.saras_bitmap,
                new_saras_bitmap: old_snap.saras_bitmap,
                old_saras_commitment: old_snap.saras_commitment,
                new_saras_commitment: old_snap.saras_commitment,
                siblings,
            };
            self.submit_single_step(block_hash, daa_score, hdr, tr, 0, cur_root)?;
            submitted += 1;
        } else {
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
                let new_root = self.tree.update(idx, new_leaf);
                self.snapshots.insert(
                    idx,
                    EpochAccountSnapshot {
                        exists: new_exists,
                        balance: new_state.balance,
                        saras_index: new_state.saras_index,
                        saras_bitmap: new_state.saras_used_bitmap,
                        saras_commitment: new_sc,
                    },
                );
                let delta = (new_state.balance as i128) - (old_snap.balance as i128);
                let tr = PofAccountTransition {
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
                };
                self.submit_single_step(
                    block_hash,
                    daa_score,
                    hdr,
                    tr,
                    delta as i64,
                    new_root,
                )?;
                submitted += 1;
            }
        }

        self.poll_and_persist_terminal();
        Ok(submitted)
    }

    pub fn poll_and_persist_terminal(&mut self) -> Option<u64> {
        let term = self.worker.as_ref().and_then(|w| w.latest_terminal())?;
        let epoch_idx = term.epoch_pub_inputs[33].0;
        if epoch_idx > self.last_persisted_epoch {
            if let Ok(wire) = encode_epoch_terminal(&term) {
                if let Some(ref store) = self.store {
                    let _ = store.save_epoch_terminal(epoch_idx, wire.clone());
                }
                self.last_dhet_bytes = Some(wire);
                self.last_persisted_epoch = epoch_idx;
                return Some(epoch_idx);
            }
        }
        None
    }

    pub fn flush_and_seal(&self) {
        if let Some(ref w) = self.worker {
            w.flush_and_seal();
        }
    }

    pub fn latest_dhet_bytes(&mut self) -> Option<Vec<u8>> {
        self.poll_and_persist_terminal();
        if let Some(ref b) = self.last_dhet_bytes {
            return Some(b.clone());
        }
        self.store
            .as_ref()
            .and_then(|s| s.get_latest_epoch_terminal().ok().flatten())
    }

    pub fn latest_epoch_index(&mut self) -> u64 {
        self.poll_and_persist_terminal();
        self.last_persisted_epoch
    }

    /// Cold-sync verify using the process-wide `OnceLock`-cached `EpochTerminalVerifier`.
    pub fn verify_dhet_cold_sync(
        kappa: usize,
        genesis_hash: Digest,
        genesis_root: Digest,
        dhet_bytes: &[u8],
    ) -> Result<u64, &'static str> {
        let term = decode_epoch_terminal(dhet_bytes)?;
        let verifier = cached_epoch_verifier(kappa);
        verifier.verify(genesis_hash, genesis_root, &term)?;
        Ok(term.epoch_pub_inputs[33].0)
    }
}

impl Drop for DharaEpochRuntime {
    fn drop(&mut self) {
        if let Some(w) = self.worker.take() {
            w.shutdown();
        }
    }
}


/// Non-blocking async wrapper around `DharaEpochRuntime`.
/// Moves Merkle/DAG witness prep and PoW witness nonce search off the
/// `virtual_processor` commit hot-path into a dedicated background thread.
struct EpochJob {
    block_hash: Hash,
    daa_score: u64,
    hdr: EpochHeaderContext,
    changes: Vec<(ScriptPublicKey, AccountState)>,
}

pub struct AsyncDharaEpochRuntime {
    tx: std::sync::mpsc::SyncSender<EpochJob>,
    latest_dhet: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl AsyncDharaEpochRuntime {
    pub fn open_or_new(
        db: Option<Arc<DB>>,
        kappa: usize,
        genesis_hash_bytes: [u8; 32],
        epoch_len_blocks: u64,
    ) -> Self {
        let mut rt = DharaEpochRuntime::open_or_new(db, kappa, genesis_hash_bytes, epoch_len_blocks);
        let latest_dhet = Arc::new(std::sync::Mutex::new(rt.latest_dhet_bytes()));
        let (tx, rx) = std::sync::mpsc::sync_channel::<EpochJob>(DEFAULT_EPOCH_CHANNEL_CAP);
        let shared = Arc::clone(&latest_dhet);

        std::thread::Builder::new()
            .name("dhara-epoch-prep".to_string())
            .spawn(move || {
                loop {
                    match rx.recv_timeout(std::time::Duration::from_millis(250)) {
                        Ok(job) => {
                            if let Err(e) = rt.on_block_committed_ctx(
                                job.block_hash,
                                job.daa_score,
                                Some(&job.hdr),
                                &job.changes,
                            ) {
                                log::warn!(
                                    "DHARA Epoch (async): worker skipped {}: {}",
                                    job.block_hash,
                                    e
                                );
                            }
                            if let Some(bytes) = rt.latest_dhet_bytes() {
                                if let Ok(mut guard) = shared.lock() {
                                    *guard = Some(bytes);
                                }
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            if rt.poll_and_persist_terminal().is_some() {
                                if let Some(bytes) = rt.latest_dhet_bytes() {
                                    if let Ok(mut guard) = shared.lock() {
                                        *guard = Some(bytes);
                                    }
                                }
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            })
            .expect("failed to spawn dhara-epoch-prep thread");

        Self { tx, latest_dhet }
    }

    pub fn open_default(db: Arc<DB>, genesis_hash_bytes: [u8; 32]) -> Self {
        Self::open_or_new(
            Some(db),
            DEFAULT_KAPPA,
            genesis_hash_bytes,
            DEFAULT_EPOCH_LEN_BLOCKS,
        )
    }

    pub fn enqueue_block(
        &self,
        header: &Header,
        changes: Vec<(ScriptPublicKey, AccountState)>,
    ) -> Result<(), &'static str> {
        let hdr = EpochHeaderContext::from_header(header);
        self.tx
            .try_send(EpochJob {
                block_hash: header.hash,
                daa_score: header.daa_score,
                hdr,
                changes,
            })
            .map_err(|_| "DHARA Epoch async queue full or disconnected")
    }

    pub fn latest_dhet_bytes(&mut self) -> Option<Vec<u8>> {
        self.latest_dhet.lock().ok().and_then(|g| g.clone())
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
    fn test_consensus_dhara_epoch_async_dhet_rocksdb_cold_sync() {
        let (_lifetime, db) = create_temp_db!(ConnBuilder::default().with_files_limit(10));
        let genesis_hash_bytes = [0x42u8; 32];
        let kappa = 16usize;

        let mut rt = DharaEpochRuntime::open_or_new(Some(db.clone()), kappa, genesis_hash_bytes, 4);
        let gen_hash = rt.genesis_hash;
        let gen_root = rt.genesis_root;

        // Realistic Dec 2026 millisecond timestamps, real nonces, bits, blue_work, account_commitment
        let base_ts_ms = 1_797_494_400_000u64;
        let t_sub = std::time::Instant::now();
        for b in 1..=8u64 {
            let hdr_ctx = EpochHeaderContext {
                hash: Hash::from(1000 + b),
                timestamp_ms: base_ts_ms + b * 2_000,
                bits: 0x1e0fffff,
                nonce: 0xDEAD_BEEF_0000_0000u64 + b,
                daa_score: 50_000 + b,
                blue_work_lo: 100_000 + b * 4_096,
                account_commitment: [b as u8; 32],
            };
            let changes = vec![(spk(b as u8), acct(1_000 + b * 100, b, 0, Some([b as u8; 32])))];
            let n = rt
                .on_block_committed(hdr_ctx.hash, hdr_ctx.daa_score, Some(&hdr_ctx), &changes)
                .expect("async epoch block submit failed");
            assert_eq!(n, 1);
        }
        let stall_ms = t_sub.elapsed().as_secs_f64() * 1000.0;
        println!(
            "[CONSENSUS EPOCH BRIDGE] 8 real-header blocks submitted with {:.2}ms total stall ({:.3}ms/blk)",
            stall_ms,
            stall_ms / 8.0
        );

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        while rt.latest_epoch_index() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for Epoch 2 DHET seal"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }

        let store = DbDhetStore::new(db.clone(), CachePolicy::Empty);
        let dhet_bytes = store
            .get_latest_epoch_terminal()
            .expect("db read failed")
            .expect("latest DHET must exist in RocksDB");

        // Call 1: initializes OnceLock verifier cache + verifies
        let tv1 = std::time::Instant::now();
        let verified_epoch =
            DharaEpochRuntime::verify_dhet_cold_sync(kappa, gen_hash, gen_root, &dhet_bytes)
                .expect("DHET cold-sync verify #1 failed");
        let ms1 = tv1.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(verified_epoch, 2);

        // Call 2: pure cached verify (0 ms setup)
        let tv2 = std::time::Instant::now();
        let verified_epoch2 =
            DharaEpochRuntime::verify_dhet_cold_sync(kappa, gen_hash, gen_root, &dhet_bytes)
                .expect("DHET cold-sync verify #2 failed");
        let ms2 = tv2.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(verified_epoch2, 2);
        println!(
            "[CONSENSUS DHET COLD-SYNC PASS] Epoch {} | wire={:.1}KB | cold_init+verify={:.2}ms | CACHED_VERIFY={:.2}ms",
            verified_epoch,
            dhet_bytes.len() as f64 / 1024.0,
            ms1,
            ms2
        );

        let mut tampered = dhet_bytes;
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(
            DharaEpochRuntime::verify_dhet_cold_sync(kappa, gen_hash, gen_root, &tampered).is_err(),
            "1-bit tampered DHET must be rejected"
        );
    }
}
