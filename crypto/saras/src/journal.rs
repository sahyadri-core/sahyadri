use crate::hash_suite::HashSuite;
use crate::{commitment_at, AccountIdentity, Address, Commitment, MasterSecret};
use sha3::{Digest, Sha3_256};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const JOURNAL_MAGIC: &[u8; 8] = b"SALHRWAL";
const JOURNAL_VERSION_V1: u8 = 1;
const JOURNAL_VERSION_V2: u8 = 2;
const JOURNAL_SIZE_V1: usize = 8 + 1 + 1 + 32 + 8 + 1 + 32; // 83 bytes
const JOURNAL_SIZE_V2: usize = JOURNAL_SIZE_V1 + 8 + 8 + 32; // 131 bytes
const JOURNAL_MAC_DOMAIN: &[u8] = b"SAHYADRI_SARAS_WAL_V2";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalState {
    Available = 0,
    Reserved = 1,
    Broadcast = 2,
    Confirmed = 3,
    Stale = 4,
    RecoveryRequired = 5,
}

impl JournalState {
    fn from_u8(v: u8) -> Result<Self, JournalError> {
        match v {
            0 => Ok(Self::Available),
            1 => Ok(Self::Reserved),
            2 => Ok(Self::Broadcast),
            3 => Ok(Self::Confirmed),
            4 => Ok(Self::Stale),
            5 => Ok(Self::RecoveryRequired),
            _ => Err(JournalError::Corrupted),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Io(String),
    Corrupted,
    AddressMismatch,
    IndexMismatch { expected: u64, got: u64 },
    StateReuseBlocked { index: u64 },
    RecoveryRequired,
    CommitmentMismatch,
    Locked,
}

#[derive(Debug, Clone)]
pub struct WalletJournal {
    path: PathBuf,
    address: Address,
    state: JournalState,
    current_index: u64,
    reserved_body_hash: Option<[u8; 32]>,
    local_spent_epoch: u64,
    local_spent_bitmap: u64,
    _lock_file: Arc<File>,
}

impl WalletJournal {
    fn acquire_lock(path: &Path) -> Result<Arc<File>, JournalError> {
        let mut lock_path = path.to_path_buf();
        let mut name = path.file_name().ok_or(JournalError::Corrupted)?.to_os_string();
        name.push(".lock");
        lock_path.set_file_name(name);

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let f = opts.open(&lock_path).map_err(|e| JournalError::Io(e.to_string()))?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                return Err(JournalError::Locked);
            }
        }
        Ok(Arc::new(f))
    }

    pub fn open_or_create<P: AsRef<Path>>(path: P, address: Address) -> Result<Self, JournalError> {
        let path_buf = path.as_ref().to_path_buf();
        let lock_file = Self::acquire_lock(&path_buf)?;
        if path_buf.exists() {
            let bytes = fs::read(&path_buf).map_err(|e| JournalError::Io(e.to_string()))?;
            let journal = Self::decode(path_buf, &bytes, lock_file)?;
            if journal.address != address {
                return Err(JournalError::AddressMismatch);
            }
            Ok(journal)
        } else {
            let journal = Self {
                path: path_buf,
                address,
                state: JournalState::Available,
                current_index: 0,
                reserved_body_hash: None,
                local_spent_epoch: 0,
                local_spent_bitmap: 0,
                _lock_file: lock_file,
            };
            journal.persist_atomic()?;
            Ok(journal)
        }
    }

    /// Create a journal in RecoveryRequired state after Shamir restore before chain sync.
    pub fn init_for_recovery<P: AsRef<Path>>(path: P, address: Address) -> Result<Self, JournalError> {
        let path_buf = path.as_ref().to_path_buf();
        let lock_file = Self::acquire_lock(&path_buf)?;
        let journal = Self {
            path: path_buf,
            address,
            state: JournalState::RecoveryRequired,
            current_index: 0,
            reserved_body_hash: None,
            local_spent_epoch: 0,
            local_spent_bitmap: 0,
            _lock_file: lock_file,
        };
        journal.persist_atomic()?;
        Ok(journal)
    }

    pub fn state(&self) -> JournalState {
        self.state
    }

    pub fn current_index(&self) -> u64 {
        self.current_index
    }

    pub fn reserved_body_hash(&self) -> Option<[u8; 32]> {
        self.reserved_body_hash
    }

    pub fn local_spent_epoch(&self) -> u64 {
        self.local_spent_epoch
    }

    pub fn local_spent_bitmap(&self) -> u64 {
        self.local_spent_bitmap
    }

    fn is_slot_locally_spent(&self, index: u64) -> bool {
        let slots = crate::params::EPOCH_SLOTS as u64;
        let epoch = index / slots;
        let slot = (index % slots) as u32;
        if epoch < self.local_spent_epoch {
            return true;
        }
        if epoch == self.local_spent_epoch {
            return (self.local_spent_bitmap & (1u64 << slot)) != 0;
        }
        false
    }

    fn mark_slot_locally_spent(&mut self, index: u64) {
        let slots = crate::params::EPOCH_SLOTS as u64;
        let epoch = index / slots;
        let slot = (index % slots) as u32;
        if epoch > self.local_spent_epoch {
            self.local_spent_epoch = epoch;
            self.local_spent_bitmap = 1u64 << slot;
        } else if epoch == self.local_spent_epoch {
            self.local_spent_bitmap |= 1u64 << slot;
        }
    }

    /// MUST be called and fsynced BEFORE invoking SARAS authorize().
    /// Allows deterministic retry of the exact same body_hash; hard-blocks any different tx at the same index.
    pub fn reserve_for_signing(&mut self, index: u64, body_hash: [u8; 32]) -> Result<(), JournalError> {
        if self.state == JournalState::RecoveryRequired || self.state == JournalState::Stale {
            return Err(JournalError::RecoveryRequired);
        }
        if index != self.current_index {
            return Err(JournalError::IndexMismatch { expected: self.current_index, got: index });
        }

        match self.state {
            JournalState::Available => {
                if self.is_slot_locally_spent(index) {
                    return Err(JournalError::StateReuseBlocked { index });
                }
                self.state = JournalState::Reserved;
                self.reserved_body_hash = Some(body_hash);
                self.mark_slot_locally_spent(index);
                self.persist_atomic()?;
                Ok(())
            }
            JournalState::Reserved | JournalState::Broadcast => {
                if self.reserved_body_hash == Some(body_hash) {
                    Ok(())
                } else {
                    Err(JournalError::StateReuseBlocked { index })
                }
            }
            JournalState::Confirmed => Err(JournalError::IndexMismatch { expected: self.current_index + 1, got: index }),
            JournalState::Stale | JournalState::RecoveryRequired => Err(JournalError::RecoveryRequired),
        }
    }

    pub fn mark_broadcast(&mut self, index: u64, body_hash: [u8; 32]) -> Result<(), JournalError> {
        if index != self.current_index {
            return Err(JournalError::IndexMismatch { expected: self.current_index, got: index });
        }
        if self.reserved_body_hash != Some(body_hash) {
            return Err(JournalError::StateReuseBlocked { index });
        }
        self.state = JournalState::Broadcast;
        self.mark_slot_locally_spent(index);
        self.persist_atomic()?;
        Ok(())
    }

    pub fn mark_confirmed(&mut self, confirmed_index: u64) -> Result<(), JournalError> {
        if confirmed_index != self.current_index {
            return Err(JournalError::IndexMismatch { expected: self.current_index, got: confirmed_index });
        }
        self.mark_slot_locally_spent(confirmed_index);
        self.current_index += 1;
        self.state = JournalState::Available;
        self.reserved_body_hash = None;
        self.persist_atomic()?;
        Ok(())
    }

    pub fn mark_stale(&mut self) -> Result<(), JournalError> {
        self.state = JournalState::Stale;
        self.persist_atomic()?;
        Ok(())
    }

    /// Reconcile local WAL with canonical chain state after crash, reorg, or Shamir restore.
    pub fn reconcile_with_chain<H: HashSuite>(
        &mut self,
        hasher: &H,
        id: &AccountIdentity,
        sk: &MasterSecret,
        onchain_index: u64,
        onchain_comm: Option<&Commitment>,
    ) -> Result<(), JournalError> {
        let expected_comm = commitment_at(hasher, id, sk, onchain_index);
        match (onchain_index, onchain_comm) {
            (0, None) => {
                if expected_comm != id.c0 {
                    return Err(JournalError::CommitmentMismatch);
                }
            }
            (i, Some(c)) if i >= 1 => {
                if &expected_comm != c {
                    return Err(JournalError::CommitmentMismatch);
                }
            }
            _ => return Err(JournalError::CommitmentMismatch),
        }

        if onchain_index > self.current_index || self.state == JournalState::RecoveryRequired {
            self.current_index = onchain_index;
            self.state = JournalState::Available;
            self.reserved_body_hash = None;
            self.persist_atomic()?;
        }
        Ok(())
    }

    /// Reconcile local WAL against on-chain Epoch Merkle Window state
    /// `(onchain_epoch, onchain_root, onchain_used_bitmap)`.
    /// Tracks `current_index` as global slot `epoch * EPOCH_SLOTS + slot`.
    /// Never rolls back epoch or reuses any locally spent slot even if an RPC node omits it.
    pub fn reconcile_epoch_with_chain<H: HashSuite>(
        &mut self,
        hasher: &H,
        id: &crate::epoch::EpochIdentity,
        sk: &MasterSecret,
        onchain_epoch: u64,
        onchain_root: Option<&Commitment>,
        onchain_used_bitmap: u64,
    ) -> Result<(), JournalError> {
        let expected_root = crate::epoch::epoch_root_at(hasher, id, sk, onchain_epoch);
        match (onchain_epoch, onchain_root) {
            (0, None) => {
                if expected_root != id.epoch0_root {
                    return Err(JournalError::CommitmentMismatch);
                }
            }
            (_, Some(r)) => {
                if &expected_root != r {
                    return Err(JournalError::CommitmentMismatch);
                }
            }
            _ => return Err(JournalError::CommitmentMismatch),
        }

        if self.state != JournalState::RecoveryRequired && onchain_epoch < self.local_spent_epoch {
            return Err(JournalError::StateReuseBlocked { index: self.current_index });
        }

        let slots = crate::params::EPOCH_SLOTS as u64;
        let full_mask = crate::params::EPOCH_FULL_MASK;

        if onchain_epoch > self.local_spent_epoch {
            self.local_spent_epoch = onchain_epoch;
            self.local_spent_bitmap = onchain_used_bitmap & full_mask;
        } else {
            self.local_spent_bitmap |= onchain_used_bitmap & full_mask;
        }

        let effective_used = self.local_spent_bitmap & full_mask;
        let free_mask = (!effective_used) & full_mask;
        if free_mask == 0 {
            return Err(JournalError::StateReuseBlocked { index: self.current_index });
        }

        let cur_epoch = self.current_index / slots;
        let cur_slot = (self.current_index % slots) as u32;
        let cur_slot_onchain_spent =
            cur_epoch < onchain_epoch || (cur_epoch == onchain_epoch && (onchain_used_bitmap & (1u64 << cur_slot)) != 0);

        if cur_slot_onchain_spent || self.state == JournalState::RecoveryRequired {
            let next_slot = free_mask.trailing_zeros() as u64;
            let candidate = onchain_epoch * slots + next_slot;
            if self.state != JournalState::RecoveryRequired && candidate < self.current_index && cur_epoch == onchain_epoch {
                let higher_free = free_mask & !((1u64 << (cur_slot + 1)) - 1);
                if higher_free == 0 {
                    return Err(JournalError::StateReuseBlocked { index: self.current_index });
                }
                self.current_index = onchain_epoch * slots + higher_free.trailing_zeros() as u64;
            } else {
                self.current_index = candidate;
            }
            self.state = JournalState::Available;
            self.reserved_body_hash = None;
            self.persist_atomic()?;
        } else if self.state == JournalState::Broadcast && cur_epoch == onchain_epoch {
            let higher_free = free_mask & !((1u64 << (cur_slot + 1)) - 1);
            if higher_free != 0 {
                let next_slot = higher_free.trailing_zeros() as u64;
                self.current_index = onchain_epoch * slots + next_slot;
                self.state = JournalState::Available;
                self.reserved_body_hash = None;
                self.persist_atomic()?;
            } else {
                return Err(JournalError::StateReuseBlocked { index: self.current_index });
            }
        }
        Ok(())
    }

    fn compute_tag(payload: &[u8]) -> [u8; 32] {
        let mut h = Sha3_256::new();
        h.update(JOURNAL_MAC_DOMAIN);
        h.update(payload);
        let digest = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn encode(&self) -> [u8; JOURNAL_SIZE_V2] {
        let mut buf = [0u8; JOURNAL_SIZE_V2];
        buf[0..8].copy_from_slice(JOURNAL_MAGIC);
        buf[8] = JOURNAL_VERSION_V2;
        buf[9] = self.state as u8;
        buf[10..42].copy_from_slice(&self.address);
        buf[42..50].copy_from_slice(&self.current_index.to_le_bytes());
        if let Some(h) = &self.reserved_body_hash {
            buf[50] = 1;
            buf[51..83].copy_from_slice(h);
        } else {
            buf[50] = 0;
        }
        buf[83..91].copy_from_slice(&self.local_spent_epoch.to_le_bytes());
        buf[91..99].copy_from_slice(&self.local_spent_bitmap.to_le_bytes());
        let tag = Self::compute_tag(&buf[0..99]);
        buf[99..131].copy_from_slice(&tag);
        buf
    }

    fn decode(path: PathBuf, bytes: &[u8], lock_file: Arc<File>) -> Result<Self, JournalError> {
        if bytes.len() < 9 || &bytes[0..8] != JOURNAL_MAGIC {
            return Err(JournalError::Corrupted);
        }
        let version = bytes[8];
        if version == JOURNAL_VERSION_V1 && bytes.len() == JOURNAL_SIZE_V1 {
            let state = JournalState::from_u8(bytes[9])?;
            let mut address = [0u8; 32];
            address.copy_from_slice(&bytes[10..42]);
            let current_index = u64::from_le_bytes(bytes[42..50].try_into().map_err(|_| JournalError::Corrupted)?);
            let reserved_body_hash = if bytes[50] == 1 {
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes[51..83]);
                Some(h)
            } else {
                None
            };
            let slots = crate::params::EPOCH_SLOTS as u64;
            let local_spent_epoch = current_index / slots;
            let cur_slot = (current_index % slots) as u32;
            let mut local_spent_bitmap = if cur_slot > 0 { (1u64 << cur_slot) - 1 } else { 0 };
            if matches!(state, JournalState::Reserved | JournalState::Broadcast | JournalState::Confirmed) {
                local_spent_bitmap |= 1u64 << cur_slot;
            }
            return Ok(Self {
                path,
                address,
                state,
                current_index,
                reserved_body_hash,
                local_spent_epoch,
                local_spent_bitmap,
                _lock_file: lock_file,
            });
        }

        if version == JOURNAL_VERSION_V2 && bytes.len() == JOURNAL_SIZE_V2 {
            let expected_tag = Self::compute_tag(&bytes[0..99]);
            if bytes[99..131] != expected_tag {
                return Err(JournalError::Corrupted);
            }
            let state = JournalState::from_u8(bytes[9])?;
            let mut address = [0u8; 32];
            address.copy_from_slice(&bytes[10..42]);
            let current_index = u64::from_le_bytes(bytes[42..50].try_into().map_err(|_| JournalError::Corrupted)?);
            let reserved_body_hash = if bytes[50] == 1 {
                let mut h = [0u8; 32];
                h.copy_from_slice(&bytes[51..83]);
                Some(h)
            } else {
                None
            };
            let local_spent_epoch = u64::from_le_bytes(bytes[83..91].try_into().map_err(|_| JournalError::Corrupted)?);
            let local_spent_bitmap = u64::from_le_bytes(bytes[91..99].try_into().map_err(|_| JournalError::Corrupted)?);
            return Ok(Self {
                path,
                address,
                state,
                current_index,
                reserved_body_hash,
                local_spent_epoch,
                local_spent_bitmap,
                _lock_file: lock_file,
            });
        }

        Err(JournalError::Corrupted)
    }

    fn persist_atomic(&self) -> Result<(), JournalError> {
        let mut tmp_path = self.path.clone();
        let mut name = self.path.file_name().ok_or(JournalError::Corrupted)?.to_os_string();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        name.push(format!(".{}.{}.tmp", std::process::id(), seq));
        tmp_path.set_file_name(name);

        let data = self.encode();
        {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp_path).map_err(|e| JournalError::Io(e.to_string()))?;
            f.write_all(&data).map_err(|e| JournalError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| JournalError::Io(e.to_string()))?;
        }
        fs::rename(&tmp_path, &self.path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            JournalError::Io(e.to_string())
        })?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(dir) = File::open(parent) {
                    let _ = dir.sync_all();
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::keygen_epoch;
    use crate::hash_suite::Shake256Suite;

    #[test]
    fn test_untrusted_bitmap_cannot_force_slot_reuse() {
        let hasher = Shake256Suite;
        let sk = MasterSecret([0x42u8; 32]);
        let id = keygen_epoch(&hasher, &sk);

        let dir = std::env::temp_dir().join(format!("saras_wal_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let wal_path = dir.join("wallet.wal");
        let _ = fs::remove_file(&wal_path);

        let mut wal = WalletJournal::open_or_create(&wal_path, id.address).unwrap();
        assert_eq!(wal.current_index(), 0);

        // Sign and broadcast slot 0
        wal.reserve_for_signing(0, [1u8; 32]).unwrap();
        wal.mark_broadcast(0, [1u8; 32]).unwrap();

        // Malicious RPC claims slot 0 is NOT used (bitmap = 0)
        wal.reconcile_epoch_with_chain(&hasher, &id, &sk, 0, Some(&id.epoch0_root), 0).unwrap();
        assert_eq!(wal.current_index(), 1, "must advance past locally spent slot 0");

        // Sign and broadcast slot 1
        wal.reserve_for_signing(1, [2u8; 32]).unwrap();
        wal.mark_broadcast(1, [2u8; 32]).unwrap();

        // Malicious RPC claims only slot 1 is used (bitmap = 0b10), attempting to push wallet back to slot 0
        wal.reconcile_epoch_with_chain(&hasher, &id, &sk, 0, Some(&id.epoch0_root), 0b10).unwrap();
        assert_eq!(wal.current_index(), 2, "must never roll back to locally spent slot 0");

        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_dir(&dir);
    }
}
