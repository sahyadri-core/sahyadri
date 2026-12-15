use crate::hash_suite::HashSuite;
use crate::{commitment_at, AccountIdentity, Address, Commitment, MasterSecret};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

const JOURNAL_MAGIC: &[u8; 8] = b"SALHRWAL";
const JOURNAL_VERSION: u8 = 1;
const JOURNAL_SIZE: usize = 8 + 1 + 1 + 32 + 8 + 1 + 32; // 83 bytes fixed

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
}

#[derive(Debug, Clone)]
pub struct WalletJournal {
    path: PathBuf,
    address: Address,
    state: JournalState,
    current_index: u64,
    reserved_body_hash: Option<[u8; 32]>,
}

impl WalletJournal {
    pub fn open_or_create<P: AsRef<Path>>(path: P, address: Address) -> Result<Self, JournalError> {
        let path_buf = path.as_ref().to_path_buf();
        if path_buf.exists() {
            let bytes = fs::read(&path_buf).map_err(|e| JournalError::Io(e.to_string()))?;
            let journal = Self::decode(path_buf, &bytes)?;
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
            };
            journal.persist_atomic()?;
            Ok(journal)
        }
    }

    /// Create a journal in RecoveryRequired state after Shamir restore before chain sync.
    pub fn init_for_recovery<P: AsRef<Path>>(
        path: P,
        address: Address,
    ) -> Result<Self, JournalError> {
        let journal = Self {
            path: path.as_ref().to_path_buf(),
            address,
            state: JournalState::RecoveryRequired,
            current_index: 0,
            reserved_body_hash: None,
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

    /// MUST be called and fsynced BEFORE invoking SALHER authorize().
    /// Allows deterministic retry of the exact same body_hash; hard-blocks any different tx at the same index.
    pub fn reserve_for_signing(
        &mut self,
        index: u64,
        body_hash: [u8; 32],
    ) -> Result<(), JournalError> {
        if self.state == JournalState::RecoveryRequired || self.state == JournalState::Stale {
            return Err(JournalError::RecoveryRequired);
        }
        if index != self.current_index {
            return Err(JournalError::IndexMismatch {
                expected: self.current_index,
                got: index,
            });
        }

        match self.state {
            JournalState::Available => {
                self.state = JournalState::Reserved;
                self.reserved_body_hash = Some(body_hash);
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
            JournalState::Confirmed => Err(JournalError::IndexMismatch {
                expected: self.current_index + 1,
                got: index,
            }),
            JournalState::Stale | JournalState::RecoveryRequired => {
                Err(JournalError::RecoveryRequired)
            }
        }
    }

    pub fn mark_broadcast(
        &mut self,
        index: u64,
        body_hash: [u8; 32],
    ) -> Result<(), JournalError> {
        if index != self.current_index {
            return Err(JournalError::IndexMismatch {
                expected: self.current_index,
                got: index,
            });
        }
        if self.reserved_body_hash != Some(body_hash) {
            return Err(JournalError::StateReuseBlocked { index });
        }
        self.state = JournalState::Broadcast;
        self.persist_atomic()?;
        Ok(())
    }

    pub fn mark_confirmed(&mut self, confirmed_index: u64) -> Result<(), JournalError> {
        if confirmed_index != self.current_index {
            return Err(JournalError::IndexMismatch {
                expected: self.current_index,
                got: confirmed_index,
            });
        }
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
        // If onchain_index == self.current_index and state is Reserved/Broadcast,
        // preserve reserved_body_hash so only the identical tx can be rebroadcast.
        Ok(())
    }

    /// Reconcile local WAL against on-chain Epoch Merkle Window state
    /// `(onchain_epoch, onchain_root, onchain_used_bitmap)`.
    /// Tracks `current_index` as global slot `epoch * EPOCH_SLOTS + slot`.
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

        let slots = crate::params::EPOCH_SLOTS as u64;
        let full_mask = crate::params::EPOCH_FULL_MASK;
        let free_mask = (!onchain_used_bitmap) & full_mask;
        if free_mask == 0 {
            return Err(JournalError::CommitmentMismatch);
        }

        let cur_epoch = self.current_index / slots;
        let cur_slot = (self.current_index % slots) as u32;
        let cur_slot_spent = cur_epoch < onchain_epoch
            || (cur_epoch == onchain_epoch && (onchain_used_bitmap & (1u64 << cur_slot)) != 0);

        if cur_slot_spent || self.state == JournalState::RecoveryRequired {
            let next_slot = free_mask.trailing_zeros() as u64;
            self.current_index = onchain_epoch * slots + next_slot;
            self.state = JournalState::Available;
            self.reserved_body_hash = None;
            self.persist_atomic()?;
        } else if self.state == JournalState::Broadcast && cur_epoch == onchain_epoch {
            // Previous tx was already broadcast on `cur_slot`; advance to next free slot
            // in the same epoch to allow parallel out-of-order sends.
            let higher_free = free_mask & !((1u64 << (cur_slot + 1)) - 1);
            if higher_free != 0 {
                let next_slot = higher_free.trailing_zeros() as u64;
                self.current_index = onchain_epoch * slots + next_slot;
                self.state = JournalState::Available;
                self.reserved_body_hash = None;
                self.persist_atomic()?;
            }
        }
        // If `state == Reserved` on an unspent slot, preserve `reserved_body_hash`
        // so crash-recovery only permits re-signing the exact same transaction.
        Ok(())
    }

    fn encode(&self) -> [u8; JOURNAL_SIZE] {
        let mut buf = [0u8; JOURNAL_SIZE];
        buf[0..8].copy_from_slice(JOURNAL_MAGIC);
        buf[8] = JOURNAL_VERSION;
        buf[9] = self.state as u8;
        buf[10..42].copy_from_slice(&self.address);
        buf[42..50].copy_from_slice(&self.current_index.to_le_bytes());
        if let Some(h) = &self.reserved_body_hash {
            buf[50] = 1;
            buf[51..83].copy_from_slice(h);
        } else {
            buf[50] = 0;
        }
        buf
    }

    fn decode(path: PathBuf, bytes: &[u8]) -> Result<Self, JournalError> {
        if bytes.len() != JOURNAL_SIZE || &bytes[0..8] != JOURNAL_MAGIC || bytes[8] != JOURNAL_VERSION {
            return Err(JournalError::Corrupted);
        }
        let state = JournalState::from_u8(bytes[9])?;
        let mut address = [0u8; 32];
        address.copy_from_slice(&bytes[10..42]);
        let current_index = u64::from_le_bytes(bytes[42..50].try_into().unwrap());
        let reserved_body_hash = if bytes[50] == 1 {
            let mut h = [0u8; 32];
            h.copy_from_slice(&bytes[51..83]);
            Some(h)
        } else {
            None
        };
        Ok(Self {
            path,
            address,
            state,
            current_index,
            reserved_body_hash,
        })
    }

    fn persist_atomic(&self) -> Result<(), JournalError> {
        let mut tmp_path = self.path.clone();
        let mut name = self
            .path
            .file_name()
            .ok_or(JournalError::Corrupted)?
            .to_os_string();
        name.push(".tmp");
        tmp_path.set_file_name(name);

        let data = self.encode();
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
                .map_err(|e| JournalError::Io(e.to_string()))?;
            f.write_all(&data).map_err(|e| JournalError::Io(e.to_string()))?;
            f.sync_all().map_err(|e| JournalError::Io(e.to_string()))?;
        }
        fs::rename(&tmp_path, &self.path).map_err(|e| JournalError::Io(e.to_string()))?;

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
