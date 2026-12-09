pub use crate::pow::hasher::HeaderHasher;
use crate::{
    pow::{
        hasher::{Hasher, PowHasher},
        heavy_hash::Matrix,
        memory_loop::MemoryLoop,
    },
    proto::{RpcBlock, RpcBlockHeader},
    target::{self, Uint256},
    Error,
    Hash,
};
use std::sync::Arc;

mod hasher;
mod heavy_hash;
mod memory_loop;
mod xoshiro;

#[derive(Clone)]
pub struct State {
    matrix: Matrix,
    pub nonce: u64,
    target: Uint256,
    block: RpcBlock,
    hasher: PowHasher,
    memory_loop: Arc<MemoryLoop>,
}

impl State {
    #[inline]
    pub fn new(block: RpcBlock) -> Result<Self, Error> {
        let header = &block.header.as_ref().ok_or("Header is missing")?;

        let target = target::u256_from_compact_target(header.bits);
        let mut hasher = HeaderHasher::new();
        serialize_header(&mut hasher, header, true);
        let pre_pow_hash = hasher.finalize();
        let hasher = PowHasher::new(pre_pow_hash, header.timestamp as u64);
        let matrix = Matrix::generate(pre_pow_hash);
        let memory_loop = Arc::new(MemoryLoop::new(&pre_pow_hash));

        Ok(Self { matrix, nonce: 0, target, block, hasher, memory_loop })
    }

    #[inline(always)]
    pub fn calculate_pow(&self) -> Uint256 {
        let hash = self.hasher.finalize_with_nonce(self.nonce);
        let hash_bytes: [u8; 32] = hash.to_le_bytes();
        let mixed = self.memory_loop.process(&hash_bytes);
        let hash = Hash::from_le_bytes(mixed);
        self.matrix.heavy_hash(hash)
    }

    #[inline(always)]
    pub fn check_pow(&self) -> bool {
        let pow = self.calculate_pow();
        pow <= self.target
    }

    #[inline(always)]
    pub fn generate_block_if_pow(&self) -> Option<RpcBlock> {
        self.check_pow().then(|| {
            let mut block = self.block.clone();
            let header = block.header.as_mut().expect("We checked that a header exists on creation");
            header.nonce = self.nonce;
            block
        })
    }
}

#[cfg(not(any(target_pointer_width = "64", target_pointer_width = "32")))]
compile_error!("Supporting only 32/64 bits");

#[inline(always)]
pub fn serialize_header<H: Hasher>(hasher: &mut H, header: &RpcBlockHeader, for_pre_pow: bool) {
    let (nonce, timestamp) = if for_pre_pow { (0, 0) } else { (header.nonce, header.timestamp) };
    let num_parents = header.parents.len();
    let version: u16 = header.version.try_into().unwrap();
    hasher.update(version.to_le_bytes()).update((num_parents as u64).to_le_bytes());

    let mut hash = [0u8; 32];
    for parent in &header.parents {
        hasher.update((parent.parent_hashes.len() as u64).to_le_bytes());
        for hash_string in &parent.parent_hashes {
            decode_to_slice(hash_string, &mut hash).unwrap();
            hasher.update(hash);
        }
    }
    decode_to_slice(&header.hash_merkle_root, &mut hash).unwrap();
    hasher.update(hash);

    decode_to_slice(&header.accepted_id_merkle_root, &mut hash).unwrap();
    hasher.update(hash);
    decode_to_slice(&header.account_commitment, &mut hash).unwrap();
    hasher.update(hash);

    hasher
        .update(timestamp.to_le_bytes())
        .update(header.bits.to_le_bytes())
        .update(nonce.to_le_bytes())
        .update(header.daa_score.to_le_bytes())
        .update(header.blue_score.to_le_bytes());

    let blue_work_len = (header.blue_work.len() + 1) / 2;
    if header.blue_work.len() % 2 == 0 {
        decode_to_slice(&header.blue_work, &mut hash[..blue_work_len]).unwrap();
    } else {
        let mut blue_work = String::with_capacity(header.blue_work.len() + 1);
        blue_work.push('0');
        blue_work.push_str(&header.blue_work);
        decode_to_slice(&blue_work, &mut hash[..blue_work_len]).unwrap();
    }

    // Consensus encodes blue work as variable-length big-endian bytes.
    // Remove leading zero bytes before writing the length and payload.
    let first_nonzero = hash[..blue_work_len]
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(blue_work_len);
    let canonical_blue_work = &hash[first_nonzero..blue_work_len];

    hasher
        .update((canonical_blue_work.len() as u64).to_le_bytes())
        .update(canonical_blue_work);

    decode_to_slice(&header.pruning_point, &mut hash).unwrap();
    hasher.update(hash);
}

#[allow(dead_code)]
#[derive(Debug)]
enum FromHexError {
    OddLength,
    InvalidStringLength,
    InvalidHexCharacter { c: char, index: usize },
}

#[inline(always)]
fn decode_to_slice<T: AsRef<[u8]>>(data: T, out: &mut [u8]) -> Result<(), FromHexError> {
    let data = data.as_ref();
    if data.len() % 2 != 0 {
        return Err(FromHexError::OddLength);
    }
    if data.len() / 2 != out.len() {
        return Err(FromHexError::InvalidStringLength);
    }

    for (i, byte) in out.iter_mut().enumerate() {
        *byte = val(data[2 * i], 2 * i)? << 4 | val(data[2 * i + 1], 2 * i + 1)?;
    }

    #[inline(always)]
    fn val(c: u8, idx: usize) -> Result<u8, FromHexError> {
        match c {
            b'A'..=b'F' => Ok(c - b'A' + 10),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'0'..=b'9' => Ok(c - b'0'),
            _ => Err(FromHexError::InvalidHexCharacter { c: c as char, index: idx }),
        }
    }

    Ok(())
}


// ASHWA_MINER_HEADER_CONTRACT_TESTS_V1
//
// Locks current miner header hashing semantics during Ashwa migration.
// Update these tests together with the node hasher and RPC schema
// when the versioned Ashwa header is introduced.

#[cfg(test)]
mod ashwa_miner_header_contract_tests {
    use super::{serialize_header, HeaderHasher};
    use crate::proto::{RpcBlockHeader, RpcBlockLevelParents};
    use crate::Hash;

    fn hex_hash(value: u64) -> String {
        format!("{value:064x}")
    }

    fn sample_header() -> RpcBlockHeader {
        RpcBlockHeader {
            version: 1,
            parents: vec![RpcBlockLevelParents {
                parent_hashes: vec![hex_hash(1)],
            }],
            hash_merkle_root: hex_hash(2),
            accepted_id_merkle_root: hex_hash(3),
            account_commitment: hex_hash(4),
            timestamp: 1_700_000_000_000,
            bits: 0x207fffff,
            nonce: 77,
            daa_score: 100,
            blue_work: "0000000000000001".to_owned(),
            blue_score: 90,
            pruning_point: hex_hash(5),
            hash: hex_hash(6),
        }
    }

    fn pre_pow_hash(header: &RpcBlockHeader) -> Hash {
        let mut hasher = HeaderHasher::new();
        serialize_header(&mut hasher, header, true);
        hasher.finalize()
    }

    #[test]
    fn pre_pow_hash_zeros_timestamp_and_nonce() {
        let original = sample_header();
        let expected = pre_pow_hash(&original);

        let mut changed = original.clone();
        changed.timestamp += 12345;
        changed.nonce += 98765;

        assert_eq!(expected, pre_pow_hash(&changed));
    }

    #[test]
    fn pre_pow_hash_commits_legacy_metadata_until_migration() {
        let original = sample_header();
        let expected = pre_pow_hash(&original);

        let mut changed = original.clone();
        changed.daa_score += 1;
        assert_ne!(expected, pre_pow_hash(&changed));

        let mut changed = original.clone();
        changed.blue_score += 1;
        assert_ne!(expected, pre_pow_hash(&changed));

        let mut changed = original.clone();
        changed.blue_work = "0000000000000002".to_owned();
        assert_ne!(expected, pre_pow_hash(&changed));

        let mut changed = original.clone();
        changed.pruning_point = hex_hash(55);
        assert_ne!(expected, pre_pow_hash(&changed));
    }

    #[test]
    fn cached_rpc_hash_is_not_part_of_pre_pow_hash() {
        let original = sample_header();
        let expected = pre_pow_hash(&original);

        let mut changed = original.clone();
        changed.hash = hex_hash(999);

        assert_eq!(expected, pre_pow_hash(&changed));
    }

    #[test]
    fn parent_hashes_are_committed_to_pre_pow_hash() {
        let original = sample_header();
        let expected = pre_pow_hash(&original);

        let mut changed = original.clone();
        changed.parents[0].parent_hashes[0] = hex_hash(999);

        assert_ne!(expected, pre_pow_hash(&changed));
    }

    #[test]
    fn blue_work_matches_consensus_variable_big_endian_encoding() {
        let mut header = sample_header();

        header.blue_work = "1".to_owned();
        let canonical_one = pre_pow_hash(&header);

        for padded in ["01", "0001", "0000000000000001"] {
            header.blue_work = padded.to_owned();
            assert_eq!(
                canonical_one,
                pre_pow_hash(&header),
                "blue-work representation {padded:?} must be canonicalized"
            );
        }

        header.blue_work = "0".to_owned();
        let canonical_zero = pre_pow_hash(&header);

        for zero in ["", "00", "00000000"] {
            header.blue_work = zero.to_owned();
            assert_eq!(
                canonical_zero,
                pre_pow_hash(&header),
                "zero blue-work representation {zero:?} must encode identically"
            );
        }
    }

    #[test]
    fn parent_level_count_and_level_lengths_are_committed() {
        let original = sample_header();
        let expected = pre_pow_hash(&original);

        let mut extra_level = original.clone();
        extra_level.parents.push(RpcBlockLevelParents {
            parent_hashes: vec![hex_hash(777)],
        });
        assert_ne!(expected, pre_pow_hash(&extra_level));

        let mut extra_parent = original;
        extra_parent.parents[0].parent_hashes.push(hex_hash(778));
        assert_ne!(expected, pre_pow_hash(&extra_parent));
    }
}
