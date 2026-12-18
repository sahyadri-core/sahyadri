use crate::header::Header;
use sahyadri_hashes::{Hash, HasherBase};

/// Serialize the exact byte sequence consumed by `BlockHash`.
///
/// This deliberately preserves the existing consensus encoding:
/// - version: u16 little endian
/// - expanded parent-level count: u64 little endian
/// - for each expanded level: parent count (u64 LE), then raw 32-byte hashes
/// - the remaining header fields in consensus order
/// - blue work: minimal big-endian bytes with a u64 LE length prefix
///
/// The BlockHash domain prefix is NOT included here. `BlockHash::new()`
/// supplies that prefix before hashing this preimage.
pub fn serialize_header_preimage(header: &Header, nonce: u64, timestamp: u64) -> Vec<u8> {
    let mut bytes = Vec::new();

    bytes.extend_from_slice(&header.version.to_le_bytes());

    let parent_level_count = header.parents_by_level.expanded_len();
    bytes.extend_from_slice(&(parent_level_count as u64).to_le_bytes());

    for level in header.parents_by_level.expanded_iter() {
        bytes.extend_from_slice(&(level.len() as u64).to_le_bytes());

        for parent in level {
            bytes.extend_from_slice(&parent.as_bytes());
        }
    }

    bytes.extend_from_slice(&header.hash_merkle_root.as_bytes());
    bytes.extend_from_slice(&header.accepted_id_merkle_root.as_bytes());
    bytes.extend_from_slice(&header.account_commitment.as_bytes());

    bytes.extend_from_slice(&timestamp.to_le_bytes());
    bytes.extend_from_slice(&header.bits.to_le_bytes());
    bytes.extend_from_slice(&nonce.to_le_bytes());
    bytes.extend_from_slice(&header.daa_score.to_le_bytes());
    bytes.extend_from_slice(&header.blue_score.to_le_bytes());

    let blue_work_be = header.blue_work.to_be_bytes();
    let first_nonzero = blue_work_be.iter().position(|byte| *byte != 0).unwrap_or(blue_work_be.len());

    let blue_work_bytes = &blue_work_be[first_nonzero..];

    bytes.extend_from_slice(&(blue_work_bytes.len() as u64).to_le_bytes());
    bytes.extend_from_slice(blue_work_bytes);

    bytes.extend_from_slice(&header.pruning_point.as_bytes());

    bytes
}

/// Returns the header hash using the provided nonce+timestamp instead of those in the header.
#[inline]
pub fn hash_override_nonce_time(header: &Header, nonce: u64, timestamp: u64) -> Hash {
    let preimage = serialize_header_preimage(header, nonce, timestamp);

    let mut hasher = sahyadri_hashes::BlockHash::new();
    hasher.update(preimage);
    hasher.finalize()
}

/// Returns the header hash.
pub fn hash(header: &Header) -> Hash {
    hash_override_nonce_time(header, header.nonce, header.timestamp)
}

#[cfg(test)]
mod tests {
    use crate::hashing::HasherExtensions;
    use super::*;
    use crate::{BlueWorkType, blockhash};

    #[test]
    fn test_header_hashing() {
        let header = Header::new_finalized(
            1,
            vec![vec![1.into()]].try_into().unwrap(),
            Default::default(),
            Default::default(),
            Default::default(),
            234,
            23,
            567,
            0,
            0.into(),
            0,
            Default::default(),
        );
        assert_ne!(blockhash::NONE, header.hash);
    }

    /// The extracted preimage serializer must remain byte-for-byte compatible
    /// with the original consensus hasher.
    fn legacy_hash_override_nonce_time(header: &Header, nonce: u64, timestamp: u64) -> Hash {
        let mut hasher = sahyadri_hashes::BlockHash::new();

        hasher.update(header.version.to_le_bytes()).write_len(header.parents_by_level.expanded_len());

        header.parents_by_level.expanded_iter().for_each(|level| {
            hasher.write_var_array(level);
        });

        hasher
            .update(header.hash_merkle_root)
            .update(header.accepted_id_merkle_root)
            .update(header.account_commitment)
            .update(timestamp.to_le_bytes())
            .update(header.bits.to_le_bytes())
            .update(nonce.to_le_bytes())
            .update(header.daa_score.to_le_bytes())
            .update(header.blue_score.to_le_bytes())
            .write_blue_work(header.blue_work)
            .update(header.pruning_point);

        hasher.finalize()
    }

    #[test]
    fn serialized_header_preimage_matches_legacy_hash() {
        let parents: crate::header::CompressedParents =
            vec![vec![1u64.into(), 2u64.into()], vec![3u64.into()], vec![3u64.into()]].try_into().expect("valid compressed parents");

        let header = Header::new_finalized(
            7,
            parents,
            Default::default(),
            Default::default(),
            Default::default(),
            123_456,
            0x1d00ffff,
            987_654,
            42,
            123_456u64.into(),
            99,
            Default::default(),
        );

        let cases = [(header.nonce, header.timestamp), (111_222, 333_444), (u64::MAX - 1, u64::MAX - 2)];

        for (nonce, timestamp) in cases {
            let preimage = serialize_header_preimage(&header, nonce, timestamp);

            let mut extracted_hasher = sahyadri_hashes::BlockHash::new();
            extracted_hasher.update(&preimage);
            let extracted_hash = extracted_hasher.finalize();

            let legacy_hash = legacy_hash_override_nonce_time(&header, nonce, timestamp);

            assert_eq!(extracted_hash, legacy_hash, "header preimage serialization changed consensus hashing");

            assert_eq!(hash_override_nonce_time(&header, nonce, timestamp), legacy_hash);
        }
    }

    #[test]
    fn test_hash_blue_work() {
        let tests: Vec<(BlueWorkType, Vec<u8>)> =
            vec![(0.into(), vec![0, 0, 0, 0, 0, 0, 0, 0]), (123456.into(), vec![3, 0, 0, 0, 0, 0, 0, 0, 1, 226, 64])];

        for test in tests {
            let mut hasher = sahyadri_hashes::BlockHash::new();
            hasher.write_blue_work(test.0);

            let mut hasher2 = sahyadri_hashes::BlockHash::new();
            hasher2.update(test.1);
            assert_eq!(hasher.finalize(), hasher2.finalize())
        }
    }
}
