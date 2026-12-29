use crate::sahyadri_wire;
use crate::{from, try_from};
use sahyadri_consensus_core::header::Header;
use sahyadri_rpc_core::{FromRpcHex, RpcError, RpcHash, RpcResult, ToRpcHex};
use std::str::FromStr;

// ----------------------------------------------------------------------------
// rpc_core to sahyadri_wire
// ----------------------------------------------------------------------------

from!(item: &sahyadri_rpc_core::RpcHeader, sahyadri_wire::RpcBlockHeader, {
    Self {
        version: item.version.into(),
        parents: item.parents_by_level.iter().map(|x| x.as_slice().into()).collect(),
        hash_merkle_root: item.hash_merkle_root.to_string(),
        accepted_id_merkle_root: item.accepted_id_merkle_root.to_string(),
        account_commitment: item.account_commitment.to_string(),
        timestamp: item.timestamp.try_into().expect("timestamp is always convertible to i64"),
        bits: item.bits,
        nonce: item.nonce,
        daa_score: item.daa_score,
        blue_work: item.blue_work.to_rpc_hex(),
        blue_score: item.blue_score,
        pruning_point: item.pruning_point.to_string(),
        hash: item.hash.to_string(),
    }
});

from!(item: &sahyadri_rpc_core::RpcRawHeader, sahyadri_wire::RpcBlockHeader, {
    Self {
        hash: Default::default(), // We don't include the hash for the raw header
        version: item.version.into(),
        parents: item.parents_by_level.iter().map(|x| x.as_slice().into()).collect(),
        hash_merkle_root: item.hash_merkle_root.to_string(),
        accepted_id_merkle_root: item.accepted_id_merkle_root.to_string(),
        account_commitment: item.account_commitment.to_string(),
        timestamp: item.timestamp.try_into().expect("timestamp is always convertible to i64"),
        bits: item.bits,
        nonce: item.nonce,
        daa_score: item.daa_score,
        blue_work: item.blue_work.to_rpc_hex(),
        blue_score: item.blue_score,
        pruning_point: item.pruning_point.to_string(),
    }
});

from!(item: &[RpcHash], sahyadri_wire::RpcBlockLevelParents, { Self { parent_hashes: item.iter().map(|x| x.to_string()).collect() } });

// ----------------------------------------------------------------------------
// sahyadri_wire to rpc_core
// ----------------------------------------------------------------------------

try_from!(item: &sahyadri_wire::RpcBlockHeader, sahyadri_rpc_core::RpcHeader, {
    // We re-hash the block to remain as most trustless as possible
    let header = Header::new_finalized(
        item.version.try_into()?,
        item.parents.iter().map(Vec::<RpcHash>::try_from).collect::<RpcResult<Vec<Vec<RpcHash>>>>()?.try_into()?,
        RpcHash::from_str(&item.hash_merkle_root)?,
        RpcHash::from_str(&item.accepted_id_merkle_root)?,
        RpcHash::from_str(&item.account_commitment)?,
        item.timestamp.try_into()?,
        item.bits,
        item.nonce,
        item.daa_score,
        sahyadri_rpc_core::RpcBlueWorkType::from_rpc_hex(&item.blue_work)?,
        item.blue_score,
        RpcHash::from_str(&item.pruning_point)?,
    );

    header.into()
});

try_from!(item: &sahyadri_wire::RpcBlockHeader, sahyadri_rpc_core::RpcRawHeader, {
    Self {
        version: item.version.try_into()?,
        parents_by_level: item.parents.iter().map(Vec::<RpcHash>::try_from).collect::<RpcResult<Vec<Vec<RpcHash>>>>()?,
        hash_merkle_root: RpcHash::from_str(&item.hash_merkle_root)?,
        accepted_id_merkle_root: RpcHash::from_str(&item.accepted_id_merkle_root)?,
        account_commitment: RpcHash::from_str(&item.account_commitment)?,
        timestamp: item.timestamp.try_into()?,
        bits: item.bits,
        nonce: item.nonce,
        daa_score: item.daa_score,
        blue_work: sahyadri_rpc_core::RpcBlueWorkType::from_rpc_hex(&item.blue_work)?,
        blue_score: item.blue_score,
        pruning_point: RpcHash::from_str(&item.pruning_point)?,
    }
});

try_from!(item: &sahyadri_wire::RpcBlockHeader, sahyadri_rpc_core::RpcOptionalHeader, {
    // We re-hash the block to remain as most trustless as possible
    let header = Header::new_finalized(
        item.version.try_into()?,
        item.parents.iter().map(Vec::<RpcHash>::try_from).collect::<RpcResult<Vec<Vec<RpcHash>>>>()?.try_into()?,
        RpcHash::from_str(&item.hash_merkle_root)?,
        RpcHash::from_str(&item.accepted_id_merkle_root)?,
        RpcHash::from_str(&item.account_commitment)?,
        item.timestamp.try_into()?,
        item.bits,
        item.nonce,
        item.daa_score,
        sahyadri_rpc_core::RpcBlueWorkType::from_rpc_hex(&item.blue_work)?,
        item.blue_score,
        RpcHash::from_str(&item.pruning_point)?,
    );

    sahyadri_rpc_core::RpcOptionalHeader::from(header)
});

try_from!(item: &sahyadri_wire::RpcBlockLevelParents, Vec<RpcHash>, {
    item.parent_hashes.iter().map(|x| RpcHash::from_str(x)).collect::<Result<Vec<_>, _>>()?
});

#[cfg(test)]
mod tests {
    use crate::sahyadri_wire;
    use itertools::Itertools;
    use sahyadri_consensus_core::{block::Block, header::Header};
    use sahyadri_rpc_core::{RpcBlock, RpcHash, RpcHeader};

    fn new_unique() -> RpcHash {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        RpcHash::from_u64_word(c)
    }

    fn test_parents_by_level_rxr(rpc_parents_1: &[Vec<RpcHash>], rpc_parents_2: &[Vec<RpcHash>]) {
        assert_eq!(rpc_parents_1, rpc_parents_2);
    }
    fn test_parents_by_level_rxp(rpc_parents: &[Vec<RpcHash>], proto_parents: &[sahyadri_wire::RpcBlockLevelParents]) {
        for (r_level_parents, proto_level_parents) in rpc_parents.iter().zip_eq(proto_parents.iter()) {
            for (r_parent, proto_parent) in r_level_parents.iter().zip_eq(proto_level_parents.parent_hashes.iter()) {
                assert_eq!(r_parent.to_string(), *proto_parent);
            }
        }
    }

    #[test]
    fn test_rpc_block_level_parents() {
        let proto_block_level_parents = sahyadri_wire::RpcBlockLevelParents {
            parent_hashes: vec![new_unique().to_string(), new_unique().to_string(), new_unique().to_string()],
        };
        let rpc_block_level_parents: Vec<RpcHash> = (&proto_block_level_parents).try_into().unwrap();
        let proto_block_level_parents_reconverted: sahyadri_wire::RpcBlockLevelParents = rpc_block_level_parents.as_slice().into();
        for (i, _) in rpc_block_level_parents.iter().enumerate() {
            assert_eq!(proto_block_level_parents.parent_hashes[i], rpc_block_level_parents[i].to_string());
            assert_eq!(proto_block_level_parents_reconverted.parent_hashes[i], rpc_block_level_parents[i].to_string());
            assert_eq!(proto_block_level_parents.parent_hashes[i], proto_block_level_parents_reconverted.parent_hashes[i]);
        }
        assert_eq!(proto_block_level_parents, proto_block_level_parents_reconverted);

        let rpc_block_level_parents: Vec<RpcHash> = vec![new_unique(), new_unique()];
        let proto_block_level_parents: sahyadri_wire::RpcBlockLevelParents = rpc_block_level_parents.as_slice().into();
        let rpc_block_level_parents_reconverted: Vec<RpcHash> = (&proto_block_level_parents).try_into().unwrap();

        assert_eq!(rpc_block_level_parents, rpc_block_level_parents_reconverted);
        for ((p_hash, r1_hash), r2_hash) in
            proto_block_level_parents.parent_hashes.iter().zip_eq(rpc_block_level_parents).zip_eq(rpc_block_level_parents_reconverted)
        {
            assert_eq!(p_hash, &r1_hash.to_string());
            assert_eq!(p_hash, &r2_hash.to_string());
            assert_eq!(r1_hash, r2_hash);
        }
    }

    #[test]
    fn test_rpc_header() {
        let header = Header::new_finalized(
            0,
            vec![vec![new_unique(), new_unique(), new_unique()], vec![new_unique()], vec![new_unique(), new_unique()]]
                .try_into()
                .unwrap(),
            new_unique(),
            new_unique(),
            new_unique(),
            123,
            12345,
            98765,
            120055,
            459912.into(),
            1928374,
            new_unique(),
        );
        let rpc_header = RpcHeader::from(header);
        let proto_header: sahyadri_wire::RpcBlockHeader = (&rpc_header).into();
        let reconverted_rpc_header: RpcHeader = (&proto_header).try_into().unwrap();
        let reconverted_proto_header: sahyadri_wire::RpcBlockHeader = (&reconverted_rpc_header).into();

        assert_eq!(rpc_header.parents_by_level, reconverted_rpc_header.parents_by_level);
        assert_eq!(proto_header.parents, reconverted_proto_header.parents.to_vec());
        test_parents_by_level_rxr(&rpc_header.parents_by_level, &reconverted_rpc_header.parents_by_level);
        test_parents_by_level_rxp(&rpc_header.parents_by_level, &proto_header.parents);
        test_parents_by_level_rxp(&rpc_header.parents_by_level, &reconverted_proto_header.parents);
        test_parents_by_level_rxp(&reconverted_rpc_header.parents_by_level, &reconverted_proto_header.parents);

        assert_eq!(rpc_header.hash, reconverted_rpc_header.hash);
        assert_eq!(proto_header, reconverted_proto_header);
    }

    #[test]
    fn test_rpc_block() {
        let header = Header::new_finalized(
            0,
            vec![vec![new_unique(), new_unique(), new_unique()], vec![new_unique()], vec![new_unique(), new_unique()]]
                .try_into()
                .unwrap(),
            new_unique(),
            new_unique(),
            new_unique(),
            123,
            12345,
            98765,
            120055,
            459912.into(),
            1928374,
            new_unique(),
        );
        let consensus_block = Block::from_header(header);
        let rpc_block: RpcBlock = (&consensus_block).into();
        let proto_block: sahyadri_wire::RpcBlock = (&rpc_block).into();
        let rpc_block_converted_from_proto: RpcBlock = (&proto_block).try_into().unwrap();
        let consensus_block_reconverted: Block = rpc_block_converted_from_proto.clone().try_into().unwrap();
        let rpc_block_reconverted_from_consensus: RpcBlock = (&consensus_block_reconverted).into();
        let proto_block_reconverted: sahyadri_wire::RpcBlock = (&rpc_block_reconverted_from_consensus).into();
        let consensus_parents = Vec::from(&consensus_block.header.parents_by_level);
        let consensus_reconverted_parents = Vec::from(&consensus_block_reconverted.header.parents_by_level);

        assert_eq!(rpc_block.header.parents_by_level, rpc_block_converted_from_proto.header.parents_by_level);
        assert_eq!(proto_block.header.as_ref().unwrap().parents, proto_block_reconverted.header.as_ref().unwrap().parents);
        test_parents_by_level_rxr(&rpc_block.header.parents_by_level, &rpc_block_converted_from_proto.header.parents_by_level);
        test_parents_by_level_rxr(&rpc_block.header.parents_by_level, &rpc_block_reconverted_from_consensus.header.parents_by_level);
        test_parents_by_level_rxr(&consensus_parents, &rpc_block_converted_from_proto.header.parents_by_level);
        test_parents_by_level_rxr(&consensus_parents, &consensus_reconverted_parents);
        test_parents_by_level_rxp(&rpc_block.header.parents_by_level, &proto_block.header.as_ref().unwrap().parents);
        test_parents_by_level_rxp(&rpc_block.header.parents_by_level, &proto_block_reconverted.header.as_ref().unwrap().parents);
        test_parents_by_level_rxp(
            &rpc_block_converted_from_proto.header.parents_by_level,
            &proto_block_reconverted.header.as_ref().unwrap().parents,
        );

        assert_eq!(consensus_block.hash(), consensus_block_reconverted.hash());
        assert_eq!(proto_block, proto_block_reconverted);
    }
}
