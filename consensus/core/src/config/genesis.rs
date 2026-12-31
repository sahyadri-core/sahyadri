use crate::{
    block::Block,
    header::{CompressedParents, Header},
    subnets::SUBNETWORK_ID_COINBASE,
    tx::Transaction,
};
use sahyadri_hashes::{Hash, ZERO_HASH};
/// Empty SMT account root. Inlined here to avoid a consensus-core → smt
/// dependency cycle. MUST equal `sahyadri_smt::EMPTY` (= [0u8; 32]).
const EMPTY_ACCOUNT_ROOT: Hash = Hash::from_bytes([0u8; 32]);

/// The constants uniquely representing the genesis block
#[derive(Clone, Debug)]
pub struct GenesisBlock {
    pub hash: Hash,
    pub version: u16,
    pub hash_merkle_root: Hash,
    pub account_commitment: Hash,
    pub timestamp: u64,
    pub bits: u32,
    pub nonce: u64,
    pub daa_score: u64,
    pub coinbase_payload: &'static [u8],
}

impl GenesisBlock {
    pub fn build_genesis_transactions(&self) -> Vec<Transaction> {
        vec![Transaction::new(0, Vec::new(), Vec::new(), 0, SUBNETWORK_ID_COINBASE, 0, self.coinbase_payload.to_vec())]
    }
}

impl From<&GenesisBlock> for Header {
    fn from(genesis: &GenesisBlock) -> Self {
        Header::new_finalized(
            genesis.version,
            CompressedParents::default(),
            genesis.hash_merkle_root,
            ZERO_HASH,
            genesis.account_commitment,
            genesis.timestamp,
            genesis.bits,
            genesis.nonce,
            genesis.daa_score,
            0.into(),
            0,
            ZERO_HASH,
        )
    }
}

impl From<&GenesisBlock> for Block {
    fn from(genesis: &GenesisBlock) -> Self {
        Block::new(genesis.into(), genesis.build_genesis_transactions())
    }
}

impl From<(&Header, &'static [u8])> for GenesisBlock {
    fn from((header, payload): (&Header, &'static [u8])) -> Self {
        Self {
            hash: header.hash,
            version: header.version,
            hash_merkle_root: header.hash_merkle_root,
            account_commitment: header.account_commitment,
            timestamp: header.timestamp,
            bits: header.bits,
            nonce: header.nonce,
            daa_score: header.daa_score,
            coinbase_payload: payload,
        }
    }
}

/// The genesis block of the block-DAG which serves as the public transaction ledger for the main network.
pub const GENESIS: GenesisBlock = GenesisBlock {
    hash: Hash::from_bytes([
    0x1a,
    0x5a,
    0xca,
    0x75,
    0x9a,
    0xae,
    0x2e,
    0x13,
    0x3f,
    0x2f,
    0xf2,
    0x0c,
    0x2a,
    0x32,
    0x84,
    0x2e,
    0x2e,
    0x0e,
    0xca,
    0x05,
    0x4c,
    0x1a,
    0xd5,
    0x02,
    0x77,
    0x57,
    0x3a,
    0xd6,
    0xbc,
    0xe4,
    0xcc,
    0xf2,
]),
    version: 0,
    hash_merkle_root: Hash::from_bytes([
    0x64,
    0xca,
    0xfd,
    0x5b,
    0x6f,
    0x3d,
    0xc5,
    0xf1,
    0xf7,
    0xcf,
    0xed,
    0x83,
    0x3d,
    0x4f,
    0xad,
    0x66,
    0xe0,
    0x5b,
    0x5f,
    0x83,
    0xc4,
    0x3b,
    0xca,
    0x35,
    0x0a,
    0x10,
    0xbb,
    0x16,
    0x4c,
    0x92,
    0x8c,
    0x4d,
]),
    account_commitment: EMPTY_ACCOUNT_ROOT,

    timestamp: 1798694004167,
    bits: 0x20050000,
    nonce: 0,
    daa_score: 0,
    #[rustfmt::skip]
    coinbase_payload: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Blue score
        0x00, 0xE1, 0xF5, 0x05, 0x00, 0x00, 0x00, 0x00, // Subsidy
        0x00, 0x00, // Script version
        0x01,       // Varint
        0x00,       // OP-FALSE
        0x73, 0x61, 0x68, 0x79, 0x61, 0x64, 0x72, 0x69, // sahyadri-mainnet
        0x2d, 0x6d, 0x61, 0x69, 0x6e, 0x6e, 0x65, 0x74,
    ],
};

pub const TESTNET_GENESIS: GenesisBlock = GenesisBlock {
    hash: Hash::from_bytes([
        0x7c, 0xe9, 0xb4, 0x36, 0xbc, 0xfd, 0x6e, 0x7a, 0x65, 0x70, 0xbd, 0x59, 0xf7, 0x3f, 0x57, 0x83, 0xd4, 0x40, 0x5d, 0x57, 0xc5,
        0xd9, 0xa6, 0x28, 0x53, 0x51, 0x96, 0x2e, 0x54, 0xe2, 0xb3, 0x93,
    ]),
    version: 0,
    hash_merkle_root: Hash::from_bytes([
        0x4d, 0x11, 0xe8, 0xa6, 0x51, 0x4e, 0x01, 0x4d, 0x53, 0xbc, 0xd3, 0xfd, 0x61, 0x7b, 0x6d, 0x80, 0x81, 0x0c, 0x2d, 0xf6, 0xfc,
        0x56, 0x1d, 0xd1, 0x25, 0x1a, 0x00, 0x0d, 0x6f, 0x82, 0x3d, 0x76,
    ]),
    account_commitment: EMPTY_ACCOUNT_ROOT,
    timestamp: 0x17c5f62fbb6,
    bits: 0x20050000,
    nonce: 0x14582,
    daa_score: 0,
    #[rustfmt::skip]
    coinbase_payload: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Blue score
        0x00, 0xE1, 0xF5, 0x05, 0x00, 0x00, 0x00, 0x00, // Subsidy
        0x00, 0x00, // Script version
        0x01,                                                                         // Varint
        0x00,                                                                         // OP-FALSE
        0x6b, 0x61, 0x73, 0x70, 0x61, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x6e, 0x65, 0x74, // sahyadri-testnet
    ],
};

pub const TESTNET11_GENESIS: GenesisBlock = GenesisBlock {
    hash: Hash::from_bytes([
        0x2c, 0x93, 0x98, 0xb2, 0x9f, 0xc0, 0x36, 0x2f, 0xaf, 0x4c, 0xa1, 0x13, 0xf0, 0x66, 0x53, 0x24, 0xb5, 0xd1, 0x79, 0x16, 0x0f,
        0xc4, 0x06, 0xbc, 0x22, 0x10, 0xd4, 0x1f, 0xe7, 0x45, 0x0c, 0x74,
    ]),
    hash_merkle_root: Hash::from_bytes([
        0x71, 0xaa, 0xc0, 0x5c, 0x44, 0x30, 0x81, 0xf6, 0xca, 0xb4, 0xaa, 0x1f, 0xcb, 0x97, 0x6b, 0x08, 0x3d, 0x12, 0x90, 0xac, 0x02,
        0x22, 0xf2, 0xd0, 0x22, 0x77, 0x83, 0x32, 0x9b, 0x07, 0x6e, 0x4a,
    ]),
    bits: 504155340, // see `gen_testnet11_genesis`
    #[rustfmt::skip]
    coinbase_payload: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Blue score
        0x00, 0xE1, 0xF5, 0x05, 0x00, 0x00, 0x00, 0x00, // Subsidy
        0x00, 0x00, // Script version
        0x01,                                                                         // Varint
        0x00,                                                                         // OP-FALSE
        0x6b, 0x61, 0x73, 0x70, 0x61, 0x2d, 0x74, 0x65, 0x73, 0x74, 0x6e, 0x65, 0x74, // sahyadri-testnet
        11, 4                                                                         // TN11, Relaunch 4
    ],
    ..TESTNET_GENESIS
};

pub const SIMNET_GENESIS: GenesisBlock = GenesisBlock {
    hash: Hash::from_bytes([
        0x89, 0x63, 0x50, 0x93, 0xaf, 0xad, 0xea, 0xc8, 0x32, 0xfe, 0xbc, 0x23, 0x49, 0x40, 0x1b, 0xf8, 0xc9, 0xbf, 0x31, 0xce, 0xc3,
        0x9b, 0x75, 0xd9, 0xb4, 0x28, 0x5b, 0xb8, 0x5e, 0x62, 0x48, 0x93,
    ]),
    version: 0,
    hash_merkle_root: Hash::from_bytes([
        0xad, 0xab, 0x72, 0xf2, 0xca, 0xf1, 0x61, 0xc0, 0x38, 0x3f, 0x9b, 0xe9, 0x53, 0xfc, 0x15, 0x4b, 0x8d, 0x64, 0x72, 0xf3, 0xf2,
        0x59, 0x97, 0xe4, 0xb2, 0xb8, 0x4d, 0xf0, 0xa3, 0x23, 0x5b, 0x86,
    ]),
    account_commitment: EMPTY_ACCOUNT_ROOT,
    timestamp: 0x17c5f62fbb6,
    bits: 0x207fffff,
    nonce: 0x2,
    daa_score: 0,
    #[rustfmt::skip]
    coinbase_payload: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Blue score
        0x00, 0xE1, 0xF5, 0x05, 0x00, 0x00, 0x00, 0x00, // Subsidy
        0x00, 0x00, // Script version
        0x01,                                                                   // Varint
        0x00,                                                                   // OP-FALSE
        0x6b, 0x61, 0x73, 0x70, 0x61, 0x2d, 0x73, 0x69, 0x6d, 0x6e, 0x65, 0x74, // sahyadri-simnet
    ],
};

pub const DEVNET_GENESIS: GenesisBlock = GenesisBlock {
    hash: Hash::from_bytes([
        0x82, 0xa4, 0x80, 0x15, 0xd5, 0xfb, 0xe6, 0x67, 0x17, 0xc0, 0x6a, 0x4b, 0x5e, 0xcf, 0xe1, 0xf8, 0xab, 0x1c, 0xad, 0xb3, 0x68,
        0x16, 0x59, 0xfc, 0xd8, 0xf9, 0x7a, 0xcf, 0x03, 0x7f, 0xb1, 0xb5,
    ]),
    version: 0,
    hash_merkle_root: Hash::from_bytes([
        0x1b, 0x97, 0xfd, 0x74, 0x4e, 0xee, 0xa6, 0x66, 0xfd, 0x5e, 0x45, 0x88, 0x81, 0x10, 0xd6, 0x83, 0x9f, 0x4d, 0x1e, 0x39, 0xa9,
        0x5a, 0x51, 0x34, 0xc4, 0x3d, 0x82, 0x28, 0x12, 0x98, 0xbc, 0xd3,
    ]),
    account_commitment: EMPTY_ACCOUNT_ROOT,
    timestamp: 0x11e9db49828,
    // bits: 525264379, // Golang devnet genesis bits
    bits: 0x1e21bc1c, // Bits with ~testnet-like difficulty for slow devnet start
    nonce: 0x48e5e,
    daa_score: 0,
    #[rustfmt::skip]
    coinbase_payload: &[
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Blue score
        0x00, 0xE1, 0xF5, 0x05, 0x00, 0x00, 0x00, 0x00, // Subsidy
        0x00, 0x00, // Script version
        0x01,                                                                   // Varint
        0x00,                                                                   // OP-FALSE
        0x6b, 0x61, 0x73, 0x70, 0x61, 0x2d, 0x64, 0x65, 0x76, 0x6e, 0x65, 0x74, // sahyadri-devnet
    ],
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::bps::Bps, merkle::calc_hash_merkle_root};

    #[test]
    fn test_empty_account_root_is_zero() {
        assert_eq!(EMPTY_ACCOUNT_ROOT.as_bytes(), [0u8; 32].as_slice());
    }

    #[test]
    fn test_genesis_hashes() {
        [GENESIS, TESTNET_GENESIS, TESTNET11_GENESIS, SIMNET_GENESIS, DEVNET_GENESIS].into_iter().for_each(|genesis| {
            let block: Block = (&genesis).into();
            assert_hashes_eq(calc_hash_merkle_root(block.transactions.iter()), block.header.hash_merkle_root);
            assert_hashes_eq(block.hash(), genesis.hash);
        });
    }

    #[test]
    #[ignore]
    fn gen_testnet11_genesis() {
        let bps = Bps::<1>::bps();
        let mut genesis = TESTNET_GENESIS;
        let target = sahyadri_math::Uint256::from_compact_target_bits(genesis.bits);
        let scaled_target = target * bps / 100;
        let scaled_bits = scaled_target.compact_target_bits();
        genesis.bits = scaled_bits;
        if genesis.bits != TESTNET11_GENESIS.bits {
            panic!("Testnet 11: new bits: {}\nnew hash: {:#04x?}", scaled_bits, Block::from(&genesis).hash().as_bytes());
        }
    }

    fn assert_hashes_eq(got: Hash, expected: Hash) {
        if got != expected {
            // Special hex print to ease changing the genesis hash according to the print if needed
            panic!("Got hash {:#04x?} while expecting {:#04x?}", got.as_bytes(), expected.as_bytes());
        }
    }
}
