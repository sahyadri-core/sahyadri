use crate::field::Fp;
use crate::poseidon2::{bytes32_to_fp4, compress, fp4_to_bytes32, sponge_hash, DOMAIN_ACCOUNT};
use std::collections::HashMap;
use std::sync::OnceLock;

pub const TREE_DEPTH: usize = 32;
pub type Digest = [Fp; 4];

static ZERO_HASHES: OnceLock<[Digest; TREE_DEPTH + 1]> = OnceLock::new();

pub fn zero_hashes() -> &'static [Digest; TREE_DEPTH + 1] {
    ZERO_HASHES.get_or_init(|| {
        let mut zeros = [[Fp::ZERO; 4]; TREE_DEPTH + 1];
        for level in 0..TREE_DEPTH {
            zeros[level + 1] = compress(&zeros[level], &zeros[level]);
        }
        zeros
    })
}

pub fn hash_account_state(
    balance: u64,
    saras_index: u64,
    saras_bitmap: u64,
    saras_commitment: &[u8; 32],
) -> Digest {
    let sc = bytes32_to_fp4(saras_commitment);
    let input = [
        Fp::new(balance),
        Fp::new(saras_index),
        Fp::new(saras_bitmap),
        sc[0],
        sc[1],
        sc[2],
        sc[3],
    ];
    sponge_hash(DOMAIN_ACCOUNT, &input)
}

#[derive(Clone, Default)]
pub struct IndexedMerkleTree {
    nodes: HashMap<(u8, u32), Digest>,
}

impl IndexedMerkleTree {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
        }
    }

    pub fn node(&self, level: usize, idx: u32) -> Digest {
        self.nodes
            .get(&(level as u8, idx))
            .copied()
            .unwrap_or_else(|| zero_hashes()[level])
    }

    pub fn root(&self) -> Digest {
        self.node(TREE_DEPTH, 0)
    }

    pub fn root_bytes(&self) -> [u8; 32] {
        fp4_to_bytes32(&self.root())
    }

    pub fn get_leaf(&self, index: u32) -> Digest {
        self.node(0, index)
    }

    pub fn prove(&self, index: u32) -> [Digest; TREE_DEPTH] {
        let mut siblings = [[Fp::ZERO; 4]; TREE_DEPTH];
        let mut cur = index;
        for level in 0..TREE_DEPTH {
            siblings[level] = self.node(level, cur ^ 1);
            cur >>= 1;
        }
        siblings
    }

    pub fn update(&mut self, index: u32, leaf: Digest) -> Digest {
        let zeros = zero_hashes();
        let mut cur_idx = index;
        let mut cur_hash = leaf;

        if cur_hash == zeros[0] {
            self.nodes.remove(&(0, cur_idx));
        } else {
            self.nodes.insert((0, cur_idx), cur_hash);
        }

        for level in 0..TREE_DEPTH {
            let sibling = self.node(level, cur_idx ^ 1);
            let parent = if cur_idx & 1 == 0 {
                compress(&cur_hash, &sibling)
            } else {
                compress(&sibling, &cur_hash)
            };
            cur_idx >>= 1;
            cur_hash = parent;

            let next_level = level + 1;
            if cur_hash == zeros[next_level] {
                self.nodes.remove(&(next_level as u8, cur_idx));
            } else {
                self.nodes.insert((next_level as u8, cur_idx), cur_hash);
            }
        }

        cur_hash
    }

    pub fn verify_path(
        root: &Digest,
        index: u32,
        leaf: &Digest,
        siblings: &[Digest; TREE_DEPTH],
    ) -> bool {
        let mut cur_idx = index;
        let mut cur_hash = *leaf;
        for level in 0..TREE_DEPTH {
            cur_hash = if cur_idx & 1 == 0 {
                compress(&cur_hash, &siblings[level])
            } else {
                compress(&siblings[level], &cur_hash)
            };
            cur_idx >>= 1;
        }
        &cur_hash == root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(v: u64) -> Digest {
        hash_account_state(v, 0, 0, &[v as u8; 32])
    }

    #[test]
    fn test_empty_and_single_update() {
        let mut tree = IndexedMerkleTree::new();
        let empty_root = tree.root();
        assert_eq!(empty_root, zero_hashes()[TREE_DEPTH]);

        let l = leaf(100);
        let r1 = tree.update(42, l);
        assert_ne!(r1, empty_root);

        let proof = tree.prove(42);
        assert!(IndexedMerkleTree::verify_path(&r1, 42, &l, &proof));
        assert!(!IndexedMerkleTree::verify_path(&r1, 42, &leaf(101), &proof));
        assert!(!IndexedMerkleTree::verify_path(&r1, 43, &l, &proof));

        let r2 = tree.update(42, zero_hashes()[0]);
        assert_eq!(r2, empty_root);
    }

    #[test]
    fn test_order_independence() {
        let mut t1 = IndexedMerkleTree::new();
        let mut t2 = IndexedMerkleTree::new();

        for i in 0u32..32 {
            t1.update(i * 1000, leaf(i as u64 + 1));
        }
        for i in (0u32..32).rev() {
            t2.update(i * 1000, leaf(i as u64 + 1));
        }
        assert_eq!(t1.root(), t2.root());
    }
}
