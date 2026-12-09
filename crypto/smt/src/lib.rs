//! Sahyadri Sparse Merkle Tree (SMT).
//!
//! 256-level binary tree keyed by a 32-byte hash. Subtrees holding a single
//! leaf are compressed into that leaf, so the tree shape (and therefore the
//! root) is canonical: it depends only on the set of (key, value) pairs,
//! never on insertion order. Nodes are content-addressed, so a new root can
//! be derived from a parent root without mutating any existing state.

use p3_field::{PrimeCharacteristicRing, PrimeField64};
use p3_goldilocks::{Goldilocks, Poseidon2Goldilocks};
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge};
use rand::SeedableRng;
use rand::rngs::Xoshiro256PlusPlus;
use std::collections::HashMap;

pub type H256 = [u8; 32];

/// Root of an empty tree / hash of an empty subtree.
pub const EMPTY: H256 = [0u8; 32];

const TREE_DEPTH: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Leaf { key: H256, value: H256 },
    Branch { left: H256, right: H256 },
}

impl Node {
    pub fn hash(&self) -> H256 {
        match self {
            Node::Leaf { key, value } => hash_leaf(key, value),
            Node::Branch { left, right } => hash_branch(left, right),
        }
    }

    pub const ENCODED_SIZE: usize = 65;

    pub fn encode(&self) -> [u8; Self::ENCODED_SIZE] {
        let mut out = [0u8; Self::ENCODED_SIZE];
        match self {
            Node::Leaf { key, value } => {
                out[0] = 0;
                out[1..33].copy_from_slice(key);
                out[33..65].copy_from_slice(value);
            }
            Node::Branch { left, right } => {
                out[0] = 1;
                out[1..33].copy_from_slice(left);
                out[33..65].copy_from_slice(right);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != Self::ENCODED_SIZE {
            return None;
        }
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        a.copy_from_slice(&bytes[1..33]);
        b.copy_from_slice(&bytes[33..65]);
        match bytes[0] {
            0 => Some(Node::Leaf { key: a, value: b }),
            1 => Some(Node::Branch { left: a, right: b }),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmtError {
    MissingNode(H256),
    DepthExceeded,
}

// ── Poseidon2 hash for STARK-friendly SMT ──────────────────────

/// Poseidon2 permutation for Goldilocks, width 8.
pub type Perm = Poseidon2Goldilocks<8>;

/// Sponge hash: width=8, rate=4, output=4 field elements.
pub type MyHash = PaddingFreeSponge<Perm, 8, 4, 4>;

/// Build the hasher with deterministic round constants.
/// Seed 1 matches the STARK config, so the same hash is reproducible
/// across prover / verifier.
fn make_poseidon2_hasher() -> MyHash {
    let mut rng = Xoshiro256PlusPlus::seed_from_u64(1);
    let perm = Perm::new_from_rng_128(&mut rng);
    MyHash::new(perm)
}

/// Convert 32 bytes → 4 Goldilocks field elements (8 bytes each, LE).
fn bytes_to_goldilocks(bytes: &[u8; 32]) -> [Goldilocks; 4] {
    let mut out = [Goldilocks::from_u64(0); 4];
    let mut i = 0;
    while i < 4 {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[i * 8..(i + 1) * 8]);
        out[i] = Goldilocks::from_u64(u64::from_le_bytes(buf));
        i += 1;
    }
    out
}

/// Convert 4 Goldilocks field elements → 32 bytes (canonical, LE).
fn goldilocks_to_bytes(fields: &[Goldilocks; 4]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, f) in fields.iter().enumerate() {
        let bytes = f.as_canonical_u64().to_le_bytes();
        out[i * 8..(i + 1) * 8].copy_from_slice(&bytes);
    }
    out
}

/// Build a domain separator as 4 Goldilocks field elements from an
/// ASCII string (padded with zeros to 32 bytes).
fn domain_from_bytes(bytes: &[u8]) -> [Goldilocks; 4] {
    let mut padded = [0u8; 32];
    let n = bytes.len().min(32);
    padded[..n].copy_from_slice(&bytes[..n]);
    bytes_to_goldilocks(&padded)
}

fn leaf_domain() -> [Goldilocks; 4] {
    domain_from_bytes(b"SAHYADRI_SMT_LEAF_V1")
}

fn branch_domain() -> [Goldilocks; 4] {
    domain_from_bytes(b"SAHYADRI_SMT_BRANCH_V1")
}

fn key_domain() -> [Goldilocks; 4] {
    domain_from_bytes(b"SAHYADRI_SMT_KEY_V1")
}

/// Hash a leaf as Poseidon2(domain_leaf || key || value).
/// Input is 12 field elements (multiple of rate 4).
pub fn hash_leaf(key: &H256, value: &H256) -> H256 {
    let hasher = make_poseidon2_hasher();
    let key_f = bytes_to_goldilocks(key);
    let value_f = bytes_to_goldilocks(value);
    let domain = leaf_domain();

    let mut input = [Goldilocks::from_u64(0); 12];
    input[0..4].copy_from_slice(&domain);
    input[4..8].copy_from_slice(&key_f);
    input[8..12].copy_from_slice(&value_f);

    let digest: [Goldilocks; 4] = hasher.hash_iter(input.iter().copied());
    goldilocks_to_bytes(&digest)
}

/// Hash a branch as Poseidon2(domain_branch || left || right).
/// Input is 12 field elements (multiple of rate 4).
pub fn hash_branch(left: &H256, right: &H256) -> H256 {
    let hasher = make_poseidon2_hasher();
    let left_f = bytes_to_goldilocks(left);
    let right_f = bytes_to_goldilocks(right);
    let domain = branch_domain();

    let mut input = [Goldilocks::from_u64(0); 12];
    input[0..4].copy_from_slice(&domain);
    input[4..8].copy_from_slice(&left_f);
    input[8..12].copy_from_slice(&right_f);

    let digest: [Goldilocks; 4] = hasher.hash_iter(input.iter().copied());
    goldilocks_to_bytes(&digest)
}

/// Hash arbitrary bytes into a tree key (use for account keys).
/// Input: domain_key (4) + ceil(len/32) chunks × 4 field elements.
/// Total is always a multiple of rate 4.
pub fn hash_key(data: &[u8]) -> H256 {
    let hasher = make_poseidon2_hasher();
    let domain = key_domain();

    // Absorb the original byte length to prevent zero-padding aliasing.
    // Without this, [0x01, 0x02] and [0x01, 0x02, 0x00] produce the same
    // hash after padding to 32 bytes — distinct account keys would collide.
    let data_len = data.len() as u64;
    let mut len_bytes = [0u8; 32];
    len_bytes[..8].copy_from_slice(&data_len.to_le_bytes());

    // Pad input to multiple of 32 bytes; ensure at least one chunk.
    let mut padded = data.to_vec();
    while padded.len() % 32 != 0 {
        padded.push(0);
    }
    if padded.is_empty() {
        padded.resize(32, 0);
    }

    let mut input: Vec<Goldilocks> = Vec::with_capacity(4 + 4 + (padded.len() / 32) * 4);
    input.extend_from_slice(&domain);
    // Include the original length as 4 field elements (keeps total
    // a multiple of the rate-4 sponge).
    input.extend_from_slice(&bytes_to_goldilocks(&len_bytes));
    for chunk in padded.chunks(32) {
        let mut arr = [0u8; 32];
        arr.copy_from_slice(chunk);
        input.extend_from_slice(&bytes_to_goldilocks(&arr));
    }

    let digest: [Goldilocks; 4] = hasher.hash_iter(input.into_iter());
    goldilocks_to_bytes(&digest)
}

#[inline]
fn bit(key: &H256, i: usize) -> u8 {
    (key[i / 8] >> (7 - (i % 8))) & 1
}

/// Node storage. A DB-backed implementation (and an overlay on top of it)
/// will implement this later; `MemStore` is used for tests.
pub trait NodeStore {
    fn get(&self, hash: &H256) -> Option<Node>;
    /// Store the node and return its hash.
    fn put(&mut self, node: Node) -> H256;
}

#[derive(Default, Clone)]
pub struct MemStore {
    nodes: HashMap<H256, Node>,
}

impl NodeStore for MemStore {
    fn get(&self, hash: &H256) -> Option<Node> {
        self.nodes.get(hash).cloned()
    }
    fn put(&mut self, node: Node) -> H256 {
        let h = node.hash();
        self.nodes.insert(h, node);
        h
    }
}

/// Node store backed by a base store + pending write set.
///
/// Reads hit `pending` first, then `base`. Writes only touch `pending`,
/// so the base (persistent) store is never mutated during speculative work.
pub struct OverlayStore<'a, B: NodeStore> {
    base: &'a B,
    pending: HashMap<H256, Node>,
}

impl<'a, B: NodeStore> OverlayStore<'a, B> {
    pub fn new(base: &'a B) -> Self {
        Self { base, pending: HashMap::new() }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn into_pending(self) -> impl Iterator<Item = (H256, Node)> {
        self.pending.into_iter()
    }
}

impl<'a, B: NodeStore> NodeStore for OverlayStore<'a, B> {
    fn get(&self, hash: &H256) -> Option<Node> {
        self.pending.get(hash).cloned().or_else(|| self.base.get(hash))
    }
    fn put(&mut self, node: Node) -> H256 {
        let h = node.hash();
        self.pending.insert(h, node);
        h
    }
}

fn is_leaf<S: NodeStore>(store: &S, h: &H256) -> Result<bool, SmtError> {
    Ok(matches!(store.get(h).ok_or(SmtError::MissingNode(*h))?, Node::Leaf { .. }))
}

/// Set (`Some`) or delete (`None`) a key. Returns the new root.
pub fn update<S: NodeStore>(store: &mut S, root: H256, key: &H256, value: Option<H256>) -> Result<H256, SmtError> {
    update_at(store, root, 0, key, value)
}

/// Apply many changes. Order does not affect the resulting root.
pub fn update_many<S: NodeStore, I: IntoIterator<Item = (H256, Option<H256>)>>(
    store: &mut S,
    mut root: H256,
    changes: I,
) -> Result<H256, SmtError> {
    for (key, value) in changes {
        root = update(store, root, &key, value)?;
    }
    Ok(root)
}

fn update_at<S: NodeStore>(store: &mut S, node_hash: H256, depth: usize, key: &H256, value: Option<H256>) -> Result<H256, SmtError> {
    if node_hash == EMPTY {
        return Ok(match value {
            Some(v) => store.put(Node::Leaf { key: *key, value: v }),
            None => EMPTY,
        });
    }
    let node = store.get(&node_hash).ok_or(SmtError::MissingNode(node_hash))?;
    match node {
        Node::Leaf { key: k, value: v } => {
            if &k == key {
                return Ok(match value {
                    Some(nv) => store.put(Node::Leaf { key: k, value: nv }),
                    None => EMPTY,
                });
            }
            let Some(nv) = value else { return Ok(node_hash) };
            split(store, depth, k, v, *key, nv)
        }
        Node::Branch { left, right } => {
            if depth >= TREE_DEPTH {
                return Err(SmtError::DepthExceeded);
            }
            let (l, r) = if bit(key, depth) == 0 {
                (update_at(store, left, depth + 1, key, value)?, right)
            } else {
                (left, update_at(store, right, depth + 1, key, value)?)
            };
            normalize(store, l, r)
        }
    }
}

/// Place two distinct leaves under a new subtree rooted at `depth`.
fn split<S: NodeStore>(store: &mut S, depth: usize, ka: H256, va: H256, kb: H256, vb: H256) -> Result<H256, SmtError> {
    if depth >= TREE_DEPTH {
        return Err(SmtError::DepthExceeded);
    }
    let (ba, bb) = (bit(&ka, depth), bit(&kb, depth));
    if ba != bb {
        let ha = store.put(Node::Leaf { key: ka, value: va });
        let hb = store.put(Node::Leaf { key: kb, value: vb });
        let (l, r) = if ba == 0 { (ha, hb) } else { (hb, ha) };
        Ok(store.put(Node::Branch { left: l, right: r }))
    } else {
        let child = split(store, depth + 1, ka, va, kb, vb)?;
        let (l, r) = if ba == 0 { (child, EMPTY) } else { (EMPTY, child) };
        Ok(store.put(Node::Branch { left: l, right: r }))
    }
}

/// Keep the tree canonical after a child changed (collapse on delete).
fn normalize<S: NodeStore>(store: &mut S, l: H256, r: H256) -> Result<H256, SmtError> {
    match (l == EMPTY, r == EMPTY) {
        (true, true) => Ok(EMPTY),
        (false, true) if is_leaf(&*store, &l)? => Ok(l),
        (true, false) if is_leaf(&*store, &r)? => Ok(r),
        _ => Ok(store.put(Node::Branch { left: l, right: r })),
    }
}

pub fn get<S: NodeStore>(store: &S, root: H256, key: &H256) -> Result<Option<H256>, SmtError> {
    let mut cur = root;
    let mut depth = 0usize;
    loop {
        if cur == EMPTY {
            return Ok(None);
        }
        match store.get(&cur).ok_or(SmtError::MissingNode(cur))? {
            Node::Leaf { key: k, value } => return Ok(if &k == key { Some(value) } else { None }),
            Node::Branch { left, right } => {
                if depth >= TREE_DEPTH {
                    return Err(SmtError::DepthExceeded);
                }
                cur = if bit(key, depth) == 0 { left } else { right };
                depth += 1;
            }
        }
    }
}

// ───────────────────────── Proofs ─────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Terminal {
    Empty,
    Leaf { key: H256, value: H256 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// Sibling hashes from the root downwards.
    pub siblings: Vec<H256>,
    pub terminal: Terminal,
}

pub fn prove<S: NodeStore>(store: &S, root: H256, key: &H256) -> Result<Proof, SmtError> {
    let mut siblings = Vec::new();
    let mut cur = root;
    let mut depth = 0usize;
    loop {
        if cur == EMPTY {
            return Ok(Proof { siblings, terminal: Terminal::Empty });
        }
        match store.get(&cur).ok_or(SmtError::MissingNode(cur))? {
            Node::Leaf { key: k, value } => {
                return Ok(Proof { siblings, terminal: Terminal::Leaf { key: k, value } });
            }
            Node::Branch { left, right } => {
                if depth >= TREE_DEPTH {
                    return Err(SmtError::DepthExceeded);
                }
                if bit(key, depth) == 0 {
                    siblings.push(right);
                    cur = left;
                } else {
                    siblings.push(left);
                    cur = right;
                }
                depth += 1;
            }
        }
    }
}

fn compute_root(key: &H256, proof: &Proof) -> H256 {
    let mut h = match &proof.terminal {
        Terminal::Empty => EMPTY,
        Terminal::Leaf { key, value } => hash_leaf(key, value),
    };
    for (i, sib) in proof.siblings.iter().enumerate().rev() {
        h = if bit(key, i) == 0 { hash_branch(&h, sib) } else { hash_branch(sib, &h) };
    }
    h
}

fn shares_prefix(a: &H256, b: &H256, n: usize) -> bool {
    (0..n).all(|i| bit(a, i) == bit(b, i))
}

/// `key -> value` is present under `root`.
pub fn verify_inclusion(root: &H256, key: &H256, value: &H256, proof: &Proof) -> bool {
    match &proof.terminal {
        Terminal::Leaf { key: k, value: v } if k == key && v == value => compute_root(key, proof) == *root,
        _ => false,
    }
}

/// `key` is absent under `root`.
pub fn verify_exclusion(root: &H256, key: &H256, proof: &Proof) -> bool {
    match &proof.terminal {
        Terminal::Empty => compute_root(key, proof) == *root,
        Terminal::Leaf { key: k, .. } => k != key && shares_prefix(k, key, proof.siblings.len()) && compute_root(key, proof) == *root,
    }
}

/// Set bit `i` of `key` to 1.
fn set_bit(key: &mut H256, i: usize) {
    key[i / 8] |= 1 << (7 - (i % 8));
}

/// Largest key a subtree rooted at `depth` with prefix `path` can contain.
fn subtree_max(path: &H256, depth: usize) -> H256 {
    let mut m = *path;
    for i in depth..TREE_DEPTH {
        set_bit(&mut m, i);
    }
    m
}

/// Up to `limit` leaves with key > `after`, in ascending key order.
/// Used to serve pruning-point state to a syncing node in resumable chunks.
pub fn leaves_after<S: NodeStore>(store: &S, root: H256, after: Option<&H256>, limit: usize) -> Result<Vec<(H256, H256)>, SmtError> {
    let mut out = Vec::new();
    if root == EMPTY || limit == 0 {
        return Ok(out);
    }
    let mut stack: Vec<(H256, usize, H256)> = vec![(root, 0, [0u8; 32])];
    while let Some((h, depth, path)) = stack.pop() {
        if h == EMPTY {
            continue;
        }
        if let Some(a) = after {
            if subtree_max(&path, depth) <= *a {
                continue;
            }
        }
        match store.get(&h).ok_or(SmtError::MissingNode(h))? {
            Node::Leaf { key, value } => {
                if after.map_or(true, |a| key > *a) {
                    out.push((key, value));
                    if out.len() >= limit {
                        break;
                    }
                }
            }
            Node::Branch { left, right } => {
                if depth >= TREE_DEPTH {
                    return Err(SmtError::DepthExceeded);
                }
                let mut rpath = path;
                set_bit(&mut rpath, depth);
                stack.push((right, depth + 1, rpath));
                stack.push((left, depth + 1, path));
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_root_is_zero() {
        assert_eq!(EMPTY, [0u8; 32], "SMT EMPTY must be all zeros");
    }

    fn k(i: u32) -> H256 {
        hash_key(&i.to_le_bytes())
    }
    fn v(i: u32) -> H256 {
        hash_key(&i.wrapping_add(1_000_000).to_le_bytes())
    }
    fn build(store: &mut MemStore, ids: &[u32]) -> H256 {
        let mut root = EMPTY;
        for &i in ids {
            root = update(store, root, &k(i), Some(v(i))).unwrap();
        }
        root
    }

    #[test]
    fn empty_tree() {
        let s = MemStore::default();
        assert_eq!(get(&s, EMPTY, &k(1)).unwrap(), None);
    }

    #[test]
    fn insert_order_does_not_matter() {
        let ids: Vec<u32> = (0..64).collect();
        let mut rev = ids.clone();
        rev.reverse();
        let (mut s1, mut s2) = (MemStore::default(), MemStore::default());
        assert_eq!(build(&mut s1, &ids), build(&mut s2, &rev));
    }

    #[test]
    fn get_returns_values() {
        let mut s = MemStore::default();
        let root = build(&mut s, &[1, 2, 3, 4, 5]);
        for i in 1..=5 {
            assert_eq!(get(&s, root, &k(i)).unwrap(), Some(v(i)));
        }
        assert_eq!(get(&s, root, &k(99)).unwrap(), None);
    }

    #[test]
    fn delete_restores_previous_root() {
        let mut s = MemStore::default();
        let r_ab = build(&mut s, &[1, 2]);
        let r_abc = update(&mut s, r_ab, &k(3), Some(v(3))).unwrap();
        assert_ne!(r_ab, r_abc);
        let back = update(&mut s, r_abc, &k(3), None).unwrap();
        assert_eq!(back, r_ab);
        let r1 = update(&mut s, back, &k(1), None).unwrap();
        let r0 = update(&mut s, r1, &k(2), None).unwrap();
        assert_eq!(r0, EMPTY);
    }

    #[test]
    fn delete_missing_key_is_noop() {
        let mut s = MemStore::default();
        let root = build(&mut s, &[1, 2, 3]);
        assert_eq!(update(&mut s, root, &k(50), None).unwrap(), root);
    }

    #[test]
    fn leaves_after_paginates_and_rebuilds_same_root() {
        let mut s = MemStore::default();
        let ids: Vec<u32> = (0..50).collect();
        let root = build(&mut s, &ids);

        let mut expected: Vec<(H256, H256)> = ids.iter().map(|&i| (k(i), v(i))).collect();
        expected.sort();

        let mut got = Vec::new();
        let mut cursor: Option<H256> = None;
        loop {
            let chunk = leaves_after(&s, root, cursor.as_ref(), 7).unwrap();
            if chunk.is_empty() {
                break;
            }
            cursor = Some(chunk.last().unwrap().0);
            got.extend(chunk);
        }
        assert_eq!(got, expected);

        // Receiver rebuilding from leaves must reach same root
        let mut s2 = MemStore::default();
        let rebuilt = update_many(&mut s2, EMPTY, got.iter().map(|(k, v)| (*k, Some(*v)))).unwrap();
        assert_eq!(rebuilt, root);
    }

    #[test]
    fn overwrite_value() {
        let mut s = MemStore::default();
        let r1 = build(&mut s, &[1, 2]);
        let r2 = update(&mut s, r1, &k(1), Some(v(77))).unwrap();
        assert_ne!(r1, r2);
        assert_eq!(get(&s, r2, &k(1)).unwrap(), Some(v(77)));
        let r3 = update(&mut s, r2, &k(1), Some(v(1))).unwrap();
        assert_eq!(r3, r1);
    }

    #[test]
    fn deep_shared_prefix() {
        let a = [0u8; 32];
        let mut b = [0u8; 32];
        b[31] = 1; // differs only in the very last bit
        let (mut s1, mut s2) = (MemStore::default(), MemStore::default());
        let r1 = update(&mut s1, EMPTY, &a, Some(v(1))).unwrap();
        let r1 = update(&mut s1, r1, &b, Some(v(2))).unwrap();
        let r2 = update(&mut s2, EMPTY, &b, Some(v(2))).unwrap();
        let r2 = update(&mut s2, r2, &a, Some(v(1))).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(get(&s1, r1, &a).unwrap(), Some(v(1)));
        assert_eq!(get(&s1, r1, &b).unwrap(), Some(v(2)));
        let only_a = update(&mut s1, r1, &b, None).unwrap();
        let mut s3 = MemStore::default();
        assert_eq!(only_a, update(&mut s3, EMPTY, &a, Some(v(1))).unwrap());
    }

    #[test]
    fn update_many_matches_sequential() {
        let (mut s1, mut s2) = (MemStore::default(), MemStore::default());
        let seq = build(&mut s1, &[1, 2, 3, 4]);
        let many = update_many(&mut s2, EMPTY, (1..=4).rev().map(|i| (k(i), Some(v(i))))).unwrap();
        assert_eq!(seq, many);
    }

    #[test]
    fn proofs_work() {
        let mut s = MemStore::default();
        let ids: Vec<u32> = (0..40).collect();
        let root = build(&mut s, &ids);
        for i in 0..40 {
            let p = prove(&s, root, &k(i)).unwrap();
            assert!(verify_inclusion(&root, &k(i), &v(i), &p));
            assert!(!verify_inclusion(&root, &k(i), &v(i + 1), &p));
            assert!(!verify_exclusion(&root, &k(i), &p));
        }
        for i in 100..140 {
            let p = prove(&s, root, &k(i)).unwrap();
            assert!(verify_exclusion(&root, &k(i), &p));
            assert!(!verify_inclusion(&root, &k(i), &v(i), &p));
        }
        let mut p = prove(&s, root, &k(3)).unwrap();
        p.siblings[0][0] ^= 1;
        assert!(!verify_inclusion(&root, &k(3), &v(3), &p));
    }

    #[test]
    fn overlay_reads_through_and_isolates() {
        let mut base = MemStore::default();
        let base_root = build(&mut base, &[1, 2, 3]);

        {
            let mut overlay = OverlayStore::new(&base);
            let r = update(&mut overlay, base_root, &k(4), Some(v(4))).unwrap();
            assert_ne!(r, base_root);
            assert_eq!(get(&overlay, r, &k(4)).unwrap(), Some(v(4)));
            assert_eq!(get(&base, base_root, &k(4)).unwrap(), None);
            assert!(overlay.pending_len() > 0);
        }

        let overlay2 = OverlayStore::new(&base);
        assert_eq!(get(&overlay2, base_root, &k(2)).unwrap(), Some(v(2)));
    }

    #[test]
    fn node_encode_decode_roundtrip() {
        let leaf = Node::Leaf { key: k(1), value: v(1) };
        let branch = Node::Branch { left: k(2), right: k(3) };
        assert_eq!(Node::decode(&leaf.encode()).unwrap(), leaf);
        assert_eq!(Node::decode(&branch.encode()).unwrap(), branch);
        assert!(Node::decode(&[0u8; 10]).is_none());
        assert!(Node::decode(&[9u8; 65]).is_none());
    }
}

// ── DAG chain link (deterministic, proof-independent) ────────────────────────

pub fn chain_link_domain() -> [Goldilocks; 4] {
    domain_from_bytes(b"SAHYADRI_CHAIN_LINK_V2")
}

/// 32 bytes -> 8 Goldilocks limbs of 32 bits each. Every limb is below the field modulus,
/// so this encoding is injective (`bytes_to_goldilocks` reduces 64-bit chunks mod p and is not).
fn bytes_to_limbs32(bytes: &[u8; 32]) -> [Goldilocks; 8] {
    let mut out = [Goldilocks::from_u64(0); 8];
    for (i, limb) in out.iter_mut().enumerate() {
        let mut buf = [0u8; 4];
        buf.copy_from_slice(&bytes[i * 4..(i + 1) * 4]);
        *limb = Goldilocks::from_u64(u32::from_le_bytes(buf) as u64);
    }
    out
}

/// Chain-link accumulator for one block of the DAG.
///
/// link(B) = Poseidon2( domain || [order_tag, n_parents, 0, 0] || block_hash || parent links sorted by bytes )
///
/// - Every parent link is committed, so merged (parallel) blocks are all covered.
/// - Parents are sorted, so the result does not depend on the order the caller lists them in.
/// - It needs only headers (block hash, parent links), never proofs, so all nodes compute the same value.
/// - `order_tag` separates ordering rules (for example ghostdag vs ashwa).
/// - Inputs are encoded as 32-bit limbs, so distinct inputs never collide through field reduction.
pub fn hash_chain_link(order_tag: u8, block_hash: &H256, parent_links: &[H256]) -> H256 {
    let hasher = make_poseidon2_hasher();
    let mut parents: Vec<&H256> = parent_links.iter().collect();
    parents.sort();

    let mut input: Vec<Goldilocks> = Vec::with_capacity(16 + 8 * parents.len());
    input.extend_from_slice(&chain_link_domain());
    input.extend_from_slice(&[
        Goldilocks::from_u64(order_tag as u64),
        Goldilocks::from_u64(parents.len() as u64),
        Goldilocks::from_u64(0),
        Goldilocks::from_u64(0),
    ]);
    input.extend_from_slice(&bytes_to_limbs32(block_hash));
    for parent in parents {
        input.extend_from_slice(&bytes_to_limbs32(parent));
    }

    let digest: [Goldilocks; 4] = hasher.hash_iter(input.iter().copied());
    goldilocks_to_bytes(&digest)
}

#[cfg(test)]
mod chain_link_tests {
    use super::*;

    fn h(b: u8) -> H256 {
        [b; 32]
    }

    #[test]
    fn link_is_deterministic() {
        let a = hash_chain_link(0, &h(1), &[h(2), h(3)]);
        let b = hash_chain_link(0, &h(1), &[h(2), h(3)]);
        assert_eq!(a, b);
    }

    #[test]
    fn link_does_not_depend_on_parent_listing_order() {
        let base = hash_chain_link(0, &h(1), &[h(2), h(3), h(4)]);
        assert_eq!(base, hash_chain_link(0, &h(1), &[h(4), h(2), h(3)]));
        assert_eq!(base, hash_chain_link(0, &h(1), &[h(3), h(4), h(2)]));
    }

    #[test]
    fn link_binds_every_input() {
        let base = hash_chain_link(0, &h(1), &[h(2), h(3)]);
        let variants = [
            hash_chain_link(1, &h(1), &[h(2), h(3)]),       // other ordering rule
            hash_chain_link(0, &h(9), &[h(2), h(3)]),       // other block
            hash_chain_link(0, &h(1), &[h(2), h(9)]),       // other parent link
            hash_chain_link(0, &h(1), &[h(2)]),             // parent dropped
            hash_chain_link(0, &h(1), &[h(2), h(3), h(4)]), // parent added
            hash_chain_link(0, &h(1), &[]),                 // no parents
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(*v, base, "variant {i} must differ from the base link");
        }
    }

    #[test]
    fn merged_parallel_block_commits_to_both_branches() {
        // genesis g, parallel blocks a and b, merge block m with parents a and b.
        let lg = hash_chain_link(0, &h(10), &[]);
        let la = hash_chain_link(0, &h(11), &[lg]);
        let lb = hash_chain_link(0, &h(12), &[lg]);
        let lm = hash_chain_link(0, &h(13), &[la, lb]);
        // Dropping the second branch changes the merge link.
        assert_ne!(lm, hash_chain_link(0, &h(13), &[la]));
        // Changing anything inside branch b changes the merge link.
        let lb_other = hash_chain_link(0, &h(99), &[lg]);
        assert_ne!(lm, hash_chain_link(0, &h(13), &[la, lb_other]));
    }

    #[test]
    fn link_is_domain_separated_from_smt_hashes() {
        let link = hash_chain_link(0, &h(1), &[]);
        assert_ne!(link, hash_leaf(&h(1), &h(0)));
        assert_ne!(link, hash_branch(&h(1), &h(0)));
    }

    fn modulus_collision_pair() -> ([u8; 32], [u8; 32]) {
        // 0xFFFF_FFFF_0000_0001 is the Goldilocks modulus: as a 64-bit chunk it reduces to 0.
        let mut a = [7u8; 32];
        a[0..8].copy_from_slice(&0xFFFF_FFFF_0000_0001u64.to_le_bytes());
        let mut b = a;
        b[0..8].copy_from_slice(&0u64.to_le_bytes());
        (a, b)
    }

    #[test]
    fn link_has_no_noncanonical_collisions() {
        let (a, b) = modulus_collision_pair();
        assert_ne!(hash_chain_link(0, &a, &[]), hash_chain_link(0, &b, &[]));
        assert_ne!(hash_chain_link(0, &h(1), &[a]), hash_chain_link(0, &h(1), &[b]));
    }

    #[test]
    fn existing_bytes_to_goldilocks_documents_the_collision() {
        // Pins the property that motivated the limb encoding. If this starts failing,
        // bytes_to_goldilocks was changed and the SMT root encoding changed with it.
        let (a, b) = modulus_collision_pair();
        assert_eq!(bytes_to_goldilocks(&a), bytes_to_goldilocks(&b));
    }

    #[test]
    fn link_known_answer_vector() {
        // Pins the hash: any change to the domain, encoding or sponge shows up here.
        let v = hash_chain_link(0, &h(1), &[h(2), h(3)]);
        let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "b43966b627b53bc0804443349401add0d19b345351330f247f89bcb345b4b83b");
    }

    #[test]
    fn print_link_test_vector() {
        let v = hash_chain_link(0, &h(1), &[h(2), h(3)]);
        let hex: String = v.iter().map(|b| format!("{b:02x}")).collect();
        println!("LINK_VECTOR order_tag=0 block=[1;32] parents=[[2;32],[3;32]] -> {hex}");
    }
}
