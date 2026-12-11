//! Host-side O(1) closure bookkeeping (items 2, 3, 4). std-only, no circuit changes.
//!
//! * `Mmr`            : append-only accumulator, u64 capacity, state = peaks only (<=64 hashes).
//! * `verify_dag_set` : every DAG block must carry exactly one valid proof; rejects
//!                      missing / duplicate / unexpected / invalid / non-topological order.
//! * `Mmr::restart`   : after pruning leaves, restart from (count, peaks) and keep extending;
//!                      the root equals the never-pruned root.
//!
//! NOT a circuit: it commits to proofs that were verified by `verify_one`; it does not make
//! the verifier O(1) by itself. Hash function is injected so the tree can use Poseidon2/blake3.

use std::collections::{HashMap, HashSet};

pub type Hash32 = [u8; 32];
pub type HashFn = fn(&[u8]) -> Hash32;

#[derive(Debug, PartialEq, Eq)]
pub enum ClosureError {
    MissingProof(Hash32),
    DuplicateProof(Hash32),
    UnexpectedProof(Hash32),
    InvalidProof(Hash32),
    ParentMismatch(Hash32),
    NotTopological(Hash32),
    DuplicateBlock(Hash32),
    BadCheckpoint(&'static str),
    UntrustedCheckpoint,
    MissingExternalParent(Hash32),
    BadExternalParent(Hash32),
}

#[derive(Clone, Debug)]
pub struct DagBlock {
    pub hash: Hash32,
    pub parents: Vec<Hash32>,
}

#[derive(Clone, Debug)]
pub struct BlockProofRecord {
    pub hash: Hash32,
    pub parents: Vec<Hash32>,
    /// Real serialized block proof. Its digest is computed here, never supplied by the caller.
    pub proof_bytes: Vec<u8>,
}

pub fn proof_digest(h: HashFn, hash: &Hash32, proof_bytes: &[u8]) -> Hash32 {
    let mut b = Vec::with_capacity(33 + proof_bytes.len());
    b.push(0x03);
    b.extend_from_slice(hash);
    b.extend_from_slice(proof_bytes);
    h(&b)
}

pub fn leaf_hash(h: HashFn, r: &BlockProofRecord) -> Hash32 {
    leaf_from_parts(h, &r.hash, &r.parents, &proof_digest(h, &r.hash, &r.proof_bytes))
}

pub fn leaf_from_parts(h: HashFn, hash: &Hash32, parents: &[Hash32], digest: &Hash32) -> Hash32 {
    let mut b = Vec::with_capacity(1 + 32 * (2 + parents.len()) + 8);
    b.push(0x00);
    b.extend_from_slice(hash);
    b.extend_from_slice(&(parents.len() as u64).to_le_bytes());
    for p in parents {
        b.extend_from_slice(p);
    }
    b.extend_from_slice(digest);
    h(&b)
}

fn node_hash(h: HashFn, l: &Hash32, r: &Hash32) -> Hash32 {
    let mut b = [0u8; 65];
    b[0] = 0x01;
    b[1..33].copy_from_slice(l);
    b[33..].copy_from_slice(r);
    h(&b)
}

/// Append-only accumulator. State is O(log n) peaks, count is u64 (no 2^32 wall).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mmr {
    pub count: u64,
    /// peaks[i] is Some iff bit i of `count` is set.
    pub peaks: Vec<Option<Hash32>>,
}

impl Mmr {
    pub fn new() -> Self {
        Self { count: 0, peaks: vec![None; 64] }
    }

    /// Restart from a checkpoint; validates shape (bit i of count <=> peak i present).
    pub fn restart(count: u64, peaks: Vec<Option<Hash32>>) -> Result<Self, ClosureError> {
        if peaks.len() != 64 {
            return Err(ClosureError::BadCheckpoint("peaks len != 64"));
        }
        for (i, p) in peaks.iter().enumerate() {
            if ((count >> i) & 1 == 1) != p.is_some() {
                return Err(ClosureError::BadCheckpoint("peak/count mismatch"));
            }
        }
        Ok(Self { count, peaks })
    }

    /// Restart only from a checkpoint whose root equals an externally trusted root
    /// (e.g. a root bound in a verified recursive proof / pinned header).
    pub fn restart_trusted(count: u64, peaks: Vec<Option<Hash32>>, trusted_root: &Hash32, h: HashFn) -> Result<Self, ClosureError> {
        let m = Self::restart(count, peaks)?;
        if &m.root(h) != trusted_root {
            return Err(ClosureError::UntrustedCheckpoint);
        }
        Ok(m)
    }

    /// (peak level, segment start) of the perfect subtree holding leaf `index`.
    fn segment(count: u64, index: u64) -> Option<(usize, u64)> {
        if index >= count {
            return None;
        }
        let mut start = 0u64;
        for lvl in (0..64).rev() {
            if (count >> lvl) & 1 == 1 {
                let size = 1u64 << lvl;
                if index < start + size {
                    return Some((lvl, start));
                }
                start += size;
            }
        }
        None
    }

    /// Verify that `leaf` is leaf number `index` of this accumulator.
    pub fn verify_inclusion(&self, h: HashFn, leaf: Hash32, index: u64, siblings: &[Hash32]) -> bool {
        let Some((lvl, start)) = Self::segment(self.count, index) else { return false };
        if siblings.len() != lvl {
            return false;
        }
        let mut cur = leaf;
        let mut local = index - start;
        for sib in siblings {
            cur = if local & 1 == 0 { node_hash(h, &cur, sib) } else { node_hash(h, sib, &cur) };
            local >>= 1;
        }
        self.peaks[lvl] == Some(cur)
    }

    pub fn push(&mut self, h: HashFn, leaf: Hash32) -> Result<(), ClosureError> {
        let next = self.count.checked_add(1).ok_or(ClosureError::BadCheckpoint("count overflow"))?;
        let mut carry = leaf;
        for lvl in 0..64 {
            match self.peaks[lvl].take() {
                Some(left) => carry = node_hash(h, &left, &carry),
                None => {
                    self.peaks[lvl] = Some(carry);
                    self.count = next;
                    return Ok(());
                }
            }
        }
        Err(ClosureError::BadCheckpoint("accumulator full"))
    }

    /// Fixed-identity root: bag peaks high->low, bound to count.
    pub fn root(&self, h: HashFn) -> Hash32 {
        let mut acc: Option<Hash32> = None;
        for lvl in (0..64).rev() {
            if let Some(p) = &self.peaks[lvl] {
                acc = Some(match acc {
                    None => *p,
                    Some(a) => node_hash(h, &a, p),
                });
            }
        }
        let mut b = Vec::with_capacity(41);
        b.push(0x02);
        b.extend_from_slice(&self.count.to_le_bytes());
        b.extend_from_slice(&acc.unwrap_or([0u8; 32]));
        h(&b)
    }
}

/// Inclusion witness for a parent that lives in an earlier (pruned) epoch.
#[derive(Clone, Debug)]
pub struct ExternalParentProof {
    pub hash: Hash32,
    pub parents: Vec<Hash32>,
    pub proof_digest: Hash32,
    pub index: u64,
    pub siblings: Vec<Hash32>,
}

/// Build the sibling path for leaf `index` out of the full leaf list (prover/archive side).
pub fn mmr_prove(h: HashFn, leaves: &[Hash32], index: u64) -> Option<Vec<Hash32>> {
    let (lvl, start) = Mmr::segment(leaves.len() as u64, index)?;
    let mut layer: Vec<Hash32> = leaves[start as usize..(start as usize + (1usize << lvl))].to_vec();
    let mut local = (index - start) as usize;
    let mut out = Vec::with_capacity(lvl);
    while layer.len() > 1 {
        out.push(layer[local ^ 1]);
        layer = layer.chunks(2).map(|c| node_hash(h, &c[0], &c[1])).collect();
        local >>= 1;
    }
    Some(out)
}

/// Verify the full DAG proof set and fold it (in the given topological order) into `acc`.
/// `blocks` is the authoritative DAG (topological order, parents before children).
pub fn verify_dag_set(
    h: HashFn,
    blocks: &[DagBlock],
    records: &[BlockProofRecord],
    verify_one: &dyn Fn(&BlockProofRecord) -> bool,
    external: &HashMap<Hash32, ExternalParentProof>,
    acc: &mut Mmr,
) -> Result<(), ClosureError> {
    // `acc` MUST come from Mmr::restart_trusted (or Mmr::new at genesis).
    let base = acc.clone();
    let mut by_hash: HashMap<Hash32, &BlockProofRecord> = HashMap::with_capacity(records.len());
    for r in records {
        if by_hash.insert(r.hash, r).is_some() {
            return Err(ClosureError::DuplicateProof(r.hash));
        }
    }
    let mut seen: HashSet<Hash32> = HashSet::with_capacity(blocks.len());
    let mut staged = acc.clone();
    for b in blocks {
        if !seen.insert(b.hash) {
            return Err(ClosureError::DuplicateBlock(b.hash));
        }
        let r = by_hash.get(&b.hash).ok_or(ClosureError::MissingProof(b.hash))?;
        if r.parents != b.parents {
            return Err(ClosureError::ParentMismatch(b.hash));
        }
        for p in &b.parents {
            if by_hash.contains_key(p) {
                if !seen.contains(p) {
                    return Err(ClosureError::NotTopological(b.hash));
                }
            } else {
                // parent outside this batch: must be proven included in the trusted base accumulator.
                let ep = external.get(p).ok_or(ClosureError::MissingExternalParent(*p))?;
                let leaf = leaf_from_parts(h, &ep.hash, &ep.parents, &ep.proof_digest);
                if ep.hash != *p || !base.verify_inclusion(h, leaf, ep.index, &ep.siblings) {
                    return Err(ClosureError::BadExternalParent(*p));
                }
            }
        }
        if !verify_one(r) {
            return Err(ClosureError::InvalidProof(b.hash));
        }
        staged.push(h, leaf_hash(h, r))?;
    }
    for r in records {
        if !seen.contains(&r.hash) {
            return Err(ClosureError::UnexpectedProof(r.hash));
        }
    }
    *acc = staged; // all-or-nothing
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(b: &[u8]) -> Hash32 {
        // test-only mixer; production passes Poseidon2/blake3.
        let mut out = [0u8; 32];
        let mut s: u64 = 0xcbf29ce484222325;
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            for &x in b {
                s ^= x as u64 ^ (i as u64) << 56;
                s = s.wrapping_mul(0x100000001b3);
            }
            s ^= s >> 29;
            chunk.copy_from_slice(&s.to_le_bytes());
        }
        out
    }
    fn id(n: u32) -> Hash32 {
        let mut x = [0u8; 32];
        x[..4].copy_from_slice(&n.to_le_bytes());
        x
    }
    fn pb(i: u32) -> Vec<u8> {
        format!("proof-{i}").into_bytes()
    }
    fn dag(n: u32) -> (Vec<DagBlock>, Vec<BlockProofRecord>) {
        let mut bs = vec![];
        let mut rs = vec![];
        for i in 0..n {
            let parents = if i == 0 {
                vec![]
            } else if i == 1 {
                vec![id(0)]
            } else {
                vec![id(i - 1), id(i - 2)]
            };
            bs.push(DagBlock { hash: id(i), parents: parents.clone() });
            rs.push(BlockProofRecord { hash: id(i), parents, proof_bytes: pb(i) });
        }
        (bs, rs)
    }
    fn ok(_: &BlockProofRecord) -> bool {
        true
    }
    fn none() -> HashMap<Hash32, ExternalParentProof> {
        HashMap::new()
    }
    fn run(b: &[DagBlock], r: &[BlockProofRecord], a: &mut Mmr) -> Result<(), ClosureError> {
        verify_dag_set(h, b, r, &ok, &none(), a)
    }

    #[test]
    fn accepts_complete_dag() {
        let (b, r) = dag(37);
        let mut a = Mmr::new();
        run(&b, &r, &mut a).unwrap();
        assert_eq!(a.count, 37);
    }
    #[test]
    fn rejects_missing_duplicate_unexpected() {
        let (b, mut r) = dag(10);
        r.remove(4);
        let mut a = Mmr::new();
        assert_eq!(run(&b, &r, &mut a), Err(ClosureError::MissingProof(id(4))));
        assert_eq!(a.count, 0, "all-or-nothing");
        let (b, mut r) = dag(10);
        r.push(r[3].clone());
        assert_eq!(run(&b, &r, &mut Mmr::new()), Err(ClosureError::DuplicateProof(id(3))));
        let (b, mut r) = dag(10);
        r.push(BlockProofRecord { hash: id(999), parents: vec![], proof_bytes: pb(1) });
        assert_eq!(run(&b, &r, &mut Mmr::new()), Err(ClosureError::UnexpectedProof(id(999))));
    }
    #[test]
    fn rejects_invalid_proof_via_real_verifier() {
        let (b, r) = dag(10);
        let bad = pb(6);
        let mut a = Mmr::new();
        let e = verify_dag_set(h, &b, &r, &|x| x.proof_bytes != bad, &none(), &mut a);
        assert_eq!(e, Err(ClosureError::InvalidProof(id(6))));
        assert_eq!(a.count, 0);
    }
    #[test]
    fn rejects_parent_swap_and_bad_order() {
        let (b, mut r) = dag(10);
        r[5].parents = vec![id(0)];
        assert_eq!(run(&b, &r, &mut Mmr::new()), Err(ClosureError::ParentMismatch(id(5))));
        let (mut b, r) = dag(10);
        b.swap(3, 4);
        assert!(matches!(run(&b, &r, &mut Mmr::new()), Err(ClosureError::NotTopological(_))));
    }
    #[test]
    fn root_binds_proof_bytes() {
        let (b, r) = dag(8);
        let mut a1 = Mmr::new();
        run(&b, &r, &mut a1).unwrap();
        let mut r2 = r.clone();
        r2[2].proof_bytes = b"other".to_vec();
        let mut a2 = Mmr::new();
        run(&b, &r2, &mut a2).unwrap();
        assert_ne!(a1.root(h), a2.root(h));
    }
    #[test]
    fn inclusion_proofs_verify_for_every_leaf_and_reject_tamper() {
        for n in [1u32, 2, 3, 7, 8, 13, 37] {
            let (b, r) = dag(n);
            let mut a = Mmr::new();
            run(&b, &r, &mut a).unwrap();
            let leaves: Vec<Hash32> = r.iter().map(|x| leaf_hash(h, x)).collect();
            for i in 0..n as u64 {
                let sib = mmr_prove(h, &leaves, i).unwrap();
                assert!(a.verify_inclusion(h, leaves[i as usize], i, &sib), "n={n} i={i}");
                assert!(!a.verify_inclusion(h, id(5), i, &sib));
                assert!(!a.verify_inclusion(h, leaves[i as usize], i + 1, &sib));
            }
        }
    }
    #[test]
    fn pruned_restart_requires_trusted_root_and_external_parent_witness() {
        let (b, r) = dag(100);
        let mut full = Mmr::new();
        run(&b, &r, &mut full).unwrap();

        // epoch 1: first 60 blocks, then prune their data and keep only a checkpoint
        let mut part = Mmr::new();
        run(&b[..60], &r[..60], &mut part).unwrap();
        let trusted = part.root(h);
        let leaves60: Vec<Hash32> = r[..60].iter().map(|x| leaf_hash(h, x)).collect();

        // forged checkpoint is rejected
        let mut forged = part.peaks.clone();
        let i = forged.iter().position(|p| p.is_some()).unwrap();
        forged[i] = Some(id(5));
        assert_eq!(Mmr::restart_trusted(part.count, forged, &trusted, h), Err(ClosureError::UntrustedCheckpoint));

        // epoch 2 without witnesses for blocks 58,59 (parents of block 60/61) -> rejected
        let mut resumed = Mmr::restart_trusted(part.count, part.peaks.clone(), &trusted, h).unwrap();
        assert_eq!(
            verify_dag_set(h, &b[60..], &r[60..], &ok, &none(), &mut resumed),
            Err(ClosureError::MissingExternalParent(id(59)))
        );

        // with correct witnesses -> accepted, root equals never-pruned root
        let mut ext = HashMap::new();
        for k in [58u32, 59] {
            let rec = &r[k as usize];
            ext.insert(
                id(k),
                ExternalParentProof {
                    hash: rec.hash,
                    parents: rec.parents.clone(),
                    proof_digest: proof_digest(h, &rec.hash, &rec.proof_bytes),
                    index: k as u64,
                    siblings: mmr_prove(h, &leaves60, k as u64).unwrap(),
                },
            );
        }
        let mut resumed = Mmr::restart_trusted(part.count, part.peaks.clone(), &trusted, h).unwrap();
        verify_dag_set(h, &b[60..], &r[60..], &ok, &ext, &mut resumed).unwrap();
        assert_eq!(resumed.root(h), full.root(h));
        assert_eq!(resumed.count, 100);

        // witness for a block that is not really that parent / wrong index -> rejected
        let mut bad = ext.clone();
        bad.get_mut(&id(59)).unwrap().index = 58;
        let mut resumed = Mmr::restart_trusted(part.count, part.peaks.clone(), &trusted, h).unwrap();
        assert_eq!(verify_dag_set(h, &b[60..], &r[60..], &ok, &bad, &mut resumed), Err(ClosureError::BadExternalParent(id(59))));
    }
    #[test]
    fn restart_shape_checks() {
        let (b, r) = dag(10);
        let mut part = Mmr::new();
        run(&b, &r, &mut part).unwrap();
        assert!(Mmr::restart(part.count + 1, part.peaks.clone()).is_err());
    }
    #[test]
    fn capacity_is_u64_not_u32() {
        let count = (1u64 << 32) + 5;
        let mut peaks = vec![None; 64];
        for i in 0..64 {
            if (count >> i) & 1 == 1 {
                peaks[i] = Some(id(i as u32));
            }
        }
        let mut m = Mmr::restart(count, peaks).unwrap();
        for k in 0..10u32 {
            m.push(h, id(k)).unwrap();
        }
        assert_eq!(m.count, count + 10);
    }
}
