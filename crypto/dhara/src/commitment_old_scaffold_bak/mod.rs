//! Streaming Merkle commitment to a table of 2^n field elements.
//!
//! Eight consecutive elements (128 bytes) form one leaf, so n >= 3. The root is
//! built by reading the table once in order and keeping only a stack of
//! partial subtree hashes (about n entries). An opening re-reads the table once
//! to rebuild the sibling hashes along one path, again with O(n) memory.
//!
//! This only binds the table. Opening a multilinear evaluation at a random
//! point needs a polynomial commitment on top of it.
use crate::field::Gf128;
use crate::sumcheck::Table;

pub const CHUNK_BITS: usize = 3;
pub const CHUNK: usize = 1 << CHUNK_BITS;

pub type Hash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Commitment {
    pub root: Hash,
    pub num_vars: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub chunk: [Gf128; CHUNK],
    pub path: Vec<Hash>,
}

fn leaf_hash(chunk: &[Gf128; CHUNK]) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(&[0u8]);
    for x in chunk {
        h.update(&x.0.to_le_bytes());
    }
    *h.finalize().as_bytes()
}

fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(&[1u8]);
    h.update(l);
    h.update(r);
    *h.finalize().as_bytes()
}

fn bind_size(top: &Hash, num_vars: usize) -> Hash {
    let mut h = blake3::Hasher::new();
    h.update(&[2u8]);
    h.update(&(num_vars as u64).to_le_bytes());
    h.update(top);
    *h.finalize().as_bytes()
}

fn read_chunk(t: &dyn Table, c: usize) -> [Gf128; CHUNK] {
    let mut out = [Gf128::ZERO; CHUNK];
    for (k, o) in out.iter_mut().enumerate() {
        *o = t.at(c * CHUNK + k);
    }
    out
}

// Partial subtrees, lowest level on top. Counts are powers of two, so the
// stack collapses to a single entry at the end.
struct Frontier {
    stack: Vec<(usize, Hash)>,
}

impl Frontier {
    fn new() -> Frontier {
        Frontier { stack: Vec::new() }
    }
    fn push(&mut self, leaf: Hash) {
        let mut level = 0;
        let mut cur = leaf;
        while let Some(&(l, h)) = self.stack.last() {
            if l != level {
                break;
            }
            self.stack.pop();
            cur = node_hash(&h, &cur);
            level += 1;
        }
        self.stack.push((level, cur));
    }
    fn finish(self) -> Hash {
        assert_eq!(self.stack.len(), 1, "chunk count must be a power of two");
        self.stack[0].1
    }
}

// root of the subtree covering `count` chunks starting at chunk `first`
fn range_root(t: &dyn Table, first: usize, count: usize) -> Hash {
    let mut f = Frontier::new();
    for c in first..first + count {
        f.push(leaf_hash(&read_chunk(t, c)));
    }
    f.finish()
}

fn chunk_count(num_vars: usize) -> usize {
    assert!(num_vars >= CHUNK_BITS, "table needs at least 8 elements");
    1usize << (num_vars - CHUNK_BITS)
}

pub fn commit(t: &dyn Table) -> Commitment {
    let n = t.num_vars();
    let top = range_root(t, 0, chunk_count(n));
    Commitment { root: bind_size(&top, n), num_vars: n }
}

pub fn open(t: &dyn Table, chunk_index: usize) -> Opening {
    let n = t.num_vars();
    let chunks = chunk_count(n);
    assert!(chunk_index < chunks);
    let depth = n - CHUNK_BITS;
    let mut path = Vec::with_capacity(depth);
    for level in 0..depth {
        let sib = (chunk_index >> level) ^ 1;
        path.push(range_root(t, sib << level, 1 << level));
    }
    Opening { chunk: read_chunk(t, chunk_index), path }
}

pub fn verify_opening(c: &Commitment, chunk_index: usize, o: &Opening) -> bool {
    if c.num_vars < CHUNK_BITS {
        return false;
    }
    let depth = c.num_vars - CHUNK_BITS;
    if o.path.len() != depth || chunk_index >= (1usize << depth) {
        return false;
    }
    let mut cur = leaf_hash(&o.chunk);
    for (level, sib) in o.path.iter().enumerate() {
        cur = if (chunk_index >> level) & 1 == 0 { node_hash(&cur, sib) } else { node_hash(sib, &cur) };
    }
    bind_size(&cur, c.num_vars) == c.root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(n: usize, seed: u64) -> Vec<Gf128> {
        let mut s = seed | 1;
        let mut next = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        (0..1usize << n).map(|_| Gf128(((next() as u128) << 64) | next() as u128)).collect()
    }

    // reference: build every level in memory
    fn naive_root(t: &Vec<Gf128>) -> Commitment {
        let n = t.num_vars();
        let mut level: Vec<Hash> = (0..chunk_count(n)).map(|c| leaf_hash(&read_chunk(t, c))).collect();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| node_hash(&p[0], &p[1])).collect();
        }
        Commitment { root: bind_size(&level[0], n), num_vars: n }
    }

    #[test]
    fn stream_root_equals_naive() {
        for n in CHUNK_BITS..=11 {
            let t = table(n, 10 + n as u64);
            assert_eq!(commit(&t), naive_root(&t), "n={n}");
        }
    }

    #[test]
    fn every_opening_verifies() {
        for n in CHUNK_BITS..=8 {
            let t = table(n, 50 + n as u64);
            let c = commit(&t);
            for i in 0..chunk_count(n) {
                assert!(verify_opening(&c, i, &open(&t, i)), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn tampering_is_rejected() {
        let t = table(8, 99);
        let c = commit(&t);
        let o = open(&t, 5);
        assert!(verify_opening(&c, 5, &o));
        assert!(!verify_opening(&c, 4, &o), "wrong index");
        let mut bad = o.clone();
        bad.chunk[3] = bad.chunk[3] + Gf128::ONE;
        assert!(!verify_opening(&c, 5, &bad), "changed element");
        let mut bad = o.clone();
        bad.path[1][0] ^= 1;
        assert!(!verify_opening(&c, 5, &bad), "changed sibling");
        let mut bad = o.clone();
        bad.path.pop();
        assert!(!verify_opening(&c, 5, &bad), "short path");
        let other = Commitment { num_vars: 9, ..c };
        assert!(!verify_opening(&other, 5, &o), "size is bound");
    }

    struct Gen(usize);
    impl Table for Gen {
        fn num_vars(&self) -> usize {
            self.0
        }
        fn at(&self, i: usize) -> Gf128 {
            let mut x = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x1234_5678;
            x ^= x >> 31;
            x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
            Gf128(((x as u128) << 64) | (x ^ (i as u64)) as u128)
        }
    }

    // DHARA_N=24 cargo test --release commit_big -- --ignored --nocapture
    #[test]
    #[ignore]
    fn commit_big() {
        let n: usize = std::env::var("DHARA_N").ok().and_then(|v| v.parse().ok()).unwrap_or(22);
        let g = Gen(n);
        let (hwm0, _) = crate::metrics::rss_kb();
        let t0 = std::time::Instant::now();
        let c = commit(&g);
        let commit_ms = t0.elapsed().as_millis();
        let i = chunk_count(n) / 3;
        let t1 = std::time::Instant::now();
        let o = open(&g, i);
        let open_ms = t1.elapsed().as_millis();
        let ok = verify_opening(&c, i, &o);
        let (hwm1, _) = crate::metrics::rss_kb();
        println!("[mc] n={n} commit_ms={commit_ms} open_ms={open_ms} ok={ok} hwm_before_kb={hwm0:?} hwm_after_kb={hwm1:?} table_would_be_mb={}", (16usize << n) >> 20);
        assert!(ok);
    }
}
