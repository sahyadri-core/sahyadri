//! Sumcheck for the sum over {0,1}^n of f(x)*g(x), f and g multilinear,
//! given as tables of 2^n evaluations. Variable t is bit t of the index
//! and is bound in round t.
//!
//! prove_naive keeps halving tables in memory. prove_stream stores no table:
//! every round it re-reads the inputs and folds them with the challenges seen
//! so far, so only the weight tables stay in memory (about 2^(n/2) entries).
use crate::field::Gf128;

const ALPHA: Gf128 = Gf128(2);

pub trait Table {
    fn num_vars(&self) -> usize;
    fn at(&self, i: usize) -> Gf128;
}

impl Table for Vec<Gf128> {
    fn num_vars(&self) -> usize {
        self.len().trailing_zeros() as usize
    }
    fn at(&self, i: usize) -> Gf128 {
        self[i]
    }
}

pub type Chal<'a> = &'a mut dyn FnMut(usize, &[Gf128; 3]) -> Gf128;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transcript {
    pub rounds: Vec<[Gf128; 3]>,
    pub challenges: Vec<Gf128>,
    pub f_eval: Gf128,
    pub g_eval: Gf128,
}

// round polynomial has degree 2; it is stored as its values at 0, 1, ALPHA
fn add_pair(e: &mut [Gf128; 3], f0: Gf128, f1: Gf128, g0: Gf128, g1: Gf128) {
    let fa = f0 + ALPHA * (f0 + f1);
    let ga = g0 + ALPHA * (g0 + g1);
    e[0] = e[0] + f0 * g0;
    e[1] = e[1] + f1 * g1;
    e[2] = e[2] + fa * ga;
}

fn round_eval(e: &[Gf128; 3], r: Gf128) -> Gf128 {
    let a = e[0] + e[1];
    let b = e[0] + e[2];
    let denom = (ALPHA * ALPHA + ALPHA).inv();
    let c2 = (b + ALPHA * a) * denom;
    let c1 = a + c2;
    e[0] + c1 * r + c2 * r * r
}

fn eq_table(rs: &[Gf128]) -> Vec<Gf128> {
    let mut tab = vec![Gf128::ONE];
    for r in rs {
        let other = Gf128::ONE + *r;
        let mut next = Vec::with_capacity(tab.len() * 2);
        next.extend(tab.iter().map(|x| *x * other));
        next.extend(tab.iter().map(|x| *x * *r));
        tab = next;
    }
    tab
}

struct Weights {
    bits: usize,
    split: usize,
    low: Vec<Gf128>,
    high: Vec<Gf128>,
}

impl Weights {
    fn new(rs: &[Gf128]) -> Self {
        let split = rs.len() / 2;
        Weights { bits: rs.len(), split, low: eq_table(&rs[..split]), high: eq_table(&rs[split..]) }
    }

    fn weight(&self, y: usize) -> Gf128 {
        self.low[y & ((1usize << self.split) - 1)] * self.high[y >> self.split]
    }

    // entry m of the table after binding the first `bits` variables
    fn fold(&self, t: &dyn Table, m: usize) -> Gf128 {
        let base = m << self.bits;
        let mut s = Gf128::ZERO;
        for y in 0..1usize << self.bits {
            s = s + self.weight(y) * t.at(base + y);
        }
        s
    }
}

pub fn prove_naive(f: &dyn Table, g: &dyn Table, chal: Chal) -> (Gf128, Transcript) {
    let n = f.num_vars();
    assert_eq!(n, g.num_vars());
    let mut a: Vec<Gf128> = (0..1usize << n).map(|i| f.at(i)).collect();
    let mut b: Vec<Gf128> = (0..1usize << n).map(|i| g.at(i)).collect();
    let claim = a.iter().zip(&b).fold(Gf128::ZERO, |s, (x, y)| s + *x * *y);
    let mut t = Transcript::default();
    for round in 0..n {
        let half = a.len() / 2;
        let mut e = [Gf128::ZERO; 3];
        for k in 0..half {
            add_pair(&mut e, a[2 * k], a[2 * k + 1], b[2 * k], b[2 * k + 1]);
        }
        let r = chal(round, &e);
        for k in 0..half {
            a[k] = a[2 * k] + r * (a[2 * k] + a[2 * k + 1]);
            b[k] = b[2 * k] + r * (b[2 * k] + b[2 * k + 1]);
        }
        a.truncate(half);
        b.truncate(half);
        t.rounds.push(e);
        t.challenges.push(r);
    }
    t.f_eval = a[0];
    t.g_eval = b[0];
    (claim, t)
}

pub fn prove_stream(f: &dyn Table, g: &dyn Table, chal: Chal) -> (Gf128, Transcript) {
    let n = f.num_vars();
    assert_eq!(n, g.num_vars());
    let size = 1usize << n;
    let mut claim = Gf128::ZERO;
    for i in 0..size {
        claim = claim + f.at(i) * g.at(i);
    }
    let mut t = Transcript::default();
    for round in 0..n {
        let w = Weights::new(&t.challenges);
        let mut e = [Gf128::ZERO; 3];
        for k in 0..(size >> round) / 2 {
            add_pair(&mut e, w.fold(f, 2 * k), w.fold(f, 2 * k + 1), w.fold(g, 2 * k), w.fold(g, 2 * k + 1));
        }
        let r = chal(round, &e);
        t.rounds.push(e);
        t.challenges.push(r);
    }
    let w = Weights::new(&t.challenges);
    t.f_eval = w.fold(f, 0);
    t.g_eval = w.fold(g, 0);
    (claim, t)
}

/// Checks the round sums and the final product. f_eval and g_eval still need
/// an opening from the commitment layer; this does not check them.
pub fn verify(claim: Gf128, t: &Transcript) -> bool {
    if t.rounds.len() != t.challenges.len() {
        return false;
    }
    let mut cur = claim;
    for (e, r) in t.rounds.iter().zip(&t.challenges) {
        if e[0] + e[1] != cur {
            return false;
        }
        cur = round_eval(e, *r);
    }
    cur == t.f_eval * t.g_eval
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mix(mut x: u128) -> u128 {
        x ^= x >> 61;
        x = x.wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835);
        x ^= x >> 59;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9_94d0_49bb_1331_11eb);
        x ^ (x >> 67)
    }

    struct Gen {
        n: usize,
        seed: u128,
    }

    impl Table for Gen {
        fn num_vars(&self) -> usize {
            self.n
        }
        fn at(&self, i: usize) -> Gf128 {
            Gf128(mix(self.seed ^ i as u128))
        }
    }

    fn chal_fn(seed: u128) -> impl FnMut(usize, &[Gf128; 3]) -> Gf128 {
        let mut s = seed | 1;
        move |round, e| {
            s = mix(s ^ e[0].0 ^ e[1].0.rotate_left(17) ^ e[2].0.rotate_left(41) ^ round as u128);
            Gf128(s)
        }
    }

    #[test]
    fn round_eval_hits_points() {
        let e = [Gf128(5), Gf128(1 << 100), Gf128(77)];
        assert_eq!(round_eval(&e, Gf128::ZERO), e[0]);
        assert_eq!(round_eval(&e, Gf128::ONE), e[1]);
        assert_eq!(round_eval(&e, ALPHA), e[2]);
    }

    #[test]
    fn stream_equals_naive() {
        for n in 1..=10 {
            let f = Gen { n, seed: 11 + n as u128 };
            let g = Gen { n, seed: 97 + n as u128 };
            let (c1, t1) = prove_naive(&f, &g, &mut chal_fn(5));
            let (c2, t2) = prove_stream(&f, &g, &mut chal_fn(5));
            assert_eq!(c1, c2);
            assert_eq!(t1, t2);
            assert!(verify(c1, &t1));
        }
    }

    #[test]
    fn vec_table_works() {
        let f: Vec<Gf128> = (0..8u128).map(|i| Gf128(i + 1)).collect();
        let g: Vec<Gf128> = (0..8u128).map(|i| Gf128(i * 3 + 2)).collect();
        let (c1, t1) = prove_naive(&f, &g, &mut chal_fn(3));
        let (c2, t2) = prove_stream(&f, &g, &mut chal_fn(3));
        assert_eq!((c1, &t1), (c2, &t2));
        assert!(verify(c1, &t1));
    }

    #[test]
    fn tampered_round_rejected() {
        let f = Gen { n: 6, seed: 1 };
        let g = Gen { n: 6, seed: 2 };
        let (c, mut t) = prove_stream(&f, &g, &mut chal_fn(9));
        assert!(verify(c, &t));
        assert!(!verify(c + Gf128::ONE, &t));
        t.rounds[3][1] = t.rounds[3][1] + Gf128::ONE;
        assert!(!verify(c, &t));
    }

    #[test]
    #[ignore]
    fn stream_big() {
        let n = std::env::var("DHARA_N").ok().and_then(|v| v.parse().ok()).unwrap_or(22usize);
        let f = Gen { n, seed: 3 };
        let g = Gen { n, seed: 4 };
        let t0 = std::time::Instant::now();
        let (c, t) = prove_stream(&f, &g, &mut chal_fn(1));
        let ms = t0.elapsed().as_millis();
        let (hwm, _) = crate::metrics::rss_kb();
        eprintln!("[sumcheck] n={} ok={} ms={} vmhwm_kb={:?}", n, verify(c, &t), ms, hwm);
    }
}
