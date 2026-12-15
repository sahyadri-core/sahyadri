//! Zero check for one product constraint a(x)*b(x) = c(x) over {0,1}^n.
//!
//! The verifier picks r in F^n. The constraint holds on the whole cube exactly
//! when (except with probability n/2^128) the sum over x of
//!     eq(r,x) * (a(x)*b(x) + c(x))
//! is zero, where eq(r,x) = prod_t (r_t if x_t == 1 else 1 + r_t).
//! That sum is checked with a sumcheck whose round polynomial has degree 3,
//! stored as its values at 0, 1, 2, 3.
//!
//! Index convention matches the sumcheck module: variable t is bit t of the
//! index and is bound in round t.
//!
//! prove_naive halves tables in memory. prove_stream keeps no table of size
//! 2^n; each round it re-reads a, b, c and folds them with the challenges seen
//! so far, so memory stays around 2^(n/2) field elements.
use crate::field::Gf128;
use crate::sumcheck::Table;

pub type Chal<'a> = &'a mut dyn FnMut(usize, &[Gf128; 4]) -> Gf128;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Transcript {
    pub rounds: Vec<[Gf128; 4]>,
    pub challenges: Vec<Gf128>,
    pub a_eval: Gf128,
    pub b_eval: Gf128,
    pub c_eval: Gf128,
}

fn pt(i: u128) -> Gf128 {
    Gf128(i)
}

// value at point p of the line through (0, x0) and (1, x1)
fn lin(x0: Gf128, x1: Gf128, p: Gf128) -> Gf128 {
    x0 + p * (x0 + x1)
}

// adds one pair's contribution to the four round values
fn add_pair(e: &mut [Gf128; 4], q: [(Gf128, Gf128); 4]) {
    let [eq, a, b, c] = q;
    for i in 0..4 {
        let p = pt(i as u128);
        let ev = lin(eq.0, eq.1, p);
        let av = lin(a.0, a.1, p);
        let bv = lin(b.0, b.1, p);
        let cv = lin(c.0, c.1, p);
        e[i] = e[i] + ev * (av * bv + cv);
    }
}

// Lagrange evaluation at r of the degree 3 polynomial with values e at 0..3.
// Subtraction is addition here, and x_i + x_j is just i xor j.
fn eval4(e: &[Gf128; 4], r: Gf128) -> Gf128 {
    let mut sum = Gf128::ZERO;
    for i in 0..4u128 {
        let mut num = Gf128::ONE;
        let mut den = Gf128::ONE;
        for j in 0..4u128 {
            if i != j {
                num = num * (r + pt(j));
                den = den * pt(i ^ j);
            }
        }
        sum = sum + e[i as usize] * num * den.inv();
    }
    sum
}

fn eq_bit(r: Gf128, x: Gf128) -> Gf128 {
    r * x + (Gf128::ONE + r) * (Gf128::ONE + x)
}

/// eq(r, x) for the full point x.
pub fn eq_point(r: &[Gf128], x: &[Gf128]) -> Gf128 {
    assert_eq!(r.len(), x.len());
    r.iter().zip(x).fold(Gf128::ONE, |s, (a, b)| s * eq_bit(*a, *b))
}

// eq table over the bits of an index: bit t of the index pairs with r[t]
fn eq_table(r: &[Gf128]) -> Vec<Gf128> {
    let mut tab = vec![Gf128::ONE];
    for rt in r {
        let other = Gf128::ONE + *rt;
        let mut next = Vec::with_capacity(tab.len() * 2);
        // new bit is the highest bit of the index
        next.extend(tab.iter().map(|x| *x * other));
        next.extend(tab.iter().map(|x| *x * *rt));
        tab = next;
    }
    tab
}

pub fn prove_naive(
    a: &dyn Table,
    b: &dyn Table,
    c: &dyn Table,
    r: &[Gf128],
    chal: Chal,
) -> Transcript {
    let n = a.num_vars();
    assert!(n >= 1 && n == b.num_vars() && n == c.num_vars() && n == r.len());
    let size = 1usize << n;
    let mut ta: Vec<Gf128> = (0..size).map(|i| a.at(i)).collect();
    let mut tb: Vec<Gf128> = (0..size).map(|i| b.at(i)).collect();
    let mut tc: Vec<Gf128> = (0..size).map(|i| c.at(i)).collect();
    let mut te = eq_table(r);
    let mut t = Transcript::default();
    for round in 0..n {
        let half = ta.len() / 2;
        let mut e = [Gf128::ZERO; 4];
        for k in 0..half {
            add_pair(
                &mut e,
                [
                    (te[2 * k], te[2 * k + 1]),
                    (ta[2 * k], ta[2 * k + 1]),
                    (tb[2 * k], tb[2 * k + 1]),
                    (tc[2 * k], tc[2 * k + 1]),
                ],
            );
        }
        let ch = chal(round, &e);
        for k in 0..half {
            ta[k] = lin(ta[2 * k], ta[2 * k + 1], ch);
            tb[k] = lin(tb[2 * k], tb[2 * k + 1], ch);
            tc[k] = lin(tc[2 * k], tc[2 * k + 1], ch);
            te[k] = lin(te[2 * k], te[2 * k + 1], ch);
        }
        ta.truncate(half);
        tb.truncate(half);
        tc.truncate(half);
        te.truncate(half);
        t.rounds.push(e);
        t.challenges.push(ch);
    }
    t.a_eval = ta[0];
    t.b_eval = tb[0];
    t.c_eval = tc[0];
    t
}

// Weight of each low index s after binding with ch: prod_i (ch_i if bit i of s else 1 + ch_i).
// It splits into a low half and a high half, so two small tables are enough.
struct Split {
    lo_bits: usize,
    lo: Vec<Gf128>,
    hi: Vec<Gf128>,
}

impl Split {
    fn new(ch: &[Gf128]) -> Split {
        let lo_bits = ch.len() / 2;
        Split { lo_bits, lo: eq_table(&ch[..lo_bits]), hi: eq_table(&ch[lo_bits..]) }
    }
    fn at(&self, s: usize) -> Gf128 {
        self.lo[s & ((1 << self.lo_bits) - 1)] * self.hi[s >> self.lo_bits]
    }
}

// value at index j of tab after binding the first t variables with ch
fn fold(tab: &dyn Table, w: &Split, t: usize, j: usize) -> Gf128 {
    let mut s = Gf128::ZERO;
    for low in 0..(1usize << t) {
        s = s + w.at(low) * tab.at(low + (j << t));
    }
    s
}

pub fn prove_stream(
    a: &dyn Table,
    b: &dyn Table,
    c: &dyn Table,
    r: &[Gf128],
    chal: Chal,
) -> Transcript {
    let n = a.num_vars();
    assert!(n >= 1 && n == b.num_vars() && n == c.num_vars() && n == r.len());
    let mut t = Transcript::default();
    // product of eq bits for the variables already bound
    let mut bound_eq = Gf128::ONE;
    for round in 0..n {
        let w = Split::new(&t.challenges);
        let rest = n - round;
        let rest_lo = rest / 2;
        let elo = eq_table(&r[round..round + rest_lo]);
        let ehi = eq_table(&r[round + rest_lo..]);
        let eq_rest = |j: usize| bound_eq * elo[j & ((1 << rest_lo) - 1)] * ehi[j >> rest_lo];
        let mut e = [Gf128::ZERO; 4];
        for k in 0..(1usize << (rest - 1)) {
            let (j0, j1) = (2 * k, 2 * k + 1);
            add_pair(
                &mut e,
                [
                    (eq_rest(j0), eq_rest(j1)),
                    (fold(a, &w, round, j0), fold(a, &w, round, j1)),
                    (fold(b, &w, round, j0), fold(b, &w, round, j1)),
                    (fold(c, &w, round, j0), fold(c, &w, round, j1)),
                ],
            );
        }
        let ch = chal(round, &e);
        bound_eq = bound_eq * eq_bit(r[round], ch);
        t.rounds.push(e);
        t.challenges.push(ch);
    }
    let w = Split::new(&t.challenges);
    t.a_eval = fold(a, &w, n, 0);
    t.b_eval = fold(b, &w, n, 0);
    t.c_eval = fold(c, &w, n, 0);
    t
}

/// Checks the round sums and the final identity. The three evaluations still
/// need openings from the commitment layer; this does not check them.
pub fn verify(r: &[Gf128], t: &Transcript) -> bool {
    if t.rounds.len() != r.len() || t.challenges.len() != r.len() {
        return false;
    }
    let mut cur = Gf128::ZERO;
    for (e, ch) in t.rounds.iter().zip(&t.challenges) {
        if e[0] + e[1] != cur {
            return false;
        }
        cur = eval4(e, *ch);
    }
    cur == eq_point(r, &t.challenges) * (t.a_eval * t.b_eval + t.c_eval)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn gf(&mut self) -> Gf128 {
            Gf128(((self.next() as u128) << 64) | self.next() as u128)
        }
    }

    fn setup(n: usize, seed: u64, good: bool) -> (Vec<Gf128>, Vec<Gf128>, Vec<Gf128>, Vec<Gf128>) {
        let mut g = Rng(seed);
        let a: Vec<Gf128> = (0..1usize << n).map(|_| g.gf()).collect();
        let b: Vec<Gf128> = (0..1usize << n).map(|_| g.gf()).collect();
        let mut c: Vec<Gf128> = a.iter().zip(&b).map(|(x, y)| *x * *y).collect();
        if !good {
            c[(1usize << n) / 2] = c[(1usize << n) / 2] + Gf128::ONE;
        }
        let r: Vec<Gf128> = (0..n).map(|_| g.gf()).collect();
        (a, b, c, r)
    }

    fn run(
        prove: fn(&dyn Table, &dyn Table, &dyn Table, &[Gf128], Chal) -> Transcript,
        s: &(Vec<Gf128>, Vec<Gf128>, Vec<Gf128>, Vec<Gf128>),
        seed: u64,
    ) -> Transcript {
        let mut g = Rng(seed);
        let mut chal = |_: usize, _: &[Gf128; 4]| g.gf();
        prove(&s.0, &s.1, &s.2, &s.3, &mut chal)
    }

    #[test]
    fn eval4_hits_points() {
        let mut g = Rng(5);
        let e = [g.gf(), g.gf(), g.gf(), g.gf()];
        for i in 0..4u128 {
            assert_eq!(eval4(&e, pt(i)), e[i as usize]);
        }
    }

    #[test]
    fn stream_equals_naive() {
        for n in 1..=9 {
            for good in [true, false] {
                let s = setup(n, 100 + n as u64, good);
                assert_eq!(run(prove_naive, &s, 7), run(prove_stream, &s, 7), "n={n} good={good}");
            }
        }
    }

    #[test]
    fn honest_constraint_accepted() {
        for n in 1..=9 {
            let s = setup(n, 200 + n as u64, true);
            let t = run(prove_stream, &s, 9);
            assert!(verify(&s.3, &t), "n={n}");
        }
    }

    #[test]
    fn broken_constraint_rejected() {
        for n in 1..=9 {
            let s = setup(n, 300 + n as u64, false);
            let t = run(prove_stream, &s, 11);
            assert!(!verify(&s.3, &t), "n={n}");
        }
    }

    #[test]
    fn tampered_transcript_rejected() {
        let s = setup(6, 400, true);
        let t = run(prove_naive, &s, 13);
        assert!(verify(&s.3, &t));
        let mut bad = t.clone();
        bad.rounds[2][3] = bad.rounds[2][3] + Gf128::ONE;
        assert!(!verify(&s.3, &bad));
        let mut bad = t.clone();
        bad.c_eval = bad.c_eval + Gf128::ONE;
        assert!(!verify(&s.3, &bad));
        let mut bad = t.clone();
        bad.rounds.pop();
        assert!(!verify(&s.3, &bad));
    }

    struct Gen {
        n: usize,
        seed: u64,
    }
    impl Table for Gen {
        fn num_vars(&self) -> usize {
            self.n
        }
        fn at(&self, i: usize) -> Gf128 {
            let mut x = (i as u64).wrapping_add(self.seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let mut y = x ^ 0xD6E8_FEB8_6659_FD93;
            for v in [&mut x, &mut y] {
                *v ^= *v >> 30;
                *v = v.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                *v ^= *v >> 27;
                *v = v.wrapping_mul(0x94D0_49BB_1331_11EB);
                *v ^= *v >> 31;
            }
            Gf128(((x as u128) << 64) | y as u128)
        }
    }
    struct Prod<'a>(&'a Gen, &'a Gen);
    impl Table for Prod<'_> {
        fn num_vars(&self) -> usize {
            self.0.n
        }
        fn at(&self, i: usize) -> Gf128 {
            self.0.at(i) * self.1.at(i)
        }
    }

    // DHARA_N=20 cargo test --release zc_big -- --ignored --nocapture
    #[test]
    #[ignore]
    fn zc_big() {
        let n: usize = std::env::var("DHARA_N").ok().and_then(|v| v.parse().ok()).unwrap_or(18);
        let (a, b) = (Gen { n, seed: 1 }, Gen { n, seed: 2 });
        let c = Prod(&a, &b);
        let mut g = Rng(77);
        let r: Vec<Gf128> = (0..n).map(|_| g.gf()).collect();
        let (hwm0, _) = crate::metrics::rss_kb();
        let start = std::time::Instant::now();
        let mut chal = |_: usize, _: &[Gf128; 4]| g.gf();
        let t = prove_stream(&a, &b, &c, &r, &mut chal);
        let ms = start.elapsed().as_millis();
        let ok = verify(&r, &t);
        let (hwm1, rss1) = crate::metrics::rss_kb();
        println!("[zc] n={n} prove_ms={ms} ok={ok} hwm_before_kb={hwm0:?} hwm_after_kb={hwm1:?} rss_kb={rss1:?}");
        assert!(ok);
    }
}
