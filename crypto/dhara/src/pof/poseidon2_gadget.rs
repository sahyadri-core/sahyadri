use crate::field::Fp;
use crate::poseidon2::{constants_w12, sbox, INTERNAL_DIAG_12, RF_HALF, RP, WIDTH_12};
use crate::poseidon2_sponge::SPONGE_RATE;
use crate::ring::D;
use crate::sparse::{SparseCcs, SparseMatrix};

#[derive(Clone, Copy, Debug)]
pub struct Var(pub usize);

pub const ONE_VAR: Var = Var(0);

#[derive(Clone, Debug, Default)]
pub struct LinComb {
    pub terms: Vec<(usize, Fp)>,
}

impl LinComb {
    pub fn zero() -> Self {
        Self { terms: Vec::new() }
    }

    pub fn from_var(v: Var) -> Self {
        Self {
            terms: vec![(v.0, Fp::ONE)],
        }
    }

    pub fn from_const(c: Fp) -> Self {
        if c == Fp::ZERO {
            Self::zero()
        } else {
            Self {
                terms: vec![(ONE_VAR.0, c)],
            }
        }
    }

    pub fn add_scaled(&mut self, other: &LinComb, scale: Fp) {
        if scale == Fp::ZERO || other.terms.is_empty() {
            return;
        }
        let mut out = Vec::with_capacity(self.terms.len() + other.terms.len());
        let (mut i, mut j) = (0, 0);
        while i < self.terms.len() && j < other.terms.len() {
            let (vi, ci) = self.terms[i];
            let (vj, cj) = other.terms[j];
            if vi < vj {
                out.push((vi, ci));
                i += 1;
            } else if vj < vi {
                let s = cj.mul(scale);
                if s != Fp::ZERO {
                    out.push((vj, s));
                }
                j += 1;
            } else {
                let s = ci.add(cj.mul(scale));
                if s != Fp::ZERO {
                    out.push((vi, s));
                }
                i += 1;
                j += 1;
            }
        }
        while i < self.terms.len() {
            out.push(self.terms[i]);
            i += 1;
        }
        while j < other.terms.len() {
            let (vj, cj) = other.terms[j];
            let s = cj.mul(scale);
            if s != Fp::ZERO {
                out.push((vj, s));
            }
            j += 1;
        }
        self.terms = out;
    }

    pub fn add(&self, other: &LinComb) -> Self {
        let mut res = self.clone();
        res.add_scaled(other, Fp::ONE);
        res
    }

    pub fn sub(&self, other: &LinComb) -> Self {
        let mut res = self.clone();
        res.add_scaled(other, Fp::ONE.neg());
        res
    }

    pub fn add_const(&self, c: Fp) -> Self {
        let mut res = self.clone();
        res.add_scaled(&LinComb::from_const(c), Fp::ONE);
        res
    }

    pub fn scale(&self, k: Fp) -> Self {
        if k == Fp::ZERO {
            return Self::zero();
        }
        Self {
            terms: self
                .terms
                .iter()
                .filter_map(|&(v, c)| {
                    let s = c.mul(k);
                    if s == Fp::ZERO {
                        None
                    } else {
                        Some((v, s))
                    }
                })
                .collect(),
        }
    }
}

pub trait CcsSink {
    fn alloc(&mut self, f: impl FnOnce(&Self) -> Fp) -> Var;
    fn eval_lc(&self, lc: &LinComb) -> Fp;
    fn enforce_mul(&mut self, a: LinComb, b: LinComb, c: LinComb);
    fn enforce_sbox(&mut self, x: LinComb, y: Var);
    fn enforce_zero(&mut self, lc: LinComb);
}

pub struct CcsStructBuilder {
    pub num_vars: usize,
    pub num_rows: usize,
    m0: Vec<(usize, usize, Fp)>,
    m1: Vec<(usize, usize, Fp)>,
    m2: Vec<(usize, usize, Fp)>,
    m3: Vec<(usize, usize, Fp)>,
}

impl CcsStructBuilder {
    pub fn new() -> Self {
        Self {
            num_vars: 1,
            num_rows: 0,
            m0: Vec::new(),
            m1: Vec::new(),
            m2: Vec::new(),
            m3: Vec::new(),
        }
    }

    pub fn build(self) -> SparseCcs {
        let m = self.num_rows;
        let n = self.num_vars;
        SparseCcs {
            m,
            n,
            matrices: vec![
                SparseMatrix::from_triplets(m, n, &self.m0),
                SparseMatrix::from_triplets(m, n, &self.m1),
                SparseMatrix::from_triplets(m, n, &self.m2),
                SparseMatrix::from_triplets(m, n, &self.m3),
            ],
            coeffs: vec![Fp::ONE, Fp::ONE, Fp::ONE.neg()],
            multisets: vec![vec![0, 1], vec![2, 2, 2, 2, 2, 2, 2], vec![3]],
        }
    }
}

impl CcsSink for CcsStructBuilder {
    fn alloc(&mut self, _f: impl FnOnce(&Self) -> Fp) -> Var {
        let v = Var(self.num_vars);
        self.num_vars += 1;
        v
    }

    fn eval_lc(&self, _lc: &LinComb) -> Fp {
        Fp::ZERO
    }

    fn enforce_mul(&mut self, a: LinComb, b: LinComb, c: LinComb) {
        let r = self.num_rows;
        for (col, val) in a.terms {
            self.m0.push((r, col, val));
        }
        for (col, val) in b.terms {
            self.m1.push((r, col, val));
        }
        for (col, val) in c.terms {
            self.m3.push((r, col, val));
        }
        self.num_rows += 1;
    }

    fn enforce_sbox(&mut self, x: LinComb, y: Var) {
        let r = self.num_rows;
        for (col, val) in x.terms {
            self.m2.push((r, col, val));
        }
        self.m3.push((r, y.0, Fp::ONE));
        self.num_rows += 1;
    }

    fn enforce_zero(&mut self, lc: LinComb) {
        let r = self.num_rows;
        for (col, val) in lc.terms {
            self.m3.push((r, col, val));
        }
        self.num_rows += 1;
    }
}

pub struct CcsWitnessBuilder {
    pub values: Vec<Fp>,
}

impl CcsWitnessBuilder {
    pub fn new(cap: usize) -> Self {
        let mut values = Vec::with_capacity(cap);
        values.push(Fp::ONE);
        Self { values }
    }
}

impl CcsSink for CcsWitnessBuilder {
    fn alloc(&mut self, f: impl FnOnce(&Self) -> Fp) -> Var {
        let v = f(self);
        let idx = self.values.len();
        self.values.push(v);
        Var(idx)
    }

    fn eval_lc(&self, lc: &LinComb) -> Fp {
        let mut acc = Fp::ZERO;
        for &(idx, coeff) in &lc.terms {
            acc = acc.add(self.values[idx].mul(coeff));
        }
        acc
    }

    fn enforce_mul(&mut self, _a: LinComb, _b: LinComb, _c: LinComb) {}
    fn enforce_sbox(&mut self, _x: LinComb, _y: Var) {}
    fn enforce_zero(&mut self, _lc: LinComb) {}
}

fn m4_lc(s: &mut [LinComb]) {
    let t0 = s[0].add(&s[1]);
    let t1 = s[2].add(&s[3]);
    let t2 = s[1].add(&s[1]).add(&t1);
    let t3 = s[3].add(&s[3]).add(&t0);
    let t1_4 = t1.scale(Fp::new(4));
    let t0_4 = t0.scale(Fp::new(4));
    let t4 = t1_4.add(&t3);
    let t5 = t0_4.add(&t2);
    let t6 = t3.add(&t5);
    let t7 = t2.add(&t4);
    s[0] = t6;
    s[1] = t5;
    s[2] = t7;
    s[3] = t4;
}

fn external_linear_layer_w12_lc(state: &mut [LinComb; WIDTH_12]) {
    m4_lc(&mut state[0..4]);
    m4_lc(&mut state[4..8]);
    m4_lc(&mut state[8..12]);
    for i in 0..4 {
        let sum = state[i].add(&state[i + 4]).add(&state[i + 8]);
        state[i] = state[i].add(&sum);
        state[i + 4] = state[i + 4].add(&sum);
        state[i + 8] = state[i + 8].add(&sum);
    }
}

fn internal_linear_layer_w12_lc(state: &mut [LinComb; WIDTH_12]) {
    let mut sum = LinComb::zero();
    for s in state.iter() {
        sum.add_scaled(s, Fp::ONE);
    }
    for i in 0..WIDTH_12 {
        let mut next = sum.clone();
        next.add_scaled(&state[i], Fp::new(INTERNAL_DIAG_12[i]));
        state[i] = next;
    }
}

pub fn permute_w12_gadget<S: CcsSink>(sink: &mut S, state: &mut [LinComb; WIDTH_12]) {
    let rc = constants_w12();
    external_linear_layer_w12_lc(state);

    for r in 0..RF_HALF {
        for i in 0..WIDTH_12 {
            let x = state[i].add_const(rc.ext_initial[r][i]);
            let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        external_linear_layer_w12_lc(state);
    }

    for r in 0..RP {
        let x = state[0].add_const(rc.internal[r]);
        let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
        sink.enforce_sbox(x, y);
        state[0] = LinComb::from_var(y);
        internal_linear_layer_w12_lc(state);
    }

    for r in 0..RF_HALF {
        for i in 0..WIDTH_12 {
            let x = state[i].add_const(rc.ext_final[r][i]);
            let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        external_linear_layer_w12_lc(state);
    }
}

pub struct Poseidon2SpongeGadget {
    pub state: [LinComb; WIDTH_12],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2SpongeGadget {
    pub fn new<S: CcsSink>(sink: &mut S, domain_tag: u64) -> Self {
        let mut state = std::array::from_fn(|_| LinComb::zero());
        state[SPONGE_RATE] = LinComb::from_const(Fp::new(domain_tag));
        state[SPONGE_RATE + 1] = LinComb::from_const(Fp::new(WIDTH_12 as u64));
        state[SPONGE_RATE + 2] = LinComb::from_const(Fp::new(SPONGE_RATE as u64));
        permute_w12_gadget(sink, &mut state);
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    pub fn absorb_lc<S: CcsSink>(&mut self, sink: &mut S, x: &LinComb) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == SPONGE_RATE {
            permute_w12_gadget(sink, &mut self.state);
            self.pos = 0;
        }
    }

    pub fn squeeze_lc<S: CcsSink>(&mut self, sink: &mut S) -> LinComb {
        if !self.squeezing {
            self.state[self.pos] = self.state[self.pos].add_const(Fp::ONE);
            permute_w12_gadget(sink, &mut self.state);
            self.pos = 0;
            self.squeezing = true;
        }
        if self.pos == SPONGE_RATE {
            permute_w12_gadget(sink, &mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos].clone();
        self.pos += 1;
        out
    }

    pub fn challenge_ring_b2<S: CcsSink>(&mut self, sink: &mut S) -> [LinComb; D] {
        let mut coeffs: [LinComb; D] = std::array::from_fn(|_| LinComb::zero());
        let mut produced = 0usize;
        while produced < D {
            let word_lc = self.squeeze_lc(sink);
            let mut bits = [Var(0); 64];
            let mut recon = LinComb::zero();
            let mut pow2 = Fp::ONE;
            for b in 0..64 {
                let bit_var = sink.alloc(|s| {
                    let w = s.eval_lc(&word_lc).0;
                    Fp::new((w >> b) & 1)
                });
                let b_lc = LinComb::from_var(bit_var);
                sink.enforce_mul(b_lc.clone(), b_lc.clone(), b_lc.clone());
                recon.add_scaled(&b_lc, pow2);
                pow2 = pow2.add(pow2);
                bits[b] = bit_var;
            }
            sink.enforce_zero(recon.sub(&word_lc));

            // Canonical Goldilocks check: if top 32 bits are all 1, low 32 bits must be 0
            // (p = 2^64 - 2^32 + 1 => invalid range is [2^64 - 2^32 + 1, 2^64 - 1]).
            let mut hi_and = LinComb::from_var(bits[32]);
            for b in 33..64 {
                let next_v = sink.alloc(|s| s.eval_lc(&hi_and).mul(s.eval_lc(&LinComb::from_var(bits[b]))));
                sink.enforce_mul(hi_and, LinComb::from_var(bits[b]), LinComb::from_var(next_v));
                hi_and = LinComb::from_var(next_v);
            }
            let mut lo_sum = LinComb::zero();
            for b in 0..32 {
                lo_sum.add_scaled(&LinComb::from_var(bits[b]), Fp::ONE);
            }
            sink.enforce_mul(hi_and, lo_sum, LinComb::zero());

            for chunk in 0..16 {
                if produced == D {
                    break;
                }
                let base = chunk * 4;
                let mut c = LinComb::from_var(bits[base]);
                c.add_scaled(&LinComb::from_var(bits[base + 1]), Fp::ONE);
                c.add_scaled(&LinComb::from_var(bits[base + 2]), Fp::ONE.neg());
                c.add_scaled(&LinComb::from_var(bits[base + 3]), Fp::ONE.neg());
                coeffs[produced] = c;
                produced += 1;
            }
        }
        coeffs
    }
}

pub fn check_ccs_satisfied(ccs: &SparseCcs, z: &[Fp]) -> Result<(), usize> {
    let m0 = ccs.matrices[0].mul_vec(z);
    let m1 = ccs.matrices[1].mul_vec(z);
    let m2 = ccs.matrices[2].mul_vec(z);
    let m3 = ccs.matrices[3].mul_vec(z);
    for r in 0..ccs.m {
        let lhs = m0[r].mul(m1[r]).add(sbox(m2[r])).sub(m3[r]);
        if lhs != Fp::ZERO {
            return Err(r);
        }
    }
    Ok(())
}


pub struct Poseidon2SpongeR8Gadget {
    pub state: [LinComb; WIDTH_12],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2SpongeR8Gadget {
    pub fn new<S: CcsSink>(sink: &mut S, domain_tag: u64) -> Self {
        let mut init = [Fp::ZERO; WIDTH_12];
        init[crate::poseidon2_sponge::SPONGE_RATE_R8] = Fp::new(domain_tag);
        crate::poseidon2::permute_w12(&mut init);
        let _ = sink;
        let state = std::array::from_fn(|i| LinComb::from_const(init[i]));
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    pub fn absorb_lc<S: CcsSink>(&mut self, sink: &mut S, x: &LinComb) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == crate::poseidon2_sponge::SPONGE_RATE_R8 {
            permute_w12_gadget(sink, &mut self.state);
            self.pos = 0;
        }
    }

    pub fn squeeze_lc<S: CcsSink>(&mut self, sink: &mut S) -> LinComb {
        if !self.squeezing {
            if self.pos > 0 {
                permute_w12_gadget(sink, &mut self.state);
            }
            self.pos = 0;
            self.squeezing = true;
        }
        if self.pos == crate::poseidon2_sponge::SPONGE_RATE_R8 {
            permute_w12_gadget(sink, &mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos].clone();
        self.pos += 1;
        out
    }

    pub fn squeeze_digest<S: CcsSink>(&mut self, sink: &mut S) -> [LinComb; 4] {
        [
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
        ]
    }
}


fn m4_lc_w24(s: &mut [LinComb]) {
    let t0 = s[0].add(&s[1]);
    let t1 = s[2].add(&s[3]);
    let t2 = s[1].add(&s[1]).add(&t1);
    let t3 = s[3].add(&s[3]).add(&t0);
    let t4 = t1.scale(Fp::new(4)).add(&t3);
    let t5 = t0.scale(Fp::new(4)).add(&t2);
    let t6 = t3.add(&t5);
    let t7 = t2.add(&t4);
    s[0] = t6;
    s[1] = t5;
    s[2] = t7;
    s[3] = t4;
}

fn ext_layer_w24_lc(state: &mut [LinComb; crate::poseidon2::WIDTH_24]) {
    for b in 0..6 {
        m4_lc_w24(&mut state[b * 4..b * 4 + 4]);
    }
    for k in 0..4 {
        let mut sum = LinComb::zero();
        for b in 0..6 {
            sum.add_scaled(&state[b * 4 + k], Fp::ONE);
        }
        for b in 0..6 {
            state[b * 4 + k] = state[b * 4 + k].add(&sum);
        }
    }
}

fn int_layer_w24_lc(state: &mut [LinComb; crate::poseidon2::WIDTH_24]) {
    let mut sum = LinComb::zero();
    for s in state.iter() {
        sum.add_scaled(s, Fp::ONE);
    }
    for i in 0..crate::poseidon2::WIDTH_24 {
        let mut next = sum.clone();
        next.add_scaled(&state[i], Fp::new(crate::poseidon2::INTERNAL_DIAG_24[i]));
        state[i] = next;
    }
}

pub fn permute_w24_gadget<S: CcsSink>(
    sink: &mut S,
    state: &mut [LinComb; crate::poseidon2::WIDTH_24],
) {
    let rc = crate::poseidon2::constants_w24();
    ext_layer_w24_lc(state);
    for r in 0..crate::poseidon2::RF_HALF {
        for i in 0..crate::poseidon2::WIDTH_24 {
            let x = state[i].add_const(rc.ext_initial[r][i]);
            let y = sink.alloc(|s| crate::poseidon2::sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        ext_layer_w24_lc(state);
    }
    for r in 0..crate::poseidon2::RP {
        let x = state[0].add_const(rc.internal[r]);
        let y = sink.alloc(|s| crate::poseidon2::sbox(s.eval_lc(&x)));
        sink.enforce_sbox(x, y);
        state[0] = LinComb::from_var(y);
        int_layer_w24_lc(state);
    }
    for r in 0..crate::poseidon2::RF_HALF {
        for i in 0..crate::poseidon2::WIDTH_24 {
            let x = state[i].add_const(rc.ext_final[r][i]);
            let y = sink.alloc(|s| crate::poseidon2::sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        ext_layer_w24_lc(state);
    }
}

pub struct Poseidon2SpongeR20Gadget {
    pub state: [LinComb; crate::poseidon2::WIDTH_24],
    pub pos: usize,
    pub squeezing: bool,
}

impl Poseidon2SpongeR20Gadget {
    pub fn new<S: CcsSink>(sink: &mut S, domain_tag: u64) -> Self {
        let mut init = [Fp::ZERO; crate::poseidon2::WIDTH_24];
        init[crate::poseidon2_sponge::SPONGE_RATE_R20] = Fp::new(domain_tag);
        crate::poseidon2::permute_w24(&mut init);
        let _ = sink;
        let state = std::array::from_fn(|i| LinComb::from_const(init[i]));
        Self {
            state,
            pos: 0,
            squeezing: false,
        }
    }

    pub fn absorb_lc<S: CcsSink>(&mut self, sink: &mut S, x: &LinComb) {
        if self.squeezing {
            self.pos = 0;
            self.squeezing = false;
        }
        self.state[self.pos] = self.state[self.pos].add(x);
        self.pos += 1;
        if self.pos == crate::poseidon2_sponge::SPONGE_RATE_R20 {
            permute_w24_gadget(sink, &mut self.state);
            self.pos = 0;
        }
    }

    pub fn squeeze_lc<S: CcsSink>(&mut self, sink: &mut S) -> LinComb {
        if !self.squeezing {
            if self.pos > 0 {
                permute_w24_gadget(sink, &mut self.state);
            }
            self.pos = 0;
            self.squeezing = true;
        }
        if self.pos == crate::poseidon2_sponge::SPONGE_RATE_R20 {
            permute_w24_gadget(sink, &mut self.state);
            self.pos = 0;
        }
        let out = self.state[self.pos].clone();
        self.pos += 1;
        out
    }

    pub fn squeeze_digest<S: CcsSink>(&mut self, sink: &mut S) -> [LinComb; 4] {
        [
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
            self.squeeze_lc(sink),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pof::circuit::PofCircuit;
    use crate::poseidon2::permute_w12;
    use crate::poseidon2_sponge::{Poseidon2Sponge, DOMAIN_IVC_INIT};

    #[test]
    fn test_stage0_and_stage1_exact_constraint_measurements() {
        let pof_c = PofCircuit::compile(4);
        let pof_m_pow2 = pof_c.ccs.m.max(pof_c.ccs.n).next_power_of_two();
        println!(
            "[STAGE 0 MEASURED] Existing PofCircuit(max_changes=4): rows(m)={}, vars(n)={}, m_pow2={} (ell={})",
            pof_c.ccs.m,
            pof_c.ccs.n,
            pof_m_pow2,
            pof_m_pow2.trailing_zeros()
        );

        let mut sb = CcsStructBuilder::new();
        let mut init_lc: [LinComb; WIDTH_12] = std::array::from_fn(|_| {
            let v = sb.alloc(|_| Fp::ZERO);
            LinComb::from_var(v)
        });
        permute_w12_gadget(&mut sb, &mut init_lc);
        let perm_ccs = sb.build();
        println!(
            "[STAGE 1 MEASURED] 1x Poseidon2-W12 permute gadget: rows(m)={}, vars(n)={}",
            perm_ccs.m, perm_ccs.n
        );
        assert_eq!(perm_ccs.m, 118, "exact 118 S-box rows for W12 (RF=8, RP=22)");

        // Native vs Circuit bit-for-bit equivalence on permute_w12
        let mut native_state = [Fp::ZERO; WIDTH_12];
        for i in 0..WIDTH_12 {
            native_state[i] = Fp::new((i as u64) * 1337 + 7);
        }
        let mut wb = CcsWitnessBuilder::new(perm_ccs.n);
        let mut w_state: [LinComb; WIDTH_12] = std::array::from_fn(|i| {
            let v = wb.alloc(|_| native_state[i]);
            LinComb::from_var(v)
        });
        permute_w12_gadget(&mut wb, &mut w_state);
        check_ccs_satisfied(&perm_ccs, &wb.values).expect("permute_w12 CCS unsatisfied");

        permute_w12(&mut native_state);
        for i in 0..WIDTH_12 {
            assert_eq!(wb.eval_lc(&w_state[i]), native_state[i]);
        }

        // Tamper test: flip 1 witness wire -> MUST fail CCS
        let mut bad_z = wb.values.clone();
        bad_z[20] = bad_z[20].add(Fp::ONE);
        assert!(check_ccs_satisfied(&perm_ccs, &bad_z).is_err());

        // Sponge + challenge_ring_b2 native vs circuit equivalence + exact row count
        let inputs = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44), Fp::new(55), Fp::new(66), Fp::new(77)];
        let mut sb2 = CcsStructBuilder::new();
        let mut sp_g = Poseidon2SpongeGadget::new(&mut sb2, DOMAIN_IVC_INIT);
        for _ in &inputs {
            let v = sb2.alloc(|_| Fp::ZERO);
            sp_g.absorb_lc(&mut sb2, &LinComb::from_var(v));
        }
        let _fp2_a = sp_g.squeeze_lc(&mut sb2);
        let _fp2_b = sp_g.squeeze_lc(&mut sb2);
        let rows_before_ring = sb2.num_rows;
        let _ring_g = sp_g.challenge_ring_b2(&mut sb2);
        let ring_rows = sb2.num_rows - rows_before_ring;
        let sponge_ccs = sb2.build();
        println!(
            "[STAGE 1 MEASURED] 1x challenge_ring_b2 (D=54, 4 words, canonical <p): rows={}",
            ring_rows
        );

        let mut wb2 = CcsWitnessBuilder::new(sponge_ccs.n);
        let mut sp_w = Poseidon2SpongeGadget::new(&mut wb2, DOMAIN_IVC_INIT);
        for &inp in &inputs {
            let v = wb2.alloc(|_| inp);
            sp_w.absorb_lc(&mut wb2, &LinComb::from_var(v));
        }
        let w_c0 = sp_w.squeeze_lc(&mut wb2);
        let w_c1 = sp_w.squeeze_lc(&mut wb2);
        let w_ring = sp_w.challenge_ring_b2(&mut wb2);
        check_ccs_satisfied(&sponge_ccs, &wb2.values).expect("sponge + ring CCS unsatisfied");

        let mut native_sp = Poseidon2Sponge::new(DOMAIN_IVC_INIT);
        native_sp.absorb_slice(&inputs);
        let n_fp2 = native_sp.challenge_fp2();
        let n_ring = native_sp.challenge_ring_b2();

        assert_eq!(wb2.eval_lc(&w_c0), n_fp2.c0);
        assert_eq!(wb2.eval_lc(&w_c1), n_fp2.c1);
        for i in 0..D {
            assert_eq!(wb2.eval_lc(&w_ring[i]), n_ring.coeffs[i]);
            assert!(n_ring.coeffs[i].to_signed_repr().abs() <= 2);
        }
    }

    #[test]
    fn test_poseidon2_w24_r20_native_matches_gadget() {
        let inputs: Vec<Fp> = (0..45).map(|i| Fp::new(i * 97 + 13)).collect();
        let mut sp_nat = crate::poseidon2_sponge::Poseidon2SpongeR20::new(0x1234_5678);
        for &x in &inputs {
            sp_nat.absorb_fp(x);
        }
        let expected = sp_nat.squeeze_digest();

        let mut sb = CcsStructBuilder::new();
        {
            let mut sp_g = Poseidon2SpongeR20Gadget::new(&mut sb, 0x1234_5678);
            for _ in 0..inputs.len() {
                let v = sb.alloc(|_| Fp::ZERO);
                sp_g.absorb_lc(&mut sb, &LinComb::from_var(v));
            }
            let d = sp_g.squeeze_digest(&mut sb);
            for k in 0..4 {
                let exp_v = sb.alloc(|_| Fp::ZERO);
                sb.enforce_zero(d[k].sub(&LinComb::from_var(exp_v)));
            }
        }
        let ccs = sb.build();
        let mut wb = CcsWitnessBuilder::new(ccs.n);
        {
            let mut sp_w = Poseidon2SpongeR20Gadget::new(&mut wb, 0x1234_5678);
            for &x in &inputs {
                let v = wb.alloc(|_| x);
                sp_w.absorb_lc(&mut wb, &LinComb::from_var(v));
            }
            let d = sp_w.squeeze_digest(&mut wb);
            for k in 0..4 {
                let exp_v = wb.alloc(|_| expected[k]);
                wb.enforce_zero(d[k].sub(&LinComb::from_var(exp_v)));
            }
        }
        check_ccs_satisfied(&ccs, &wb.values).expect("W24-R20 gadget mismatch");
        println!("[W24-R20 PASS] 45 Fp hashed in {} rows, {} vars", ccs.m, ccs.n);
    }
}
