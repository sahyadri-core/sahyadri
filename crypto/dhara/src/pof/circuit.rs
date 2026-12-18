use crate::field::Fp;
use crate::ring::D;
use crate::merkle::{Digest, TREE_DEPTH};
use crate::poseidon2::{
    self, bytes32_to_fp4, constants, DOMAIN_ACCOUNT, INTERNAL_DIAG, RF_HALF, RP, WIDTH,
};
use crate::sparse::{SparseCcs, SparseMatrix};

#[derive(Clone, Copy, Debug)]
struct Var(usize);

const ONE_VAR: Var = Var(0);

#[derive(Clone, Debug, Default)]
struct LinComb {
    terms: Vec<(usize, Fp)>,
}

impl LinComb {
    fn zero() -> Self {
        Self { terms: Vec::new() }
    }

    fn from_var(v: Var) -> Self {
        Self {
            terms: vec![(v.0, Fp::ONE)],
        }
    }

    fn from_const(c: Fp) -> Self {
        if c == Fp::ZERO {
            Self::zero()
        } else {
            Self {
                terms: vec![(ONE_VAR.0, c)],
            }
        }
    }

    fn add_scaled(&mut self, other: &LinComb, scale: Fp) {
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

    fn add(&self, other: &LinComb) -> LinComb {
        let mut res = self.clone();
        res.add_scaled(other, Fp::ONE);
        res
    }

    fn sub(&self, other: &LinComb) -> LinComb {
        let mut res = self.clone();
        res.add_scaled(other, Fp::ONE.neg());
        res
    }

    fn add_const(&self, c: Fp) -> LinComb {
        let mut res = self.clone();
        res.add_scaled(&LinComb::from_const(c), Fp::ONE);
        res
    }
}

trait CircuitSink {
    fn alloc(&mut self, f: impl FnOnce(&Self) -> Fp) -> Var;
    fn eval_lc(&self, lc: &LinComb) -> Fp;
    fn enforce_mul(&mut self, a: LinComb, b: LinComb, c: LinComb);
    fn enforce_sbox(&mut self, x: LinComb, y: Var);
    fn enforce_zero(&mut self, lc: LinComb);
}

struct StructBuilder {
    num_vars: usize,
    num_rows: usize,
    m0: Vec<(usize, usize, Fp)>,
    m1: Vec<(usize, usize, Fp)>,
    m2: Vec<(usize, usize, Fp)>,
    m3: Vec<(usize, usize, Fp)>,
}

impl StructBuilder {
    fn new() -> Self {
        Self {
            num_vars: 1,
            num_rows: 0,
            m0: Vec::new(),
            m1: Vec::new(),
            m2: Vec::new(),
            m3: Vec::new(),
        }
    }

    fn build(self) -> SparseCcs {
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

impl CircuitSink for StructBuilder {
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

struct WitnessFiller {
    z: Vec<Fp>,
}

impl WitnessFiller {
    fn with_capacity(cap: usize) -> Self {
        let mut z = Vec::with_capacity(cap);
        z.push(Fp::ONE);
        Self { z }
    }
}

impl CircuitSink for WitnessFiller {
    fn alloc(&mut self, f: impl FnOnce(&Self) -> Fp) -> Var {
        let val = f(self);
        let v = Var(self.z.len());
        self.z.push(val);
        v
    }

    fn eval_lc(&self, lc: &LinComb) -> Fp {
        let mut acc = Fp::ZERO;
        for &(col, coeff) in &lc.terms {
            acc = acc.add(coeff.mul(self.z[col]));
        }
        acc
    }

    fn enforce_mul(&mut self, _a: LinComb, _b: LinComb, _c: LinComb) {}
    fn enforce_sbox(&mut self, _x: LinComb, _y: Var) {}
    fn enforce_zero(&mut self, _lc: LinComb) {}
}

fn mul_gate<S: CircuitSink>(s: &mut S, a: LinComb, b: LinComb) -> Var {
    let c = s.alloc(|st| st.eval_lc(&a).mul(st.eval_lc(&b)));
    s.enforce_mul(a, b, LinComb::from_var(c));
    c
}

fn sbox_gate<S: CircuitSink>(s: &mut S, x: LinComb) -> Var {
    let y = s.alloc(|st| poseidon2::sbox(st.eval_lc(&x)));
    s.enforce_sbox(x, y);
    y
}

fn enforce_bool<S: CircuitSink>(s: &mut S, v: Var) {
    let lc = LinComb::from_var(v);
    let lc_minus_one = lc.add_const(Fp::ONE.neg());
    s.enforce_mul(lc, lc_minus_one, LinComb::zero());
}

fn lc_m4(s: &mut [LinComb]) {
    let t0 = s[0].add(&s[1]);
    let t1 = s[2].add(&s[3]);
    let t2 = s[1].add(&s[1]).add(&t1);
    let t3 = s[3].add(&s[3]).add(&t0);
    let t1_2 = t1.add(&t1);
    let t1_4 = t1_2.add(&t1_2);
    let t0_2 = t0.add(&t0);
    let t0_4 = t0_2.add(&t0_2);
    let t4 = t1_4.add(&t3);
    let t5 = t0_4.add(&t2);
    let t6 = t3.add(&t5);
    let t7 = t2.add(&t4);
    s[0] = t6;
    s[1] = t5;
    s[2] = t7;
    s[3] = t4;
}

fn lc_external_linear_layer(state: &mut [LinComb; WIDTH]) {
    lc_m4(&mut state[0..4]);
    lc_m4(&mut state[4..8]);
    for i in 0..4 {
        let sum = state[i].add(&state[i + 4]);
        state[i] = state[i].add(&sum);
        state[i + 4] = state[i + 4].add(&sum);
    }
}

fn lc_internal_linear_layer(state: &mut [LinComb; WIDTH]) {
    let mut sum = LinComb::zero();
    for lane in state.iter() {
        sum.add_scaled(lane, Fp::ONE);
    }
    for i in 0..WIDTH {
        let mut next = sum.clone();
        next.add_scaled(&state[i], Fp::new(INTERNAL_DIAG[i]));
        state[i] = next;
    }
}

fn permute_gadget<S: CircuitSink>(s: &mut S, state: &mut [LinComb; WIDTH]) {
    let rc = constants();
    lc_external_linear_layer(state);

    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            let x = state[i].add_const(rc.ext_initial[r][i]);
            let y = sbox_gate(s, x);
            state[i] = LinComb::from_var(y);
        }
        lc_external_linear_layer(state);
    }

    for r in 0..RP {
        let x = state[0].add_const(rc.internal[r]);
        let y = sbox_gate(s, x);
        state[0] = LinComb::from_var(y);
        lc_internal_linear_layer(state);
    }

    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            let x = state[i].add_const(rc.ext_final[r][i]);
            let y = sbox_gate(s, x);
            state[i] = LinComb::from_var(y);
        }
        lc_external_linear_layer(state);
    }
}

fn compress_gadget<S: CircuitSink>(s: &mut S, left: &[LinComb; 4], right: &[LinComb; 4]) -> [Var; 4] {
    let init: [LinComb; WIDTH] = [
        left[0].clone(),
        left[1].clone(),
        left[2].clone(),
        left[3].clone(),
        right[0].clone(),
        right[1].clone(),
        right[2].clone(),
        right[3].clone(),
    ];
    let mut state = init.clone();
    permute_gadget(s, &mut state);

    let mut out = [ONE_VAR; 4];
    for i in 0..4 {
        let out_lc = state[i].add(&init[i]);
        let v = s.alloc(|st| st.eval_lc(&out_lc));
        s.enforce_zero(out_lc.sub(&LinComb::from_var(v)));
        out[i] = v;
    }
    out
}

fn account_hash_gadget<S: CircuitSink>(
    s: &mut S,
    balance: Var,
    saras_index: Var,
    saras_bitmap: Var,
    saras_comm: &[Var; 4],
) -> [Var; 4] {
    let mut state: [LinComb; WIDTH] = [
        LinComb::from_var(balance),
        LinComb::from_var(saras_index),
        LinComb::from_var(saras_bitmap),
        LinComb::from_var(saras_comm[0]),
        LinComb::from_const(Fp::new(DOMAIN_ACCOUNT)),
        LinComb::from_const(Fp::new(7)),
        LinComb::zero(),
        LinComb::zero(),
    ];
    permute_gadget(s, &mut state);

    state[0] = state[0].add(&LinComb::from_var(saras_comm[1]));
    state[1] = state[1].add(&LinComb::from_var(saras_comm[2]));
    state[2] = state[2].add(&LinComb::from_var(saras_comm[3]));
    permute_gadget(s, &mut state);

    let mut out = [ONE_VAR; 4];
    for i in 0..4 {
        let v = s.alloc(|st| st.eval_lc(&state[i]));
        s.enforce_zero(state[i].sub(&LinComb::from_var(v)));
        out[i] = v;
    }
    out
}

fn merkle_path_gadget<S: CircuitSink>(
    s: &mut S,
    leaf: &[Var; 4],
    bits: &[Var; TREE_DEPTH],
    siblings: &[[Var; 4]; TREE_DEPTH],
) -> [Var; 4] {
    let mut cur = *leaf;
    for level in 0..TREE_DEPTH {
        let b = LinComb::from_var(bits[level]);
        let mut left: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());
        let mut right: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());

        for i in 0..4 {
            let cur_lc = LinComb::from_var(cur[i]);
            let sib_lc = LinComb::from_var(siblings[level][i]);
            let diff = sib_lc.sub(&cur_lc);
            let delta = mul_gate(s, b.clone(), diff);
            let l_lc = cur_lc.add(&LinComb::from_var(delta));
            let r_lc = cur_lc.add(&sib_lc).sub(&l_lc);
            left[i] = l_lc;
            right[i] = r_lc;
        }
        cur = compress_gadget(s, &left, &right);
    }
    cur
}

#[derive(Clone, Debug)]
pub struct PofAccountTransition {
    pub index: u32,
    pub is_active: bool,
    pub old_exists: bool,
    pub new_exists: bool,
    pub old_balance: u64,
    pub new_balance: u64,
    pub old_saras_index: u64,
    pub new_saras_index: u64,
    pub old_saras_bitmap: u64,
    pub new_saras_bitmap: u64,
    pub old_saras_commitment: [u8; 32],
    pub new_saras_commitment: [u8; 32],
    pub siblings: [Digest; TREE_DEPTH],
}

impl Default for PofAccountTransition {
    fn default() -> Self {
        Self {
            index: 0,
            is_active: false,
            old_exists: false,
            new_exists: false,
            old_balance: 0,
            new_balance: 0,
            old_saras_index: 0,
            new_saras_index: 0,
            old_saras_bitmap: 0,
            new_saras_bitmap: 0,
            old_saras_commitment: [0u8; 32],
            new_saras_commitment: [0u8; 32],
            siblings: [[Fp::ZERO; 4]; TREE_DEPTH],
        }
    }
}

pub const PUBLIC_INPUT_LEN: usize = 11;

#[derive(Clone, Debug)]
pub struct PofBlockWitness {
    pub parent_root: Digest,
    pub new_root: Digest,
    pub daa_score: u64,
    pub supply_delta: i64,
    pub transitions: Vec<PofAccountTransition>,
}

impl PofBlockWitness {
    pub fn public_inputs(&self) -> [Fp; PUBLIC_INPUT_LEN] {
        [
            Fp::ONE,
            self.parent_root[0],
            self.parent_root[1],
            self.parent_root[2],
            self.parent_root[3],
            self.new_root[0],
            self.new_root[1],
            self.new_root[2],
            self.new_root[3],
            Fp::new(self.daa_score),
            Fp::from_signed(self.supply_delta as i128),
        ]
    }
}

fn alloc_digest<S: CircuitSink>(s: &mut S, val: Option<Digest>) -> [Var; 4] {
    std::array::from_fn(|i| s.alloc(|_| val.map_or(Fp::ZERO, |d| d[i])))
}

fn define_pose_circuit<S: CircuitSink>(
    s: &mut S,
    max_changes: usize,
    witness: Option<&PofBlockWitness>,
) {
    let parent_root = alloc_digest(s, witness.map(|w| w.parent_root));
    let new_root = alloc_digest(s, witness.map(|w| w.new_root));
    let _daa_score = s.alloc(|_| witness.map_or(Fp::ZERO, |w| Fp::new(w.daa_score)));
    let supply_delta = s.alloc(|_| {
        witness.map_or(Fp::ZERO, |w| Fp::from_signed(w.supply_delta as i128))
    });
    for _ in PUBLIC_INPUT_LEN..D {
        let _ = s.alloc(|_| Fp::ZERO);
    }

    let mut cur_root = parent_root;
    let mut balance_delta_sum = LinComb::zero();
    let inactive_default = PofAccountTransition::default();

    for k in 0..max_changes {
        let tr = witness.and_then(|w| w.transitions.get(k));
        let t = tr.unwrap_or(&inactive_default);

        let is_active = s.alloc(|_| if tr.is_some() && t.is_active { Fp::ONE } else { Fp::ZERO });
        let old_exists = s.alloc(|_| if tr.is_some() && t.old_exists { Fp::ONE } else { Fp::ZERO });
        let new_exists = s.alloc(|_| if tr.is_some() && t.new_exists { Fp::ONE } else { Fp::ZERO });
        enforce_bool(s, is_active);
        enforce_bool(s, old_exists);
        enforce_bool(s, new_exists);

        let index = s.alloc(|_| Fp::new(t.index as u64));
        let mut bits = [ONE_VAR; TREE_DEPTH];
        let mut recon = LinComb::zero();
        for b in 0..TREE_DEPTH {
            let bit_val = ((t.index >> b) & 1) as u64;
            let bv = s.alloc(|_| Fp::new(bit_val));
            enforce_bool(s, bv);
            bits[b] = bv;
            recon.add_scaled(&LinComb::from_var(bv), Fp::new(1u64 << b));
        }
        s.enforce_zero(recon.sub(&LinComb::from_var(index)));

        let old_balance = s.alloc(|_| Fp::new(t.old_balance));
        let new_balance = s.alloc(|_| Fp::new(t.new_balance));
        let old_saras_idx = s.alloc(|_| Fp::new(t.old_saras_index));
        let new_saras_idx = s.alloc(|_| Fp::new(t.new_saras_index));
        let old_saras_bmp = s.alloc(|_| Fp::new(t.old_saras_bitmap));
        let new_saras_bmp = s.alloc(|_| Fp::new(t.new_saras_bitmap));
        let old_sc = alloc_digest(s, Some(bytes32_to_fp4(&t.old_saras_commitment)));
        let new_sc = alloc_digest(s, Some(bytes32_to_fp4(&t.new_saras_commitment)));

        let old_raw = account_hash_gadget(s, old_balance, old_saras_idx, old_saras_bmp, &old_sc);
        let new_raw = account_hash_gadget(s, new_balance, new_saras_idx, new_saras_bmp, &new_sc);

        let old_leaf: [Var; 4] = std::array::from_fn(|i| {
            mul_gate(s, LinComb::from_var(old_exists), LinComb::from_var(old_raw[i]))
        });
        let new_leaf: [Var; 4] = std::array::from_fn(|i| {
            mul_gate(s, LinComb::from_var(new_exists), LinComb::from_var(new_raw[i]))
        });

        let siblings: [[Var; 4]; TREE_DEPTH] =
            std::array::from_fn(|lvl| alloc_digest(s, Some(t.siblings[lvl])));

        let computed_old_root = merkle_path_gadget(s, &old_leaf, &bits, &siblings);
        let computed_new_root = merkle_path_gadget(s, &new_leaf, &bits, &siblings);

        let active_lc = LinComb::from_var(is_active);
        let inactive_lc = LinComb::from_const(Fp::ONE).sub(&active_lc);

        for i in 0..4 {
            let old_diff = LinComb::from_var(computed_old_root[i]).sub(&LinComb::from_var(cur_root[i]));
            s.enforce_mul(active_lc.clone(), old_diff, LinComb::zero());

            let next_r = s.alloc(|st| {
                if st.eval_lc(&active_lc) == Fp::ONE {
                    st.eval_lc(&LinComb::from_var(computed_new_root[i]))
                } else {
                    st.eval_lc(&LinComb::from_var(cur_root[i]))
                }
            });
            let new_diff = LinComb::from_var(computed_new_root[i]).sub(&LinComb::from_var(next_r));
            s.enforce_mul(active_lc.clone(), new_diff, LinComb::zero());
            let keep_diff = LinComb::from_var(cur_root[i]).sub(&LinComb::from_var(next_r));
            s.enforce_mul(inactive_lc.clone(), keep_diff, LinComb::zero());
            cur_root[i] = next_r;
        }

        let bal_diff = LinComb::from_var(new_balance).sub(&LinComb::from_var(old_balance));
        let gated_bal_diff = mul_gate(s, active_lc, bal_diff);
        balance_delta_sum.add_scaled(&LinComb::from_var(gated_bal_diff), Fp::ONE);
    }

    for i in 0..4 {
        s.enforce_zero(LinComb::from_var(cur_root[i]).sub(&LinComb::from_var(new_root[i])));
    }
    s.enforce_zero(balance_delta_sum.sub(&LinComb::from_var(supply_delta)));
}

pub struct PofCircuit {
    pub max_changes: usize,
    pub ccs: SparseCcs,
}

impl PofCircuit {
    pub fn compile(max_changes: usize) -> Self {
        let mut builder = StructBuilder::new();
        define_pose_circuit(&mut builder, max_changes, None);
        Self {
            max_changes,
            ccs: builder.build(),
        }
    }

    pub fn synthesize(&self, witness: &PofBlockWitness) -> Vec<Fp> {
        let mut filler = WitnessFiller::with_capacity(self.ccs.n);
        define_pose_circuit(&mut filler, self.max_changes, Some(witness));
        debug_assert_eq!(filler.z.len(), self.ccs.n);
        filler.z
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{hash_account_state, zero_hashes, IndexedMerkleTree};

    #[test]
    fn test_pose_circuit_valid_and_tamper_rejected() {
        let mut tree = IndexedMerkleTree::new();
        let sc_a = [11u8; 32];
        let sc_b = [22u8; 32];
        let leaf_a_old = hash_account_state(1000, 0, 0, &sc_a);
        let parent_root = tree.update(5, leaf_a_old);

        let sib_a = tree.prove(5);
        let leaf_a_new = hash_account_state(700, 1, 1, &sc_a);
        tree.update(5, leaf_a_new);

        let sib_b = tree.prove(9);
        let leaf_b_new = hash_account_state(300, 0, 0, &sc_b);
        let new_root = tree.update(9, leaf_b_new);

        let witness = PofBlockWitness {
            parent_root,
            new_root,
            daa_score: 42,
            supply_delta: 0,
            transitions: vec![
                PofAccountTransition {
                    index: 5,
                    is_active: true,
                    old_exists: true,
                    new_exists: true,
                    old_balance: 1000,
                    new_balance: 700,
                    old_saras_index: 0,
                    new_saras_index: 1,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 1,
                    old_saras_commitment: sc_a,
                    new_saras_commitment: sc_a,
                    siblings: sib_a,
                },
                PofAccountTransition {
                    index: 9,
                    is_active: true,
                    old_exists: false,
                    new_exists: true,
                    old_balance: 0,
                    new_balance: 300,
                    old_saras_index: 0,
                    new_saras_index: 0,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 0,
                    old_saras_commitment: [0u8; 32],
                    new_saras_commitment: sc_b,
                    siblings: sib_b,
                },
            ],
        };

        let circuit = PofCircuit::compile(3);
        let z = circuit.synthesize(&witness);
        assert!(circuit.ccs.is_satisfied(&z));

        let mut bad_root = witness.clone();
        bad_root.new_root[0] = bad_root.new_root[0].add(Fp::ONE);
        assert!(!circuit.ccs.is_satisfied(&circuit.synthesize(&bad_root)));

        let mut bad_balance = witness.clone();
        bad_balance.transitions[1].new_balance = 301;
        assert!(!circuit.ccs.is_satisfied(&circuit.synthesize(&bad_balance)));

        let mut bad_sib = witness.clone();
        bad_sib.transitions[0].siblings[0][0] = bad_sib.transitions[0].siblings[0][0].add(Fp::ONE);
        assert!(!circuit.ccs.is_satisfied(&circuit.synthesize(&bad_sib)));

        let _ = zero_hashes();
    }
}
