use crate::field::Fp;
use crate::merkle::{Digest, TREE_DEPTH};
use crate::pof::augmented_circuit::DOMAIN_IVC_STATE;
use crate::pof::circuit::PofAccountTransition;
use crate::pof::consensus_gadget::{
    enforce_bits, enforce_digest_eq_gated, verify_asert_daa_gadget, verify_dag_transition_gadget,
    verify_sahyadrix_pow_gadget, DAG_TREE_DEPTH,
};
use crate::pof::poseidon2_gadget::{
    CcsSink, CcsStructBuilder, CcsWitnessBuilder, LinComb, Poseidon2SpongeGadget, Var,
};
use crate::poseidon2::{
    bytes32_to_fp4, constants, sbox, DOMAIN_ACCOUNT, INTERNAL_DIAG, RF_HALF, RP, WIDTH, WIDTH_12,
};
use crate::poseidon2_sponge::hash_w12;
use crate::ring::D;
use crate::sparse::SparseCcs;

pub const BLOCK_PUBLIC_INPUT_LEN: usize = 37;
pub const BLOCK_SUMCHECK_ELL: usize = 15;

#[derive(Clone)]
pub struct BlockStateTuple {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub tip_block_hash: Digest,
    pub state_root: Digest,
    pub dag_root: Digest,
    pub step_count: u64,
    pub daa_score: u64,
    pub blue_work: u64,
}

impl BlockStateTuple {
    pub fn to_fields(&self) -> [Fp; 27] {
        let mut out = [Fp::ZERO; 27];
        out[0..4].copy_from_slice(&self.pp_digest);
        out[4..8].copy_from_slice(&self.genesis_hash);
        out[8..12].copy_from_slice(&self.genesis_root);
        out[12..16].copy_from_slice(&self.tip_block_hash);
        out[16..20].copy_from_slice(&self.state_root);
        out[20..24].copy_from_slice(&self.dag_root);
        out[24] = Fp::new(self.step_count);
        out[25] = Fp::new(self.daa_score);
        out[26] = Fp::new(self.blue_work);
        out
    }

    pub fn hash(&self) -> Digest {
        hash_w12(DOMAIN_IVC_STATE, &self.to_fields())
    }
}

#[derive(Clone)]
pub struct BlockStepWitness {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub prev_state: BlockStateTuple,
    pub new_state: BlockStateTuple,
    pub prev_block_hash: Digest,
    pub new_block_hash: Digest,
    pub supply_delta: i64,
    pub transition: PofAccountTransition,
    pub pow_preimage: [Fp; WIDTH_12],
    pub pow_target: [u64; 4],
    pub anchor_target: u64,
    pub anchor_time: u64,
    pub anchor_daa: u64,
    pub timestamp: u64,
    pub median_time_past: u64,
    pub nonce: u64,
    pub block_work: u64,
    pub selected_parent_idx: u32,
    pub selected_parent_siblings: [Digest; DAG_TREE_DEPTH],
    pub selected_parent_blue_work: u64,
    pub has_merge_parent: bool,
    pub merge_parent_hash: Digest,
    pub merge_parent_idx: u32,
    pub merge_parent_siblings: [Digest; DAG_TREE_DEPTH],
    pub merge_parent_blue_work: u64,
    pub new_leaf_idx: u32,
    pub new_leaf_siblings: [Digest; DAG_TREE_DEPTH],
}

impl BlockStepWitness {
    pub fn public_inputs(&self) -> [Fp; BLOCK_PUBLIC_INPUT_LEN] {
        let mut x = [Fp::ZERO; BLOCK_PUBLIC_INPUT_LEN];
        x[0] = Fp::ONE;
        x[1..5].copy_from_slice(&self.pp_digest);
        x[5..9].copy_from_slice(&self.genesis_hash);
        x[9..13].copy_from_slice(&self.genesis_root);
        x[13..17].copy_from_slice(&self.prev_block_hash);
        x[17..21].copy_from_slice(&self.new_block_hash);
        x[21..25].copy_from_slice(&self.new_state.tip_block_hash);
        x[25..29].copy_from_slice(&self.new_state.state_root);
        x[29..33].copy_from_slice(&self.new_state.dag_root);
        x[33] = Fp::new(self.new_state.step_count);
        x[34] = Fp::new(self.new_state.daa_score);
        x[35] = Fp::new(self.new_state.blue_work);
        x[36] = Fp::from_signed(self.supply_delta as i128);
        x
    }
}

fn m4_lc(s: &mut [LinComb]) {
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

fn ext_layer_w8_lc(state: &mut [LinComb; WIDTH]) {
    m4_lc(&mut state[0..4]);
    m4_lc(&mut state[4..8]);
    for i in 0..4 {
        let sum = state[i].add(&state[i + 4]);
        state[i] = state[i].add(&sum);
        state[i + 4] = state[i + 4].add(&sum);
    }
}

fn int_layer_w8_lc(state: &mut [LinComb; WIDTH]) {
    let mut sum = LinComb::zero();
    for s in state.iter() {
        sum.add_scaled(s, Fp::ONE);
    }
    for i in 0..WIDTH {
        let mut next = sum.clone();
        next.add_scaled(&state[i], Fp::new(INTERNAL_DIAG[i]));
        state[i] = next;
    }
}

fn permute_w8_gadget<S: CcsSink>(sink: &mut S, state: &mut [LinComb; WIDTH]) {
    let rc = constants();
    ext_layer_w8_lc(state);
    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            let x = state[i].add_const(rc.ext_initial[r][i]);
            let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        ext_layer_w8_lc(state);
    }
    for r in 0..RP {
        let x = state[0].add_const(rc.internal[r]);
        let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
        sink.enforce_sbox(x, y);
        state[0] = LinComb::from_var(y);
        int_layer_w8_lc(state);
    }
    for r in 0..RF_HALF {
        for i in 0..WIDTH {
            let x = state[i].add_const(rc.ext_final[r][i]);
            let y = sink.alloc(|s| sbox(s.eval_lc(&x)));
            sink.enforce_sbox(x, y);
            state[i] = LinComb::from_var(y);
        }
        ext_layer_w8_lc(state);
    }
}

fn compress_w8_gadget<S: CcsSink>(
    sink: &mut S,
    left: &[LinComb; 4],
    right: &[LinComb; 4],
) -> [LinComb; 4] {
    let mut state: [LinComb; WIDTH] = std::array::from_fn(|i| {
        if i < 4 {
            left[i].clone()
        } else {
            right[i - 4].clone()
        }
    });
    permute_w8_gadget(sink, &mut state);
    std::array::from_fn(|i| state[i].add(&left[i]))
}

fn hash_account_gadget<S: CcsSink>(
    sink: &mut S,
    bal: &LinComb,
    s_idx: &LinComb,
    s_bmp: &LinComb,
    sc: &[LinComb; 4],
) -> [LinComb; 4] {
    let mut state: [LinComb; WIDTH] = std::array::from_fn(|_| LinComb::zero());
    state[4] = LinComb::from_const(Fp::new(DOMAIN_ACCOUNT));
    state[5] = LinComb::from_const(Fp::new(7));

    state[0] = state[0].add(bal);
    state[1] = state[1].add(s_idx);
    state[2] = state[2].add(s_bmp);
    state[3] = state[3].add(&sc[0]);
    permute_w8_gadget(sink, &mut state);

    state[0] = state[0].add(&sc[1]);
    state[1] = state[1].add(&sc[2]);
    state[2] = state[2].add(&sc[3]);
    permute_w8_gadget(sink, &mut state);

    [
        state[0].clone(),
        state[1].clone(),
        state[2].clone(),
        state[3].clone(),
    ]
}

fn compute_imt_root_gadget<S: CcsSink>(
    sink: &mut S,
    leaf: &[LinComb; 4],
    index_bits: &[Var],
    siblings: &[[LinComb; 4]; TREE_DEPTH],
) -> [LinComb; 4] {
    let mut cur = leaf.clone();
    for lvl in 0..TREE_DEPTH {
        let bit = LinComb::from_var(index_bits[lvl]);
        let sib = &siblings[lvl];
        let mut left: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());
        let mut right: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());
        for k in 0..4 {
            let diff = sib[k].sub(&cur[k]);
            let sel = sink.alloc(|s| s.eval_lc(&bit).mul(s.eval_lc(&diff)));
            sink.enforce_mul(bit.clone(), diff, LinComb::from_var(sel));
            left[k] = cur[k].add(&LinComb::from_var(sel));
            right[k] = sib[k].sub(&LinComb::from_var(sel));
        }
        cur = compress_w8_gadget(sink, &left, &right);
    }
    cur
}

fn hash_w12_gadget<S: CcsSink>(sink: &mut S, domain: u64, inputs: &[LinComb]) -> [LinComb; 4] {
    let mut sp = Poseidon2SpongeGadget::new(sink, domain);
    for x in inputs {
        sp.absorb_lc(sink, x);
    }
    [
        sp.squeeze_lc(sink),
        sp.squeeze_lc(sink),
        sp.squeeze_lc(sink),
        sp.squeeze_lc(sink),
    ]
}

fn alloc_digest<S: CcsSink>(sink: &mut S, d: Digest) -> [LinComb; 4] {
    std::array::from_fn(|i| LinComb::from_var(sink.alloc(|_| d[i])))
}

pub fn synthesize_block_constraints<S: CcsSink>(sink: &mut S, w: Option<&BlockStepWitness>) {
    let pub_vals = w
        .map(|bw| bw.public_inputs())
        .unwrap_or([Fp::ZERO; BLOCK_PUBLIC_INPUT_LEN]);

    let mut pub_lc: Vec<LinComb> = Vec::with_capacity(BLOCK_PUBLIC_INPUT_LEN);
    pub_lc.push(LinComb::from_const(Fp::ONE));
    for i in 1..BLOCK_PUBLIC_INPUT_LEN {
        let v = sink.alloc(|_| pub_vals[i]);
        pub_lc.push(LinComb::from_var(v));
    }

    let pp_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[1 + i].clone());
    let genesis_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[5 + i].clone());
    let genesis_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[9 + i].clone());
    let prev_block_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[13 + i].clone());
    let new_block_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[17 + i].clone());
    let tip_block_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[21 + i].clone());
    let new_state_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[25 + i].clone());
    let new_dag_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[29 + i].clone());
    let step_count = pub_lc[33].clone();
    let daa_score = pub_lc[34].clone();
    let new_blue_work = pub_lc[35].clone();
    let supply_delta = pub_lc[36].clone();

    let one = LinComb::from_const(Fp::ONE);
    let zero_d: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());

    let is_base_v = sink.alloc(|_| {
        if w.map_or(false, |bw| bw.new_state.step_count == 1) {
            Fp::ONE
        } else {
            Fp::ZERO
        }
    });
    let is_base = LinComb::from_var(is_base_v);
    sink.enforce_mul(is_base.clone(), is_base.clone(), is_base.clone());
    let is_rec = one.sub(&is_base);

    let prev_tip_hash =
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.tip_block_hash));
    let prev_state_root =
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.state_root));
    let prev_dag_root = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.dag_root));
    let prev_step_count =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.step_count))));
    let prev_daa_score =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.daa_score))));
    let prev_blue_work =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.blue_work))));

    sink.enforce_mul(is_base.clone(), step_count.sub(&one), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_step_count.clone(), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_blue_work.clone(), LinComb::zero());
    enforce_digest_eq_gated(sink, &prev_state_root, &genesis_root, &is_base);
    enforce_digest_eq_gated(sink, &prev_tip_hash, &genesis_hash, &is_base);
    enforce_digest_eq_gated(sink, &prev_block_hash, &zero_d, &is_base);

    sink.enforce_mul(
        is_rec.clone(),
        step_count.sub(&prev_step_count).sub(&one),
        LinComb::zero(),
    );

    let mut prev_fields: Vec<LinComb> = Vec::with_capacity(27);
    prev_fields.extend(pp_digest.iter().cloned());
    prev_fields.extend(genesis_hash.iter().cloned());
    prev_fields.extend(genesis_root.iter().cloned());
    prev_fields.extend(prev_tip_hash.iter().cloned());
    prev_fields.extend(prev_state_root.iter().cloned());
    prev_fields.extend(prev_dag_root.iter().cloned());
    prev_fields.push(prev_step_count.clone());
    prev_fields.push(prev_daa_score.clone());
    prev_fields.push(prev_blue_work.clone());
    let calc_prev = hash_w12_gadget(sink, DOMAIN_IVC_STATE, &prev_fields);
    enforce_digest_eq_gated(sink, &calc_prev, &prev_block_hash, &is_rec);

    let mut new_fields: Vec<LinComb> = Vec::with_capacity(27);
    new_fields.extend(pp_digest.iter().cloned());
    new_fields.extend(genesis_hash.iter().cloned());
    new_fields.extend(genesis_root.iter().cloned());
    new_fields.extend(tip_block_hash.iter().cloned());
    new_fields.extend(new_state_root.iter().cloned());
    new_fields.extend(new_dag_root.iter().cloned());
    new_fields.push(step_count.clone());
    new_fields.push(daa_score.clone());
    new_fields.push(new_blue_work.clone());
    let calc_new = hash_w12_gadget(sink, DOMAIN_IVC_STATE, &new_fields);
    enforce_digest_eq_gated(sink, &calc_new, &new_block_hash, &one);

    // Depth-32 IMT account state transition + balance conservation
    let tr = w.map(|bw| &bw.transition);
    let idx_lc = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.index as u64))));
    let idx_bits = enforce_bits(sink, &idx_lc, TREE_DEPTH);
    let old_exists =
        LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.old_exists as u64))));
    let new_exists =
        LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.new_exists as u64))));
    sink.enforce_mul(old_exists.clone(), old_exists.clone(), old_exists.clone());
    sink.enforce_mul(new_exists.clone(), new_exists.clone(), new_exists.clone());

    let old_bal = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.old_balance))));
    let new_bal = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.new_balance))));
    let old_si = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.old_saras_index))));
    let new_si = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.new_saras_index))));
    let old_sb = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.old_saras_bitmap))));
    let new_sb = LinComb::from_var(sink.alloc(|_| Fp::new(tr.map_or(0, |t| t.new_saras_bitmap))));
    let old_sc = alloc_digest(
        sink,
        tr.map_or([Fp::ZERO; 4], |t| bytes32_to_fp4(&t.old_saras_commitment)),
    );
    let new_sc = alloc_digest(
        sink,
        tr.map_or([Fp::ZERO; 4], |t| bytes32_to_fp4(&t.new_saras_commitment)),
    );

    let old_hash = hash_account_gadget(sink, &old_bal, &old_si, &old_sb, &old_sc);
    let new_hash = hash_account_gadget(sink, &new_bal, &new_si, &new_sb, &new_sc);
    let old_leaf: [LinComb; 4] = std::array::from_fn(|k| {
        let v = sink.alloc(|s| s.eval_lc(&old_exists).mul(s.eval_lc(&old_hash[k])));
        sink.enforce_mul(old_exists.clone(), old_hash[k].clone(), LinComb::from_var(v));
        LinComb::from_var(v)
    });
    let new_leaf: [LinComb; 4] = std::array::from_fn(|k| {
        let v = sink.alloc(|s| s.eval_lc(&new_exists).mul(s.eval_lc(&new_hash[k])));
        sink.enforce_mul(new_exists.clone(), new_hash[k].clone(), LinComb::from_var(v));
        LinComb::from_var(v)
    });

    let imt_sibs: [[LinComb; 4]; TREE_DEPTH] = std::array::from_fn(|lvl| {
        alloc_digest(sink, tr.map_or([Fp::ZERO; 4], |t| t.siblings[lvl]))
    });
    let calc_old_root = compute_imt_root_gadget(sink, &old_leaf, &idx_bits, &imt_sibs);
    let calc_new_root = compute_imt_root_gadget(sink, &new_leaf, &idx_bits, &imt_sibs);
    enforce_digest_eq_gated(sink, &calc_old_root, &prev_state_root, &one);
    enforce_digest_eq_gated(sink, &calc_new_root, &new_state_root, &one);
    sink.enforce_zero(new_bal.sub(&old_bal).sub(&supply_delta));

    // Consensus: SahyadriX PoW + ASERT DAA + DAG-16
    let pow_pre: [LinComb; WIDTH_12] = std::array::from_fn(|i| {
        LinComb::from_var(sink.alloc(|_| w.map_or(Fp::ZERO, |bw| bw.pow_preimage[i])))
    });
    let pow_tgt: [LinComb; 4] = std::array::from_fn(|i| {
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.pow_target[i]))))
    });
    let _pow_out = verify_sahyadrix_pow_gadget(sink, &pow_pre, &pow_tgt, &one);

    let anchor_target =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.anchor_target))));
    let anchor_time =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.anchor_time))));
    let anchor_daa = LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.anchor_daa))));
    let timestamp = LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.timestamp))));
    let mtp = LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.median_time_past))));
    let claimed_target = pow_tgt[3].clone();
    verify_asert_daa_gadget(
        sink,
        &anchor_target,
        &anchor_time,
        &anchor_daa,
        &timestamp,
        &mtp,
        &daa_score,
        &claimed_target,
        &one,
    );

    let sp_idx =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.selected_parent_idx as u64))));
    let sp_sibs: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.selected_parent_siblings[l]))
    });
    let sp_bw = LinComb::from_var(
        sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.selected_parent_blue_work))),
    );
    let has_mp =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.has_merge_parent as u64))));
    let mp_hash = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.merge_parent_hash));
    let mp_idx =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.merge_parent_idx as u64))));
    let mp_sibs: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.merge_parent_siblings[l]))
    });
    let mp_bw = LinComb::from_var(
        sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.merge_parent_blue_work))),
    );
    let nl_idx =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.new_leaf_idx as u64))));
    let nl_sibs: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.new_leaf_siblings[l]))
    });
    let nonce = LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.nonce))));
    let block_work = LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.block_work))));

    let computed_tip = verify_dag_transition_gadget(
        sink,
        &prev_dag_root,
        &new_dag_root,
        &prev_tip_hash,
        &new_state_root,
        &sp_idx,
        &sp_sibs,
        &sp_bw,
        &has_mp,
        &mp_hash,
        &mp_idx,
        &mp_sibs,
        &mp_bw,
        &nl_idx,
        &nl_sibs,
        &timestamp,
        &daa_score,
        &claimed_target,
        &nonce,
        &prev_blue_work,
        &block_work,
        &new_blue_work,
        &one,
    );
    enforce_digest_eq_gated(sink, &computed_tip, &tip_block_hash, &one);
}

pub struct BlockCircuit {
    pub ccs: SparseCcs,
    pub n_r: usize,
    pub n_f: usize,
    pub m_pow2: usize,
}

impl BlockCircuit {
    pub fn compile() -> Self {
        let mut sb = CcsStructBuilder::new();
        synthesize_block_constraints(&mut sb, None);
        let ccs = sb.build();
        let n_r = (ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = ccs.m.max(n_f).next_power_of_two();
        assert_eq!(
            m_pow2.trailing_zeros() as usize,
            BLOCK_SUMCHECK_ELL,
            "BLOCK_SUMCHECK_ELL mismatch: m={}, n={}, m_pow2={}",
            ccs.m,
            ccs.n,
            m_pow2
        );
        Self {
            ccs,
            n_r,
            n_f,
            m_pow2,
        }
    }

    pub fn synthesize(&self, witness: &BlockStepWitness) -> Vec<Fp> {
        let mut wb = CcsWitnessBuilder::new(self.ccs.n);
        synthesize_block_constraints(&mut wb, Some(witness));
        wb.values
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{hash_account_state, IndexedMerkleTree};
    use crate::params::{AJTAI_SEED, DEFAULT_KAPPA};
    use crate::pof::augmented_circuit::compute_pp_digest;
    use crate::pof::consensus_gadget::{
        asert_compute_target_native, hash_block_header_native, sahyadrix_pow_finalize_native,
        DagMerkleTree,
    };
    use crate::pof::poseidon2_gadget::{check_ccs_satisfied, Poseidon2SpongeR8Gadget};
    use crate::poseidon2_sponge::{Poseidon2SpongeR8, DOMAIN_ACC_DIGEST};

    #[test]
    fn test_step1b1_r8_sponge_and_block_circuit() {
        // 1. Verify Poseidon2SpongeR8 native == in-circuit gadget
        let inputs: Vec<Fp> = (0..19).map(|i| Fp::new(i * 37 + 11)).collect();
        let mut sp_nat = Poseidon2SpongeR8::new(DOMAIN_ACC_DIGEST);
        for &x in &inputs {
            sp_nat.absorb_fp(x);
        }
        let expected_dig = sp_nat.squeeze_digest();

        let mut sb = CcsStructBuilder::new();
        {
            let mut sp_g = Poseidon2SpongeR8Gadget::new(&mut sb, DOMAIN_ACC_DIGEST);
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
        let r8_ccs = sb.build();
        let mut wb = CcsWitnessBuilder::new(r8_ccs.n);
        {
            let mut sp_w = Poseidon2SpongeR8Gadget::new(&mut wb, DOMAIN_ACC_DIGEST);
            for &x in &inputs {
                let v = wb.alloc(|_| x);
                sp_w.absorb_lc(&mut wb, &LinComb::from_var(v));
            }
            let d = sp_w.squeeze_digest(&mut wb);
            for k in 0..4 {
                let exp_v = wb.alloc(|_| expected_dig[k]);
                wb.enforce_zero(d[k].sub(&LinComb::from_var(exp_v)));
            }
        }
        check_ccs_satisfied(&r8_ccs, &wb.values).expect("R8 sponge gadget failed");

        // 2. Compile and verify F_block (m_pow2 = 32768, ell = 15)
        let bc = BlockCircuit::compile();
        println!(
            "[1B-1 MEASURED] F_block CCS: rows(m)={}, vars(n)={}, m_pow2={} (ell={})",
            bc.ccs.m,
            bc.ccs.n,
            bc.m_pow2,
            bc.m_pow2.trailing_zeros()
        );

        let pp_digest = compute_pp_digest(&AJTAI_SEED, DEFAULT_KAPPA, 1);
        let mut imt = IndexedMerkleTree::new();
        let gen_root = imt.root();
        let gen_hash = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)];
        let mut dag = DagMerkleTree::new();
        dag.update(0, gen_hash);

        let sc = [7u8; 32];
        let sibs = imt.prove(5);
        let new_state_root = imt.update(5, hash_account_state(500, 1, 0, &sc));

        let anchor_target = 1u64 << 40;
        let anchor_time = 1_700_000_000u64;
        let timestamp = anchor_time + 2;
        let (expected_target, _, _, _, _) =
            asert_compute_target_native(anchor_target, anchor_time, 0, timestamp, 1);
        let mut pow_pre = [Fp::ZERO; WIDTH_12];
        let mut nonce = 0u64;
        loop {
            pow_pre[0] = Fp::new(nonce);
            if sahyadrix_pow_finalize_native(&pow_pre)[3] < expected_target {
                break;
            }
            nonce += 1;
        }
        let sp_sibs = dag.prove(0);
        let nl_sibs = dag.prove(1);
        let new_tip = hash_block_header_native(
            &gen_hash,
            &[Fp::ZERO; 4],
            &new_state_root,
            timestamp,
            1,
            expected_target,
            nonce,
            1000,
        );
        let new_dag_root = dag.update(1, new_tip);

        let prev_state = BlockStateTuple {
            pp_digest,
            genesis_hash: gen_hash,
            genesis_root: gen_root,
            tip_block_hash: gen_hash,
            state_root: gen_root,
            dag_root: dag.root(),
            step_count: 0,
            daa_score: 0,
            blue_work: 0,
        };
        // Restore prev_dag_root before update
        let mut dag_prev = DagMerkleTree::new();
        dag_prev.update(0, gen_hash);
        let prev_state = BlockStateTuple {
            dag_root: dag_prev.root(),
            ..prev_state
        };
        let new_state = BlockStateTuple {
            pp_digest,
            genesis_hash: gen_hash,
            genesis_root: gen_root,
            tip_block_hash: new_tip,
            state_root: new_state_root,
            dag_root: new_dag_root,
            step_count: 1,
            daa_score: 1,
            blue_work: 1000,
        };
        let new_bh = new_state.hash();

        let w = BlockStepWitness {
            pp_digest,
            genesis_hash: gen_hash,
            genesis_root: gen_root,
            prev_state,
            new_state,
            prev_block_hash: [Fp::ZERO; 4],
            new_block_hash: new_bh,
            supply_delta: 500,
            transition: PofAccountTransition {
                index: 5,
                is_active: true,
                old_exists: false,
                new_exists: true,
                old_balance: 0,
                new_balance: 500,
                old_saras_index: 0,
                new_saras_index: 1,
                old_saras_bitmap: 0,
                new_saras_bitmap: 0,
                old_saras_commitment: [0u8; 32],
                new_saras_commitment: sc,
                siblings: sibs,
            },
            pow_preimage: pow_pre,
            pow_target: [u64::MAX >> 2, u64::MAX >> 2, u64::MAX >> 2, expected_target],
            anchor_target,
            anchor_time,
            anchor_daa: 0,
            timestamp,
            median_time_past: timestamp - 1,
            nonce,
            block_work: 1000,
            selected_parent_idx: 0,
            selected_parent_siblings: sp_sibs,
            selected_parent_blue_work: 0,
            has_merge_parent: false,
            merge_parent_hash: [Fp::ZERO; 4],
            merge_parent_idx: 0,
            merge_parent_siblings: [[Fp::ZERO; 4]; DAG_TREE_DEPTH],
            merge_parent_blue_work: 0,
            new_leaf_idx: 1,
            new_leaf_siblings: nl_sibs,
        };

        let z = bc.synthesize(&w);
        check_ccs_satisfied(&bc.ccs, &z).expect("valid F_block failed");

        let mut w_bad = w;
        w_bad.transition.new_balance += 1;
        assert!(check_ccs_satisfied(&bc.ccs, &bc.synthesize(&w_bad)).is_err());
    }
}
