use crate::field::{Fp, Fp2};
use crate::ivc::IVC_FS_MAX_BATCH;
use crate::merkle::{Digest, TREE_DEPTH};
use crate::params::DECOMP_K;
use crate::pof::circuit::PofAccountTransition;
use crate::pof::consensus_gadget::{
    enforce_bits, enforce_digest_eq_gated, verify_asert_daa_gadget, verify_dag_transition_gadget,
    verify_sahyadrix_pow_gadget, DAG_TREE_DEPTH,
};
use crate::pof::ivc_verifier_gadget::{
    eq_point_eval_lc, nc_poly_b6_lc, pow7_fp2_lc, squeeze_fp2_lc,
    verify_sumcheck_rounds_gadget, verify_sz_rlc_decomp_mixed_gadget, Fp2Lc,
};
use crate::pof::poseidon2_gadget::{
    CcsSink, CcsStructBuilder, CcsWitnessBuilder, LinComb, Poseidon2SpongeGadget, Var,
};
use crate::poseidon2::{
    bytes32_to_fp4, constants, sbox, DOMAIN_ACCOUNT, INTERNAL_DIAG, RF_HALF, RP, WIDTH, WIDTH_12,
};
use crate::poseidon2_sponge::{hash_w12, DOMAIN_IVC_INIT};
use crate::ring::{RingElem, RingElemK, D};
use crate::sparse::SparseCcs;

pub const AUG_PUBLIC_INPUT_LEN: usize = 45;
pub const AUG_SUMCHECK_ELL: usize = 17;
pub const AUG_MAX_BATCH: usize = IVC_FS_MAX_BATCH;
pub const AUG_FOLD_CLAIMS: usize = AUG_MAX_BATCH + DECOMP_K;
pub const AUG_DECOMP_K: usize = DECOMP_K;
pub const AUG_EVAL_RINGS: usize = 5;
pub const DOMAIN_IVC_STATE: u64 = 0x5354_4154_0000_0005;
pub const DOMAIN_PP_DIGEST: u64 = 0x5050_4449_4745_5354;

pub fn compute_pp_digest(ajtai_seed: &[u8; 32], kappa: usize, max_changes: usize) -> Digest {
    let seed_fp = bytes32_to_fp4(ajtai_seed);
    let inputs = [
        seed_fp[0],
        seed_fp[1],
        seed_fp[2],
        seed_fp[3],
        Fp::new(kappa as u64),
        Fp::new(D as u64),
        Fp::new(crate::params::NORM_B),
        Fp::new(DECOMP_K as u64),
        Fp::new(max_changes as u64),
    ];
    hash_w12(DOMAIN_PP_DIGEST, &inputs)
}

#[derive(Clone)]
pub struct IvcStateTuple {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub tip_block_hash: Digest,
    pub state_root: Digest,
    pub dag_root: Digest,
    pub step_count: u64,
    pub daa_score: u64,
    pub blue_work: u64,
    pub acc_digest: Digest,
}

impl IvcStateTuple {
    pub fn to_fields(&self) -> [Fp; 31] {
        let mut out = [Fp::ZERO; 31];
        out[0..4].copy_from_slice(&self.pp_digest);
        out[4..8].copy_from_slice(&self.genesis_hash);
        out[8..12].copy_from_slice(&self.genesis_root);
        out[12..16].copy_from_slice(&self.tip_block_hash);
        out[16..20].copy_from_slice(&self.state_root);
        out[20..24].copy_from_slice(&self.dag_root);
        out[24] = Fp::new(self.step_count);
        out[25] = Fp::new(self.daa_score);
        out[26] = Fp::new(self.blue_work);
        out[27..31].copy_from_slice(&self.acc_digest);
        out
    }

    pub fn hash(&self) -> Digest {
        hash_w12(DOMAIN_IVC_STATE, &self.to_fields())
    }
}

#[derive(Clone)]
pub struct RealFoldWitness {
    pub active_fold: bool,
    pub has_prev_acc: bool,
    pub prev_batch_len: usize,
    pub fresh_comm_digests: [Digest; AUG_MAX_BATCH],
    pub eval_claims_digest: Digest,
    pub prev_point: [Fp2; AUG_SUMCHECK_ELL],
    pub init_sum: Fp2,
    pub ec_val: Fp2,
    pub rounds: [[Fp2; 9]; AUG_SUMCHECK_ELL],
    pub comm_claims: Vec<Vec<RingElem>>,
    pub comm_decomps: Vec<Vec<RingElem>>,
    pub eval_claims: Vec<Vec<RingElemK>>,
    pub eval_decomps: Vec<Vec<RingElemK>>,
    pub q_batched: [Fp2; D - 1],
}

impl RealFoldWitness {
    pub fn empty(kappa: usize) -> Self {
        Self {
            active_fold: false,
            has_prev_acc: false,
            prev_batch_len: 0,
            fresh_comm_digests: [[Fp::ZERO; 4]; AUG_MAX_BATCH],
            eval_claims_digest: [Fp::ZERO; 4],
            prev_point: [Fp2::ZERO; AUG_SUMCHECK_ELL],
            init_sum: Fp2::ZERO,
            ec_val: Fp2::ZERO,
            rounds: [[Fp2::ZERO; 9]; AUG_SUMCHECK_ELL],
            comm_claims: vec![vec![RingElem::ZERO; AUG_FOLD_CLAIMS]; kappa],
            comm_decomps: vec![vec![RingElem::ZERO; AUG_DECOMP_K]; kappa],
            eval_claims: vec![vec![RingElemK::ZERO; AUG_FOLD_CLAIMS]; AUG_EVAL_RINGS],
            eval_decomps: vec![vec![RingElemK::ZERO; AUG_DECOMP_K]; AUG_EVAL_RINGS],
            q_batched: [Fp2::ZERO; D - 1],
        }
    }
}

#[derive(Clone)]
pub struct AugmentedBlockWitness {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub prev_state: IvcStateTuple,
    pub new_state: IvcStateTuple,
    pub prev_ivc_hash: Digest,
    pub new_ivc_hash: Digest,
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
    pub prev_fold: RealFoldWitness,
}

impl AugmentedBlockWitness {
    pub fn public_inputs(&self) -> [Fp; AUG_PUBLIC_INPUT_LEN] {
        let mut x = [Fp::ZERO; AUG_PUBLIC_INPUT_LEN];
        x[0] = Fp::ONE;
        x[1..5].copy_from_slice(&self.pp_digest);
        x[5..9].copy_from_slice(&self.genesis_hash);
        x[9..13].copy_from_slice(&self.genesis_root);
        x[13..17].copy_from_slice(&self.prev_ivc_hash);
        x[17..21].copy_from_slice(&self.new_ivc_hash);
        x[21..25].copy_from_slice(&self.new_state.tip_block_hash);
        x[25..29].copy_from_slice(&self.new_state.state_root);
        x[29..33].copy_from_slice(&self.new_state.dag_root);
        x[33] = Fp::new(self.new_state.step_count);
        x[34] = Fp::new(self.new_state.daa_score);
        x[35] = Fp::new(self.new_state.blue_work);
        x[36] = Fp::from_signed(self.supply_delta as i128);
        x[37..41].copy_from_slice(&self.prev_state.acc_digest);
        x[41..45].copy_from_slice(&self.new_state.acc_digest);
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

fn pow_u64_fp2_lc<S: CcsSink>(sink: &mut S, base: &Fp2Lc, mut exp: u64) -> Fp2Lc {
    let mut acc = Fp2Lc::one();
    let mut cur = base.clone();
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = acc.mul(sink, &cur);
        }
        exp >>= 1;
        if exp > 0 {
            cur = cur.mul(sink, &cur);
        }
    }
    acc
}

pub fn synthesize_augmented_constraints<S: CcsSink>(
    sink: &mut S,
    kappa: usize,
    w: Option<&AugmentedBlockWitness>,
) {
    let pub_vals = w
        .map(|bw| bw.public_inputs())
        .unwrap_or([Fp::ZERO; AUG_PUBLIC_INPUT_LEN]);

    let mut pub_lc: Vec<LinComb> = Vec::with_capacity(AUG_PUBLIC_INPUT_LEN);
    pub_lc.push(LinComb::from_const(Fp::ONE));
    for i in 1..AUG_PUBLIC_INPUT_LEN {
        let v = sink.alloc(|_| pub_vals[i]);
        pub_lc.push(LinComb::from_var(v));
    }

    let pp_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[1 + i].clone());
    let genesis_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[5 + i].clone());
    let genesis_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[9 + i].clone());
    let prev_ivc_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[13 + i].clone());
    let new_ivc_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[17 + i].clone());
    let tip_block_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[21 + i].clone());
    let new_state_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[25 + i].clone());
    let new_dag_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[29 + i].clone());
    let step_count = pub_lc[33].clone();
    let daa_score = pub_lc[34].clone();
    let new_blue_work = pub_lc[35].clone();
    let supply_delta = pub_lc[36].clone();
    let prev_acc_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[37 + i].clone());
    let new_acc_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[41 + i].clone());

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

    let prev_tip_hash = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.tip_block_hash));
    let prev_state_root = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.state_root));
    let prev_dag_root = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |bw| bw.prev_state.dag_root));
    let prev_step_count =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.step_count))));
    let prev_daa_score =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.daa_score))));
    let prev_blue_work =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |bw| bw.prev_state.blue_work))));

    // Base case (step_count == 1)
    sink.enforce_mul(is_base.clone(), step_count.sub(&one), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_step_count.clone(), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_blue_work.clone(), LinComb::zero());
    enforce_digest_eq_gated(sink, &prev_state_root, &genesis_root, &is_base);
    enforce_digest_eq_gated(sink, &prev_tip_hash, &genesis_hash, &is_base);
    enforce_digest_eq_gated(sink, &prev_acc_digest, &zero_d, &is_base);
    enforce_digest_eq_gated(sink, &new_acc_digest, &zero_d, &is_base);
    enforce_digest_eq_gated(sink, &prev_ivc_hash, &zero_d, &is_base);

    // Recursive case (step_count >= 2)
    sink.enforce_mul(
        is_rec.clone(),
        step_count.sub(&prev_step_count).sub(&one),
        LinComb::zero(),
    );

    let mut prev_tuple_fields: Vec<LinComb> = Vec::with_capacity(31);
    prev_tuple_fields.extend(pp_digest.iter().cloned());
    prev_tuple_fields.extend(genesis_hash.iter().cloned());
    prev_tuple_fields.extend(genesis_root.iter().cloned());
    prev_tuple_fields.extend(prev_tip_hash.iter().cloned());
    prev_tuple_fields.extend(prev_state_root.iter().cloned());
    prev_tuple_fields.extend(prev_dag_root.iter().cloned());
    prev_tuple_fields.push(prev_step_count.clone());
    prev_tuple_fields.push(prev_daa_score.clone());
    prev_tuple_fields.push(prev_blue_work.clone());
    prev_tuple_fields.extend(prev_acc_digest.iter().cloned());
    let computed_prev_ivc = hash_w12_gadget(sink, DOMAIN_IVC_STATE, &prev_tuple_fields);
    enforce_digest_eq_gated(sink, &computed_prev_ivc, &prev_ivc_hash, &is_rec);

    let mut new_tuple_fields: Vec<LinComb> = Vec::with_capacity(31);
    new_tuple_fields.extend(pp_digest.iter().cloned());
    new_tuple_fields.extend(genesis_hash.iter().cloned());
    new_tuple_fields.extend(genesis_root.iter().cloned());
    new_tuple_fields.extend(tip_block_hash.iter().cloned());
    new_tuple_fields.extend(new_state_root.iter().cloned());
    new_tuple_fields.extend(new_dag_root.iter().cloned());
    new_tuple_fields.push(step_count.clone());
    new_tuple_fields.push(daa_score.clone());
    new_tuple_fields.push(new_blue_work.clone());
    new_tuple_fields.extend(new_acc_digest.iter().cloned());
    let computed_new_ivc = hash_w12_gadget(sink, DOMAIN_IVC_STATE, &new_tuple_fields);
    enforce_digest_eq_gated(sink, &computed_new_ivc, &new_ivc_hash, &one);

    // Block State Transition (Depth-32 IMT + balance conservation + Saras)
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

    // Real Batched In-Circuit Folding Verifier (V_fold) over actual IvcStepProof (1..=4 fresh + 32 running)
    let pf = w.map(|bw| &bw.prev_fold);
    let fold_active = LinComb::from_var(
        sink.alloc(|_| Fp::new(pf.map_or(0, |f| f.active_fold as u64))),
    );
    sink.enforce_mul(fold_active.clone(), fold_active.clone(), fold_active.clone());
    // Base step cannot have fold_active == 1
    sink.enforce_mul(is_base.clone(), fold_active.clone(), LinComb::zero());
    // When fold_active == 0 (base round), new_acc_digest must be zero
    let fold_inactive = one.sub(&fold_active);
    enforce_digest_eq_gated(sink, &new_acc_digest, &prev_acc_digest, &fold_inactive);

    let has_prev = LinComb::from_var(
        sink.alloc(|_| Fp::new(pf.map_or(0, |f| f.has_prev_acc as u64))),
    );
    sink.enforce_mul(has_prev.clone(), has_prev.clone(), has_prev.clone());
    let no_prev = one.sub(&has_prev);
    let first_fold_v = sink.alloc(|s| s.eval_lc(&fold_active).mul(s.eval_lc(&no_prev)));
    sink.enforce_mul(fold_active.clone(), no_prev, LinComb::from_var(first_fold_v));
    let first_fold = LinComb::from_var(first_fold_v);
    enforce_digest_eq_gated(sink, &prev_acc_digest, &zero_d, &first_fold);

    let fresh_active: [LinComb; AUG_MAX_BATCH] = std::array::from_fn(|i| {
        let v = sink.alloc(|_| {
            let len = pf.map_or(0, |f| f.prev_batch_len);
            Fp::new((i < len) as u64)
        });
        let lc = LinComb::from_var(v);
        sink.enforce_mul(lc.clone(), lc.clone(), lc.clone());
        lc
    });
    let mut batch_len_lc = LinComb::zero();
    for fa in &fresh_active {
        batch_len_lc = batch_len_lc.add(fa);
    }

    let fresh_comm_digs: [[LinComb; 4]; AUG_MAX_BATCH] = std::array::from_fn(|i| {
        alloc_digest(sink, pf.map_or([Fp::ZERO; 4], |f| f.fresh_comm_digests[i]))
    });

    let mut sp_v = Poseidon2SpongeGadget::new(sink, DOMAIN_IVC_INIT);
    sp_v.absorb_lc(sink, &LinComb::from_const(Fp::new(AUG_SUMCHECK_ELL as u64)));
    sp_v.absorb_lc(sink, &batch_len_lc);
    for dig in &fresh_comm_digs {
        for x in dig {
            sp_v.absorb_lc(sink, x);
        }
    }
    sp_v.absorb_lc(sink, &has_prev);
    for x in &prev_acc_digest {
        sp_v.absorb_lc(sink, x);
    }

    let alpha_lc: Vec<Fp2Lc> = (0..AUG_SUMCHECK_ELL)
        .map(|_| squeeze_fp2_lc(sink, &mut sp_v))
        .collect();
    let gamma_lc = squeeze_fp2_lc(sink, &mut sp_v);

    let init_sum_lc = Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.init_sum));
    init_sum_lc.enforce_eq_gated(sink, &Fp2Lc::zero(), &first_fold);

    let rounds_lc: Vec<[Fp2Lc; 9]> = (0..AUG_SUMCHECK_ELL)
        .map(|j| {
            std::array::from_fn(|x| {
                Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.rounds[j][x]))
            })
        })
        .collect();
    let (point_prime, final_sum_lc) =
        verify_sumcheck_rounds_gadget(sink, &mut sp_v, init_sum_lc, &rounds_lc, &fold_active);

    let comm_claims_lc: Vec<Vec<[LinComb; D]>> = (0..kappa)
        .map(|m| {
            (0..AUG_FOLD_CLAIMS)
                .map(|i| {
                    std::array::from_fn(|c| {
                        LinComb::from_var(
                            sink.alloc(|_| pf.map_or(Fp::ZERO, |f| f.comm_claims[m][i].coeffs[c])),
                        )
                    })
                })
                .collect()
        })
        .collect();
    let comm_decomps_lc: Vec<Vec<[LinComb; D]>> = (0..kappa)
        .map(|m| {
            (0..AUG_DECOMP_K)
                .map(|d| {
                    std::array::from_fn(|c| {
                        LinComb::from_var(
                            sink.alloc(|_| pf.map_or(Fp::ZERO, |f| f.comm_decomps[m][d].coeffs[c])),
                        )
                    })
                })
                .collect()
        })
        .collect();
    let eval_claims_lc: Vec<Vec<[Fp2Lc; D]>> = (0..AUG_EVAL_RINGS)
        .map(|m| {
            (0..AUG_FOLD_CLAIMS)
                .map(|i| {
                    std::array::from_fn(|c| {
                        Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.eval_claims[m][i].coeffs[c]))
                    })
                })
                .collect()
        })
        .collect();
    let eval_decomps_lc: Vec<Vec<[Fp2Lc; D]>> = (0..AUG_EVAL_RINGS)
        .map(|m| {
            (0..AUG_DECOMP_K)
                .map(|d| {
                    std::array::from_fn(|c| {
                        Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.eval_decomps[m][d].coeffs[c]))
                    })
                })
                .collect()
        })
        .collect();

    // Batched fresh f_eval across 0..AUG_MAX_BATCH
    let mut f_eval = Fp2Lc::zero();
    let mut fg = Fp2Lc::one();
    for i in 0..AUG_MAX_BATCH {
        let m0 = &eval_claims_lc[1][i][0];
        let m1 = &eval_claims_lc[2][i][0];
        let m2 = &eval_claims_lc[3][i][0];
        let m3 = &eval_claims_lc[4][i][0];
        let fi = m0
            .mul(sink, m1)
            .add(&pow7_fp2_lc(sink, m2))
            .sub(m3)
            .mul_base(sink, &fresh_active[i]);
        f_eval = f_eval.add(&fg.mul(sink, &fi));
        fg = fg.mul(sink, &gamma_lc);
    }

    // Running nc_eval starts at gamma^AUG_MAX_BATCH
    let mut nc_eval = Fp2Lc::zero();
    let mut gp = fg;
    for j in 0..AUG_DECOMP_K {
        let nc = nc_poly_b6_lc(sink, &eval_claims_lc[0][AUG_MAX_BATCH + j][0]);
        nc_eval = nc_eval.add(&gp.mul(sink, &nc));
        if j + 1 < AUG_DECOMP_K {
            gp = gp.mul(sink, &gamma_lc);
        }
    }
    let nc_eval_gated = nc_eval.mul_base(sink, &has_prev);

    let prev_point_lc: Vec<Fp2Lc> = (0..AUG_SUMCHECK_ELL)
        .map(|j| Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.prev_point[j])))
        .collect();
    let eq_r_val = eq_point_eval_lc(sink, &point_prime, &prev_point_lc);
    let ec_val_lc = Fp2Lc::alloc(sink, pf.map_or(Fp2::ZERO, |f| f.ec_val));
    let eval_term = eq_r_val.mul(sink, &ec_val_lc).mul_base(sink, &has_prev);

    let sfnc_full = pow_u64_fp2_lc(sink, &gamma_lc, (AUG_DECOMP_K * D * 5) as u64);
    let scale_fnc = Fp2Lc::one()
        .add(&sfnc_full.sub(&Fp2Lc::one()).mul_base(sink, &has_prev));

    let eq_alpha_val = eq_point_eval_lc(sink, &point_prime, &alpha_lc);
    let expected_final = eval_term.add(
        &scale_fnc
            .mul(sink, &eq_alpha_val)
            .mul(sink, &f_eval.add(&nc_eval_gated)),
    );
    final_sum_lc.enforce_eq_gated(sink, &expected_final, &fold_active);

    let eval_dig = alloc_digest(sink, pf.map_or([Fp::ZERO; 4], |f| f.eval_claims_digest));
    for x in &eval_dig {
        sp_v.absorb_lc(sink, x);
    }
    let rhos_lc: Vec<[LinComb; D]> = (0..AUG_FOLD_CLAIMS)
        .map(|_| sp_v.challenge_ring_b2(sink))
        .collect();

    let masked_rhos: Vec<[LinComb; D]> = rhos_lc
        .into_iter()
        .enumerate()
        .map(|(i, rho)| {
            let mask = if i < AUG_MAX_BATCH {
                &fresh_active[i]
            } else {
                &has_prev
            };
            std::array::from_fn(|c| {
                let v = sink.alloc(|s| s.eval_lc(mask).mul(s.eval_lc(&rho[c])));
                sink.enforce_mul(mask.clone(), rho[c].clone(), LinComb::from_var(v));
                LinComb::from_var(v)
            })
        })
        .collect();

    let q_batch = pf.map_or([Fp2::ZERO; D - 1], |f| f.q_batched);
    verify_sz_rlc_decomp_mixed_gadget(
        sink,
        &mut sp_v,
        &masked_rhos,
        &comm_claims_lc,
        &comm_decomps_lc,
        &eval_claims_lc,
        &eval_decomps_lc,
        &q_batch,
        crate::params::NORM_B,
        &fold_active,
    );
}

pub struct AugmentedCircuit {
    pub kappa: usize,
    pub ccs: SparseCcs,
}

impl AugmentedCircuit {
    pub fn compile() -> Self {
        Self::compile_with_kappa(crate::params::DEFAULT_KAPPA)
    }

    pub fn compile_with_kappa(kappa: usize) -> Self {
        let mut sb = CcsStructBuilder::new();
        synthesize_augmented_constraints(&mut sb, kappa, None);
        let ccs = sb.build();
        let n_r = (ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = ccs.m.max(n_f).next_power_of_two();
        assert_eq!(
            m_pow2.trailing_zeros() as usize,
            AUG_SUMCHECK_ELL,
            "AUG_SUMCHECK_ELL mismatch: m={}, n={}, m_pow2={}",
            ccs.m,
            ccs.n,
            m_pow2
        );
        Self { kappa, ccs }
    }

    pub fn synthesize(&self, witness: &AugmentedBlockWitness) -> Vec<Fp> {
        let mut wb = CcsWitnessBuilder::new(self.ccs.n);
        synthesize_augmented_constraints(&mut wb, self.kappa, Some(witness));
        wb.values
    }
}
