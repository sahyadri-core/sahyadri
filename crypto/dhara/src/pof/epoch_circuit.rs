use crate::field::{Fp, Fp2};
use crate::merkle::Digest;
use crate::params::{EPOCH_DECOMP_K, EPOCH_NORM_B};
use crate::pof::block_circuit::BLOCK_SUMCHECK_ELL;
use crate::pof::consensus_gadget::enforce_digest_eq_gated;
use crate::pof::ivc_verifier_gadget::{
    eq_point_eval_lc, nc_poly_b6_lc, pow7_fp2_lc, squeeze_fp2_lc, verify_sumcheck_rounds_gadget,
    verify_sz_rlc_decomp_mixed_gadget, Fp2Lc,
};
use crate::pof::poseidon2_gadget::{
    CcsSink, CcsStructBuilder, CcsWitnessBuilder, LinComb, Poseidon2SpongeGadget,
    Poseidon2SpongeR20Gadget,
};
use crate::poseidon2_sponge::{hash_w12, DOMAIN_ACC_DIGEST, DOMAIN_EVAL_CLAIMS, DOMAIN_IVC_INIT};
use crate::ring::{RingElem, RingElemK, D};
use crate::sparse::SparseCcs;

pub const EPOCH_PUBLIC_INPUT_LEN: usize = 45;
pub const EPOCH_MAX_BATCH: usize = 1;
pub const EPOCH_FOLD_CLAIMS: usize = EPOCH_MAX_BATCH + EPOCH_DECOMP_K;
pub const EPOCH_EVAL_RINGS: usize = 5;
pub const DOMAIN_EPOCH_STATE: u64 = 0x4550_4F43_485F_5354;

#[derive(Clone)]
pub struct EpochStateTuple {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub tip_block_hash: Digest,
    pub state_root: Digest,
    pub dag_root: Digest,
    pub epoch_index: u64,
    pub tip_step_count: u64,
    pub blue_work: u64,
    pub block_acc_digest: Digest,
}

impl EpochStateTuple {
    pub fn to_fields(&self) -> [Fp; 31] {
        let mut out = [Fp::ZERO; 31];
        out[0..4].copy_from_slice(&self.pp_digest);
        out[4..8].copy_from_slice(&self.genesis_hash);
        out[8..12].copy_from_slice(&self.genesis_root);
        out[12..16].copy_from_slice(&self.tip_block_hash);
        out[16..20].copy_from_slice(&self.state_root);
        out[20..24].copy_from_slice(&self.dag_root);
        out[24] = Fp::new(self.epoch_index);
        out[25] = Fp::new(self.tip_step_count);
        out[26] = Fp::new(self.blue_work);
        out[27..31].copy_from_slice(&self.block_acc_digest);
        out
    }

    pub fn hash(&self) -> Digest {
        hash_w12(DOMAIN_EPOCH_STATE, &self.to_fields())
    }
}

#[derive(Clone)]
pub struct EpochFoldWitness {
    pub has_prev_block_acc: bool,
    pub batch_len: usize,
    pub prev_point: [Fp2; BLOCK_SUMCHECK_ELL],
    pub prev_acc_evals: Vec<Vec<RingElemK>>, // [5][EPOCH_DECOMP_K]
    pub rounds: [[Fp2; 9]; BLOCK_SUMCHECK_ELL],
    pub comm_claims: Vec<Vec<RingElem>>,     // [kappa][EPOCH_FOLD_CLAIMS]
    pub comm_decomps: Vec<Vec<RingElem>>,    // [kappa][EPOCH_DECOMP_K]
    pub eval_claims: Vec<Vec<RingElemK>>,    // [5][EPOCH_FOLD_CLAIMS]
    pub eval_decomps: Vec<Vec<RingElemK>>,   // [5][EPOCH_DECOMP_K]
    pub q_batched: [Fp2; D - 1],
}

impl EpochFoldWitness {
    pub fn empty(kappa: usize) -> Self {
        Self {
            has_prev_block_acc: false,
            batch_len: 1,
            prev_point: [Fp2::ZERO; BLOCK_SUMCHECK_ELL],
            prev_acc_evals: vec![vec![RingElemK::ZERO; EPOCH_DECOMP_K]; EPOCH_EVAL_RINGS],
            rounds: [[Fp2::ZERO; 9]; BLOCK_SUMCHECK_ELL],
            comm_claims: vec![vec![RingElem::ZERO; EPOCH_FOLD_CLAIMS]; kappa],
            comm_decomps: vec![vec![RingElem::ZERO; EPOCH_DECOMP_K]; kappa],
            eval_claims: vec![vec![RingElemK::ZERO; EPOCH_FOLD_CLAIMS]; EPOCH_EVAL_RINGS],
            eval_decomps: vec![vec![RingElemK::ZERO; EPOCH_DECOMP_K]; EPOCH_EVAL_RINGS],
            q_batched: [Fp2::ZERO; D - 1],
        }
    }
}

#[derive(Clone)]
pub struct EpochStepWitness {
    pub pp_digest: Digest,
    pub genesis_hash: Digest,
    pub genesis_root: Digest,
    pub prev_epoch: EpochStateTuple,
    pub new_epoch: EpochStateTuple,
    pub prev_epoch_hash: Digest,
    pub new_epoch_hash: Digest,
    pub prev_block_acc_digest: Digest,
    pub fold: EpochFoldWitness,
}

impl EpochStepWitness {
    pub fn public_inputs(&self) -> [Fp; EPOCH_PUBLIC_INPUT_LEN] {
        let mut x = [Fp::ZERO; EPOCH_PUBLIC_INPUT_LEN];
        x[0] = Fp::ONE;
        x[1..5].copy_from_slice(&self.pp_digest);
        x[5..9].copy_from_slice(&self.genesis_hash);
        x[9..13].copy_from_slice(&self.genesis_root);
        x[13..17].copy_from_slice(&self.prev_epoch_hash);
        x[17..21].copy_from_slice(&self.new_epoch_hash);
        x[21..25].copy_from_slice(&self.new_epoch.tip_block_hash);
        x[25..29].copy_from_slice(&self.new_epoch.state_root);
        x[29..33].copy_from_slice(&self.new_epoch.dag_root);
        x[33] = Fp::new(self.new_epoch.epoch_index);
        x[34] = Fp::new(self.new_epoch.tip_step_count);
        x[35] = Fp::new(self.new_epoch.blue_work);
        x[36] = Fp::new(self.prev_epoch.tip_step_count);
        x[37..41].copy_from_slice(&self.prev_block_acc_digest);
        x[41..45].copy_from_slice(&self.new_epoch.block_acc_digest);
        x
    }
}

fn alloc_digest<S: CcsSink>(sink: &mut S, d: Digest) -> [LinComb; 4] {
    std::array::from_fn(|i| LinComb::from_var(sink.alloc(|_| d[i])))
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

fn hash_commitment_r8_gadget<S: CcsSink>(
    sink: &mut S,
    comm_claims: &[Vec<[LinComb; D]>],
    slot: usize,
) -> [LinComb; 4] {
    let kappa = comm_claims.len();
    let mut sp = Poseidon2SpongeR20Gadget::new(sink, DOMAIN_ACC_DIGEST);
    sp.absorb_lc(sink, &LinComb::from_const(Fp::new(kappa as u64)));
    for m in 0..kappa {
        for c in 0..D {
            sp.absorb_lc(sink, &comm_claims[m][slot][c]);
        }
    }
    sp.squeeze_digest(sink)
}

fn hash_public_acc_r8_gadget<S: CcsSink>(
    sink: &mut S,
    point: &[Fp2Lc],
    comms: &[Vec<[LinComb; D]>],
    comm_offset: usize,
    evals: &[Vec<[Fp2Lc; D]>],
    eval_offset: usize,
) -> [LinComb; 4] {
    let kappa = comms.len();
    let mut sp = Poseidon2SpongeR20Gadget::new(sink, DOMAIN_ACC_DIGEST);
    sp.absorb_lc(sink, &LinComb::from_const(Fp::new(point.len() as u64)));
    for p in point {
        sp.absorb_lc(sink, &p.c0);
        sp.absorb_lc(sink, &p.c1);
    }
    sp.absorb_lc(sink, &LinComb::from_const(Fp::new(EPOCH_DECOMP_K as u64)));
    for i in 0..EPOCH_DECOMP_K {
        for m in 0..kappa {
            for c in 0..D {
                sp.absorb_lc(sink, &comms[m][comm_offset + i][c]);
            }
        }
        for r_idx in 0..EPOCH_EVAL_RINGS {
            for c in 0..D {
                sp.absorb_lc(sink, &evals[r_idx][eval_offset + i][c].c0);
                sp.absorb_lc(sink, &evals[r_idx][eval_offset + i][c].c1);
            }
        }
    }
    sp.squeeze_digest(sink)
}

fn hash_public_evals_r8_fixed_gadget<S: CcsSink>(
    sink: &mut S,
    batch_len_lc: &LinComb,
    has_prev: &LinComb,
    fresh_active: &[LinComb; EPOCH_MAX_BATCH],
    eval_claims: &[Vec<[Fp2Lc; D]>],
) -> [LinComb; 4] {
    let mut sp = Poseidon2SpongeR20Gadget::new(sink, DOMAIN_EVAL_CLAIMS);
    sp.absorb_lc(sink, batch_len_lc);
    sp.absorb_lc(sink, has_prev);
    for i in 0..EPOCH_MAX_BATCH {
        for r_idx in 0..EPOCH_EVAL_RINGS {
            for c in 0..D {
                let masked = eval_claims[r_idx][i][c].mul_base(sink, &fresh_active[i]);
                sp.absorb_lc(sink, &masked.c0);
                sp.absorb_lc(sink, &masked.c1);
            }
        }
    }
    for j in 0..EPOCH_DECOMP_K {
        let slot = EPOCH_MAX_BATCH + j;
        for r_idx in 0..EPOCH_EVAL_RINGS {
            for c in 0..D {
                let masked = eval_claims[r_idx][slot][c].mul_base(sink, has_prev);
                sp.absorb_lc(sink, &masked.c0);
                sp.absorb_lc(sink, &masked.c1);
            }
        }
    }
    sp.squeeze_digest(sink)
}

fn eval_comb_public_lc<S: CcsSink>(
    sink: &mut S,
    evals: &[Vec<[Fp2Lc; D]>],
    offset: usize,
    gamma: &Fp2Lc,
) -> Fp2Lc {
    let k_run = EPOCH_DECOMP_K as u64;
    let t = 4u64;
    let gamma_k = pow_u64_fp2_lc(sink, gamma, k_run);
    let gamma_kt = pow_u64_fp2_lc(sink, &gamma_k, t);
    let scale_a = pow_u64_fp2_lc(sink, &gamma_k, D as u64);

    let mut wk = Vec::with_capacity(D);
    wk.push(Fp2Lc::one());
    for _ in 1..D {
        let next = wk.last().unwrap().mul(sink, &gamma_k);
        wk.push(next);
    }

    let mut wa = Vec::with_capacity(D);
    wa.push(Fp2Lc::one());
    for _ in 1..D {
        let next = wa.last().unwrap().mul(sink, &gamma_kt);
        wa.push(next);
    }

    let mut total = Fp2Lc::zero();
    let mut gp_i = Fp2Lc::one();
    for i in 0..EPOCH_DECOMP_K {
        let slot = offset + i;
        let mut y_acc = Fp2Lc::zero();
        for l in 0..D {
            y_acc = y_acc.add(&wk[l].mul(sink, &evals[0][slot][l]));
        }
        total = total.add(&gp_i.mul(sink, &y_acc));

        let mut m_scale = scale_a.mul(sink, &gp_i);
        for j in 0..4 {
            let mut yr_acc = Fp2Lc::zero();
            for l in 0..D {
                yr_acc = yr_acc.add(&wa[l].mul(sink, &evals[1 + j][slot][l]));
            }
            total = total.add(&m_scale.mul(sink, &yr_acc));
            if j + 1 < 4 {
                m_scale = m_scale.mul(sink, &gamma_k);
            }
        }
        if i + 1 < EPOCH_DECOMP_K {
            gp_i = gp_i.mul(sink, gamma);
        }
    }
    total
}

/// Full Poseidon2-R8-bound Epoch Verifier Circuit (`F_epoch`).
/// Zero unchecked digests or sumcheck values: all 4 digests and both `eval_comb_public` sums
/// are computed and enforced inside CCS.
pub fn synthesize_epoch_constraints<S: CcsSink>(
    sink: &mut S,
    kappa: usize,
    w: Option<&EpochStepWitness>,
) {
    let pub_vals = w
        .map(|ew| ew.public_inputs())
        .unwrap_or([Fp::ZERO; EPOCH_PUBLIC_INPUT_LEN]);

    let mut pub_lc: Vec<LinComb> = Vec::with_capacity(EPOCH_PUBLIC_INPUT_LEN);
    pub_lc.push(LinComb::from_const(Fp::ONE));
    for i in 1..EPOCH_PUBLIC_INPUT_LEN {
        let v = sink.alloc(|_| pub_vals[i]);
        pub_lc.push(LinComb::from_var(v));
    }

    let pp_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[1 + i].clone());
    let genesis_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[5 + i].clone());
    let genesis_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[9 + i].clone());
    let prev_epoch_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[13 + i].clone());
    let new_epoch_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[17 + i].clone());
    let tip_block_hash: [LinComb; 4] = std::array::from_fn(|i| pub_lc[21 + i].clone());
    let new_state_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[25 + i].clone());
    let new_dag_root: [LinComb; 4] = std::array::from_fn(|i| pub_lc[29 + i].clone());
    let epoch_index = pub_lc[33].clone();
    let tip_step_count = pub_lc[34].clone();
    let new_blue_work = pub_lc[35].clone();
    let prev_tip_step = pub_lc[36].clone();
    let prev_block_acc_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[37 + i].clone());
    let new_block_acc_digest: [LinComb; 4] = std::array::from_fn(|i| pub_lc[41 + i].clone());

    let one = LinComb::from_const(Fp::ONE);
    let zero_d: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());

    // 1. Epoch chaining (Base epoch 1 vs Recursive epoch >= 2)
    let is_base_v = sink.alloc(|_| {
        if w.map_or(false, |ew| ew.new_epoch.epoch_index == 1) {
            Fp::ONE
        } else {
            Fp::ZERO
        }
    });
    let is_base = LinComb::from_var(is_base_v);
    sink.enforce_mul(is_base.clone(), is_base.clone(), is_base.clone());
    let is_rec = one.sub(&is_base);

    let prev_tip_hash =
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |ew| ew.prev_epoch.tip_block_hash));
    let prev_state_root =
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |ew| ew.prev_epoch.state_root));
    let prev_dag_root = alloc_digest(sink, w.map_or([Fp::ZERO; 4], |ew| ew.prev_epoch.dag_root));
    let prev_epoch_idx =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |ew| ew.prev_epoch.epoch_index))));
    let prev_blue_work =
        LinComb::from_var(sink.alloc(|_| Fp::new(w.map_or(0, |ew| ew.prev_epoch.blue_work))));
    let prev_ep_acc_dig =
        alloc_digest(sink, w.map_or([Fp::ZERO; 4], |ew| ew.prev_epoch.block_acc_digest));

    sink.enforce_mul(is_base.clone(), epoch_index.sub(&one), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_epoch_idx.clone(), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_tip_step.clone(), LinComb::zero());
    sink.enforce_mul(is_base.clone(), prev_blue_work.clone(), LinComb::zero());
    enforce_digest_eq_gated(sink, &prev_tip_hash, &genesis_hash, &is_base);
    enforce_digest_eq_gated(sink, &prev_state_root, &genesis_root, &is_base);
    enforce_digest_eq_gated(sink, &prev_epoch_hash, &zero_d, &is_base);

    sink.enforce_mul(
        is_rec.clone(),
        epoch_index.sub(&prev_epoch_idx).sub(&one),
        LinComb::zero(),
    );

    let mut prev_fields: Vec<LinComb> = Vec::with_capacity(31);
    prev_fields.extend(pp_digest.iter().cloned());
    prev_fields.extend(genesis_hash.iter().cloned());
    prev_fields.extend(genesis_root.iter().cloned());
    prev_fields.extend(prev_tip_hash.iter().cloned());
    prev_fields.extend(prev_state_root.iter().cloned());
    prev_fields.extend(prev_dag_root.iter().cloned());
    prev_fields.push(prev_epoch_idx);
    prev_fields.push(prev_tip_step);
    prev_fields.push(prev_blue_work);
    prev_fields.extend(prev_ep_acc_dig.iter().cloned());
    let calc_prev_ep = hash_w12_gadget(sink, DOMAIN_EPOCH_STATE, &prev_fields);
    enforce_digest_eq_gated(sink, &calc_prev_ep, &prev_epoch_hash, &is_rec);

    let mut new_fields: Vec<LinComb> = Vec::with_capacity(31);
    new_fields.extend(pp_digest.iter().cloned());
    new_fields.extend(genesis_hash.iter().cloned());
    new_fields.extend(genesis_root.iter().cloned());
    new_fields.extend(tip_block_hash.iter().cloned());
    new_fields.extend(new_state_root.iter().cloned());
    new_fields.extend(new_dag_root.iter().cloned());
    new_fields.push(epoch_index);
    new_fields.push(tip_step_count);
    new_fields.push(new_blue_work);
    new_fields.extend(new_block_acc_digest.iter().cloned());
    let calc_new_ep = hash_w12_gadget(sink, DOMAIN_EPOCH_STATE, &new_fields);
    enforce_digest_eq_gated(sink, &calc_new_ep, &new_epoch_hash, &one);

    // 2. Allocate all F_block fold proof & accumulator witness rings
    let f = w.map(|ew| &ew.fold);
    let has_prev = LinComb::from_var(
        sink.alloc(|_| Fp::new(f.map_or(0, |fw| fw.has_prev_block_acc as u64))),
    );
    sink.enforce_mul(has_prev.clone(), has_prev.clone(), has_prev.clone());
    let no_prev = one.sub(&has_prev);
    enforce_digest_eq_gated(sink, &prev_block_acc_digest, &zero_d, &no_prev);

    let fresh_active: [LinComb; EPOCH_MAX_BATCH] = std::array::from_fn(|i| {
        let v = sink.alloc(|_| Fp::new((i < f.map_or(1, |fw| fw.batch_len)) as u64));
        let lc = LinComb::from_var(v);
        sink.enforce_mul(lc.clone(), lc.clone(), lc.clone());
        lc
    });
    let mut batch_len_lc = LinComb::zero();
    for fa in &fresh_active {
        batch_len_lc = batch_len_lc.add(fa);
    }

    let prev_point_lc: Vec<Fp2Lc> = (0..BLOCK_SUMCHECK_ELL)
        .map(|j| Fp2Lc::alloc(sink, f.map_or(Fp2::ZERO, |fw| fw.prev_point[j])))
        .collect();

    let prev_acc_evals_lc: Vec<Vec<[Fp2Lc; D]>> = (0..EPOCH_EVAL_RINGS)
        .map(|r_idx| {
            (0..EPOCH_DECOMP_K)
                .map(|i| {
                    std::array::from_fn(|c| {
                        Fp2Lc::alloc(
                            sink,
                            f.map_or(Fp2::ZERO, |fw| fw.prev_acc_evals[r_idx][i].coeffs[c]),
                        )
                    })
                })
                .collect()
        })
        .collect();

    let comm_claims_lc: Vec<Vec<[LinComb; D]>> = (0..kappa)
        .map(|m| {
            (0..EPOCH_FOLD_CLAIMS)
                .map(|i| {
                    std::array::from_fn(|c| {
                        LinComb::from_var(
                            sink.alloc(|_| f.map_or(Fp::ZERO, |fw| fw.comm_claims[m][i].coeffs[c])),
                        )
                    })
                })
                .collect()
        })
        .collect();

    let comm_decomps_lc: Vec<Vec<[LinComb; D]>> = (0..kappa)
        .map(|m| {
            (0..EPOCH_DECOMP_K)
                .map(|d| {
                    std::array::from_fn(|c| {
                        LinComb::from_var(
                            sink.alloc(|_| f.map_or(Fp::ZERO, |fw| fw.comm_decomps[m][d].coeffs[c])),
                        )
                    })
                })
                .collect()
        })
        .collect();

    let eval_claims_lc: Vec<Vec<[Fp2Lc; D]>> = (0..EPOCH_EVAL_RINGS)
        .map(|r_idx| {
            (0..EPOCH_FOLD_CLAIMS)
                .map(|i| {
                    std::array::from_fn(|c| {
                        Fp2Lc::alloc(
                            sink,
                            f.map_or(Fp2::ZERO, |fw| fw.eval_claims[r_idx][i].coeffs[c]),
                        )
                    })
                })
                .collect()
        })
        .collect();

    let eval_decomps_lc: Vec<Vec<[Fp2Lc; D]>> = (0..EPOCH_EVAL_RINGS)
        .map(|r_idx| {
            (0..EPOCH_DECOMP_K)
                .map(|d| {
                    std::array::from_fn(|c| {
                        Fp2Lc::alloc(
                            sink,
                            f.map_or(Fp2::ZERO, |fw| fw.eval_decomps[r_idx][d].coeffs[c]),
                        )
                    })
                })
                .collect()
        })
        .collect();

    // 3. Full In-Circuit Poseidon2-R8 Binding of prev_block_acc_digest
    let computed_prev_acc_dig = hash_public_acc_r8_gadget(
        sink,
        &prev_point_lc,
        &comm_claims_lc,
        EPOCH_MAX_BATCH,
        &prev_acc_evals_lc,
        0,
    );
    enforce_digest_eq_gated(sink, &computed_prev_acc_dig, &prev_block_acc_digest, &has_prev);

    // 4. Full In-Circuit Poseidon2-R8 Binding of fresh_comm_digests[0..4]
    let mut sp_v = Poseidon2SpongeGadget::new(sink, DOMAIN_IVC_INIT);
    sp_v.absorb_lc(sink, &LinComb::from_const(Fp::new(BLOCK_SUMCHECK_ELL as u64)));
    sp_v.absorb_lc(sink, &batch_len_lc);
    for i in 0..EPOCH_MAX_BATCH {
        let dig_i = hash_commitment_r8_gadget(sink, &comm_claims_lc, i);
        for k in 0..4 {
            let masked_v = sink.alloc(|s| s.eval_lc(&fresh_active[i]).mul(s.eval_lc(&dig_i[k])));
            sink.enforce_mul(fresh_active[i].clone(), dig_i[k].clone(), LinComb::from_var(masked_v));
            sp_v.absorb_lc(sink, &LinComb::from_var(masked_v));
        }
    }
    sp_v.absorb_lc(sink, &has_prev);
    for x in &prev_block_acc_digest {
        sp_v.absorb_lc(sink, x);
    }

    let alpha_lc: Vec<Fp2Lc> = (0..BLOCK_SUMCHECK_ELL)
        .map(|_| squeeze_fp2_lc(sink, &mut sp_v))
        .collect();
    let gamma_lc = squeeze_fp2_lc(sink, &mut sp_v);

    // 5. Full In-Circuit `init_sum = eval_comb_public(prev_block_acc.claims, gamma, 4)`
    let raw_init_sum = eval_comb_public_lc(sink, &prev_acc_evals_lc, 0, &gamma_lc);
    let init_sum_lc = raw_init_sum.mul_base(sink, &has_prev);

    let rounds_lc: Vec<[Fp2Lc; 9]> = (0..BLOCK_SUMCHECK_ELL)
        .map(|j| {
            std::array::from_fn(|x| {
                Fp2Lc::alloc(sink, f.map_or(Fp2::ZERO, |fw| fw.rounds[j][x]))
            })
        })
        .collect();
    let (point_prime, final_sum_lc) =
        verify_sumcheck_rounds_gadget(sink, &mut sp_v, init_sum_lc, &rounds_lc, &one);

    // 6. Exact Sumcheck Final Evaluation Equation (with in-circuit `ec_val`)
    let mut f_eval = Fp2Lc::zero();
    let mut fg = Fp2Lc::one();
    for i in 0..EPOCH_MAX_BATCH {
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

    let mut nc_eval = Fp2Lc::zero();
    let mut gp = fg;
    for j in 0..EPOCH_DECOMP_K {
        let nc = nc_poly_b6_lc(sink, &eval_claims_lc[0][EPOCH_MAX_BATCH + j][0]);
        nc_eval = nc_eval.add(&gp.mul(sink, &nc));
        if j + 1 < EPOCH_DECOMP_K {
            gp = gp.mul(sink, &gamma_lc);
        }
    }
    let nc_eval_gated = nc_eval.mul_base(sink, &has_prev);

    let eq_r_val = eq_point_eval_lc(sink, &point_prime, &prev_point_lc);
    let ec_val_lc = eval_comb_public_lc(sink, &eval_claims_lc, EPOCH_MAX_BATCH, &gamma_lc);
    let eval_term = eq_r_val.mul(sink, &ec_val_lc).mul_base(sink, &has_prev);

    let sfnc_full = pow_u64_fp2_lc(sink, &gamma_lc, (EPOCH_DECOMP_K * D * 5) as u64);
    let scale_fnc = Fp2Lc::one().add(&sfnc_full.sub(&Fp2Lc::one()).mul_base(sink, &has_prev));

    let eq_alpha_val = eq_point_eval_lc(sink, &point_prime, &alpha_lc);
    let expected_final = eval_term.add(
        &scale_fnc
            .mul(sink, &eq_alpha_val)
            .mul(sink, &f_eval.add(&nc_eval_gated)),
    );
    final_sum_lc.enforce_eq(sink, &expected_final);

    // 7. Full In-Circuit Poseidon2-R8 Binding of eval_claims_digest -> RLC challenges -> SZ-RLC-Decomp
    let eval_dig = hash_public_evals_r8_fixed_gadget(
        sink,
        &batch_len_lc,
        &has_prev,
        &fresh_active,
        &eval_claims_lc,
    );
    for x in &eval_dig {
        sp_v.absorb_lc(sink, x);
    }
    let rhos_lc: Vec<[LinComb; D]> = (0..EPOCH_FOLD_CLAIMS)
        .map(|_| sp_v.challenge_ring_b2(sink))
        .collect();

    let masked_rhos: Vec<[LinComb; D]> = rhos_lc
        .into_iter()
        .enumerate()
        .map(|(i, rho)| {
            let mask = if i < EPOCH_MAX_BATCH {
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

    let q_batch = f.map_or([Fp2::ZERO; D - 1], |fw| fw.q_batched);
    verify_sz_rlc_decomp_mixed_gadget(
        sink,
        &mut sp_v,
        &masked_rhos,
        &comm_claims_lc,
        &comm_decomps_lc,
        &eval_claims_lc,
        &eval_decomps_lc,
        &q_batch,
        EPOCH_NORM_B,
        &one,
    );

    // 8. Full In-Circuit Poseidon2-R8 Binding of new_block_acc_digest (public input x[41..45])
    let computed_new_acc_dig = hash_public_acc_r8_gadget(
        sink,
        &point_prime,
        &comm_decomps_lc,
        0,
        &eval_decomps_lc,
        0,
    );
    enforce_digest_eq_gated(sink, &computed_new_acc_dig, &new_block_acc_digest, &one);
}

pub struct EpochCircuit {
    pub kappa: usize,
    pub ccs: SparseCcs,
    pub n_r: usize,
    pub n_f: usize,
    pub m_pow2: usize,
}

impl EpochCircuit {
    pub fn compile_with_kappa(kappa: usize) -> Self {
        let mut sb = CcsStructBuilder::new();
        synthesize_epoch_constraints(&mut sb, kappa, None);
        let ccs = sb.build();
        let n_r = (ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = ccs.m.max(n_f).next_power_of_two();
        Self {
            kappa,
            ccs,
            n_r,
            n_f,
            m_pow2,
        }
    }

    pub fn synthesize(&self, witness: &EpochStepWitness) -> Vec<Fp> {
        let mut wb = CcsWitnessBuilder::new(self.ccs.n);
        synthesize_epoch_constraints(&mut wb, self.kappa, Some(witness));
        wb.values
    }
}
