use crate::field::Fp;
use crate::merkle::Digest;
use crate::pof::poseidon2_gadget::{
    permute_w12_gadget, CcsSink, LinComb, Var,
};
use crate::poseidon2::{permute_w12, WIDTH_12};

pub const DAG_TREE_DEPTH: usize = 16;
pub const DOMAIN_DAG_NODE: u64 = 0x4441_475F_4E4F_4445;
pub const DOMAIN_BLOCK_HDR: u64 = 0x424C_4B5F_4844_5231;

pub const ASERT_RADIX: u64 = 65536;
pub const ASERT_RADIX_SHIFT: u32 = 16;
pub const ASERT_HALFLIFE: u64 = 172_800;
pub const ASERT_TARGET_SPACING: u64 = 1;
pub const ASERT_MAX_SHIFT: i64 = 8;

pub fn compress_w12_native(left: &Digest, right: &Digest, domain: u64) -> Digest {
    let mut state = [Fp::ZERO; WIDTH_12];
    state[0..4].copy_from_slice(left);
    state[4..8].copy_from_slice(right);
    state[8] = Fp::new(domain);
    permute_w12(&mut state);
    [state[0], state[1], state[2], state[3]]
}

pub fn compress_w12_gadget<S: CcsSink>(
    sink: &mut S,
    left: &[LinComb; 4],
    right: &[LinComb; 4],
    domain: u64,
) -> [LinComb; 4] {
    let mut state: [LinComb; WIDTH_12] = std::array::from_fn(|i| {
        if i < 4 {
            left[i].clone()
        } else if i < 8 {
            right[i - 4].clone()
        } else if i == 8 {
            LinComb::from_const(Fp::new(domain))
        } else {
            LinComb::zero()
        }
    });
    permute_w12_gadget(sink, &mut state);
    [
        state[0].clone(),
        state[1].clone(),
        state[2].clone(),
        state[3].clone(),
    ]
}

pub fn hash_block_header_native(
    selected_parent: &Digest,
    merge_parent: &Digest,
    state_root: &Digest,
    timestamp: u64,
    daa_score: u64,
    target_lo: u64,
    nonce: u64,
    blue_work: u64,
) -> Digest {
    let mut state = [Fp::ZERO; WIDTH_12];
    state[0..4].copy_from_slice(selected_parent);
    state[4..8].copy_from_slice(merge_parent);
    state[8] = Fp::new(DOMAIN_BLOCK_HDR);
    permute_w12(&mut state);

    for i in 0..4 {
        state[i] = state[i].add(state_root[i]);
    }
    state[4] = state[4].add(Fp::new(timestamp));
    state[5] = state[5].add(Fp::new(daa_score));
    state[6] = state[6].add(Fp::new(target_lo));
    state[7] = state[7].add(Fp::new(nonce));
    state[8] = state[8].add(Fp::new(blue_work));
    permute_w12(&mut state);
    [state[0], state[1], state[2], state[3]]
}

pub fn hash_block_header_gadget<S: CcsSink>(
    sink: &mut S,
    selected_parent: &[LinComb; 4],
    merge_parent: &[LinComb; 4],
    state_root: &[LinComb; 4],
    timestamp: &LinComb,
    daa_score: &LinComb,
    target_lo: &LinComb,
    nonce: &LinComb,
    blue_work: &LinComb,
) -> [LinComb; 4] {
    let mut state: [LinComb; WIDTH_12] = std::array::from_fn(|i| {
        if i < 4 {
            selected_parent[i].clone()
        } else if i < 8 {
            merge_parent[i - 4].clone()
        } else if i == 8 {
            LinComb::from_const(Fp::new(DOMAIN_BLOCK_HDR))
        } else {
            LinComb::zero()
        }
    });
    permute_w12_gadget(sink, &mut state);

    for i in 0..4 {
        state[i] = state[i].add(&state_root[i]);
    }
    state[4] = state[4].add(timestamp);
    state[5] = state[5].add(daa_score);
    state[6] = state[6].add(target_lo);
    state[7] = state[7].add(nonce);
    state[8] = state[8].add(blue_work);
    permute_w12_gadget(sink, &mut state);
    [
        state[0].clone(),
        state[1].clone(),
        state[2].clone(),
        state[3].clone(),
    ]
}

pub fn enforce_bits<S: CcsSink>(sink: &mut S, val: &LinComb, n_bits: usize) -> Vec<Var> {
    let mut bits = Vec::with_capacity(n_bits);
    let mut recon = LinComb::zero();
    let mut pow2 = Fp::ONE;
    for b in 0..n_bits {
        let bit_var = sink.alloc(|s| {
            let w = s.eval_lc(val).0;
            Fp::new((w >> b) & 1)
        });
        let b_lc = LinComb::from_var(bit_var);
        sink.enforce_mul(b_lc.clone(), b_lc.clone(), b_lc.clone());
        recon.add_scaled(&b_lc, pow2);
        pow2 = pow2.add(pow2);
        bits.push(bit_var);
    }
    sink.enforce_zero(recon.sub(val));
    bits
}

pub fn enforce_u64_canonical_bits<S: CcsSink>(sink: &mut S, val: &LinComb) -> [Var; 64] {
    let bits = enforce_bits(sink, val, 64);
    let mut hi_and = LinComb::from_var(bits[32]);
    for b in 33..64 {
        let next_v = sink.alloc(|s| {
            s.eval_lc(&hi_and)
                .mul(s.eval_lc(&LinComb::from_var(bits[b])))
        });
        sink.enforce_mul(hi_and, LinComb::from_var(bits[b]), LinComb::from_var(next_v));
        hi_and = LinComb::from_var(next_v);
    }
    let mut lo_sum = LinComb::zero();
    for b in 0..32 {
        lo_sum.add_scaled(&LinComb::from_var(bits[b]), Fp::ONE);
    }
    sink.enforce_mul(hi_and, lo_sum, LinComb::zero());
    bits.try_into().unwrap()
}

/// Enforces `a <= b` for values bounded by `< 2^n_bits` (`n_bits <= 62`).
pub fn enforce_le_bits<S: CcsSink>(sink: &mut S, a: &LinComb, b: &LinComb, n_bits: usize) {
    let diff = b.sub(a);
    let _ = enforce_bits(sink, &diff, n_bits);
}

/// Enforces `a < b` for values bounded by `< 2^n_bits` (`n_bits <= 62`).
pub fn enforce_lt_bits<S: CcsSink>(sink: &mut S, a: &LinComb, b: &LinComb, n_bits: usize) {
    let diff = b.sub(a).add_const(Fp::ONE.neg());
    let _ = enforce_bits(sink, &diff, n_bits);
}

/// Exact SahyadriX PoW finalization (`poseidon2_output` in `pow_hashers.rs`):
/// 12 Goldilocks preimage words -> permute_w12 -> XOR(state[0..4], state[4..8]) -> check pow_hash <= target.
pub fn sahyadrix_pow_finalize_native(preimage: &[Fp; WIDTH_12]) -> [u64; 4] {
    let mut s = *preimage;
    permute_w12(&mut s);
    [
        s[0].0 ^ s[4].0,
        s[1].0 ^ s[5].0,
        s[2].0 ^ s[6].0,
        s[3].0 ^ s[7].0,
    ]
}

pub fn verify_sahyadrix_pow_gadget<S: CcsSink>(
    sink: &mut S,
    preimage: &[LinComb; WIDTH_12],
    target_limbs: &[LinComb; 4],
    active: &LinComb,
) -> [LinComb; 4] {
    let mut state = preimage.clone();
    permute_w12_gadget(sink, &mut state);

    let mut out_bits: [[Var; 64]; 4] = [[Var(0); 64]; 4];
    let mut out_limbs: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());

    for i in 0..4 {
        let lo_bits = enforce_u64_canonical_bits(sink, &state[i]);
        let hi_bits = enforce_u64_canonical_bits(sink, &state[i + 4]);
        let mut recon = LinComb::zero();
        let mut pow2 = Fp::ONE;
        for b in 0..64 {
            let a = LinComb::from_var(lo_bits[b]);
            let c = LinComb::from_var(hi_bits[b]);
            let ab = sink.alloc(|s| s.eval_lc(&a).mul(s.eval_lc(&c)));
            sink.enforce_mul(a.clone(), c.clone(), LinComb::from_var(ab));
            let xor_v = sink.alloc(|s| {
                let va = s.eval_lc(&a);
                let vc = s.eval_lc(&c);
                let vab = s.eval_lc(&LinComb::from_var(ab));
                va.add(vc).sub(vab.add(vab))
            });
            let mut xor_lc = a.add(&c);
            xor_lc.add_scaled(&LinComb::from_var(ab), Fp::new(2).neg());
            sink.enforce_zero(xor_lc.sub(&LinComb::from_var(xor_v)));
            out_bits[i][b] = xor_v;
            recon.add_scaled(&LinComb::from_var(xor_v), pow2);
            pow2 = pow2.add(pow2);
        }
        out_limbs[i] = recon;
    }

    // 256-bit lexicographic check: out <= target (from MSB limb 3 down to LSB limb 0).
    // Compare bit-by-bit from bit 255 down to 0: track `eq_so_far` and `lt_found`.
    let mut target_bits: [[Var; 64]; 4] = [[Var(0); 64]; 4];
    for i in 0..4 {
        target_bits[i] = enforce_u64_canonical_bits(sink, &target_limbs[i]);
    }

    // Limb-level comparison using 64-bit borrow chain:
    // For each limb i (0..4): target_i - out_i - borrow_in + 2^64 * borrow_out = diff_i in [0, 2^64 - 1]
    // To avoid 2^64 wrap in Goldilocks, split each 64-bit limb into two 32-bit half-limbs!
    let mut borrow = LinComb::zero();
    let two32 = Fp::new(1u64 << 32);
    for i in 0..4 {
        for half in 0..2 {
            let base = half * 32;
            let mut o_h = LinComb::zero();
            let mut t_h = LinComb::zero();
            let mut p2 = Fp::ONE;
            for b in 0..32 {
                o_h.add_scaled(&LinComb::from_var(out_bits[i][base + b]), p2);
                t_h.add_scaled(&LinComb::from_var(target_bits[i][base + b]), p2);
                p2 = p2.add(p2);
            }
            let next_borrow = sink.alloc(|s| {
                let tv = s.eval_lc(&t_h).0;
                let ov = s.eval_lc(&o_h).0;
                let bv = s.eval_lc(&borrow).0;
                if tv < ov + bv {
                    Fp::ONE
                } else {
                    Fp::ZERO
                }
            });
            let nb_lc = LinComb::from_var(next_borrow);
            sink.enforce_mul(nb_lc.clone(), nb_lc.clone(), nb_lc.clone());
            let mut diff_h = t_h.sub(&o_h).sub(&borrow);
            diff_h.add_scaled(&nb_lc, two32);
            let _ = enforce_bits(sink, &diff_h, 32);
            borrow = nb_lc;
        }
    }
    // If active == 1, final borrow MUST be 0 (meaning out <= target).
    sink.enforce_mul(active.clone(), borrow, LinComb::zero());

    out_limbs
}

/// Native ASERT O(1) fixed-point target calculation (62-bit bounded target).
pub fn asert_compute_target_native(
    anchor_target: u64,
    anchor_time: u64,
    anchor_daa: u64,
    timestamp: u64,
    daa_score: u64,
) -> (u64, i64, u64, u64, u64) {
    let dt = (timestamp as i128) - (anchor_time as i128);
    let dh = (daa_score as i128) - (anchor_daa as i128);
    let ideal_dt = dh * (ASERT_TARGET_SPACING as i128);
    let num = (dt - ideal_dt) * (ASERT_RADIX as i128);
    let hl = ASERT_HALFLIFE as i128;

    let q = num.div_euclid(hl);
    let rem = num.rem_euclid(hl) as u64;

    let shifts = q.div_euclid(ASERT_RADIX as i128) as i64;
    let frac = q.rem_euclid(ASERT_RADIX as i128) as u64;

    let f = frac as u128;
    let poly: u128 = 195_766_423_245_049u128 * f
        + 971_821_376u128 * f * f
        + 5_127u128 * f * f * f
        + (1u128 << 47);
    let poly_hi = (poly >> 48) as u64;
    let factor = ASERT_RADIX + poly_hi;

    let prod = (anchor_target as u128) * (factor as u128);
    let unshifted = (prod >> ASERT_RADIX_SHIFT) as u64;
    let prod_rem = (prod & ((ASERT_RADIX - 1) as u128)) as u64;

    let next_target = if shifts >= 0 {
        unshifted << (shifts as u32)
    } else {
        unshifted >> ((-shifts) as u32)
    };
    (next_target, shifts, frac, rem, prod_rem)
}

pub struct AsertWitness {
    pub anchor_target: u64,
    pub anchor_time: u64,
    pub anchor_daa: u64,
    pub timestamp: u64,
    pub median_time_past: u64,
    pub daa_score: u64,
    pub expected_target: u64,
}

/// In-circuit ASERT O(1) fixed-point DAA gadget.
pub fn verify_asert_daa_gadget<S: CcsSink>(
    sink: &mut S,
    anchor_target: &LinComb,
    anchor_time: &LinComb,
    anchor_daa: &LinComb,
    timestamp: &LinComb,
    mtp: &LinComb,
    daa_score: &LinComb,
    claimed_target: &LinComb,
    active: &LinComb,
) {
    // Timestamp > MTP (strict monotonicity)
    let ts_diff = timestamp.sub(mtp).add_const(Fp::ONE.neg());
    let ts_diff_masked = sink.alloc(|s| s.eval_lc(active).mul(s.eval_lc(&ts_diff)));
    sink.enforce_mul(active.clone(), ts_diff, LinComb::from_var(ts_diff_masked));
    let _ = enforce_bits(sink, &LinComb::from_var(ts_diff_masked), 48);

    // Witness (shifts, frac, rem) for ((dt - ideal_dt) * RADIX) = (shifts * RADIX + frac) * HALFLIFE + rem
    let shift_var = sink.alloc(|s| {
        let at = s.eval_lc(anchor_time).0;
        let ad = s.eval_lc(anchor_daa).0;
        let ts = s.eval_lc(timestamp).0;
        let ds = s.eval_lc(daa_score).0;
        let num = ((ts as i128 - at as i128) - (ds as i128 - ad as i128) * ASERT_TARGET_SPACING as i128)
            * ASERT_RADIX as i128;
        let q = num.div_euclid(ASERT_HALFLIFE as i128);
        let sh = q.div_euclid(ASERT_RADIX as i128);
        Fp::from_signed(sh)
    });
    let frac_var = sink.alloc(|s| {
        let at = s.eval_lc(anchor_time).0;
        let ad = s.eval_lc(anchor_daa).0;
        let ts = s.eval_lc(timestamp).0;
        let ds = s.eval_lc(daa_score).0;
        let num = ((ts as i128 - at as i128) - (ds as i128 - ad as i128) * ASERT_TARGET_SPACING as i128)
            * ASERT_RADIX as i128;
        let q = num.div_euclid(ASERT_HALFLIFE as i128);
        Fp::new(q.rem_euclid(ASERT_RADIX as i128) as u64)
    });
    let rem_var = sink.alloc(|s| {
        let at = s.eval_lc(anchor_time).0;
        let ad = s.eval_lc(anchor_daa).0;
        let ts = s.eval_lc(timestamp).0;
        let ds = s.eval_lc(daa_score).0;
        let num = ((ts as i128 - at as i128) - (ds as i128 - ad as i128) * ASERT_TARGET_SPACING as i128)
            * ASERT_RADIX as i128;
        Fp::new(num.rem_euclid(ASERT_HALFLIFE as i128) as u64)
    });

    let shift_lc = LinComb::from_var(shift_var);
    let frac_lc = LinComb::from_var(frac_var);
    let rem_lc = LinComb::from_var(rem_var);

    // Range-check frac in [0, 2^16 - 1] and rem in [0, HALFLIFE - 1]
    let _ = enforce_bits(sink, &frac_lc, 16);
    let _ = enforce_bits(sink, &rem_lc, 18);
    let rem_lt = LinComb::from_const(Fp::new(ASERT_HALFLIFE - 1)).sub(&rem_lc);
    let _ = enforce_bits(sink, &rem_lt, 18);

    // Division identity: (dt - ideal_dt) * RADIX == (shift * RADIX + frac) * HALFLIFE + rem
    let dt_lc = timestamp.sub(anchor_time);
    let dh_lc = daa_score.sub(anchor_daa);
    let num_lc = dt_lc
        .sub(&dh_lc.scale(Fp::new(ASERT_TARGET_SPACING)))
        .scale(Fp::new(ASERT_RADIX));
    let q_lc = shift_lc.scale(Fp::new(ASERT_RADIX)).add(&frac_lc);
    let rhs_div = q_lc.scale(Fp::new(ASERT_HALFLIFE)).add(&rem_lc);
    sink.enforce_mul(active.clone(), num_lc.sub(&rhs_div), LinComb::zero());

    // Cubic approximation: factor = RADIX + poly_hi
    let f2_v = sink.alloc(|s| s.eval_lc(&frac_lc).square());
    sink.enforce_mul(frac_lc.clone(), frac_lc.clone(), LinComb::from_var(f2_v));
    let f3_v = sink.alloc(|s| s.eval_lc(&LinComb::from_var(f2_v)).mul(s.eval_lc(&frac_lc)));
    sink.enforce_mul(LinComb::from_var(f2_v), frac_lc.clone(), LinComb::from_var(f3_v));

    let poly_hi_v = sink.alloc(|s| {
        let f = s.eval_lc(&frac_lc).0 as u128;
        let p = 195_766_423_245_049u128 * f
            + 971_821_376u128 * f * f
            + 5_127u128 * f * f * f
            + (1u128 << 47);
        Fp::new((p >> 48) as u64)
    });
    let poly_lo_v = sink.alloc(|s| {
        let f = s.eval_lc(&frac_lc).0 as u128;
        let p = 195_766_423_245_049u128 * f
            + 971_821_376u128 * f * f
            + 5_127u128 * f * f * f
            + (1u128 << 47);
        Fp::new((p & ((1u128 << 48) - 1)) as u64)
    });
    let _ = enforce_bits(sink, &LinComb::from_var(poly_hi_v), 17);
    let _ = enforce_bits(sink, &LinComb::from_var(poly_lo_v), 48);

    // Exact polynomial check mod p (all terms < 2^64 except 195e12 * 65535 ~ 1.28e19 < p = 1.84e19!)
    let mut poly_lc = LinComb::from_const(Fp::new(1u64 << 47));
    poly_lc.add_scaled(&frac_lc, Fp::new(195_766_423_245_049));
    poly_lc.add_scaled(&LinComb::from_var(f2_v), Fp::new(971_821_376));
    poly_lc.add_scaled(&LinComb::from_var(f3_v), Fp::new(5_127));
    let mut poly_recon = LinComb::from_var(poly_lo_v);
    poly_recon.add_scaled(&LinComb::from_var(poly_hi_v), Fp::new(1u64 << 48));
    sink.enforce_mul(active.clone(), poly_lc.sub(&poly_recon), LinComb::zero());

    let factor_lc = LinComb::from_var(poly_hi_v).add_const(Fp::new(ASERT_RADIX));

    // anchor_target * factor = unshifted * RADIX + prod_rem
    let unshifted_v = sink.alloc(|s| {
        let prod = (s.eval_lc(anchor_target).0 as u128) * (s.eval_lc(&factor_lc).0 as u128);
        Fp::new((prod >> ASERT_RADIX_SHIFT) as u64)
    });
    let prod_rem_v = sink.alloc(|s| {
        let prod = (s.eval_lc(anchor_target).0 as u128) * (s.eval_lc(&factor_lc).0 as u128);
        Fp::new((prod & ((ASERT_RADIX - 1) as u128)) as u64)
    });
    let _ = enforce_bits(sink, &LinComb::from_var(prod_rem_v), 16);
    let mut prod_rhs = LinComb::from_var(prod_rem_v);
    prod_rhs.add_scaled(&LinComb::from_var(unshifted_v), Fp::new(ASERT_RADIX));
    sink.enforce_mul(anchor_target.clone(), factor_lc, prod_rhs);

    // 1-hot shift selector for shifts in [-ASERT_MAX_SHIFT ..= ASERT_MAX_SHIFT]
    let span = (2 * ASERT_MAX_SHIFT + 1) as usize;
    let mut sel_sum = LinComb::zero();
    let mut shift_recon = LinComb::zero();
    let mut target_lhs = LinComb::zero();
    let mut target_rhs = LinComb::zero();
    let unshifted_lc = LinComb::from_var(unshifted_v);

    for idx in 0..span {
        let sh = (idx as i64) - ASERT_MAX_SHIFT;
        let sv = sink.alloc(|s| {
            if s.eval_lc(&shift_lc) == Fp::from_signed(sh as i128) {
                Fp::ONE
            } else {
                Fp::ZERO
            }
        });
        let s_lc = LinComb::from_var(sv);
        sink.enforce_mul(s_lc.clone(), s_lc.clone(), s_lc.clone());
        sel_sum = sel_sum.add(&s_lc);
        shift_recon.add_scaled(&s_lc, Fp::from_signed(sh as i128));
        if sh >= 0 {
            let mult = Fp::new(1u64 << (sh as u32));
            let term = sink.alloc(|s| s.eval_lc(&s_lc).mul(s.eval_lc(&unshifted_lc).mul(mult)));
            sink.enforce_mul(s_lc.clone(), unshifted_lc.scale(mult), LinComb::from_var(term));
            target_lhs = target_lhs.add(&LinComb::from_var(term));
            let c_term = sink.alloc(|s| s.eval_lc(&s_lc).mul(s.eval_lc(claimed_target)));
            sink.enforce_mul(s_lc, claimed_target.clone(), LinComb::from_var(c_term));
            target_rhs = target_rhs.add(&LinComb::from_var(c_term));
        } else {
            let div = Fp::new(1u64 << ((-sh) as u32));
            let rem_sh = sink.alloc(|s| {
                let u = s.eval_lc(&unshifted_lc).0;
                Fp::new(u & ((1u64 << ((-sh) as u32)) - 1))
            });
            let _ = enforce_bits(sink, &LinComb::from_var(rem_sh), (-sh) as usize);
            let t_comb = claimed_target.scale(div).add(&LinComb::from_var(rem_sh));
            let rhs_t = sink.alloc(|s| s.eval_lc(&s_lc).mul(s.eval_lc(&t_comb)));
            sink.enforce_mul(s_lc.clone(), t_comb, LinComb::from_var(rhs_t));
            target_rhs = target_rhs.add(&LinComb::from_var(rhs_t));
            let lhs_t = sink.alloc(|s| s.eval_lc(&s_lc).mul(s.eval_lc(&unshifted_lc)));
            sink.enforce_mul(s_lc, unshifted_lc.clone(), LinComb::from_var(lhs_t));
            target_lhs = target_lhs.add(&LinComb::from_var(lhs_t));
        }
    }
    sink.enforce_mul(active.clone(), sel_sum.add_const(Fp::ONE.neg()), LinComb::zero());
    sink.enforce_mul(active.clone(), shift_recon.sub(&shift_lc), LinComb::zero());
    sink.enforce_mul(active.clone(), target_lhs.sub(&target_rhs), LinComb::zero());
}

/// Depth-16 Poseidon2-W12 Merkle inclusion & update helper for DAG header frontier.
pub fn compute_dag_merkle_root_gadget<S: CcsSink>(
    sink: &mut S,
    leaf: &[LinComb; 4],
    index_bits: &[Var],
    siblings: &[[LinComb; 4]; DAG_TREE_DEPTH],
) -> [LinComb; 4] {
    let mut cur = leaf.clone();
    for lvl in 0..DAG_TREE_DEPTH {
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
        cur = compress_w12_gadget(sink, &left, &right, DOMAIN_DAG_NODE);
    }
    cur
}

pub fn enforce_digest_eq_gated<S: CcsSink>(
    sink: &mut S,
    a: &[LinComb; 4],
    b: &[LinComb; 4],
    active: &LinComb,
) {
    for k in 0..4 {
        sink.enforce_mul(active.clone(), a[k].sub(&b[k]), LinComb::zero());
    }
}

/// Complete DAG parent inclusion + mergeset blue_work ordering + header hash + frontier update gadget.
pub fn verify_dag_transition_gadget<S: CcsSink>(
    sink: &mut S,
    prev_dag_root: &[LinComb; 4],
    new_dag_root: &[LinComb; 4],
    prev_tip_hash: &[LinComb; 4],
    new_state_root: &[LinComb; 4],
    selected_parent_idx: &LinComb,
    selected_parent_siblings: &[[LinComb; 4]; DAG_TREE_DEPTH],
    selected_parent_blue_work: &LinComb,
    has_merge_parent: &LinComb,
    merge_parent_hash: &[LinComb; 4],
    merge_parent_idx: &LinComb,
    merge_parent_siblings: &[[LinComb; 4]; DAG_TREE_DEPTH],
    merge_parent_blue_work: &LinComb,
    new_leaf_idx: &LinComb,
    new_leaf_siblings: &[[LinComb; 4]; DAG_TREE_DEPTH],
    timestamp: &LinComb,
    daa_score: &LinComb,
    target_lo: &LinComb,
    nonce: &LinComb,
    prev_blue_work: &LinComb,
    block_work: &LinComb,
    new_blue_work: &LinComb,
    active: &LinComb,
) -> [LinComb; 4] {
    // 1. Selected parent must be in prev_dag_root
    let sp_bits = enforce_bits(sink, selected_parent_idx, DAG_TREE_DEPTH);
    let sp_root = compute_dag_merkle_root_gadget(sink, prev_tip_hash, &sp_bits, selected_parent_siblings);
    enforce_digest_eq_gated(sink, &sp_root, prev_dag_root, active);

    // 2. If merge parent is active: must be in prev_dag_root AND selected_parent_blue_work >= merge_parent_blue_work
    sink.enforce_mul(has_merge_parent.clone(), has_merge_parent.clone(), has_merge_parent.clone());
    let mp_active_v = sink.alloc(|s| s.eval_lc(active).mul(s.eval_lc(has_merge_parent)));
    sink.enforce_mul(active.clone(), has_merge_parent.clone(), LinComb::from_var(mp_active_v));
    let mp_active = LinComb::from_var(mp_active_v);

    let mp_bits = enforce_bits(sink, merge_parent_idx, DAG_TREE_DEPTH);
    let mp_root = compute_dag_merkle_root_gadget(sink, merge_parent_hash, &mp_bits, merge_parent_siblings);
    enforce_digest_eq_gated(sink, &mp_root, prev_dag_root, &mp_active);

    let bw_order_diff = selected_parent_blue_work.sub(merge_parent_blue_work);
    let bw_order_masked = sink.alloc(|s| s.eval_lc(&mp_active).mul(s.eval_lc(&bw_order_diff)));
    sink.enforce_mul(mp_active, bw_order_diff, LinComb::from_var(bw_order_masked));
    let _ = enforce_bits(sink, &LinComb::from_var(bw_order_masked), 60);

    // 3. Monotonic blue_work: block_work >= 1 and new_blue_work == prev_blue_work + block_work
    let bw_pos = block_work.add_const(Fp::ONE.neg());
    let bw_pos_masked = sink.alloc(|s| s.eval_lc(active).mul(s.eval_lc(&bw_pos)));
    sink.enforce_mul(active.clone(), bw_pos, LinComb::from_var(bw_pos_masked));
    let _ = enforce_bits(sink, &LinComb::from_var(bw_pos_masked), 60);
    sink.enforce_mul(
        active.clone(),
        prev_blue_work.add(block_work).sub(new_blue_work),
        LinComb::zero(),
    );

    // 4. Compute new block header hash bound to parents + new_state_root + consensus fields
    let new_block_hash = hash_block_header_gadget(
        sink,
        prev_tip_hash,
        merge_parent_hash,
        new_state_root,
        timestamp,
        daa_score,
        target_lo,
        nonce,
        new_blue_work,
    );

    // 5. Verify old slot at new_leaf_idx was empty (zero) in prev_dag_root and updated to new_block_hash in new_dag_root
    let nl_bits = enforce_bits(sink, new_leaf_idx, DAG_TREE_DEPTH);
    let zero_leaf: [LinComb; 4] = std::array::from_fn(|_| LinComb::zero());
    let old_slot_root = compute_dag_merkle_root_gadget(sink, &zero_leaf, &nl_bits, new_leaf_siblings);
    enforce_digest_eq_gated(sink, &old_slot_root, prev_dag_root, active);

    let updated_root = compute_dag_merkle_root_gadget(sink, &new_block_hash, &nl_bits, new_leaf_siblings);
    enforce_digest_eq_gated(sink, &updated_root, new_dag_root, active);

    new_block_hash
}

/// Native Depth-16 DAG Merkle Tree for witness generation and tests.
pub struct DagMerkleTree {
    zero_hashes: Vec<Digest>,
    nodes: std::collections::HashMap<(usize, u32), Digest>,
}

impl DagMerkleTree {
    pub fn new() -> Self {
        let mut zero_hashes = Vec::with_capacity(DAG_TREE_DEPTH + 1);
        let mut cur = [Fp::ZERO; 4];
        zero_hashes.push(cur);
        for _ in 0..DAG_TREE_DEPTH {
            cur = compress_w12_native(&cur, &cur, DOMAIN_DAG_NODE);
            zero_hashes.push(cur);
        }
        Self {
            zero_hashes,
            nodes: std::collections::HashMap::new(),
        }
    }

    fn get(&self, level: usize, idx: u32) -> Digest {
        self.nodes
            .get(&(level, idx))
            .copied()
            .unwrap_or(self.zero_hashes[level])
    }

    pub fn root(&self) -> Digest {
        self.get(DAG_TREE_DEPTH, 0)
    }

    pub fn prove(&self, index: u32) -> [Digest; DAG_TREE_DEPTH] {
        let mut siblings = [[Fp::ZERO; 4]; DAG_TREE_DEPTH];
        let mut idx = index;
        for lvl in 0..DAG_TREE_DEPTH {
            siblings[lvl] = self.get(lvl, idx ^ 1);
            idx >>= 1;
        }
        siblings
    }

    pub fn update(&mut self, index: u32, leaf: Digest) -> Digest {
        let mut cur = leaf;
        let mut idx = index;
        self.nodes.insert((0, idx), cur);
        for lvl in 0..DAG_TREE_DEPTH {
            let sib = self.get(lvl, idx ^ 1);
            cur = if (idx & 1) == 0 {
                compress_w12_native(&cur, &sib, DOMAIN_DAG_NODE)
            } else {
                compress_w12_native(&sib, &cur, DOMAIN_DAG_NODE)
            };
            idx >>= 1;
            self.nodes.insert((lvl + 1, idx), cur);
        }
        cur
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pof::poseidon2_gadget::{
        check_ccs_satisfied, CcsStructBuilder, CcsWitnessBuilder,
    };

    #[test]
    fn test_stage4_t8_t9_consensus_dag_pow_asert_adversarial() {
        let mut dag = DagMerkleTree::new();
        let genesis_hash = [Fp::new(11), Fp::new(22), Fp::new(33), Fp::new(44)];
        let merge_hash = [Fp::new(55), Fp::new(66), Fp::new(77), Fp::new(88)];
        dag.update(0, genesis_hash);
        dag.update(1, merge_hash);
        let prev_dag_root = dag.root();

        let sp_sibs = dag.prove(0);
        let mp_sibs = dag.prove(1);
        let new_slot_sibs = dag.prove(2);

        let anchor_target = 1u64 << 40;
        let anchor_time = 1_700_000_000u64;
        let anchor_daa = 0u64;
        let timestamp = anchor_time + 5;
        let mtp = anchor_time + 1;
        let daa_score = 2u64;
        let (expected_target, _sh, _fr, _rm, _pr) =
            asert_compute_target_native(anchor_target, anchor_time, anchor_daa, timestamp, daa_score);

        // Find a valid SahyadriX PoW preimage whose MSB limb < 2^62 (matches target_limbs)
        let mut preimage = [Fp::ZERO; WIDTH_12];
        for i in 0..WIDTH_12 {
            preimage[i] = Fp::new((i as u64) + 100);
        }
        let pow_out = sahyadrix_pow_finalize_native(&preimage);
        let target_limbs = [
            pow_out[0],
            pow_out[1],
            pow_out[2],
            pow_out[3].saturating_add(1),
        ];

        let state_root = [Fp::new(999), Fp::new(888), Fp::new(777), Fp::new(666)];
        let prev_bw = 1000u64;
        let block_work = 500u64;
        let new_bw = prev_bw + block_work;
        let sp_bw = 1000u64;
        let mp_bw = 900u64;
        let nonce = 42u64;

        let new_blk_hash = hash_block_header_native(
            &genesis_hash,
            &merge_hash,
            &state_root,
            timestamp,
            daa_score,
            expected_target,
            nonce,
            new_bw,
        );
        let new_dag_root = dag.update(2, new_blk_hash);

        // Build CCS structure
        let mut sb = CcsStructBuilder::new();
        {
            let active = LinComb::from_const(Fp::ONE);
            let pre_lc: [LinComb; WIDTH_12] =
                std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let tgt_lc: [LinComb; 4] =
                std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let _pow = verify_sahyadrix_pow_gadget(&mut sb, &pre_lc, &tgt_lc, &active);
            let pow_rows = sb.num_rows;

            let at_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let atm_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let ad_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let ts_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let mtp_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let daa_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let ctgt_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            verify_asert_daa_gadget(
                &mut sb, &at_lc, &atm_lc, &ad_lc, &ts_lc, &mtp_lc, &daa_lc, &ctgt_lc, &active,
            );
            let asert_rows = sb.num_rows - pow_rows;

            let p_dag: [LinComb; 4] = std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let n_dag: [LinComb; 4] = std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let p_tip: [LinComb; 4] = std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let n_st: [LinComb; 4] = std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let sp_idx = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let sp_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|_| {
                std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)))
            });
            let sp_bw_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let has_mp = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let mp_h: [LinComb; 4] = std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)));
            let mp_idx = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let mp_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|_| {
                std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)))
            });
            let mp_bw_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let nl_idx = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let nl_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|_| {
                std::array::from_fn(|_| LinComb::from_var(sb.alloc(|_| Fp::ZERO)))
            });
            let nonce_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let pbw_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let bw_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));
            let nbw_lc = LinComb::from_var(sb.alloc(|_| Fp::ZERO));

            let _hdr = verify_dag_transition_gadget(
                &mut sb,
                &p_dag,
                &n_dag,
                &p_tip,
                &n_st,
                &sp_idx,
                &sp_s,
                &sp_bw_lc,
                &has_mp,
                &mp_h,
                &mp_idx,
                &mp_s,
                &mp_bw_lc,
                &nl_idx,
                &nl_s,
                &ts_lc,
                &daa_lc,
                &ctgt_lc,
                &nonce_lc,
                &pbw_lc,
                &bw_lc,
                &nbw_lc,
                &active,
            );
            let dag_rows = sb.num_rows - pow_rows - asert_rows;
            println!(
                "[STAGE 4 MEASURED] SahyadriX PoW rows={} | ASERT DAA rows={} | DAG-16 Transition rows={} | TOTAL rows={}, vars={}",
                pow_rows, asert_rows, dag_rows, sb.num_rows, sb.num_vars
            );
        }
        let ccs = sb.build();

        let synth = |bad_pow: bool,
                     bad_asert: bool,
                     bad_parent: bool,
                     bad_bw_order: bool|
         -> Vec<Fp> {
            let mut wb = CcsWitnessBuilder::new(ccs.n);
            let active = LinComb::from_const(Fp::ONE);
            let pre_lc: [LinComb; WIDTH_12] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| preimage[i])));
            let mut tgt = target_limbs;
            if bad_pow {
                tgt[3] = pow_out[3].saturating_sub(1);
            }
            let tgt_lc: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| Fp::new(tgt[i]))));
            let _pow = verify_sahyadrix_pow_gadget(&mut wb, &pre_lc, &tgt_lc, &active);

            let at_lc = LinComb::from_var(wb.alloc(|_| Fp::new(anchor_target)));
            let atm_lc = LinComb::from_var(wb.alloc(|_| Fp::new(anchor_time)));
            let ad_lc = LinComb::from_var(wb.alloc(|_| Fp::new(anchor_daa)));
            let ts_lc = LinComb::from_var(wb.alloc(|_| Fp::new(timestamp)));
            let mtp_lc = LinComb::from_var(wb.alloc(|_| Fp::new(mtp)));
            let daa_lc = LinComb::from_var(wb.alloc(|_| Fp::new(daa_score)));
            let ctgt_val = if bad_asert {
                expected_target + 100
            } else {
                expected_target
            };
            let ctgt_lc = LinComb::from_var(wb.alloc(|_| Fp::new(ctgt_val)));
            verify_asert_daa_gadget(
                &mut wb, &at_lc, &atm_lc, &ad_lc, &ts_lc, &mtp_lc, &daa_lc, &ctgt_lc, &active,
            );

            let p_dag: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| prev_dag_root[i])));
            let n_dag: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| new_dag_root[i])));
            let p_tip: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| genesis_hash[i])));
            let n_st: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| state_root[i])));
            let sp_idx = LinComb::from_var(wb.alloc(|_| Fp::new(0)));
            let sp_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
                std::array::from_fn(|k| LinComb::from_var(wb.alloc(|_| sp_sibs[l][k])))
            });
            let sp_bw_lc = LinComb::from_var(wb.alloc(|_| Fp::new(sp_bw)));
            let has_mp = LinComb::from_var(wb.alloc(|_| Fp::ONE));
            let mut mp_hash_use = merge_hash;
            if bad_parent {
                mp_hash_use[0] = mp_hash_use[0].add(Fp::ONE);
            }
            let mp_h: [LinComb; 4] =
                std::array::from_fn(|i| LinComb::from_var(wb.alloc(|_| mp_hash_use[i])));
            let mp_idx = LinComb::from_var(wb.alloc(|_| Fp::new(1)));
            let mp_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
                std::array::from_fn(|k| LinComb::from_var(wb.alloc(|_| mp_sibs[l][k])))
            });
            let mp_bw_use = if bad_bw_order { sp_bw + 50 } else { mp_bw };
            let mp_bw_lc = LinComb::from_var(wb.alloc(|_| Fp::new(mp_bw_use)));
            let nl_idx = LinComb::from_var(wb.alloc(|_| Fp::new(2)));
            let nl_s: [[LinComb; 4]; DAG_TREE_DEPTH] = std::array::from_fn(|l| {
                std::array::from_fn(|k| LinComb::from_var(wb.alloc(|_| new_slot_sibs[l][k])))
            });
            let nonce_lc = LinComb::from_var(wb.alloc(|_| Fp::new(nonce)));
            let pbw_lc = LinComb::from_var(wb.alloc(|_| Fp::new(prev_bw)));
            let bw_lc = LinComb::from_var(wb.alloc(|_| Fp::new(block_work)));
            let nbw_lc = LinComb::from_var(wb.alloc(|_| Fp::new(new_bw)));

            let _hdr = verify_dag_transition_gadget(
                &mut wb,
                &p_dag,
                &n_dag,
                &p_tip,
                &n_st,
                &sp_idx,
                &sp_s,
                &sp_bw_lc,
                &has_mp,
                &mp_h,
                &mp_idx,
                &mp_s,
                &mp_bw_lc,
                &nl_idx,
                &nl_s,
                &ts_lc,
                &daa_lc,
                &ctgt_lc,
                &nonce_lc,
                &pbw_lc,
                &bw_lc,
                &nbw_lc,
                &active,
            );
            wb.values
        };

        // Valid consensus + DAG + PoW + ASERT MUST pass
        let z_ok = synth(false, false, false, false);
        check_ccs_satisfied(&ccs, &z_ok).expect("valid Stage 4 consensus CCS failed");

        // T8a: Invalid PoW (pow_hash > target) MUST fail
        let z_bad_pow = synth(true, false, false, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_pow).is_err(), "T8a failed");

        // T8b: Invalid ASERT DAA target MUST fail
        let z_bad_asert = synth(false, true, false, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_asert).is_err(), "T8b failed");

        // T9a: Modified DAG parent hash MUST fail
        let z_bad_parent = synth(false, false, true, false);
        assert!(check_ccs_satisfied(&ccs, &z_bad_parent).is_err(), "T9a failed");

        // T9b: Invalid mergeset blue_work ordering MUST fail
        let z_bad_bw = synth(false, false, false, true);
        assert!(check_ccs_satisfied(&ccs, &z_bad_bw).is_err(), "T9b failed");
    }
}
