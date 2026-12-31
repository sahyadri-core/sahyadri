//! O(1) difficulty retarget for Sahyadri. Pure integer math, no DB access.
//!
//! The next target is the parent's target scaled by 2^(lag / tau), where lag is
//! how much later (or earlier) the parent arrived than the schedule says it
//! should have. Only the parent and grandparent on the selected chain are
//! needed, so the result does not depend on when the chain was started and a
//! stalled or restarted network recovers on its own.
use sahyadri_math::Uint256;

const RADIX: i128 = 1 << 16;

/// Largest single-block move, in doublings of the target (2 => 4x either way).
const MAX_STEP_DOUBLINGS: i128 = 2;

#[derive(Clone, Copy, Debug)]
pub struct RetargetParams {
    pub ideal_ms_per_block: u64,
    pub tau_ms: u64,
    pub pow_limit: Uint256,
}

/// Timestamp and DAA score of a block on the selected chain.
#[derive(Clone, Copy, Debug)]
pub struct ChainPoint {
    pub timestamp: u64,
    pub daa_score: u64,
}

/// Target for the child of `parent`, given the parent's own target and the
/// selected-chain block before it.
pub fn next_target(p: &RetargetParams, parent_bits: u32, parent: ChainPoint, grandparent: ChainPoint) -> Uint256 {
    let elapsed = parent.timestamp as i128 - grandparent.timestamp as i128;
    let blocks = parent.daa_score.saturating_sub(grandparent.daa_score).max(1) as i128;
    let lag = elapsed - blocks * p.ideal_ms_per_block as i128;

    // lag / tau in 16-bit fixed point, rounded to nearest so small errors do not bias one way.
    let tau = p.tau_ms.max(1) as i128;
    let exp = ((2 * lag * RADIX + tau).div_euclid(2 * tau)).clamp(-MAX_STEP_DOUBLINGS * RADIX, MAX_STEP_DOUBLINGS * RADIX);
    scale_target(Uint256::from_compact_target_bits(parent_bits), exp, p.pow_limit)
}

pub fn next_bits(p: &RetargetParams, parent_bits: u32, parent: ChainPoint, grandparent: ChainPoint) -> u32 {
    next_target(p, parent_bits, parent, grandparent).compact_target_bits()
}

/// base * 2^(exp / 2^16), limited to [1, pow_limit].
fn scale_target(base_target: Uint256, exp: i128, pow_limit: Uint256) -> Uint256 {
    let shifts = exp.div_euclid(RADIX);
    let frac = exp.rem_euclid(RADIX) as u128;
    // cubic approximation of 2^(frac/2^16) in 16-bit fixed point
    let factor = 65_536u128
        + ((195_766_423_245_049u128 * frac + 971_821_376u128 * frac * frac + 5_127u128 * frac * frac * frac + (1u128 << 47)) >> 48);

    let base = base_target >> 17u32;
    let mut prod = Uint256::from_u64(0);
    for i in 0..18u32 {
        if (factor >> i) & 1 == 1 {
            prod = prod + (base << i);
        }
    }
    // result = base_target * factor * 2^shifts / 2^16 = prod << (shifts + 1)
    let net = shifts + 1;
    let t = if net >= 0 {
        if net > 255 || prod.bits() as i128 + net > 256 { pow_limit } else { prod << (net as u32) }
    } else if -net >= 256 {
        Uint256::from_u64(0)
    } else {
        prod >> ((-net) as u32)
    };
    let t = if t > pow_limit { pow_limit } else { t };
    if t == Uint256::from_u64(0) { Uint256::from_u64(1) } else { t }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BITS: u32 = 0x1e0f_ffff;

    fn params() -> RetargetParams {
        RetargetParams {
            ideal_ms_per_block: 1000,
            tau_ms: 60_000,
            pow_limit: Uint256::from_compact_target_bits(BITS) << 8u32,
        }
    }

    fn pt(timestamp: u64, daa_score: u64) -> ChainPoint {
        ChainPoint { timestamp, daa_score }
    }

    fn target(bits: u32) -> Uint256 {
        Uint256::from_compact_target_bits(bits)
    }

    #[test]
    fn on_schedule_keeps_target() {
        let p = params();
        assert_eq!(next_bits(&p, BITS, pt(1_001_000, 11), pt(1_000_000, 10)), BITS);
        assert_eq!(next_bits(&p, BITS, pt(1_005_000, 15), pt(1_000_000, 10)), BITS);
    }

    #[test]
    fn fast_blocks_lower_target_slow_blocks_raise_it() {
        let p = params();
        let base = target(BITS);
        assert!(target(next_bits(&p, BITS, pt(1_000_100, 11), pt(1_000_000, 10))) < base);
        assert!(target(next_bits(&p, BITS, pt(1_003_000, 11), pt(1_000_000, 10))) > base);
    }

    #[test]
    fn several_blocks_in_one_second_are_judged_per_block() {
        let p = params();
        // 5 blocks merged in 1s is 5x too fast: target must drop.
        assert!(target(next_bits(&p, BITS, pt(1_001_000, 15), pt(1_000_000, 10))) < target(BITS));
        // 5 blocks in 5s is on schedule.
        assert_eq!(next_bits(&p, BITS, pt(1_005_000, 15), pt(1_000_000, 10)), BITS);
    }

    #[test]
    fn one_block_move_is_bounded() {
        let p = params();
        let base = target(BITS);
        let up = next_target(&p, BITS, pt(1_000_000 + 10_000_000_000, 11), pt(1_000_000, 10));
        assert!(up <= base << 2u32);
        assert!(up > base);
        let down = next_target(&p, BITS, pt(1_000_000, 11), pt(1_000_000 + 10_000_000_000, 10));
        assert!(down >= base >> 2u32);
        assert!(down < base);
    }

    #[test]
    fn never_exceeds_pow_limit_and_never_hits_zero() {
        let p = params();
        let limit_bits = p.pow_limit.compact_target_bits();
        assert!(next_target(&p, limit_bits, pt(2_000_000_000, 11), pt(1_000_000, 10)) <= p.pow_limit);
        let mut bits = BITS;
        for i in 0..200_000u64 {
            bits = next_bits(&p, bits, pt(1_000_000, 100 + i + 1), pt(1_000_000, 100 + i));
        }
        assert!(target(bits) >= Uint256::from_u64(1));
    }

    #[test]
    fn deterministic() {
        let p = params();
        assert_eq!(next_bits(&p, BITS, pt(1_234_567, 321), pt(1_233_000, 320)), next_bits(&p, BITS, pt(1_234_567, 321), pt(1_233_000, 320)));
    }
}

#[cfg(test)]
mod simulation_tests {
    use super::*;

    const BITS: u32 = 0x1e0f_ffff;

    fn bits_to_f64(bits: u32) -> f64 {
        let exp = (bits >> 24) as i32;
        let mant = (bits & 0x007f_ffff) as f64;
        mant * 256f64.powi(exp - 3)
    }

    fn params() -> RetargetParams {
        RetargetParams { ideal_ms_per_block: 1000, tau_ms: 60_000, pow_limit: Uint256::from_compact_target_bits(BITS) << 8u32 }
    }

    struct Chain {
        bits: u32,
        parent: ChainPoint,
        grandparent: ChainPoint,
    }

    impl Chain {
        fn new(start_ts: u64) -> Self {
            Self { bits: BITS, parent: ChainPoint { timestamp: start_ts, daa_score: 1 }, grandparent: ChainPoint { timestamp: start_ts - 1000, daa_score: 0 } }
        }

        /// Mean-field step: expected interval = 1000ms * (start target / target) / hashrate_mult.
        fn run(&mut self, p: &RetargetParams, hashrate_mult: f64, blocks: usize) -> Vec<f64> {
            let reference = bits_to_f64(BITS);
            let mut intervals = Vec::with_capacity(blocks);
            for _ in 0..blocks {
                self.bits = next_bits(p, self.bits, self.parent, self.grandparent);
                let interval = 1000.0 * (reference / bits_to_f64(self.bits)) / hashrate_mult;
                let next = ChainPoint { timestamp: self.parent.timestamp + interval.round().max(1.0) as u64, daa_score: self.parent.daa_score + 1 };
                self.grandparent = self.parent;
                self.parent = next;
                intervals.push(interval);
            }
            intervals
        }
    }

    fn avg(v: &[f64]) -> f64 {
        v.iter().sum::<f64>() / v.len() as f64
    }

    fn near(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= b * tol
    }

    #[test]
    fn stable_hashrate_stays_flat() {
        let mut c = Chain::new(5_000_000);
        let iv = c.run(&params(), 1.0, 500);
        assert!(iv.iter().all(|x| near(*x, 1000.0, 0.01)));
    }

    #[test]
    fn hashrate_4x_step_converges() {
        let mut c = Chain::new(5_000_000);
        let iv = c.run(&params(), 4.0, 2000);
        assert!(iv[0] < 400.0, "first block should be fast right after the step");
        assert!(near(avg(&iv[1800..2000]), 1000.0, 0.05), "avg={}", avg(&iv[1800..2000]));
    }

    /// Chain time until block intervals are back within 10% of the target.
    fn settle_ms(iv: &[f64]) -> f64 {
        let mut elapsed = 0.0;
        for x in iv {
            elapsed += x;
            if near(*x, 1000.0, 0.1) {
                return elapsed;
            }
        }
        f64::INFINITY
    }

    #[test]
    fn hashrate_4x_and_1000x_steps_settle_within_minutes() {
        let iv4 = Chain::new(5_000_000).run(&params(), 4.0, 6000);
        let iv1000 = Chain::new(5_000_000).run(&params(), 1000.0, 20000);
        assert!(settle_ms(&iv4) < 300_000.0, "4x took {}ms", settle_ms(&iv4));
        assert!(settle_ms(&iv1000) < 400_000.0, "1000x took {}ms", settle_ms(&iv1000));
    }

    #[test]
    fn hashrate_drop_to_quarter_converges() {
        let mut c = Chain::new(5_000_000);
        let iv = c.run(&params(), 0.25, 1500);
        assert!(near(avg(&iv[1300..1500]), 1000.0, 0.05), "avg={}", avg(&iv[1300..1500]));
    }

    #[test]
    fn one_hour_stall_recovers() {
        let mut c = Chain::new(5_000_000);
        c.run(&params(), 1.0, 100);
        c.parent.timestamp += 3_600_000;
        let iv = c.run(&params(), 1.0, 3000);
        assert!(near(avg(&iv[2800..3000]), 1000.0, 0.05), "avg={}", avg(&iv[2800..3000]));
    }

    #[test]
    fn chain_started_long_after_any_reference_time_behaves() {
        // Nothing in the formula depends on an absolute start time.
        let mut c = Chain::new(1_798_650_320_000);
        let iv = c.run(&params(), 1.0, 300);
        assert!(iv.iter().all(|x| near(*x, 1000.0, 0.01)));
    }
}
