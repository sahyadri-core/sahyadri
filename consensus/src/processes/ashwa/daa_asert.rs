//! O(1) ASERT-style difficulty for Sahyadri. Pure integer math, no DB access.
use sahyadri_math::Uint256;

const RADIX: i128 = 1 << 16;

#[derive(Clone, Copy, Debug)]
pub struct AsertParams {
    pub anchor_bits: u32,
    pub anchor_timestamp: u64,
    pub anchor_daa_score: u64,
    pub ideal_ms_per_block: u64,
    pub tau_ms: u64,
    pub pow_limit: Uint256,
}

/// Target for a block whose selected parent has the given timestamp and daa_score.
pub fn asert_target(p: &AsertParams, parent_timestamp: u64, parent_daa_score: u64) -> Uint256 {
    let dt = parent_timestamp as i128 - p.anchor_timestamp as i128;
    let ds = parent_daa_score.saturating_sub(p.anchor_daa_score) as i128;
    let exp = ((dt - ds * p.ideal_ms_per_block as i128) * RADIX).div_euclid(p.tau_ms.max(1) as i128);
    let shifts = exp.div_euclid(RADIX);
    let frac = exp.rem_euclid(RADIX) as u128;
    // cubic approximation of 2^(frac/2^16), 16-bit fixed point (BCH aserti3-2d constants, verify vs spec)
    let factor = 65_536u128
        + ((195_766_423_245_049u128 * frac + 971_821_376u128 * frac * frac + 5_127u128 * frac * frac * frac + (1u128 << 47)) >> 48);

    let base = Uint256::from_compact_target_bits(p.anchor_bits) >> 17u32;
    let mut prod = Uint256::from_u64(0);
    for i in 0..18u32 {
        if (factor >> i) & 1 == 1 {
            prod = prod + (base << i);
        }
    }
    // result = anchor * factor * 2^shifts / 2^16 = prod << (shifts + 1)
    let net = shifts + 1;
    let t = if net >= 0 {
        if net > 255 || prod.bits() as i128 + net > 256 { p.pow_limit } else { prod << (net as u32) }
    } else if -net >= 256 {
        Uint256::from_u64(0)
    } else {
        prod >> ((-net) as u32)
    };
    let t = if t > p.pow_limit { p.pow_limit } else { t };
    if t == Uint256::from_u64(0) { Uint256::from_u64(1) } else { t }
}

pub fn asert_bits(p: &AsertParams, parent_timestamp: u64, parent_daa_score: u64) -> u32 {
    asert_target(p, parent_timestamp, parent_daa_score).compact_target_bits()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> AsertParams {
        let anchor_bits = 0x207fffff;
        let anchor = Uint256::from_compact_target_bits(anchor_bits);
        AsertParams {
            anchor_bits,
            anchor_timestamp: 1_000_000,
            anchor_daa_score: 0,
            ideal_ms_per_block: 1000,
            tau_ms: 30_000,
            pow_limit: anchor << 4u32,
        }
    }

    #[test]
    fn on_schedule_keeps_anchor_target() {
        let p = params();
        assert_eq!(asert_bits(&p, 1_000_000 + 500 * 1000, 500), p.anchor_bits);
    }

    #[test]
    fn fast_blocks_lower_target_slow_blocks_raise_it() {
        let p = params();
        let a = Uint256::from_compact_target_bits(p.anchor_bits);
        assert!(asert_target(&p, 1_000_000 + 500 * 500, 500) < a);
        assert!(asert_target(&p, 1_000_000 + 500 * 2000, 500) > a);
    }

    #[test]
    fn long_stall_clamps_to_pow_limit_and_burst_never_hits_zero() {
        let p = params();
        assert_eq!(asert_target(&p, 1_000_000 + 10_000_000_000, 10), p.pow_limit);
        assert!(asert_target(&p, 1_000_000, 10_000_000) >= Uint256::from_u64(1));
    }

    #[test]
    fn deterministic() {
        let p = params();
        assert_eq!(asert_bits(&p, 1_234_567, 321), asert_bits(&p, 1_234_567, 321));
    }
}

#[cfg(test)]
mod simulation_tests {
    use super::*;

    fn bits_to_f64(bits: u32) -> f64 {
        let exp = (bits >> 24) as i32;
        let mant = (bits & 0x007f_ffff) as f64;
        mant * 256f64.powi(exp - 3)
    }

    fn sim_params() -> AsertParams {
        let anchor_bits = 0x1e0f_ffff;
        let anchor = Uint256::from_compact_target_bits(anchor_bits);
        AsertParams {
            anchor_bits,
            anchor_timestamp: 5_000_000,
            anchor_daa_score: 0,
            ideal_ms_per_block: 1000,
            tau_ms: 30_000,
            pow_limit: anchor << 8u32,
        }
    }

    /// Mean-field run: expected interval = 1000ms * (anchor_target / target) / hashrate_mult.
    /// Returns (intervals, final timestamp, final daa_score).
    fn run(p: &AsertParams, hashrate_mult: f64, start_ts: u64, start_score: u64, blocks: usize) -> (Vec<f64>, u64, u64) {
        let anchor_f = bits_to_f64(p.anchor_bits);
        let (mut ts, mut score) = (start_ts, start_score);
        let mut intervals = Vec::with_capacity(blocks);
        for _ in 0..blocks {
            let target_f = bits_to_f64(asert_bits(p, ts, score));
            let interval = 1000.0 * (anchor_f / target_f) / hashrate_mult;
            ts += interval.round().max(1.0) as u64;
            score += 1;
            intervals.push(interval);
        }
        (intervals, ts, score)
    }

    fn avg(v: &[f64]) -> f64 {
        v.iter().sum::<f64>() / v.len() as f64
    }

    fn near(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() <= b * tol
    }

    #[test]
    fn stable_hashrate_stays_flat() {
        let p = sim_params();
        let (iv, _, _) = run(&p, 1.0, p.anchor_timestamp, 0, 300);
        assert!(iv.iter().all(|x| near(*x, 1000.0, 0.01)));
    }

    #[test]
    fn hashrate_4x_step_converges() {
        let p = sim_params();
        let (iv, _, _) = run(&p, 4.0, p.anchor_timestamp, 0, 400);
        assert!(iv[0] < 400.0, "first block should be fast right after the step");
        assert!(near(avg(&iv[300..400]), 1000.0, 0.05), "avg={}", avg(&iv[300..400]));
    }

    #[test]
    fn hashrate_drop_to_quarter_converges() {
        let p = sim_params();
        let (iv, _, _) = run(&p, 0.25, p.anchor_timestamp, 0, 600);
        assert!(near(avg(&iv[500..600]), 1000.0, 0.05), "avg={}", avg(&iv[500..600]));
    }

    #[test]
    fn one_hour_stall_clamps_then_recovers() {
        let p = sim_params();
        let (_, ts, score) = run(&p, 1.0, p.anchor_timestamp, 0, 100);
        let ts = ts + 3_600_000;
        assert_eq!(asert_target(&p, ts, score), p.pow_limit);
        let (iv, _, _) = run(&p, 1.0, ts, score, 8000);
        assert!(near(avg(&iv[7900..8000]), 1000.0, 0.05), "avg={}", avg(&iv[7900..8000]));
    }
}
