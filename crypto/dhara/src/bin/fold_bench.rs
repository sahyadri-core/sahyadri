use sahyadri_dhara::ccs_reduce::{build_q, CcsReduceInput, CcsStructure};
use sahyadri_dhara::commit::AjtaiParams;
use sahyadri_dhara::embed::pack_f;
use sahyadri_dhara::field::{Fp, Fp2};
use sahyadri_dhara::fold::{fold_step, FoldParams};
use sahyadri_dhara::ring::D;
use sahyadri_dhara::rlc_reduce::CcsEvalClaim;
use sahyadri_dhara::sumcheck::Mle;
use std::time::Instant;

fn rss_kb() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

fn report(label: &str, start_rss: Option<u64>, start_t: Instant) {
    let elapsed = start_t.elapsed();
    match (rss_kb(), start_rss) {
        (Some(now), Some(before)) => println!(
            "{label}: {:.3} ms, RSS {} KB -> {} KB (+{} KB)",
            elapsed.as_secs_f64() * 1000.0, before, now, now.saturating_sub(before)
        ),
        _ => println!("{label}: {:.3} ms, RSS unavailable", elapsed.as_secs_f64() * 1000.0),
    }
}

fn toy_mle(vals: Vec<Fp2>) -> Mle {
    Mle::new(vals)
}

fn main() {
    // Dimensionally-consistent toy setup (Remark 1 / Definition 21):
    // nL (native witness length) = D (one ring element's worth).
    // nF = tau * nL = nL (tau = 1, base-field norm check).
    // nR = nF / D = 1 (witness packs into exactly one ring element).
    // m must be >= nF and a power of two: next_pow2(D=54) = 64.
    let n_l = D;
    let n_f = n_l;
    let m = n_f.next_power_of_two(); // 64
    let ell = m.trailing_zeros() as usize; // 6
    let npad = m - n_f;

    let ccs_constraint_mle = toy_mle(vec![Fp2::ZERO; m]);
    let norm_flat: Vec<Fp2> = (0..m).map(|i| Fp2::from_base(Fp::new((i % 3) as u64))).collect();
    let norm_mle = toy_mle(norm_flat);
    let eq_r = toy_mle(vec![Fp2::ONE; m]);
    let eq_alpha = toy_mle(vec![Fp2::ONE; m]);

    let reduce_input_for_sum = CcsReduceInput {
        k_fresh: 1, k_running: 0, t: 1, d: D, b: 2,
        ccs_constraint_mle: vec![ccs_constraint_mle.clone()],
        norm_mle: vec![norm_mle.clone()],
        eval_k_coeff_mle: vec![],
        eval_a_coeff_mle: vec![],
        eq_point_r: eq_r.clone(),
        eq_challenge_alpha: eq_alpha.clone(),
        gamma: Fp2::from_base(Fp::new(7)),
    };
    let instance_for_sum = build_q(&reduce_input_for_sum);
    let claimed_sum: Fp2 = (0..m).fold(Fp2::ZERO, |acc, x| {
        let mut s = Fp2::ZERO;
        for term in &instance_for_sum.terms {
            let mut prod = term.coeff;
            for factor in &term.factors {
                prod = prod.mul(factor.vals[x]);
            }
            s = s.add(prod);
        }
        acc.add(s)
    });

    let reduce_input = CcsReduceInput {
        k_fresh: 1, k_running: 0, t: 1, d: D, b: 2,
        ccs_constraint_mle: vec![ccs_constraint_mle],
        norm_mle: vec![norm_mle],
        eval_k_coeff_mle: vec![],
        eval_a_coeff_mle: vec![],
        eq_point_r: eq_r,
        eq_challenge_alpha: eq_alpha,
        gamma: Fp2::from_base(Fp::new(7)),
    };

    // Witness: exactly nL = D field elements -> 1 ring element.
    let witness_flat: Vec<Fp> = (0..n_l).map(|i| Fp::new((i % 5) as u64)).collect();
    let witness_ring = pack_f(&witness_flat); // length 1

    let kappa = 4;
    let seed = [0u8; 32];
    let ajtai = AjtaiParams::setup(kappa, witness_ring.len(), seed);

    let start_rss = rss_kb();
    let t0 = Instant::now();
    let commitment = ajtai.commit(&witness_ring);
    report("commit", start_rss, t0);

    let claim = CcsEvalClaim {
        commitment: commitment.clone(),
        public_input: vec![],
        point: vec![Fp2::ONE; ell],
        y: sahyadri_dhara::ring::RingElemK::ZERO,
        y_rel: vec![sahyadri_dhara::ring::RingElemK::ZERO],
        witness: witness_ring.clone(),
    };

    // Pad: m x nF identity-padded, matching Definition 21.
    let pad: Vec<Vec<Fp>> = (0..m)
        .map(|i| {
            let mut row = vec![Fp::ZERO; n_f];
            if i < n_f {
                row[i] = Fp::ONE;
            }
            row
        })
        .collect();
    let structure = CcsStructure { matrices: vec![vec![vec![Fp::ZERO; n_f]; m]] };

    // k=4 (B=16) was far too small for post-RLC ring-multiplication
    // growth; k=16 (B=65536) is a conservative placeholder until real
    // parameters are picked via the lattice estimator per Section 8.
    let params = FoldParams { b: 2, k: 16, ajtai };

    let t1 = Instant::now();
    let start_rss2 = rss_kb();
    let output = fold_step(&structure, &pad, reduce_input, claimed_sum, &[claim], &params)
        .expect("fold_step failed");
    report("fold_step (prove)", start_rss2, t1);

    println!("fold produced {} output claims (m={m}, ell={ell}, npad={npad})", output.claims.len());
}
