// fold.rs
// fold_step := Pi_DEC . Pi_RLC . Pi_CCS, composed with a single shared
// Fiat-Shamir transcript so sum-check challenges and RLC challenges both
// derive from the same running hash state.

use crate::ccs_reduce::{build_q, CcsReduceInput, CcsStructure};
use crate::commit::AjtaiParams;
use crate::decomp_reduce::{decomp_reduce_prove, decomp_reduce_verify, DecompOutput};
use crate::field::Fp;
use crate::rlc_reduce::{rlc_reduce, CcsEvalClaim};
use crate::ring::RingElem;
use crate::sumcheck::{interpolate, verify_round, SumCheckInstance};
use crate::transcript::Transcript;

pub struct FoldParams {
    pub b: u64,
    pub k: usize,
    pub ajtai: AjtaiParams,
}

fn run_sumcheck(
    mut instance: SumCheckInstance,
    mut claimed_sum: crate::field::Fp2,
    transcript: &mut Transcript,
) -> (Vec<crate::field::Fp2>, crate::field::Fp2) {
    let mut challenges = Vec::with_capacity(instance.ell);
    for round in 0..instance.ell {
        let remaining = instance.ell - round;
        let evals = instance.round_evals(remaining);
        verify_round(claimed_sum, &evals).expect("sum-check round failed");

        for e in &evals {
            transcript.absorb_fp2(*e);
        }
        let r = transcript.challenge_fp2();

        claimed_sum = interpolate(&evals, r);
        instance.fold_round(r);
        challenges.push(r);
    }
    (challenges, claimed_sum)
}

/// One full folding step. Returns the k new running claims at norm bound b.
pub fn fold_step(
    structure: &CcsStructure,
    pad: &[Vec<Fp>],
    reduce_input: CcsReduceInput,
    claimed_sum: crate::field::Fp2,
    fresh_outputs: &[CcsEvalClaim], // post-CCS-reduce outputs, K+k of them
    params: &FoldParams,
) -> DecompOutput {
    let mut transcript = Transcript::new(b"SALHER_DHARA_FOLD_V1");

    let instance = build_q(&reduce_input);
    let (_point_prime, _final_eval) = run_sumcheck(instance, claimed_sum, &mut transcript);

    let rlc_challenges: Vec<RingElem> = (0..fresh_outputs.len())
        .map(|_| transcript.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(fresh_outputs, &rlc_challenges);

    let output = decomp_reduce_prove(&combined, structure, pad, params.b, params.k, &params.ajtai);

    decomp_reduce_verify(&combined, &output.claims, params.b)
        .expect("decomposition recombination failed");

    output
}
