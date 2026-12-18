//! Single-Root Recursive Terminal (`DharaTerminal`) & O(1) History-Independent Decider.
//!
//! Collapses the 32-claim folded `IvcAccumulator` via Fiat-Shamir RLC into a single
//! norm-bounded ring witness (`|coeff| <= TERMINAL_NORM_BOUND`, i16-packed ~60 KB)
//! bound to `(genesis_root, tip_root, block_count, daa_score)`.
//! A cold-syncing node verifies the entire chain's validity in O(1) time (~20-30 ms)
//! and O(1) size (~355 KB) with zero historical replay.

use crate::codec::{decode_accumulator, encode_accumulator};
use crate::commit::AjtaiParams;
use crate::decomp_reduce::{eq_evals_for_sumcheck, CollapsedSparseCcs};
use crate::field::Fp;
use crate::ivc::{rlc_reduce_public, IvcAccumulator, PublicAccumulator};
use crate::merkle::Digest;
use crate::params::{AJTAI_SEED, DEFAULT_KAPPA, DECOMP_K};
use crate::pof::circuit::PofCircuit;
use crate::ring::{RingElem, D};
use crate::rlc_reduce::rlc_reduce;
use crate::transcript::Transcript;

/// Strict mathematical upper bound on RLC-combined witness coefficients:
/// 32 claims * max_ring_mul(2, 2) <= 32 * 432 = 13,824 < 16,384 (fits in i16, tiny vs p = 2^64 - 2^32 + 1).
pub const TERMINAL_NORM_BOUND: i64 = 16_384;

#[derive(Clone)]
pub struct DharaTerminal {
    pub genesis_root: Digest,
    pub tip_root: Digest,
    pub block_count: u64,
    pub daa_score: u64,
    pub max_changes: u32,
    pub public_acc: PublicAccumulator,
    pub decider_witness: Vec<RingElem>,
}

fn terminal_transcript(
    genesis_root: Digest,
    tip_root: Digest,
    block_count: u64,
    daa_score: u64,
    max_changes: u32,
    public_acc: &PublicAccumulator,
) -> Transcript {
    let mut t = Transcript::new(b"SAHYADRI-DHARA-TERMINAL-V1");
    for d in genesis_root.iter().chain(tip_root.iter()) {
        t.absorb_fp(*d);
    }
    t.absorb_fp(Fp::new(block_count));
    t.absorb_fp(Fp::new(daa_score));
    t.absorb_fp(Fp::new(max_changes as u64));
    for &p in &public_acc.point {
        t.absorb_fp2(p);
    }
    for c in &public_acc.claims {
        t.absorb_ring_vec(&c.commitment);
        for x in &c.y.coeffs {
            t.absorb_fp2(*x);
        }
        for yr in &c.y_rel {
            for x in &yr.coeffs {
                t.absorb_fp2(*x);
            }
        }
    }
    t
}

/// Produce an O(1) history-independent `DharaTerminal` from the prover's active `IvcAccumulator`.
pub fn prove_terminal(
    genesis_root: Digest,
    tip_root: Digest,
    block_count: u64,
    daa_score: u64,
    max_changes: usize,
    acc: &IvcAccumulator,
) -> Result<DharaTerminal, &'static str> {
    if acc.claims.len() != DECOMP_K {
        return Err("accumulator claim count mismatch");
    }
    let public_acc = PublicAccumulator::from_prover(acc);
    let mut t = terminal_transcript(
        genesis_root,
        tip_root,
        block_count,
        daa_score,
        max_changes as u32,
        &public_acc,
    );
    let rlc_challenges: Vec<RingElem> = (0..acc.claims.len())
        .map(|_| t.challenge_ring(2))
        .collect();
    let combined = rlc_reduce(&acc.claims, &rlc_challenges);

    for elem in &combined.witness {
        for &c in &elem.coeffs {
            if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                return Err("terminal decider witness exceeds norm bound");
            }
        }
    }

    Ok(DharaTerminal {
        genesis_root,
        tip_root,
        block_count,
        daa_score,
        max_changes: max_changes as u32,
        public_acc,
        decider_witness: combined.witness,
    })
}

/// Compact binary encoding: header + 297 KB PublicAccumulator + i16-packed decider witness (~60 KB).
pub fn encode_terminal(term: &DharaTerminal) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    for d in term.genesis_root.iter().chain(term.tip_root.iter()) {
        out.extend_from_slice(&d.0.to_le_bytes());
    }
    out.extend_from_slice(&term.block_count.to_le_bytes());
    out.extend_from_slice(&term.daa_score.to_le_bytes());
    out.extend_from_slice(&term.max_changes.to_le_bytes());

    let acc_bytes = encode_accumulator(&term.public_acc);
    out.extend_from_slice(&(acc_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&acc_bytes);

    out.extend_from_slice(&(term.decider_witness.len() as u32).to_le_bytes());
    for elem in &term.decider_witness {
        for &c in &elem.coeffs {
            let s = c.to_signed_repr();
            if s.abs() > TERMINAL_NORM_BOUND as i128 {
                return Err("terminal witness coeff out of i16 norm bound");
            }
            out.extend_from_slice(&(s as i16).to_le_bytes());
        }
    }
    Ok(out)
}

pub fn decode_terminal(bytes: &[u8]) -> Result<DharaTerminal, &'static str> {
    let mut pos = 0usize;
    let take = |pos: &mut usize, n: usize| -> Result<&[u8], &'static str> {
        if *pos + n > bytes.len() {
            return Err("unexpected EOF in terminal");
        }
        let s = &bytes[*pos..*pos + n];
        *pos += n;
        Ok(s)
    };

    let mut genesis_root = [Fp::ZERO; 4];
    for slot in &mut genesis_root {
        *slot = Fp::new(u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()));
    }
    let mut tip_root = [Fp::ZERO; 4];
    for slot in &mut tip_root {
        *slot = Fp::new(u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap()));
    }
    let block_count = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
    let daa_score = u64::from_le_bytes(take(&mut pos, 8)?.try_into().unwrap());
    let max_changes = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap());

    let acc_len = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let acc_bytes = take(&mut pos, acc_len)?;
    let public_acc = decode_accumulator(acc_bytes)?;

    let n_r = u32::from_le_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
    let mut decider_witness = Vec::with_capacity(n_r);
    for _ in 0..n_r {
        let mut coeffs = [Fp::ZERO; D];
        for c in &mut coeffs {
            let v = i16::from_le_bytes(take(&mut pos, 2)?.try_into().unwrap()) as i64;
            if v.abs() > TERMINAL_NORM_BOUND {
                return Err("decoded terminal witness exceeds norm bound");
            }
            *c = Fp::from_signed(v as i128);
        }
        decider_witness.push(RingElem { coeffs });
    }
    if pos != bytes.len() {
        return Err("trailing bytes in terminal");
    }

    Ok(DharaTerminal {
        genesis_root,
        tip_root,
        block_count,
        daa_score,
        max_changes,
        public_acc,
        decider_witness,
    })
}

/// Cold-sync O(1) verifier for `DharaTerminal`.
pub struct TerminalVerifier {
    max_changes: usize,
    circuit: PofCircuit,
    n_f: usize,
    n_r: usize,
    ajtai: AjtaiParams,
}

impl TerminalVerifier {
    pub fn new(max_changes: usize) -> Self {
        Self::with_kappa(max_changes, DEFAULT_KAPPA)
    }

    pub fn with_kappa(max_changes: usize, kappa: usize) -> Self {
        let circuit = PofCircuit::compile(max_changes);
        let n_r = (circuit.ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let ajtai = AjtaiParams::setup(kappa, n_r, AJTAI_SEED);
        Self {
            max_changes,
            circuit,
            n_f,
            n_r,
            ajtai,
        }
    }

    /// History-independent O(1) verification:
    /// 1. Norm bound check on decider witness (`|c| <= TERMINAL_NORM_BOUND`)
    /// 2. Re-derive Fiat-Shamir RLC over `(genesis, tip, count, daa, public_acc)`
    /// 3. Ajtai commitment opening check (`A * w == C_combined`)
    /// 4. Sparse CCS evaluation check (`(y, y_rel) == CollapsedSparseCcs(point).eval(w)`)
    pub fn verify_terminal(&self, term: &DharaTerminal) -> Result<(), &'static str> {
        if term.max_changes as usize != self.max_changes {
            return Err("terminal max_changes mismatch");
        }
        if term.public_acc.claims.len() != DECOMP_K {
            return Err("terminal accumulator claim count mismatch");
        }
        if term.decider_witness.len() != self.n_r {
            return Err("terminal witness length mismatch");
        }
        for elem in &term.decider_witness {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("terminal witness norm bound violated");
                }
            }
        }

        let mut t = terminal_transcript(
            term.genesis_root,
            term.tip_root,
            term.block_count,
            term.daa_score,
            term.max_changes,
            &term.public_acc,
        );
        let rlc_challenges: Vec<RingElem> = (0..term.public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let combined_pub = rlc_reduce_public(&term.public_acc.claims, &rlc_challenges);

        // Ajtai commitment check
        let computed_comm = self.ajtai.commit(&term.decider_witness);
        if computed_comm != combined_pub.commitment {
            return Err("terminal Ajtai commitment mismatch");
        }

        // Sparse CCS evaluation check at accumulator point
        let eq_vals = eq_evals_for_sumcheck(&term.public_acc.point);
        let collapsed = CollapsedSparseCcs::build(&self.circuit.ccs, self.n_f, &eq_vals);
        let (y, y_rel) = collapsed.eval(&term.decider_witness);
        if y != combined_pub.y || y_rel != combined_pub.y_rel {
            return Err("terminal CCS evaluation mismatch");
        }

        Ok(())
    }
}
