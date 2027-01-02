use crate::commit::AjtaiParams;
use crate::decomp_reduce::{eq_evals_for_sumcheck, CollapsedSparseCcs};
use crate::embed::pack_f;
use crate::field::{Fp, Fp2};
use crate::fold::{FoldParams, FreshInstance, PublicEvalClaim};
use crate::ivc::{
    hash_commitment_r20, hash_public_acc_r20, hash_public_evals_r20_fixed_cfg,
    prove_ivc_batch_r20_cfg, rlc_reduce_public, verify_ivc_batch_bound_r20_cfg, IvcAccumulator,
    IvcStepProof, PublicAccumulator, IVC_FAST_MAX_BATCH,
};
use crate::merkle::Digest;
use crate::params::{AJTAI_SEED, EPOCH_DECOMP_K, EPOCH_NORM_B};
use crate::pof::augmented_circuit::compute_pp_digest;
use crate::pof::block_circuit::{
    BlockCircuit, BlockStepWitness, BLOCK_PUBLIC_INPUT_LEN, BLOCK_SUMCHECK_ELL,
};
use crate::pof::epoch_circuit::{
    EpochCircuit, EpochFoldWitness, EpochStateTuple, EpochStepWitness, EPOCH_EVAL_RINGS,
    EPOCH_FOLD_CLAIMS, EPOCH_MAX_BATCH, EPOCH_PUBLIC_INPUT_LEN,
};
use crate::pof::ivc_verifier_gadget::compute_batched_quotient_mixed;
use crate::poseidon2_sponge::{
    Poseidon2Sponge, DOMAIN_EVAL_CLAIMS, DOMAIN_IVC_INIT, DOMAIN_SUMCHECK_ROUND, DOMAIN_TERMINAL,
};
use crate::ring::{RingElem, RingElemK, D};
use crate::rlc_reduce::rlc_reduce;
use crate::terminal::TERMINAL_NORM_BOUND;
use crate::transcript::Transcript;
use rayon::prelude::*;
use std::sync::{mpsc, Arc, RwLock};
use std::thread::{self, JoinHandle};

const EPOCH_TERMINAL_MAGIC: [u8; 4] = *b"DHET";
const EPOCH_TERMINAL_VERSION: u8 = 1;

pub fn build_epoch_fold_witness(
    kappa: usize,
    fresh_comms: &[Vec<RingElem>],
    prev_block_acc: Option<&PublicAccumulator>,
    block_proof: &IvcStepProof,
) -> EpochFoldWitness {
    let p_cnt = fresh_comms.len();
    assert!(p_cnt > 0 && p_cnt <= EPOCH_MAX_BATCH);
    let has_prev = prev_block_acc.is_some();

    let mut sp = Poseidon2Sponge::new(DOMAIN_IVC_INIT);
    sp.absorb_fp(Fp::new(BLOCK_SUMCHECK_ELL as u64));
    sp.absorb_fp(Fp::new(p_cnt as u64));
    for i in 0..EPOCH_MAX_BATCH {
        if i < p_cnt {
            sp.absorb_slice(&hash_commitment_r20(&fresh_comms[i]));
        } else {
            sp.absorb_slice(&[Fp::ZERO; 4]);
        }
    }
    sp.absorb_fp(Fp::new(has_prev as u64));
    let prev_acc_dig = prev_block_acc.map(hash_public_acc_r20).unwrap_or([Fp::ZERO; 4]);
    sp.absorb_slice(&prev_acc_dig);

    for _ in 0..BLOCK_SUMCHECK_ELL {
        let _ = sp.challenge_fp2();
    }
    let _gamma = sp.challenge_fp2();

    let mut prev_point = [Fp2::ZERO; BLOCK_SUMCHECK_ELL];
    let mut prev_acc_evals = vec![vec![RingElemK::ZERO; EPOCH_DECOMP_K]; EPOCH_EVAL_RINGS];
    if let Some(prev) = prev_block_acc {
        prev_point.copy_from_slice(&prev.point);
        for (i, c) in prev.claims.iter().enumerate() {
            prev_acc_evals[0][i] = c.y;
            for m in 0..4 {
                prev_acc_evals[1 + m][i] = c.y_rel[m];
            }
        }
    }

    let mut rounds = [[Fp2::ZERO; 9]; BLOCK_SUMCHECK_ELL];
    for (j, r) in block_proof.sumcheck_rounds.iter().enumerate() {
        sp.absorb_fp(Fp::new(DOMAIN_SUMCHECK_ROUND));
        sp.absorb_fp(Fp::new(j as u64));
        for x in 0..9 {
            rounds[j][x] = r[x];
            sp.absorb_fp2(r[x]);
        }
        let _ = sp.challenge_fp2();
    }

    let ev_dig = hash_public_evals_r20_fixed_cfg(&block_proof.eval_claims, p_cnt, has_prev, EPOCH_DECOMP_K, EPOCH_MAX_BATCH);
    sp.absorb_slice(&ev_dig);

    let mut rhos = Vec::with_capacity(EPOCH_FOLD_CLAIMS);
    for i in 0..EPOCH_FOLD_CLAIMS {
        let r = sp.challenge_ring_b2();
        let active = if i < EPOCH_MAX_BATCH {
            i < p_cnt
        } else {
            has_prev
        };
        rhos.push(if active { r } else { RingElem::ZERO });
    }

    let mut comm_claims = vec![vec![RingElem::ZERO; EPOCH_FOLD_CLAIMS]; kappa];
    let mut comm_decomps = vec![vec![RingElem::ZERO; EPOCH_DECOMP_K]; kappa];
    let mut eval_claims = vec![vec![RingElemK::ZERO; EPOCH_FOLD_CLAIMS]; EPOCH_EVAL_RINGS];
    let mut eval_decomps = vec![vec![RingElemK::ZERO; EPOCH_DECOMP_K]; EPOCH_EVAL_RINGS];

    for i in 0..p_cnt {
        let c = &block_proof.eval_claims[i];
        for m in 0..kappa {
            comm_claims[m][i] = c.commitment[m];
        }
        eval_claims[0][i] = c.y;
        for m in 0..4 {
            eval_claims[1 + m][i] = c.y_rel[m];
        }
    }
    if has_prev {
        for (j, c) in block_proof.eval_claims[p_cnt..].iter().enumerate() {
            let slot = EPOCH_MAX_BATCH + j;
            for m in 0..kappa {
                comm_claims[m][slot] = c.commitment[m];
            }
            eval_claims[0][slot] = c.y;
            for m in 0..4 {
                eval_claims[1 + m][slot] = c.y_rel[m];
            }
        }
    }
    for (d, c) in block_proof.decomp_claims.iter().enumerate() {
        for m in 0..kappa {
            comm_decomps[m][d] = c.commitment[m];
        }
        eval_decomps[0][d] = c.y;
        for m in 0..4 {
            eval_decomps[1 + m][d] = c.y_rel[m];
        }
    }

    sp.absorb_fp(Fp::new(DOMAIN_EVAL_CLAIMS));
    let eta = sp.challenge_fp2();
    let q_batched = compute_batched_quotient_mixed(
        &rhos,
        &comm_claims,
        &comm_decomps,
        &eval_claims,
        &eval_decomps,
        EPOCH_NORM_B,
        eta,
    );

    EpochFoldWitness {
        has_prev_block_acc: has_prev,
        batch_len: p_cnt,
        prev_point,
        prev_acc_evals,
        rounds,
        comm_claims,
        comm_decomps,
        eval_claims,
        eval_decomps,
        q_batched,
    }
}

#[derive(Clone)]
pub struct EpochTerminal {
    pub epoch_pub_inputs: [Fp; EPOCH_PUBLIC_INPUT_LEN],
    pub epoch_priv_comm: Vec<RingElem>,
    pub prev_epoch_acc: Option<PublicAccumulator>,
    pub epoch_step_proof: IvcStepProof,
    pub epoch_public_acc: PublicAccumulator,
    pub epoch_decider_witness: Vec<RingElem>,
    pub block_public_acc: PublicAccumulator,
    pub block_decider_witness: Vec<RingElem>,
}

fn epoch_terminal_transcript(
    epoch_pub_inputs: &[Fp; EPOCH_PUBLIC_INPUT_LEN],
    epoch_public_acc: &PublicAccumulator,
    block_public_acc: &PublicAccumulator,
) -> Transcript {
    let mut t = Transcript::new_domain(DOMAIN_TERMINAL);
    for &x in epoch_pub_inputs {
        t.absorb_fp(x);
    }
    for d in hash_public_acc_r20(epoch_public_acc) {
        t.absorb_fp(d);
    }
    for d in hash_public_acc_r20(block_public_acc) {
        t.absorb_fp(d);
    }
    t
}

pub struct EpochProver {
    pub kappa: usize,
    pub pp_digest: Digest,
    pub block_circuit: BlockCircuit,
    pub block_params: FoldParams,
    pub block_col0: Vec<RingElem>,
    pub block_acc: Option<IvcAccumulator>,
    last_block_prev_pub: Option<PublicAccumulator>,
    last_block_fresh_comms: Vec<Vec<RingElem>>,
    last_block_proof: Option<IvcStepProof>,
    last_block_tip_hash: Digest,
    last_block_state_root: Digest,
    last_block_dag_root: Digest,
    last_block_step: u64,
    last_block_blue_work: u64,
    genesis_hash: Digest,
    genesis_root: Digest,

    // Cached F_epoch circuit & Ajtai params (one-time startup setup)
    pub epoch_circuit: EpochCircuit,
    pub epoch_params: FoldParams,
    pub epoch_col0: Vec<RingElem>,
    pub epoch_index: u64,
    pub prev_epoch_state: Option<EpochStateTuple>,
    pub prev_epoch_hash: Digest,
    pub epoch_acc: Option<IvcAccumulator>,
    last_epoch_prev_pub: Option<PublicAccumulator>,
    last_epoch_priv_comm: Option<Vec<RingElem>>,
    last_epoch_proof: Option<IvcStepProof>,
    last_epoch_pub_inputs: Option<[Fp; EPOCH_PUBLIC_INPUT_LEN]>,
}

impl EpochProver {
    pub fn with_kappa(kappa: usize, genesis_hash: Digest, genesis_root: Digest) -> Self {
        let block_circuit = BlockCircuit::compile();
        let block_ajtai = AjtaiParams::setup(kappa, block_circuit.n_r, AJTAI_SEED);
        let block_col0 = block_ajtai.col0();
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        let block_params = FoldParams {
            b: EPOCH_NORM_B,
            k: EPOCH_DECOMP_K,
            ajtai: block_ajtai,
        };
        let epoch_circuit = EpochCircuit::compile_with_kappa(kappa);
        let epoch_ajtai = AjtaiParams::setup(kappa, epoch_circuit.n_r, AJTAI_SEED);
        let epoch_col0 = epoch_ajtai.col0();
        let epoch_params = FoldParams {
            b: EPOCH_NORM_B,
            k: EPOCH_DECOMP_K,
            ajtai: epoch_ajtai,
        };
        Self {
            kappa,
            pp_digest,
            block_circuit,
            block_params,
            block_col0,
            block_acc: None,
            last_block_prev_pub: None,
            last_block_fresh_comms: Vec::new(),
            last_block_proof: None,
            last_block_tip_hash: genesis_hash,
            last_block_state_root: genesis_root,
            last_block_dag_root: [Fp::ZERO; 4],
            last_block_step: 0,
            last_block_blue_work: 0,
            genesis_hash,
            genesis_root,
            epoch_circuit,
            epoch_params,
            epoch_col0,
            epoch_index: 0,
            prev_epoch_state: None,
            prev_epoch_hash: [Fp::ZERO; 4],
            epoch_acc: None,
            last_epoch_prev_pub: None,
            last_epoch_priv_comm: None,
            last_epoch_proof: None,
            last_epoch_pub_inputs: None,
        }
    }

    /// Fast mid-epoch block prover (`1 <= batch.len() <= 16`, 15+ BPS at kappa=12).
    /// Use `prove_block_batch` (`batch.len() <= 4`) for the final epoch-boundary batch before `seal_epoch()`.
    pub fn prove_block_batch_fast(&mut self, batch: &[BlockStepWitness]) -> Result<(), &'static str> {
        if batch.is_empty() || batch.len() > IVC_FAST_MAX_BATCH {
            return Err("invalid fast block batch size");
        }
        let bc = &self.block_circuit;
        let ajtai = &self.block_params.ajtai;
        let col0 = &self.block_col0;

        let prepared: Result<Vec<(Vec<RingElem>, FreshInstance)>, &'static str> = batch
            .par_iter()
            .map(|w| {
                let mut z_flat = bc.synthesize(w);
                z_flat.resize(bc.n_f, Fp::ZERO);
                let z_ring = pack_f(&z_flat);
                let pub_in = w.public_inputs();
                let priv_comm = ajtai.commit_private_len(&z_ring, BLOCK_PUBLIC_INPUT_LEN);
                let full_comm = AjtaiParams::combine_public_commitment(col0, &pub_in, &priv_comm)?;
                Ok((
                    full_comm.clone(),
                    FreshInstance {
                        commitment: full_comm,
                        public_input: vec![],
                        witness: z_ring,
                    },
                ))
            })
            .collect();
        let prepared = prepared?;

        let mut fresh_comms = Vec::with_capacity(prepared.len());
        let mut fresh_instances = Vec::with_capacity(prepared.len());
        for (fc, fi) in prepared {
            fresh_comms.push(fc);
            fresh_instances.push(fi);
        }

        let prev_pub = self.block_acc.as_ref().map(PublicAccumulator::from_prover);
        let (proof, next_acc) = prove_ivc_batch_r20_cfg(
            &self.block_circuit.ccs,
            self.block_circuit.n_f,
            &fresh_instances,
            self.block_acc.as_ref(),
            &self.block_params,
            IVC_FAST_MAX_BATCH,
        )?;

        let last = batch.last().unwrap();
        self.last_block_prev_pub = prev_pub;
        self.last_block_fresh_comms = fresh_comms;
        self.last_block_proof = Some(proof);
        self.block_acc = Some(next_acc);
        self.last_block_tip_hash = last.new_state.tip_block_hash;
        self.last_block_state_root = last.new_state.state_root;
        self.last_block_dag_root = last.new_state.dag_root;
        self.last_block_step = last.new_state.step_count;
        self.last_block_blue_work = last.new_state.blue_work;
        Ok(())
    }

    pub fn prove_block_batch(&mut self, batch: &[BlockStepWitness]) -> Result<(), &'static str> {
        if batch.is_empty() || batch.len() > EPOCH_MAX_BATCH {
            return Err("invalid block batch size");
        }
        let bc = &self.block_circuit;
        let ajtai = &self.block_params.ajtai;
        let col0 = &self.block_col0;

        let prepared: Result<Vec<(Vec<RingElem>, FreshInstance)>, &'static str> = batch
            .par_iter()
            .map(|w| {
                let mut z_flat = bc.synthesize(w);
                z_flat.resize(bc.n_f, Fp::ZERO);
                let z_ring = pack_f(&z_flat);
                let pub_in = w.public_inputs();
                let priv_comm = ajtai.commit_private_len(&z_ring, BLOCK_PUBLIC_INPUT_LEN);
                let full_comm = AjtaiParams::combine_public_commitment(col0, &pub_in, &priv_comm)?;
                Ok((
                    full_comm.clone(),
                    FreshInstance {
                        commitment: full_comm,
                        public_input: vec![],
                        witness: z_ring,
                    },
                ))
            })
            .collect();
        let prepared = prepared?;

        let mut fresh_comms = Vec::with_capacity(prepared.len());
        let mut fresh_instances = Vec::with_capacity(prepared.len());
        for (fc, fi) in prepared {
            fresh_comms.push(fc);
            fresh_instances.push(fi);
        }

        let prev_pub = self.block_acc.as_ref().map(PublicAccumulator::from_prover);
        let (proof, next_acc) = prove_ivc_batch_r20_cfg(
            &self.block_circuit.ccs,
            self.block_circuit.n_f,
            &fresh_instances,
            self.block_acc.as_ref(),
            &self.block_params,
            EPOCH_MAX_BATCH,
        )?;

        let last = batch.last().unwrap();
        self.last_block_prev_pub = prev_pub;
        self.last_block_fresh_comms = fresh_comms;
        self.last_block_proof = Some(proof);
        self.block_acc = Some(next_acc);
        self.last_block_tip_hash = last.new_state.tip_block_hash;
        self.last_block_state_root = last.new_state.state_root;
        self.last_block_dag_root = last.new_state.dag_root;
        self.last_block_step = last.new_state.step_count;
        self.last_block_blue_work = last.new_state.blue_work;
        Ok(())
    }

    /// Seals an Epoch boundary by running the full Poseidon2-R8-bound `F_epoch` circuit once,
    /// exporting a self-contained `EpochTerminal`, and dropping `F_epoch`'s transient buffers.
    pub fn seal_epoch(&mut self) -> Result<EpochTerminal, &'static str> {
        let block_acc = self.block_acc.as_ref().ok_or("no block accumulator")?;
        let block_proof = self.last_block_proof.as_ref().ok_or("no block proof")?;
        let block_pub_acc = PublicAccumulator::from_prover(block_acc);
        let new_block_acc_dig = hash_public_acc_r20(&block_pub_acc);
        let prev_block_acc_dig = self
            .last_block_prev_pub
            .as_ref()
            .map(hash_public_acc_r20)
            .unwrap_or([Fp::ZERO; 4]);

        self.epoch_index += 1;
        let prev_epoch = self.prev_epoch_state.clone().unwrap_or(EpochStateTuple {
            pp_digest: self.pp_digest,
            genesis_hash: self.genesis_hash,
            genesis_root: self.genesis_root,
            tip_block_hash: self.genesis_hash,
            state_root: self.genesis_root,
            dag_root: [Fp::ZERO; 4],
            epoch_index: 0,
            tip_step_count: 0,
            blue_work: 0,
            block_acc_digest: [Fp::ZERO; 4],
        });
        let new_epoch = EpochStateTuple {
            pp_digest: self.pp_digest,
            genesis_hash: self.genesis_hash,
            genesis_root: self.genesis_root,
            tip_block_hash: self.last_block_tip_hash,
            state_root: self.last_block_state_root,
            dag_root: self.last_block_dag_root,
            epoch_index: self.epoch_index,
            tip_step_count: self.last_block_step,
            blue_work: self.last_block_blue_work,
            block_acc_digest: new_block_acc_dig,
        };
        let new_epoch_hash = new_epoch.hash();

        let fold = build_epoch_fold_witness(
            self.kappa,
            &self.last_block_fresh_comms,
            self.last_block_prev_pub.as_ref(),
            block_proof,
        );

        let ep_witness = EpochStepWitness {
            pp_digest: self.pp_digest,
            genesis_hash: self.genesis_hash,
            genesis_root: self.genesis_root,
            prev_epoch,
            new_epoch: new_epoch.clone(),
            prev_epoch_hash: self.prev_epoch_hash,
            new_epoch_hash,
            prev_block_acc_digest: prev_block_acc_dig,
            fold,
        };

        let t_syn = std::time::Instant::now();
        let mut z_flat = self.epoch_circuit.synthesize(&ep_witness);
        z_flat.resize(self.epoch_circuit.n_f, Fp::ZERO);
        let z_ring = pack_f(&z_flat);
        drop(z_flat);
        let pub_in = ep_witness.public_inputs();
        drop(ep_witness);
        let priv_comm = self
            .epoch_params
            .ajtai
            .commit_private_len(&z_ring, EPOCH_PUBLIC_INPUT_LEN);
        let full_comm =
            AjtaiParams::combine_public_commitment(&self.epoch_col0, &pub_in, &priv_comm)?;
        let syn_ms = t_syn.elapsed().as_secs_f64() * 1000.0;

        let fresh = FreshInstance {
            commitment: full_comm,
            public_input: vec![],
            witness: z_ring,
        };

        let prev_acc = self.epoch_acc.take();
        let prev_ep_pub = prev_acc.as_ref().map(PublicAccumulator::from_prover);
        let t_fold = std::time::Instant::now();
        let (ep_proof, next_ep_acc) = prove_ivc_batch_r20_cfg(
            &self.epoch_circuit.ccs,
            self.epoch_circuit.n_f,
            std::slice::from_ref(&fresh),
            prev_acc.as_ref(),
            &self.epoch_params,
            1,
        )?;
        drop(prev_acc);
        drop(fresh);
        let fold_ms = t_fold.elapsed().as_secs_f64() * 1000.0;
        let k_run = prev_ep_pub.as_ref().map_or(0, |p| p.claims.len());
        let rss_mb = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok()))
            .unwrap_or(0) as f64 / 1024.0;
        println!(
            "[1B-2 CACHED Epoch {}] k_run={} | synth+commit={:.1}ms | fold_prove={:.1}ms | RSS={:.1}MB",
            self.epoch_index, k_run, syn_ms, fold_ms, rss_mb
        );

        let ep_pub_acc = PublicAccumulator::from_prover(&next_ep_acc);
        let mut t = epoch_terminal_transcript(&pub_in, &ep_pub_acc, &block_pub_acc);
        let ep_rlc: Vec<RingElem> = (0..next_ep_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let blk_rlc: Vec<RingElem> = (0..block_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();

        let ep_combined = rlc_reduce(&next_ep_acc.claims, &ep_rlc);
        let blk_combined = rlc_reduce(&block_acc.claims, &blk_rlc);
        for elem in ep_combined.witness.iter().chain(blk_combined.witness.iter()) {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("epoch terminal witness norm exceeded");
                }
            }
        }

        let cloned_proof = IvcStepProof {
            sumcheck_rounds: ep_proof.sumcheck_rounds.clone(),
            eval_claims: ep_proof.eval_claims.clone(),
            decomp_claims: ep_proof.decomp_claims.clone(),
        };

        self.prev_epoch_state = Some(new_epoch);
        self.prev_epoch_hash = new_epoch_hash;
        self.last_epoch_prev_pub = prev_ep_pub.clone();
        self.last_epoch_priv_comm = Some(priv_comm.clone());
        self.last_epoch_proof = Some(ep_proof);
        self.last_epoch_pub_inputs = Some(pub_in);
        self.epoch_acc = Some(next_ep_acc);

        Ok(EpochTerminal {
            epoch_pub_inputs: pub_in,
            epoch_priv_comm: priv_comm,
            prev_epoch_acc: prev_ep_pub,
            epoch_step_proof: cloned_proof,
            epoch_public_acc: ep_pub_acc,
            epoch_decider_witness: ep_combined.witness,
            block_public_acc: block_pub_acc,
            block_decider_witness: blk_combined.witness,
        })
    }
}

pub struct EpochTerminalVerifier {
    pub kappa: usize,
    pub pp_digest: Digest,
    pub block_circuit: BlockCircuit,
    pub block_ajtai: AjtaiParams,
    pub epoch_circuit: EpochCircuit,
    pub epoch_ajtai: AjtaiParams,
    pub epoch_col0: Vec<RingElem>,
}

impl EpochTerminalVerifier {
    pub fn with_kappa(kappa: usize) -> Self {
        let ((block_circuit, block_ajtai), (epoch_circuit, epoch_ajtai)) = rayon::join(
            || {
                let bc = BlockCircuit::compile();
                let ba = AjtaiParams::setup(kappa, bc.n_r, AJTAI_SEED);
                (bc, ba)
            },
            || {
                let ec = EpochCircuit::compile_with_kappa(kappa);
                let ea = AjtaiParams::setup(kappa, ec.n_r, AJTAI_SEED);
                (ec, ea)
            },
        );
        let epoch_col0 = epoch_ajtai.col0();
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        Self {
            kappa,
            pp_digest,
            block_circuit,
            block_ajtai,
            epoch_circuit,
            epoch_ajtai,
            epoch_col0,
        }
    }

    pub fn verify(
        &self,
        expected_genesis_hash: Digest,
        expected_genesis_root: Digest,
        term: &EpochTerminal,
    ) -> Result<(), &'static str> {
        let x = &term.epoch_pub_inputs;
        if x[0] != Fp::ONE {
            return Err("invalid ONE constant");
        }
        if x[1..5] != self.pp_digest {
            return Err("pp_digest mismatch");
        }
        if x[5..9] != expected_genesis_hash {
            return Err("genesis_hash mismatch");
        }
        if x[9..13] != expected_genesis_root {
            return Err("genesis_root mismatch");
        }
        let epoch_idx = x[33].0;
        if epoch_idx == 0 {
            return Err("epoch_index must be >= 1");
        }
        if epoch_idx == 1 && term.prev_epoch_acc.is_some() {
            return Err("epoch 1 cannot have prev_epoch_acc");
        }
        if epoch_idx > 1 && term.prev_epoch_acc.is_none() {
            return Err("epoch > 1 missing prev_epoch_acc");
        }

        // Verify block_public_acc digest matches in-circuit Poseidon2-R8 bound x[41..45]
        let blk_acc_dig = hash_public_acc_r20(&term.block_public_acc);
        if x[41..45] != blk_acc_dig {
            return Err("block_public_acc digest mismatch with F_epoch public input");
        }

        // Verify new_epoch_hash
        let tuple = EpochStateTuple {
            pp_digest: self.pp_digest,
            genesis_hash: expected_genesis_hash,
            genesis_root: expected_genesis_root,
            tip_block_hash: x[21..25].try_into().unwrap(),
            state_root: x[25..29].try_into().unwrap(),
            dag_root: x[29..33].try_into().unwrap(),
            epoch_index: epoch_idx,
            tip_step_count: x[34].0,
            blue_work: x[35].0,
            block_acc_digest: blk_acc_dig,
        };
        if tuple.hash() != x[17..21] {
            return Err("new_epoch_hash mismatch");
        }

        // Verify F_epoch folding step binds all 45 public inputs via epoch_col0
        let pi_slice = [&x[..]];
        let priv_slice = [term.epoch_priv_comm.clone()];
        let folded_ep = verify_ivc_batch_bound_r20_cfg(
            &term.epoch_step_proof,
            &pi_slice,
            &priv_slice,
            &self.epoch_col0,
            term.prev_epoch_acc.as_ref(),
            self.epoch_circuit.m_pow2,
            EPOCH_NORM_B,
            EPOCH_DECOMP_K,
            1,
        )?;
        if folded_ep.point != term.epoch_public_acc.point
            || folded_ep.claims.len() != term.epoch_public_acc.claims.len()
        {
            return Err("folded epoch accumulator mismatch");
        }
        for (a, b) in folded_ep.claims.iter().zip(term.epoch_public_acc.claims.iter()) {
            if a.commitment != b.commitment || a.y != b.y || a.y_rel != b.y_rel {
                return Err("folded epoch claim mismatch");
            }
        }

        // Decider checks for BOTH epoch_public_acc (F_epoch) and block_public_acc (F_block)
        if term.epoch_decider_witness.len() != self.epoch_circuit.n_r {
            return Err("epoch decider len mismatch");
        }
        if term.block_decider_witness.len() != self.block_circuit.n_r {
            return Err("block decider len mismatch");
        }
        for elem in term
            .epoch_decider_witness
            .iter()
            .chain(term.block_decider_witness.iter())
        {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("decider witness norm exceeded");
                }
            }
        }

        let mut t = epoch_terminal_transcript(x, &term.epoch_public_acc, &term.block_public_acc);
        let ep_rlc: Vec<RingElem> = (0..term.epoch_public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let blk_rlc: Vec<RingElem> = (0..term.block_public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();

        let (ep_res, blk_res) = rayon::join(
            || -> Result<(), &'static str> {
                let ep_comb = rlc_reduce_public(&term.epoch_public_acc.claims, &ep_rlc);
                let (comm_ok, eval_ok) = rayon::join(
                    || self.epoch_ajtai.commit_small_norm(&term.epoch_decider_witness) == ep_comb.commitment,
                    || {
                        let ep_eq = eq_evals_for_sumcheck(&term.epoch_public_acc.point);
                        let ep_col = CollapsedSparseCcs::build(
                            &self.epoch_circuit.ccs,
                            self.epoch_circuit.n_f,
                            &ep_eq,
                        );
                        let (ey, ey_rel) = ep_col.eval(&term.epoch_decider_witness);
                        ey == ep_comb.y && ey_rel == ep_comb.y_rel
                    },
                );
                if !comm_ok {
                    return Err("epoch decider Ajtai commitment mismatch");
                }
                if !eval_ok {
                    return Err("epoch decider CCS eval mismatch");
                }
                Ok(())
            },
            || -> Result<(), &'static str> {
                let blk_comb = rlc_reduce_public(&term.block_public_acc.claims, &blk_rlc);
                let (comm_ok, eval_ok) = rayon::join(
                    || self.block_ajtai.commit_small_norm(&term.block_decider_witness) == blk_comb.commitment,
                    || {
                        let blk_eq = eq_evals_for_sumcheck(&term.block_public_acc.point);
                        let blk_col = CollapsedSparseCcs::build(
                            &self.block_circuit.ccs,
                            self.block_circuit.n_f,
                            &blk_eq,
                        );
                        let (by, by_rel) = blk_col.eval(&term.block_decider_witness);
                        by == blk_comb.y && by_rel == blk_comb.y_rel
                    },
                );
                if !comm_ok {
                    return Err("block decider Ajtai commitment mismatch");
                }
                if !eval_ok {
                    return Err("block decider CCS eval mismatch");
                }
                Ok(())
            },
        );
        ep_res?;
        blk_res?;

        Ok(())
    }
}



#[inline]
fn light_join<A, B, RA, RB>(a: A, b: B) -> (RA, RB)
where
    A: FnOnce() -> RA + Send,
    B: FnOnce() -> RB + Send,
    RA: Send,
    RB: Send,
{
    #[cfg(not(target_arch = "wasm32"))]
    {
        rayon::join(a, b)
    }
    #[cfg(target_arch = "wasm32")]
    {
        (a(), b())
    }
}

/// Lightweight `sahyadri-light` Verifier (zero stored Ajtai matrices, streaming SHAKE256 commit).
/// Skips `AjtaiParams::setup()` completely for fast cold-init and low mobile/WASM RAM.
pub struct LightEpochVerifier {
    pub kappa: usize,
    pub pp_digest: Digest,
    pub block_circuit: BlockCircuit,
    pub epoch_circuit: EpochCircuit,
    pub epoch_col0: Vec<RingElem>,
}

impl LightEpochVerifier {
    pub fn with_kappa(kappa: usize) -> Self {
        let (block_circuit, epoch_circuit) =
            light_join(BlockCircuit::compile, || EpochCircuit::compile_with_kappa(kappa));
        let epoch_col0 = AjtaiParams::setup_col0(kappa, epoch_circuit.n_r, AJTAI_SEED);
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        Self {
            kappa,
            pp_digest,
            block_circuit,
            epoch_circuit,
            epoch_col0,
        }
    }

    pub fn verify(
        &self,
        expected_genesis_hash: Digest,
        expected_genesis_root: Digest,
        term: &EpochTerminal,
    ) -> Result<(), &'static str> {
        let x = &term.epoch_pub_inputs;
        if x[0] != Fp::ONE {
            return Err("invalid ONE constant");
        }
        if x[1..5] != self.pp_digest {
            return Err("pp_digest mismatch");
        }
        if x[5..9] != expected_genesis_hash {
            return Err("genesis_hash mismatch");
        }
        if x[9..13] != expected_genesis_root {
            return Err("genesis_root mismatch");
        }
        let epoch_idx = x[33].0;
        if epoch_idx == 0 {
            return Err("epoch_index must be >= 1");
        }
        if epoch_idx == 1 && term.prev_epoch_acc.is_some() {
            return Err("epoch 1 cannot have prev_epoch_acc");
        }
        if epoch_idx > 1 && term.prev_epoch_acc.is_none() {
            return Err("epoch > 1 missing prev_epoch_acc");
        }

        let blk_acc_dig = hash_public_acc_r20(&term.block_public_acc);
        if x[41..45] != blk_acc_dig {
            return Err("block_public_acc digest mismatch with F_epoch public input");
        }

        let tuple = EpochStateTuple {
            pp_digest: self.pp_digest,
            genesis_hash: expected_genesis_hash,
            genesis_root: expected_genesis_root,
            tip_block_hash: x[21..25].try_into().unwrap(),
            state_root: x[25..29].try_into().unwrap(),
            dag_root: x[29..33].try_into().unwrap(),
            epoch_index: epoch_idx,
            tip_step_count: x[34].0,
            blue_work: x[35].0,
            block_acc_digest: blk_acc_dig,
        };
        if tuple.hash() != x[17..21] {
            return Err("new_epoch_hash mismatch");
        }

        let pi_slice = [&x[..]];
        let priv_slice = [term.epoch_priv_comm.clone()];
        let folded_ep = verify_ivc_batch_bound_r20_cfg(
            &term.epoch_step_proof,
            &pi_slice,
            &priv_slice,
            &self.epoch_col0,
            term.prev_epoch_acc.as_ref(),
            self.epoch_circuit.m_pow2,
            EPOCH_NORM_B,
            EPOCH_DECOMP_K,
            1,
        )?;
        if folded_ep.point != term.epoch_public_acc.point
            || folded_ep.claims.len() != term.epoch_public_acc.claims.len()
        {
            return Err("folded epoch accumulator mismatch");
        }
        for (a, b) in folded_ep.claims.iter().zip(term.epoch_public_acc.claims.iter()) {
            if a.commitment != b.commitment || a.y != b.y || a.y_rel != b.y_rel {
                return Err("folded epoch claim mismatch");
            }
        }

        if term.epoch_decider_witness.len() != self.epoch_circuit.n_r {
            return Err("epoch decider len mismatch");
        }
        if term.block_decider_witness.len() != self.block_circuit.n_r {
            return Err("block decider len mismatch");
        }
        for elem in term
            .epoch_decider_witness
            .iter()
            .chain(term.block_decider_witness.iter())
        {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("decider witness norm exceeded");
                }
            }
        }

        let mut t = epoch_terminal_transcript(x, &term.epoch_public_acc, &term.block_public_acc);
        let ep_rlc: Vec<RingElem> = (0..term.epoch_public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let blk_rlc: Vec<RingElem> = (0..term.block_public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();

        let (ep_res, blk_res) = light_join(
            || -> Result<(), &'static str> {
                let ep_comb = rlc_reduce_public(&term.epoch_public_acc.claims, &ep_rlc);
                let (comm_ok, eval_ok) = light_join(
                    || {
                        AjtaiParams::commit_streaming_small_norm(
                            self.kappa,
                            self.epoch_circuit.n_r,
                            AJTAI_SEED,
                            &term.epoch_decider_witness,
                        ) == ep_comb.commitment
                    },
                    || {
                        let ep_eq = eq_evals_for_sumcheck(&term.epoch_public_acc.point);
                        let ep_col = CollapsedSparseCcs::build(
                            &self.epoch_circuit.ccs,
                            self.epoch_circuit.n_f,
                            &ep_eq,
                        );
                        let (ey, ey_rel) = ep_col.eval(&term.epoch_decider_witness);
                        ey == ep_comb.y && ey_rel == ep_comb.y_rel
                    },
                );
                if !comm_ok {
                    return Err("epoch decider Ajtai commitment mismatch");
                }
                if !eval_ok {
                    return Err("epoch decider CCS eval mismatch");
                }
                Ok(())
            },
            || -> Result<(), &'static str> {
                let blk_comb = rlc_reduce_public(&term.block_public_acc.claims, &blk_rlc);
                let (comm_ok, eval_ok) = light_join(
                    || {
                        AjtaiParams::commit_streaming_small_norm(
                            self.kappa,
                            self.block_circuit.n_r,
                            AJTAI_SEED,
                            &term.block_decider_witness,
                        ) == blk_comb.commitment
                    },
                    || {
                        let blk_eq = eq_evals_for_sumcheck(&term.block_public_acc.point);
                        let blk_col = CollapsedSparseCcs::build(
                            &self.block_circuit.ccs,
                            self.block_circuit.n_f,
                            &blk_eq,
                        );
                        let (by, by_rel) = blk_col.eval(&term.block_decider_witness);
                        by == blk_comb.y && by_rel == blk_comb.y_rel
                    },
                );
                if !comm_ok {
                    return Err("block decider Ajtai commitment mismatch");
                }
                if !eval_ok {
                    return Err("block decider CCS eval mismatch");
                }
                Ok(())
            },
        );
        ep_res?;
        blk_res?;
        Ok(())
    }
}

/// Non-blocking Async Background Epoch Prover Worker.
/// Consensus/miner thread calls `submit_block()` with 0 ms stall; blocks buffer during epoch sealing.
enum WorkerMsg {
    Block(BlockStepWitness),
    FlushAndSeal,
    Shutdown,
}

pub struct AsyncEpochWorker {
    tx: mpsc::SyncSender<WorkerMsg>,
    latest_terminal: Arc<RwLock<Option<EpochTerminal>>>,
    handle: Option<JoinHandle<()>>,
}

impl AsyncEpochWorker {
    pub fn spawn(
        kappa: usize,
        genesis_hash: Digest,
        genesis_root: Digest,
        epoch_len_blocks: u64,
        channel_cap: usize,
    ) -> Self {
        let (tx, rx) = mpsc::sync_channel::<WorkerMsg>(channel_cap);
        let latest_terminal = Arc::new(RwLock::new(None));
        let shared = Arc::clone(&latest_terminal);

        let epoch_threads: usize = std::env::var("SAHYADRI_DHARA_EPOCH_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| {
                std::thread::available_parallelism()
                    .map(|n| (n.get() / 2).max(1))
                    .unwrap_or(2)
            });
        let epoch_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(epoch_threads)
            .thread_name(|i| format!("dhara-epoch-rayon-{i}"))
            .build()
            .expect("failed to build dedicated DHARA Epoch rayon pool");

        let handle = thread::spawn(move || {
            epoch_pool.install(move || {
            let mut prover = EpochProver::with_kappa(kappa, genesis_hash, genesis_root);
            let mut pending: Vec<BlockStepWitness> = Vec::with_capacity(IVC_FAST_MAX_BATCH);
            let mut blocks_in_epoch = 0u64;

            let drain_batch = |p: &mut EpochProver, buf: &mut Vec<BlockStepWitness>, sealing: bool| {
                if buf.is_empty() {
                    return;
                }
                if !sealing && buf.len() > EPOCH_MAX_BATCH {
                    let _ = p.prove_block_batch_fast(buf);
                } else {
                    for chunk in buf.chunks(EPOCH_MAX_BATCH) {
                        let _ = p.prove_block_batch(chunk);
                    }
                }
                buf.clear();
            };

            while let Ok(msg) = rx.recv() {
                match msg {
                    WorkerMsg::Block(w) => {
                        pending.push(w);
                        blocks_in_epoch += 1;
                        let rem = epoch_len_blocks.saturating_sub(blocks_in_epoch);
                        if blocks_in_epoch >= epoch_len_blocks {
                            drain_batch(&mut prover, &mut pending, true);
                            if let Ok(term) = prover.seal_epoch() {
                                if let Ok(mut guard) = shared.write() {
                                    *guard = Some(term);
                                }
                            }
                            blocks_in_epoch = 0;
                        } else if pending.len() == IVC_FAST_MAX_BATCH || (rem <= EPOCH_MAX_BATCH as u64 && pending.len() >= EPOCH_MAX_BATCH) {
                            drain_batch(&mut prover, &mut pending, false);
                        }
                    }
                    WorkerMsg::FlushAndSeal => {
                        drain_batch(&mut prover, &mut pending, true);
                        if blocks_in_epoch > 0 {
                            if let Ok(term) = prover.seal_epoch() {
                                if let Ok(mut guard) = shared.write() {
                                    *guard = Some(term);
                                }
                            }
                            blocks_in_epoch = 0;
                        }
                    }
                    WorkerMsg::Shutdown => {
                        drain_batch(&mut prover, &mut pending, true);
                        break;
                    }
                }
            }
            });
        });

        Self {
            tx,
            latest_terminal,
            handle: Some(handle),
        }
    }

    /// Non-blocking enqueue from consensus/miner thread (0 ms proving stall).
    pub fn submit_block(&self, w: BlockStepWitness) -> Result<(), &'static str> {
        self.tx
            .try_send(WorkerMsg::Block(w))
            .map_err(|_| "epoch worker channel full or closed")
    }

    pub fn flush_and_seal(&self) {
        let _ = self.tx.send(WorkerMsg::FlushAndSeal);
    }

    pub fn latest_terminal(&self) -> Option<EpochTerminal> {
        self.latest_terminal.read().ok().and_then(|g| g.clone())
    }

    pub fn shutdown(mut self) {
        let _ = self.tx.send(WorkerMsg::Shutdown);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// Binary wire codec for EpochTerminal (DHET magic)
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn push_fp2(out: &mut Vec<u8>, v: Fp2) {
    push_u64(out, v.c0.0);
    push_u64(out, v.c1.0);
}
fn push_ring(out: &mut Vec<u8>, r: &RingElem) {
    for c in &r.coeffs {
        push_u64(out, c.0);
    }
}
fn push_ring_k(out: &mut Vec<u8>, r: &RingElemK) {
    for c in &r.coeffs {
        push_fp2(out, *c);
    }
}
fn push_eval_claim(out: &mut Vec<u8>, c: &PublicEvalClaim) {
    push_u32(out, c.commitment.len() as u32);
    for r in &c.commitment {
        push_ring(out, r);
    }
    push_u32(out, c.point.len() as u32);
    for &p in &c.point {
        push_fp2(out, p);
    }
    push_ring_k(out, &c.y);
    push_u32(out, c.y_rel.len() as u32);
    for yr in &c.y_rel {
        push_ring_k(out, yr);
    }
}
fn push_pub_acc(out: &mut Vec<u8>, acc: &PublicAccumulator) {
    push_u32(out, acc.point.len() as u32);
    for &p in &acc.point {
        push_fp2(out, p);
    }
    push_u32(out, acc.claims.len() as u32);
    for c in &acc.claims {
        push_eval_claim(out, c);
    }
}
fn push_decider(out: &mut Vec<u8>, w: &[RingElem]) -> Result<(), &'static str> {
    push_u32(out, w.len() as u32);
    for elem in w {
        for &c in &elem.coeffs {
            let s = c.to_signed_repr();
            if s < i16::MIN as i128 || s > i16::MAX as i128 {
                return Err("decider coeff overflows i16");
            }
            out.extend_from_slice(&(s as i16).to_le_bytes());
        }
    }
    Ok(())
}

pub fn encode_epoch_terminal(term: &EpochTerminal) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(4 * 1024 * 1024);
    out.extend_from_slice(&EPOCH_TERMINAL_MAGIC);
    out.push(EPOCH_TERMINAL_VERSION);
    for &x in &term.epoch_pub_inputs {
        push_u64(&mut out, x.0);
    }
    push_u32(&mut out, term.epoch_priv_comm.len() as u32);
    for r in &term.epoch_priv_comm {
        push_ring(&mut out, r);
    }
    match &term.prev_epoch_acc {
        Some(p) => {
            out.push(1);
            push_pub_acc(&mut out, p);
        }
        None => out.push(0),
    }
    push_u32(&mut out, term.epoch_step_proof.sumcheck_rounds.len() as u32);
    for r in &term.epoch_step_proof.sumcheck_rounds {
        push_u32(&mut out, r.len() as u32);
        for &e in r {
            push_fp2(&mut out, e);
        }
    }
    push_u32(&mut out, term.epoch_step_proof.eval_claims.len() as u32);
    for c in &term.epoch_step_proof.eval_claims {
        push_eval_claim(&mut out, c);
    }
    push_u32(&mut out, term.epoch_step_proof.decomp_claims.len() as u32);
    for c in &term.epoch_step_proof.decomp_claims {
        push_eval_claim(&mut out, c);
    }
    push_pub_acc(&mut out, &term.epoch_public_acc);
    push_decider(&mut out, &term.epoch_decider_witness)?;
    push_pub_acc(&mut out, &term.block_public_acc);
    push_decider(&mut out, &term.block_decider_witness)?;
    Ok(out)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.pos + n > self.buf.len() {
            return Err("unexpected EOF");
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.read_bytes(1)?[0])
    }
    fn read_i16(&mut self) -> Result<i16, &'static str> {
        Ok(i16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }
    fn read_u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }
    fn read_u64(&mut self) -> Result<u64, &'static str> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }
    fn read_fp(&mut self) -> Result<Fp, &'static str> {
        Ok(Fp::new(self.read_u64()?))
    }
    fn read_fp2(&mut self) -> Result<Fp2, &'static str> {
        Ok(Fp2 {
            c0: self.read_fp()?,
            c1: self.read_fp()?,
        })
    }
    fn read_ring(&mut self) -> Result<RingElem, &'static str> {
        let mut coeffs = [Fp::ZERO; D];
        for c in &mut coeffs {
            *c = self.read_fp()?;
        }
        Ok(RingElem { coeffs })
    }
    fn read_ring_k(&mut self) -> Result<RingElemK, &'static str> {
        let mut coeffs = [Fp2::ZERO; D];
        for c in &mut coeffs {
            *c = self.read_fp2()?;
        }
        Ok(RingElemK { coeffs })
    }
    fn read_eval_claim(&mut self) -> Result<PublicEvalClaim, &'static str> {
        let k = self.read_u32()? as usize;
        if k > 64 {
            return Err("invalid comm len");
        }
        let mut commitment = Vec::with_capacity(k);
        for _ in 0..k {
            commitment.push(self.read_ring()?);
        }
        let pt_len = self.read_u32()? as usize;
        if pt_len > 32 {
            return Err("invalid pt len");
        }
        let mut point = Vec::with_capacity(pt_len);
        for _ in 0..pt_len {
            point.push(self.read_fp2()?);
        }
        let y = self.read_ring_k()?;
        let y_rel_len = self.read_u32()? as usize;
        if y_rel_len > 16 {
            return Err("invalid y_rel len");
        }
        let mut y_rel = Vec::with_capacity(y_rel_len);
        for _ in 0..y_rel_len {
            y_rel.push(self.read_ring_k()?);
        }
        Ok(PublicEvalClaim {
            commitment,
            public_input: Vec::new(),
            point,
            y,
            y_rel,
        })
    }
    fn read_pub_acc(&mut self) -> Result<PublicAccumulator, &'static str> {
        let pt_len = self.read_u32()? as usize;
        if pt_len > 32 {
            return Err("invalid acc pt len");
        }
        let mut point = Vec::with_capacity(pt_len);
        for _ in 0..pt_len {
            point.push(self.read_fp2()?);
        }
        let c_len = self.read_u32()? as usize;
        if c_len > 64 {
            return Err("invalid acc claims len");
        }
        let mut claims = Vec::with_capacity(c_len);
        for _ in 0..c_len {
            claims.push(self.read_eval_claim()?);
        }
        Ok(PublicAccumulator { point, claims })
    }
    fn read_decider(&mut self) -> Result<Vec<RingElem>, &'static str> {
        let n_r = self.read_u32()? as usize;
        if n_r > 131_072 {
            return Err("invalid decider len");
        }
        let mut w = Vec::with_capacity(n_r);
        for _ in 0..n_r {
            let mut coeffs = [Fp::ZERO; D];
            for c in &mut coeffs {
                *c = Fp::from_signed(self.read_i16()? as i128);
            }
            w.push(RingElem { coeffs });
        }
        Ok(w)
    }
}

pub fn decode_epoch_terminal(bytes: &[u8]) -> Result<EpochTerminal, &'static str> {
    let mut cur = Cursor { buf: bytes, pos: 0 };
    if cur.read_bytes(4)? != EPOCH_TERMINAL_MAGIC {
        return Err("invalid DHET magic");
    }
    if cur.read_u8()? != EPOCH_TERMINAL_VERSION {
        return Err("unsupported DHET version");
    }
    let mut epoch_pub_inputs = [Fp::ZERO; EPOCH_PUBLIC_INPUT_LEN];
    for slot in &mut epoch_pub_inputs {
        *slot = cur.read_fp()?;
    }
    let k = cur.read_u32()? as usize;
    if k > 64 {
        return Err("invalid kappa");
    }
    let mut epoch_priv_comm = Vec::with_capacity(k);
    for _ in 0..k {
        epoch_priv_comm.push(cur.read_ring()?);
    }
    let prev_epoch_acc = match cur.read_u8()? {
        0 => None,
        1 => Some(cur.read_pub_acc()?),
        _ => return Err("invalid prev_epoch_acc flag"),
    };
    let n_rounds = cur.read_u32()? as usize;
    if n_rounds > 32 {
        return Err("invalid round count");
    }
    let mut sumcheck_rounds = Vec::with_capacity(n_rounds);
    for _ in 0..n_rounds {
        let r_len = cur.read_u32()? as usize;
        if r_len > 16 {
            return Err("invalid round degree");
        }
        let mut r = Vec::with_capacity(r_len);
        for _ in 0..r_len {
            r.push(cur.read_fp2()?);
        }
        sumcheck_rounds.push(r);
    }
    let n_eval = cur.read_u32()? as usize;
    if n_eval > 64 {
        return Err("invalid eval claims");
    }
    let mut eval_claims = Vec::with_capacity(n_eval);
    for _ in 0..n_eval {
        eval_claims.push(cur.read_eval_claim()?);
    }
    let n_dec = cur.read_u32()? as usize;
    if n_dec > 64 {
        return Err("invalid decomp claims");
    }
    let mut decomp_claims = Vec::with_capacity(n_dec);
    for _ in 0..n_dec {
        decomp_claims.push(cur.read_eval_claim()?);
    }
    let epoch_public_acc = cur.read_pub_acc()?;
    let epoch_decider_witness = cur.read_decider()?;
    let block_public_acc = cur.read_pub_acc()?;
    let block_decider_witness = cur.read_decider()?;
    if cur.pos != bytes.len() {
        return Err("trailing bytes in DHET");
    }
    Ok(EpochTerminal {
        epoch_pub_inputs,
        epoch_priv_comm,
        prev_epoch_acc,
        epoch_step_proof: IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        epoch_public_acc,
        epoch_decider_witness,
        block_public_acc,
        block_decider_witness,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{hash_account_state, IndexedMerkleTree};
    use crate::pof::block_circuit::BlockStateTuple;
    use crate::pof::circuit::PofAccountTransition;
    use crate::pof::consensus_gadget::{
        asert_compute_target_native, hash_block_header_native, sahyadrix_pow_finalize_native,
        DagMerkleTree, DAG_TREE_DEPTH,
    };
    use crate::poseidon2::WIDTH_12;
    use std::time::Instant;

    fn make_block_chain(
        n: u64,
        pp_digest: Digest,
    ) -> (Digest, Digest, Vec<BlockStepWitness>) {
        let mut imt = IndexedMerkleTree::new();
        let gen_root = imt.root();
        let gen_hash = [Fp::new(101), Fp::new(202), Fp::new(303), Fp::new(404)];
        let mut dag = DagMerkleTree::new();
        dag.update(0, gen_hash);

        let anchor_target = 1u64 << 56;
        let anchor_time = 1_700_000_000u64;
        let mut prev_state = BlockStateTuple {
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
        let mut prev_bh = [Fp::ZERO; 4];
        let mut out = Vec::with_capacity(n as usize);

        for s in 1..=n {
            let idx = (s as u32) * 3;
            let sc = [s as u8; 32];
            let sibs = imt.prove(idx);
            let new_state_root = imt.update(idx, hash_account_state(500, s, 0, &sc));

            let timestamp = anchor_time + s * 2;
            let (expected_target, _, _, _, _) =
                asert_compute_target_native(anchor_target, anchor_time, 0, timestamp, s);
            let mut pow_pre = [Fp::ZERO; WIDTH_12];
            for i in 0..WIDTH_12 {
                pow_pre[i] = Fp::new(s * 100 + i as u64);
            }
            let mut nonce = 0u64;
            loop {
                pow_pre[0] = Fp::new(s * 1000 + nonce);
                if sahyadrix_pow_finalize_native(&pow_pre)[3] < expected_target {
                    break;
                }
                nonce += 1;
            }
            let sp_idx = (s - 1) as u32;
            let sp_sibs = dag.prove(sp_idx);
            let nl_idx = s as u32;
            let nl_sibs = dag.prove(nl_idx);
            let new_bw = prev_state.blue_work + 1000;
            let new_tip = hash_block_header_native(
                &prev_state.tip_block_hash,
                &[Fp::ZERO; 4],
                &new_state_root,
                timestamp,
                s,
                expected_target,
                nonce,
                new_bw,
            );
            let new_dag_root = dag.update(nl_idx, new_tip);

            let new_state = BlockStateTuple {
                pp_digest,
                genesis_hash: gen_hash,
                genesis_root: gen_root,
                tip_block_hash: new_tip,
                state_root: new_state_root,
                dag_root: new_dag_root,
                step_count: s,
                daa_score: s,
                blue_work: new_bw,
            };
            let new_bh = new_state.hash();
            out.push(BlockStepWitness {
                pp_digest,
                genesis_hash: gen_hash,
                genesis_root: gen_root,
                prev_state: prev_state.clone(),
                new_state: new_state.clone(),
                prev_block_hash: prev_bh,
                new_block_hash: new_bh,
                supply_delta: 500,
                transition: PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists: false,
                    new_exists: true,
                    old_balance: 0,
                    new_balance: 500,
                    old_saras_index: 0,
                    new_saras_index: s,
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
                selected_parent_idx: sp_idx,
                selected_parent_siblings: sp_sibs,
                selected_parent_blue_work: prev_state.blue_work,
                has_merge_parent: false,
                merge_parent_hash: [Fp::ZERO; 4],
                merge_parent_idx: 0,
                merge_parent_siblings: [[Fp::ZERO; 4]; DAG_TREE_DEPTH],
                merge_parent_blue_work: 0,
                new_leaf_idx: nl_idx,
                new_leaf_siblings: nl_sibs,
            });
            prev_state = new_state;
            prev_bh = new_bh;
        }
        (gen_hash, gen_root, out)
    }

    #[test]
    fn test_step1b2_full_poseidon2_epoch_async_and_dhet_codec() {
        let kappa = 4usize;
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        let (gen_hash, gen_root, blocks) = make_block_chain(12, pp_digest);

        let ep_c = EpochCircuit::compile_with_kappa(kappa);
        println!(
            "[1B-2 MEASURED] Full-Poseidon2 F_epoch (kappa={}): rows(m)={}, vars(n)={}, m_pow2={} (ell={})",
            kappa,
            ep_c.ccs.m,
            ep_c.ccs.n,
            ep_c.m_pow2,
            ep_c.m_pow2.trailing_zeros()
        );
        drop(ep_c);

        // Async worker: 0 ms stall on submit_block, seals Epoch 1 after 4 blocks, Epoch 2 after 8 blocks
        let worker = AsyncEpochWorker::spawn(kappa, gen_hash, gen_root, 4, 32);
        let t_sub = Instant::now();
        for b in blocks {
            worker.submit_block(b).expect("submit failed");
        }
        let sub_ms = t_sub.elapsed().as_secs_f64() * 1000.0;
        println!("[ASYNC WORKER] 12 blocks submitted with {:.3}ms consensus stall", sub_ms);

        // Wait until Epoch 2 terminal is sealed
        let term = loop {
            if let Some(t) = worker.latest_terminal() {
                if t.epoch_pub_inputs[33].0 == 3 {
                    break t;
                }
            }
            thread::sleep(std::time::Duration::from_millis(50));
        };
        worker.shutdown();

        let wire = encode_epoch_terminal(&term).expect("encode DHET failed");
        let decoded = decode_epoch_terminal(&wire).expect("decode DHET failed");

        let verifier = EpochTerminalVerifier::with_kappa(kappa);
        let tv = Instant::now();
        verifier
            .verify(gen_hash, gen_root, &decoded)
            .expect("Epoch 2 cold verify failed");
        println!(
            "[1B-2 PASS] Epoch 3 (12 blocks, full Poseidon2-R8 V_fold) | DHET wire={:.1}KB | COLD_VERIFY={:.2}ms",
            wire.len() as f64 / 1024.0,
            tv.elapsed().as_secs_f64() * 1000.0
        );

        // Tamper checks: 1-bit wire flip + wrong genesis_root + tampered block_public_acc
        let mut bad_wire = wire.clone();
        let mid = bad_wire.len() / 2;
        bad_wire[mid] ^= 0x01;
        let bad_res = decode_epoch_terminal(&bad_wire)
            .and_then(|t| verifier.verify(gen_hash, gen_root, &t));
        assert!(bad_res.is_err(), "1-bit DHET tamper accepted");

        let mut bad_gen = gen_root;
        bad_gen[0] = bad_gen[0].add(Fp::ONE);
        assert!(verifier.verify(gen_hash, bad_gen, &decoded).is_err());

        let mut bad_blk_acc = decoded;
        bad_blk_acc.block_public_acc.point[0].c0 =
            bad_blk_acc.block_public_acc.point[0].c0.add(Fp::ONE);
        assert!(verifier.verify(gen_hash, gen_root, &bad_blk_acc).is_err());
    }
}
