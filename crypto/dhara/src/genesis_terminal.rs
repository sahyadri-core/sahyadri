use crate::commit::AjtaiParams;
use crate::decomp_reduce::{eq_evals_for_sumcheck, CollapsedSparseCcs};
use crate::embed::pack_f;
use crate::field::{Fp, Fp2};
use crate::fold::{FoldParams, FreshInstance, PublicEvalClaim};
use crate::ivc::{
    eval_comb_public, hash_commitment, hash_public_acc, hash_public_evals, prove_ivc_batch_fs,
    rlc_reduce_public, verify_ivc_batch_bound_fs, IvcAccumulator, IvcStepProof, PublicAccumulator,
};
use crate::merkle::Digest;
use crate::params::{AJTAI_SEED, DEFAULT_KAPPA, DECOMP_K, NORM_B};
use crate::pof::augmented_circuit::{
    compute_pp_digest, AugmentedBlockWitness, AugmentedCircuit, IvcStateTuple, RealFoldWitness,
    AUG_DECOMP_K, AUG_EVAL_RINGS, AUG_FOLD_CLAIMS, AUG_MAX_BATCH, AUG_PUBLIC_INPUT_LEN,
    AUG_SUMCHECK_ELL,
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

const GENESIS_TERMINAL_MAGIC: [u8; 4] = *b"DHGT";
const GENESIS_TERMINAL_VERSION: u8 = 1;

pub fn build_real_batch_fold_witness(
    kappa: usize,
    prev_fresh_comms: &[Vec<RingElem>],
    prev_prev_acc: Option<&PublicAccumulator>,
    prev_proof: &IvcStepProof,
) -> RealFoldWitness {
    let p_cnt = prev_fresh_comms.len();
    assert!(p_cnt > 0 && p_cnt <= AUG_MAX_BATCH);
    let has_prev_acc = prev_prev_acc.is_some();

    let mut fresh_comm_digests = [[Fp::ZERO; 4]; AUG_MAX_BATCH];
    for i in 0..p_cnt {
        fresh_comm_digests[i] = hash_commitment(&prev_fresh_comms[i]);
    }
    let prev_acc_digest = prev_prev_acc.map(hash_public_acc).unwrap_or([Fp::ZERO; 4]);
    let eval_claims_digest = hash_public_evals(&prev_proof.eval_claims);

    let mut sp = Poseidon2Sponge::new(DOMAIN_IVC_INIT);
    sp.absorb_fp(Fp::new(AUG_SUMCHECK_ELL as u64));
    sp.absorb_fp(Fp::new(p_cnt as u64));
    for dig in &fresh_comm_digests {
        sp.absorb_slice(dig);
    }
    sp.absorb_fp(Fp::new(has_prev_acc as u64));
    sp.absorb_slice(&prev_acc_digest);

    for _ in 0..AUG_SUMCHECK_ELL {
        let _ = sp.challenge_fp2();
    }
    let gamma = sp.challenge_fp2();

    let (prev_point, init_sum, ec_val) = match prev_prev_acc {
        Some(prev) => {
            let mut pp = [Fp2::ZERO; AUG_SUMCHECK_ELL];
            pp.copy_from_slice(&prev.point);
            let isum = eval_comb_public(&prev.claims, gamma, 4);
            let ecv = eval_comb_public(&prev_proof.eval_claims[p_cnt..], gamma, 4);
            (pp, isum, ecv)
        }
        None => ([Fp2::ZERO; AUG_SUMCHECK_ELL], Fp2::ZERO, Fp2::ZERO),
    };

    let mut rounds = [[Fp2::ZERO; 9]; AUG_SUMCHECK_ELL];
    for (j, r) in prev_proof.sumcheck_rounds.iter().enumerate() {
        sp.absorb_fp(Fp::new(DOMAIN_SUMCHECK_ROUND));
        sp.absorb_fp(Fp::new(j as u64));
        for x in 0..9 {
            rounds[j][x] = r[x];
            sp.absorb_fp2(r[x]);
        }
        let _ = sp.challenge_fp2();
    }

    sp.absorb_slice(&eval_claims_digest);
    let mut rhos = Vec::with_capacity(AUG_FOLD_CLAIMS);
    for i in 0..AUG_FOLD_CLAIMS {
        let r = sp.challenge_ring_b2();
        let active = if i < AUG_MAX_BATCH {
            i < p_cnt
        } else {
            has_prev_acc
        };
        rhos.push(if active { r } else { RingElem::ZERO });
    }

    let mut comm_claims = vec![vec![RingElem::ZERO; AUG_FOLD_CLAIMS]; kappa];
    let mut comm_decomps = vec![vec![RingElem::ZERO; AUG_DECOMP_K]; kappa];
    let mut eval_claims = vec![vec![RingElemK::ZERO; AUG_FOLD_CLAIMS]; AUG_EVAL_RINGS];
    let mut eval_decomps = vec![vec![RingElemK::ZERO; AUG_DECOMP_K]; AUG_EVAL_RINGS];

    for i in 0..p_cnt {
        let c = &prev_proof.eval_claims[i];
        for m in 0..kappa {
            comm_claims[m][i] = c.commitment[m];
        }
        eval_claims[0][i] = c.y;
        for m in 0..4 {
            eval_claims[1 + m][i] = c.y_rel[m];
        }
    }
    if has_prev_acc {
        for (j, c) in prev_proof.eval_claims[p_cnt..].iter().enumerate() {
            let slot = AUG_MAX_BATCH + j;
            for m in 0..kappa {
                comm_claims[m][slot] = c.commitment[m];
            }
            eval_claims[0][slot] = c.y;
            for m in 0..4 {
                eval_claims[1 + m][slot] = c.y_rel[m];
            }
        }
    }
    for (d, c) in prev_proof.decomp_claims.iter().enumerate() {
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
        NORM_B,
        eta,
    );

    RealFoldWitness {
        active_fold: true,
        has_prev_acc,
        prev_batch_len: p_cnt,
        fresh_comm_digests,
        eval_claims_digest,
        prev_point,
        init_sum,
        ec_val,
        rounds,
        comm_claims,
        comm_decomps,
        eval_claims,
        eval_decomps,
        q_batched,
    }
}

pub struct GenesisTerminal {
    pub pub_inputs_batch: Vec<[Fp; AUG_PUBLIC_INPUT_LEN]>,
    pub final_priv_comms: Vec<Vec<RingElem>>,
    pub prev_public_acc: Option<PublicAccumulator>,
    pub final_step_proof: IvcStepProof,
    pub public_acc: PublicAccumulator,
    pub decider_witness: Vec<RingElem>,
}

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
        let b: [u8; 2] = self.read_bytes(2)?.try_into().unwrap();
        Ok(i16::from_le_bytes(b))
    }
    fn read_u32(&mut self) -> Result<u32, &'static str> {
        let b: [u8; 4] = self.read_bytes(4)?.try_into().unwrap();
        Ok(u32::from_le_bytes(b))
    }
    fn read_u64(&mut self) -> Result<u64, &'static str> {
        let b: [u8; 8] = self.read_bytes(8)?.try_into().unwrap();
        Ok(u64::from_le_bytes(b))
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
        let comm_len = self.read_u32()? as usize;
        if comm_len > 64 {
            return Err("invalid commitment len");
        }
        let mut commitment = Vec::with_capacity(comm_len);
        for _ in 0..comm_len {
            commitment.push(self.read_ring()?);
        }
        let pt_len = self.read_u32()? as usize;
        if pt_len > 32 {
            return Err("invalid point len");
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
            return Err("invalid acc point len");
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
}

pub fn encode_genesis_terminal(term: &GenesisTerminal) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(1024 * 1024);
    out.extend_from_slice(&GENESIS_TERMINAL_MAGIC);
    out.push(GENESIS_TERMINAL_VERSION);

    push_u32(&mut out, term.pub_inputs_batch.len() as u32);
    for pi in &term.pub_inputs_batch {
        for &x in pi {
            push_u64(&mut out, x.0);
        }
    }

    push_u32(&mut out, term.final_priv_comms.len() as u32);
    for pc in &term.final_priv_comms {
        push_u32(&mut out, pc.len() as u32);
        for r in pc {
            push_ring(&mut out, r);
        }
    }

    match &term.prev_public_acc {
        Some(prev) => {
            out.push(1);
            push_pub_acc(&mut out, prev);
        }
        None => out.push(0),
    }

    push_u32(&mut out, term.final_step_proof.sumcheck_rounds.len() as u32);
    for r in &term.final_step_proof.sumcheck_rounds {
        push_u32(&mut out, r.len() as u32);
        for &e in r {
            push_fp2(&mut out, e);
        }
    }
    push_u32(&mut out, term.final_step_proof.eval_claims.len() as u32);
    for c in &term.final_step_proof.eval_claims {
        push_eval_claim(&mut out, c);
    }
    push_u32(&mut out, term.final_step_proof.decomp_claims.len() as u32);
    for c in &term.final_step_proof.decomp_claims {
        push_eval_claim(&mut out, c);
    }

    push_pub_acc(&mut out, &term.public_acc);

    push_u32(&mut out, term.decider_witness.len() as u32);
    for elem in &term.decider_witness {
        for &c in &elem.coeffs {
            let s = c.to_signed_repr();
            if s < i16::MIN as i128 || s > i16::MAX as i128 {
                return Err("decider coeff overflows i16");
            }
            out.extend_from_slice(&(s as i16).to_le_bytes());
        }
    }

    Ok(out)
}

pub fn decode_genesis_terminal(bytes: &[u8]) -> Result<GenesisTerminal, &'static str> {
    let mut cur = Cursor { buf: bytes, pos: 0 };
    if cur.read_bytes(4)? != GENESIS_TERMINAL_MAGIC {
        return Err("invalid genesis terminal magic");
    }
    if cur.read_u8()? != GENESIS_TERMINAL_VERSION {
        return Err("unsupported genesis terminal version");
    }

    let b_len = cur.read_u32()? as usize;
    if b_len == 0 || b_len > AUG_MAX_BATCH {
        return Err("invalid batch length");
    }
    let mut pub_inputs_batch = Vec::with_capacity(b_len);
    for _ in 0..b_len {
        let mut pi = [Fp::ZERO; AUG_PUBLIC_INPUT_LEN];
        for slot in &mut pi {
            *slot = cur.read_fp()?;
        }
        pub_inputs_batch.push(pi);
    }

    let pc_batch_len = cur.read_u32()? as usize;
    if pc_batch_len != b_len {
        return Err("priv_comm batch length mismatch");
    }
    let mut final_priv_comms = Vec::with_capacity(pc_batch_len);
    for _ in 0..pc_batch_len {
        let k = cur.read_u32()? as usize;
        if k > 64 {
            return Err("invalid kappa");
        }
        let mut pc = Vec::with_capacity(k);
        for _ in 0..k {
            pc.push(cur.read_ring()?);
        }
        final_priv_comms.push(pc);
    }

    let has_prev = cur.read_u8()?;
    let prev_public_acc = match has_prev {
        0 => None,
        1 => Some(cur.read_pub_acc()?),
        _ => return Err("invalid prev_acc flag"),
    };

    let n_rounds = cur.read_u32()? as usize;
    if n_rounds > 32 {
        return Err("invalid round count");
    }
    let mut sumcheck_rounds = Vec::with_capacity(n_rounds);
    for _ in 0..n_rounds {
        let r_len = cur.read_u32()? as usize;
        if r_len > 16 {
            return Err("invalid round poly degree");
        }
        let mut r = Vec::with_capacity(r_len);
        for _ in 0..r_len {
            r.push(cur.read_fp2()?);
        }
        sumcheck_rounds.push(r);
    }

    let n_eval = cur.read_u32()? as usize;
    if n_eval > 64 {
        return Err("invalid eval claims count");
    }
    let mut eval_claims = Vec::with_capacity(n_eval);
    for _ in 0..n_eval {
        eval_claims.push(cur.read_eval_claim()?);
    }

    let n_dec = cur.read_u32()? as usize;
    if n_dec > 64 {
        return Err("invalid decomp claims count");
    }
    let mut decomp_claims = Vec::with_capacity(n_dec);
    for _ in 0..n_dec {
        decomp_claims.push(cur.read_eval_claim()?);
    }

    let public_acc = cur.read_pub_acc()?;

    let n_r = cur.read_u32()? as usize;
    if n_r > 65_536 {
        return Err("invalid decider witness len");
    }
    let mut decider_witness = Vec::with_capacity(n_r);
    for _ in 0..n_r {
        let mut coeffs = [Fp::ZERO; D];
        for c in &mut coeffs {
            *c = Fp::from_signed(cur.read_i16()? as i128);
        }
        decider_witness.push(RingElem { coeffs });
    }

    if cur.pos != bytes.len() {
        return Err("trailing bytes in genesis terminal");
    }

    Ok(GenesisTerminal {
        pub_inputs_batch,
        final_priv_comms,
        prev_public_acc,
        final_step_proof: IvcStepProof {
            sumcheck_rounds,
            eval_claims,
            decomp_claims,
        },
        public_acc,
        decider_witness,
    })
}

fn genesis_terminal_transcript(
    pub_inputs_batch: &[[Fp; AUG_PUBLIC_INPUT_LEN]],
    public_acc: &PublicAccumulator,
) -> Transcript {
    let mut t = Transcript::new_domain(DOMAIN_TERMINAL);
    t.absorb_fp(Fp::new(pub_inputs_batch.len() as u64));
    for pi in pub_inputs_batch {
        for &x in pi {
            t.absorb_fp(x);
        }
    }
    let acc_dig = hash_public_acc(public_acc);
    for d in acc_dig {
        t.absorb_fp(d);
    }
    t
}

pub struct GenesisProver {
    pub kappa: usize,
    pub circuit: AugmentedCircuit,
    pub n_f: usize,
    pub m_pow2: usize,
    pub params: FoldParams,
    pub col0: Vec<RingElem>,
    pub pp_digest: Digest,
    pub acc: Option<IvcAccumulator>,
    last_prev_pub: Option<PublicAccumulator>,
    last_fresh_comms: Vec<Vec<RingElem>>,
    last_priv_comms: Vec<Vec<RingElem>>,
    last_proof: Option<IvcStepProof>,
    last_pub_inputs: Vec<[Fp; AUG_PUBLIC_INPUT_LEN]>,
}

impl GenesisProver {
    pub fn new() -> Self {
        Self::with_kappa(DEFAULT_KAPPA)
    }

    pub fn with_kappa(kappa: usize) -> Self {
        let circuit = AugmentedCircuit::compile_with_kappa(kappa);
        let n_r = (circuit.ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = circuit.ccs.m.max(n_f).next_power_of_two();
        let ajtai = AjtaiParams::setup(kappa, n_r, AJTAI_SEED);
        let col0 = ajtai.col0();
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        let params = FoldParams {
            b: NORM_B,
            k: DECOMP_K,
            ajtai,
        };
        Self {
            kappa,
            circuit,
            n_f,
            m_pow2,
            params,
            col0,
            pp_digest,
            acc: None,
            last_prev_pub: None,
            last_fresh_comms: Vec::new(),
            last_priv_comms: Vec::new(),
            last_proof: None,
            last_pub_inputs: Vec::new(),
        }
    }

    pub fn current_acc_digest(&self) -> Digest {
        self.acc
            .as_ref()
            .map(|a| hash_public_acc(&PublicAccumulator::from_prover(a)))
            .unwrap_or([Fp::ZERO; 4])
    }

    pub fn prove_step(&mut self, witness: &mut AugmentedBlockWitness) -> Result<(), &'static str> {
        self.prove_batch(std::slice::from_mut(witness))
    }

    /// Parallel DAG batch prover (`1 <= batch.len() <= 4`):
    /// Builds real `V_fold` witness once for the round, synthesizes & commits all blocks in parallel,
    /// and folds the entire batch in a single Sumcheck + Decomposition step.
    pub fn prove_batch(
        &mut self,
        batch: &mut [AugmentedBlockWitness],
    ) -> Result<(), &'static str> {
        if batch.is_empty() || batch.len() > AUG_MAX_BATCH {
            return Err("invalid batch size");
        }

        let round_fold_witness = if let Some(ref last_proof) = self.last_proof {
            build_real_batch_fold_witness(
                self.kappa,
                &self.last_fresh_comms,
                self.last_prev_pub.as_ref(),
                last_proof,
            )
        } else {
            RealFoldWitness::empty(self.kappa)
        };
        let round_acc_digest = self.current_acc_digest();

        for i in 0..batch.len() {
            if i == 0 {
                batch[i].prev_fold = round_fold_witness.clone();
            } else {
                batch[i].prev_fold = RealFoldWitness::empty(self.kappa);
                batch[i].prev_state = batch[i - 1].new_state.clone();
                batch[i].prev_ivc_hash = batch[i - 1].new_ivc_hash;
            }
            batch[i].new_state.acc_digest = round_acc_digest;
            batch[i].new_ivc_hash = batch[i].new_state.hash();
        }

        let circuit = &self.circuit;
        let n_f = self.n_f;
        let ajtai = &self.params.ajtai;
        let col0 = &self.col0;

        let prepared: Result<Vec<([Fp; AUG_PUBLIC_INPUT_LEN], Vec<RingElem>, FreshInstance)>, &'static str> = batch
            .par_iter()
            .map(|w| {
                let mut z_flat = circuit.synthesize(w);
                z_flat.resize(n_f, Fp::ZERO);
                let z_ring = pack_f(&z_flat);
                let pub_in = w.public_inputs();
                let priv_comm = ajtai.commit_private_len(&z_ring, AUG_PUBLIC_INPUT_LEN);
                let full_comm = AjtaiParams::combine_public_commitment(col0, &pub_in, &priv_comm)?;
                Ok((
                    pub_in,
                    priv_comm,
                    FreshInstance {
                        commitment: full_comm,
                        public_input: vec![],
                        witness: z_ring,
                    },
                ))
            })
            .collect();
        let prepared = prepared?;

        let mut pub_inputs_batch = Vec::with_capacity(prepared.len());
        let mut priv_comms = Vec::with_capacity(prepared.len());
        let mut fresh_comms = Vec::with_capacity(prepared.len());
        let mut fresh_instances = Vec::with_capacity(prepared.len());
        for (pi, pc, fi) in prepared {
            pub_inputs_batch.push(pi);
            priv_comms.push(pc);
            fresh_comms.push(fi.commitment.clone());
            fresh_instances.push(fi);
        }

        let prev_pub = self.acc.as_ref().map(PublicAccumulator::from_prover);
        let (proof, next_acc) = prove_ivc_batch_fs(
            &self.circuit.ccs,
            self.n_f,
            &fresh_instances,
            self.acc.as_ref(),
            &self.params,
        )?;

        self.last_prev_pub = prev_pub;
        self.last_fresh_comms = fresh_comms;
        self.last_priv_comms = priv_comms;
        self.last_proof = Some(proof);
        self.last_pub_inputs = pub_inputs_batch;
        self.acc = Some(next_acc);
        Ok(())
    }

    pub fn export_terminal(&self) -> Result<GenesisTerminal, &'static str> {
        let acc = self.acc.as_ref().ok_or("no active accumulator")?;
        if self.last_pub_inputs.is_empty() {
            return Err("no active public inputs");
        }
        let final_step_proof = self.last_proof.as_ref().ok_or("no final proof")?;
        let cloned_proof = IvcStepProof {
            sumcheck_rounds: final_step_proof.sumcheck_rounds.clone(),
            eval_claims: final_step_proof.eval_claims.clone(),
            decomp_claims: final_step_proof.decomp_claims.clone(),
        };

        let public_acc = PublicAccumulator::from_prover(acc);
        let mut t = genesis_terminal_transcript(&self.last_pub_inputs, &public_acc);
        let rlc_challenges: Vec<RingElem> = (0..acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let combined = rlc_reduce(&acc.claims, &rlc_challenges);
        for elem in &combined.witness {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("terminal witness norm exceeded");
                }
            }
        }

        Ok(GenesisTerminal {
            pub_inputs_batch: self.last_pub_inputs.clone(),
            final_priv_comms: self.last_priv_comms.clone(),
            prev_public_acc: self.last_prev_pub.clone(),
            final_step_proof: cloned_proof,
            public_acc,
            decider_witness: combined.witness,
        })
    }
}

pub struct GenesisTerminalVerifier {
    pub kappa: usize,
    pub circuit: AugmentedCircuit,
    pub n_f: usize,
    pub n_r: usize,
    pub m_pow2: usize,
    pub ajtai: AjtaiParams,
    pub col0: Vec<RingElem>,
    pub pp_digest: Digest,
}

impl GenesisTerminalVerifier {
    pub fn new() -> Self {
        Self::with_kappa(DEFAULT_KAPPA)
    }

    pub fn with_kappa(kappa: usize) -> Self {
        let circuit = AugmentedCircuit::compile_with_kappa(kappa);
        let n_r = (circuit.ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = circuit.ccs.m.max(n_f).next_power_of_two();
        let ajtai = AjtaiParams::setup(kappa, n_r, AJTAI_SEED);
        let col0 = ajtai.col0();
        let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);
        Self {
            kappa,
            circuit,
            n_f,
            n_r,
            m_pow2,
            ajtai,
            col0,
            pp_digest,
        }
    }

    pub fn verify(
        &self,
        expected_genesis_hash: Digest,
        expected_genesis_root: Digest,
        term: &GenesisTerminal,
    ) -> Result<(), &'static str> {
        let b_len = term.pub_inputs_batch.len();
        if b_len == 0 || b_len > AUG_MAX_BATCH || b_len != term.final_priv_comms.len() {
            return Err("invalid terminal batch length");
        }

        let expected_prev_acc_dig = match &term.prev_public_acc {
            Some(prev) => hash_public_acc(prev),
            None => [Fp::ZERO; 4],
        };

        for (idx, x) in term.pub_inputs_batch.iter().enumerate() {
            if x[0] != Fp::ONE {
                return Err("invalid ONE constant in public inputs");
            }
            if x[1..5] != self.pp_digest {
                return Err("public parameter digest mismatch");
            }
            if x[5..9] != expected_genesis_hash {
                return Err("genesis hash mismatch");
            }
            if x[9..13] != expected_genesis_root {
                return Err("genesis root mismatch");
            }
            let step_count = x[33].0;
            if step_count == 0 {
                return Err("step_count must be >= 1");
            }
            if x[41..45] != expected_prev_acc_dig {
                return Err("accumulator digest mismatch with in-circuit public input");
            }
            if idx == 0 && step_count == 1 && term.prev_public_acc.is_some() {
                return Err("base step cannot have previous accumulator");
            }
            if idx > 0 {
                let prev_x = &term.pub_inputs_batch[idx - 1];
                if x[13..17] != prev_x[17..21] {
                    return Err("intra-batch ivc_hash chain broken");
                }
                if step_count != prev_x[33].0 + 1 {
                    return Err("intra-batch step_count not contiguous");
                }
            }

            let tuple = IvcStateTuple {
                pp_digest: self.pp_digest,
                genesis_hash: expected_genesis_hash,
                genesis_root: expected_genesis_root,
                tip_block_hash: x[21..25].try_into().unwrap(),
                state_root: x[25..29].try_into().unwrap(),
                dag_root: x[29..33].try_into().unwrap(),
                step_count,
                daa_score: x[34].0,
                blue_work: x[35].0,
                acc_digest: x[41..45].try_into().unwrap(),
            };
            if tuple.hash() != x[17..21] {
                return Err("new_ivc_hash mismatch");
            }
        }

        let pi_slices: Vec<&[Fp]> = term.pub_inputs_batch.iter().map(|x| &x[..]).collect();
        let folded_acc = verify_ivc_batch_bound_fs(
            &term.final_step_proof,
            &pi_slices,
            &term.final_priv_comms,
            &self.col0,
            term.prev_public_acc.as_ref(),
            self.m_pow2,
            NORM_B,
            DECOMP_K,
        )?;
        if folded_acc.point != term.public_acc.point
            || folded_acc.claims.len() != term.public_acc.claims.len()
        {
            return Err("folded accumulator mismatch");
        }
        for (a, b) in folded_acc.claims.iter().zip(term.public_acc.claims.iter()) {
            if a.commitment != b.commitment || a.y != b.y || a.y_rel != b.y_rel {
                return Err("folded accumulator claim mismatch");
            }
        }

        if term.decider_witness.len() != self.n_r {
            return Err("decider witness length mismatch");
        }
        for elem in &term.decider_witness {
            for &c in &elem.coeffs {
                if c.to_signed_repr().abs() > TERMINAL_NORM_BOUND as i128 {
                    return Err("decider witness norm exceeded");
                }
            }
        }
        let mut t = genesis_terminal_transcript(&term.pub_inputs_batch, &term.public_acc);
        let rlc_challenges: Vec<RingElem> = (0..term.public_acc.claims.len())
            .map(|_| t.challenge_ring(2))
            .collect();
        let combined_pub = rlc_reduce_public(&term.public_acc.claims, &rlc_challenges);

        if self.ajtai.commit(&term.decider_witness) != combined_pub.commitment {
            return Err("terminal Ajtai commitment mismatch");
        }
        let eq_vals = eq_evals_for_sumcheck(&term.public_acc.point);
        let collapsed = CollapsedSparseCcs::build(&self.circuit.ccs, self.n_f, &eq_vals);
        let (y, y_rel) = collapsed.eval(&term.decider_witness);
        if y != combined_pub.y || y_rel != combined_pub.y_rel {
            return Err("terminal CCS evaluation mismatch");
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::merkle::{hash_account_state, IndexedMerkleTree};
    use crate::pof::circuit::PofAccountTransition;
    use crate::pof::consensus_gadget::{
        asert_compute_target_native, hash_block_header_native, sahyadrix_pow_finalize_native,
        DagMerkleTree, DAG_TREE_DEPTH,
    };
    use crate::pof::poseidon2_gadget::check_ccs_satisfied;
    use crate::poseidon2::WIDTH_12;
    use std::time::Instant;

    fn make_step_witness(
        prover: &GenesisProver,
        imt: &mut IndexedMerkleTree,
        dag: &mut DagMerkleTree,
        genesis_hash: Digest,
        genesis_root: Digest,
        prev_state: &IvcStateTuple,
        prev_ivc_hash: Digest,
        s: u64,
    ) -> AugmentedBlockWitness {
        let anchor_target = 1u64 << 40;
        let anchor_time = 1_700_000_000u64;
        let anchor_daa = 0u64;

        let idx = (s as u32) * 3;
        let sc = [s as u8; 32];
        let sibs = imt.prove(idx);
        let new_leaf = hash_account_state(500, s, 0, &sc);
        let new_state_root = imt.update(idx, new_leaf);

        let timestamp = anchor_time + s * 2;
        let mtp = timestamp - 1;
        let daa_score = s;
        let (expected_target, _, _, _, _) =
            asert_compute_target_native(anchor_target, anchor_time, anchor_daa, timestamp, daa_score);

        let mut pow_pre = [Fp::ZERO; WIDTH_12];
        for i in 0..WIDTH_12 {
            pow_pre[i] = Fp::new(s * 100 + (i as u64));
        }
        let mut nonce_try = 0u64;
        loop {
            pow_pre[0] = Fp::new(s * 1000 + nonce_try);
            if sahyadrix_pow_finalize_native(&pow_pre)[3] < expected_target {
                break;
            }
            nonce_try += 1;
        }
        let pow_target = [u64::MAX >> 2, u64::MAX >> 2, u64::MAX >> 2, expected_target];

        let sp_idx = (s - 1) as u32;
        let sp_sibs = dag.prove(sp_idx);
        let nl_idx = s as u32;
        let nl_sibs = dag.prove(nl_idx);
        let block_work = 1000u64;
        let new_bw = prev_state.blue_work + block_work;

        let new_blk_hash = hash_block_header_native(
            &prev_state.tip_block_hash,
            &[Fp::ZERO; 4],
            &new_state_root,
            timestamp,
            daa_score,
            expected_target,
            nonce_try,
            new_bw,
        );
        let new_dag_root = dag.update(nl_idx, new_blk_hash);

        let new_state = IvcStateTuple {
            pp_digest: prover.pp_digest,
            genesis_hash,
            genesis_root,
            tip_block_hash: new_blk_hash,
            state_root: new_state_root,
            dag_root: new_dag_root,
            step_count: s,
            daa_score,
            blue_work: new_bw,
            acc_digest: [Fp::ZERO; 4],
        };
        let new_ivc_hash = new_state.hash();

        AugmentedBlockWitness {
            pp_digest: prover.pp_digest,
            genesis_hash,
            genesis_root,
            prev_state: prev_state.clone(),
            new_state,
            prev_ivc_hash,
            new_ivc_hash,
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
            pow_target,
            anchor_target,
            anchor_time,
            anchor_daa,
            timestamp,
            median_time_past: mtp,
            nonce: nonce_try,
            block_work,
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
            prev_fold: RealFoldWitness::empty(prover.kappa),
        }
    }

    #[test]
    fn test_stage5_all_12_adversarial_vectors_and_cold_terminal() {
        let t_setup = Instant::now();
        let mut prover = GenesisProver::with_kappa(4);
        let verifier = GenesisTerminalVerifier::with_kappa(4);
        println!(
            "[BATCHED REAL V_FOLD] Augmented F' (kappa=4): rows(m)={}, vars(n)={}, m_pow2={} (ell={}) | setup={:.1}ms",
            prover.circuit.ccs.m,
            prover.circuit.ccs.n,
            prover.m_pow2,
            prover.m_pow2.trailing_zeros(),
            t_setup.elapsed().as_secs_f64() * 1000.0
        );

        let mut imt = IndexedMerkleTree::new();
        let gen_root = imt.root();
        let gen_hash = [Fp::new(101), Fp::new(202), Fp::new(303), Fp::new(404)];
        let mut dag = DagMerkleTree::new();
        dag.update(0, gen_hash);

        let mut prev_state = IvcStateTuple {
            pp_digest: prover.pp_digest,
            genesis_hash: gen_hash,
            genesis_root: gen_root,
            tip_block_hash: gen_hash,
            state_root: gen_root,
            dag_root: dag.root(),
            step_count: 0,
            daa_score: 0,
            blue_work: 0,
            acc_digest: [Fp::ZERO; 4],
        };
        let mut prev_ivc_hash = [Fp::ZERO; 4];
        let mut saved: Vec<AugmentedBlockWitness> = Vec::new();

        // T1: Base step (step 1)
        let mut w1 = make_step_witness(&prover, &mut imt, &mut dag, gen_hash, gen_root, &prev_state, prev_ivc_hash, 1);
        prover.prove_step(&mut w1).expect("T1 prove_step failed");
        let term1 = prover.export_terminal().expect("T1 export failed");
        verifier.verify(gen_hash, gen_root, &term1).expect("T1 verify failed");
        prev_state = w1.new_state.clone();
        prev_ivc_hash = w1.new_ivc_hash;
        saved.push(w1);

        // T2: Multi-step real recursion + binary wire codec roundtrip & tamper check
        for s in 2..=3u64 {
            let mut ws = make_step_witness(&prover, &mut imt, &mut dag, gen_hash, gen_root, &prev_state, prev_ivc_hash, s);
            prover.prove_step(&mut ws).expect("T2 prove_step failed");
            prev_state = ws.new_state.clone();
            prev_ivc_hash = ws.new_ivc_hash;
            saved.push(ws);
        }
        let term3 = prover.export_terminal().expect("T2 export failed");
        let wire = encode_genesis_terminal(&term3).expect("encode failed");
        let decoded = decode_genesis_terminal(&wire).expect("decode failed");
        verifier.verify(gen_hash, gen_root, &decoded).expect("decoded verify failed");
        let mut bad_wire = wire.clone();
        let mid = bad_wire.len() / 2;
        bad_wire[mid] ^= 0x01;
        let bad_res = decode_genesis_terminal(&bad_wire).and_then(|t| verifier.verify(gen_hash, gen_root, &t));
        assert!(bad_res.is_err(), "tampered wire accepted");
        println!("[WIRE CODEC PASS] roundtrip verified, size={:.1}KB, 1-bit flip rejected", wire.len() as f64 / 1024.0);

        // T3..T12
        let mut bad_gen = gen_root;
        bad_gen[0] = bad_gen[0].add(Fp::ONE);
        assert!(verifier.verify(gen_hash, bad_gen, &term3).is_err(), "T3");

        let mut w_t4 = saved[2].clone();
        w_t4.prev_state.acc_digest[0] = w_t4.prev_state.acc_digest[0].add(Fp::ONE);
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t4)).is_err(), "T4a");
        let mut term_t4 = prover.export_terminal().unwrap();
        term_t4.prev_public_acc.as_mut().unwrap().point[0].c0 =
            term_t4.prev_public_acc.as_ref().unwrap().point[0].c0.add(Fp::ONE);
        assert!(verifier.verify(gen_hash, gen_root, &term_t4).is_err(), "T4b");

        let mut w_t5 = saved[2].clone();
        w_t5.new_state.step_count = 50;
        w_t5.new_ivc_hash = w_t5.new_state.hash();
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t5)).is_err(), "T5");

        let mut term_t6 = prover.export_terminal().unwrap();
        term_t6.pub_inputs_batch[0][25] = term_t6.pub_inputs_batch[0][25].add(Fp::ONE);
        assert!(verifier.verify(gen_hash, gen_root, &term_t6).is_err(), "T6");

        let mut w_t7 = saved[2].clone();
        w_t7.transition.new_balance += 1000;
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t7)).is_err(), "T7");

        let mut w_t8 = saved[2].clone();
        w_t8.pow_target[3] += 500;
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t8)).is_err(), "T8");

        let mut w_t9 = saved[2].clone();
        w_t9.prev_state.tip_block_hash[0] = w_t9.prev_state.tip_block_hash[0].add(Fp::ONE);
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t9)).is_err(), "T9");

        let mut w_t10 = saved[2].clone();
        w_t10.prev_fold.rounds[2][0].c0 = w_t10.prev_fold.rounds[2][0].c0.add(Fp::ONE);
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t10)).is_err(), "T10");

        let mut w_t11 = saved[2].clone();
        w_t11.prev_fold.rounds[5][4].c1 = w_t11.prev_fold.rounds[5][4].c1.add(Fp::ONE);
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t11)).is_err(), "T11");

        let mut w_t12 = saved[2].clone();
        w_t12.prev_state = saved[0].prev_state.clone();
        w_t12.prev_ivc_hash = saved[0].prev_ivc_hash;
        assert!(check_ccs_satisfied(&prover.circuit.ccs, &prover.circuit.synthesize(&w_t12)).is_err(), "T12");

        // Parallel batch=4 round on top of existing chain (blocks 4..7) + wire roundtrip verify
        let mut batch4 = Vec::with_capacity(4);
        for s in 4..=7u64 {
            let ws = make_step_witness(&prover, &mut imt, &mut dag, gen_hash, gen_root, &prev_state, prev_ivc_hash, s);
            prev_state = ws.new_state.clone();
            prev_ivc_hash = ws.new_ivc_hash;
            batch4.push(ws);
        }
        let tb = Instant::now();
        prover.prove_batch(&mut batch4).expect("batch=4 prove failed");
        let term_b = prover.export_terminal().expect("batch=4 export failed");
        let wire_b = encode_genesis_terminal(&term_b).expect("batch=4 encode failed");
        let dec_b = decode_genesis_terminal(&wire_b).expect("batch=4 decode failed");
        verifier.verify(gen_hash, gen_root, &dec_b).expect("batch=4 verify failed");
        println!(
            "[BATCH=4 PASS] 4 blocks folded in {:.1}ms ({:.1}ms/blk) | wire={:.1}KB | ALL T1..T12 VERIFIED",
            tb.elapsed().as_secs_f64() * 1000.0,
            tb.elapsed().as_secs_f64() * 250.0,
            wire_b.len() as f64 / 1024.0
        );
    }
}
