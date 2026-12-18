use crate::codec::{decode_accumulator, decode_pose_batch_packet, decode_pose_packet, decode_prover_accumulator, encode_accumulator, encode_pose_batch_packet, encode_pose_packet, encode_prover_accumulator};
use crate::ivc::{prove_ivc_batch, verify_ivc_batch_bound};
use crate::terminal::{prove_terminal, DharaTerminal};
use rayon::prelude::*;
use crate::commit::AjtaiParams;
use crate::embed::pack_f;
use crate::field::Fp;
use crate::fold::{FoldParams, FreshInstance};
use crate::ivc::{prove_ivc_step, verify_ivc_step_bound, IvcAccumulator, PublicAccumulator};
use crate::merkle::Digest;
use crate::params::{AJTAI_SEED, DEFAULT_KAPPA, DECOMP_K, NORM_B};
use crate::pof::circuit::{PofBlockWitness, PofCircuit, PUBLIC_INPUT_LEN};
use crate::ring::{RingElem, D};

pub fn header_public_inputs(
    parent_root: Digest,
    new_root: Digest,
    daa_score: u64,
    supply_delta: i64,
) -> [Fp; PUBLIC_INPUT_LEN] {
    [
        Fp::ONE,
        parent_root[0],
        parent_root[1],
        parent_root[2],
        parent_root[3],
        new_root[0],
        new_root[1],
        new_root[2],
        new_root[3],
        Fp::new(daa_score),
        Fp::from_signed(supply_delta as i128),
    ]
}

pub struct PofProver {
    max_changes: usize,
    circuit: PofCircuit,
    n_f: usize,
    params: FoldParams,
    col0: Vec<RingElem>,
    acc: Option<IvcAccumulator>,
}

impl PofProver {
    pub fn new(max_changes: usize) -> Self {
        Self::with_kappa(max_changes, DEFAULT_KAPPA)
    }

    pub fn with_kappa(max_changes: usize, kappa: usize) -> Self {
        let circuit = PofCircuit::compile(max_changes);
        let n_r = (circuit.ccs.n + D - 1) / D;
        let n_f = n_r * D;
        let ajtai = AjtaiParams::setup(kappa, n_r, AJTAI_SEED);
        let col0 = ajtai.col0();
        let params = FoldParams {
            b: NORM_B,
            k: DECOMP_K,
            ajtai,
        };
        Self {
            max_changes,
            circuit,
            n_f,
            params,
            col0,
            acc: None,
        }
    }

    pub fn m_pow2(&self) -> usize {
        self.circuit.ccs.m.max(self.n_f).next_power_of_two()
    }

    pub fn public_accumulator(&self) -> Option<PublicAccumulator> {
        self.acc.as_ref().map(PublicAccumulator::from_prover)
    }

    pub fn export_accumulator(&self) -> Option<Vec<u8>> {
        self.acc.as_ref().map(encode_prover_accumulator)
    }

    pub fn import_accumulator(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        self.acc = Some(decode_prover_accumulator(bytes)?);
        Ok(())
    }

    pub fn prove_block(&mut self, witness: &PofBlockWitness) -> Result<Vec<u8>, &'static str> {
        let mut z_flat = self.circuit.synthesize(witness);
        z_flat.resize(self.n_f, Fp::ZERO);
        let z_ring = pack_f(&z_flat);

        let pub_in = witness.public_inputs();
        let priv_comm = self.params.ajtai.commit_private(&z_ring);
        let full_comm =
            AjtaiParams::combine_public_commitment(&self.col0, &pub_in, &priv_comm)?;

        let fresh = FreshInstance {
            commitment: full_comm,
            public_input: vec![],
            witness: z_ring,
        };

        let (proof, next_acc) = prove_ivc_step(
            &self.circuit.ccs,
            self.n_f,
            &fresh,
            self.acc.as_ref(),
            &self.params,
        )?;
        let bytes = encode_pose_packet(&priv_comm, &proof);
        self.acc = Some(next_acc);
        Ok(bytes)
    }

    /// Parallel DAG multi-instance folding: synthesizes & commits P blocks in parallel,
    /// then folds all P blocks + running accumulator in ONE sumcheck + decomposition pass.
    pub fn prove_parallel_blocks(
        &mut self,
        witnesses: &[PofBlockWitness],
    ) -> Result<Vec<u8>, &'static str> {
        if witnesses.is_empty() {
            return Err("empty witness batch");
        }
        let prepared: Result<Vec<(Vec<RingElem>, FreshInstance)>, &'static str> = witnesses
            .par_iter()
            .map(|w| {
                let mut z_flat = self.circuit.synthesize(w);
                z_flat.resize(self.n_f, Fp::ZERO);
                let z_ring = pack_f(&z_flat);
                let pub_in = w.public_inputs();
                let priv_comm = self.params.ajtai.commit_private(&z_ring);
                let full_comm =
                    AjtaiParams::combine_public_commitment(&self.col0, &pub_in, &priv_comm)?;
                Ok((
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
        let mut priv_comms = Vec::with_capacity(prepared.len());
        let mut fresh_batch = Vec::with_capacity(prepared.len());
        for (pc, fi) in prepared {
            priv_comms.push(pc);
            fresh_batch.push(fi);
        }

        let (proof, next_acc) = prove_ivc_batch(
            &self.circuit.ccs,
            self.n_f,
            &fresh_batch,
            self.acc.as_ref(),
            &self.params,
        )?;
        let bytes = encode_pose_batch_packet(&priv_comms, &proof);
        self.acc = Some(next_acc);
        Ok(bytes)
    }

    /// Export a single-root, history-independent O(1) `DharaTerminal` for cold-sync verification.
    pub fn export_terminal(
        &self,
        genesis_root: Digest,
        tip_root: Digest,
        block_count: u64,
        daa_score: u64,
    ) -> Result<DharaTerminal, &'static str> {
        let acc = self.acc.as_ref().ok_or("no active accumulator")?;
        prove_terminal(
            genesis_root,
            tip_root,
            block_count,
            daa_score,
            self.max_changes,
            acc,
        )
    }
}

pub struct PofVerifier {
    m_pow2: usize,
    ell: usize,
    kappa: usize,
    col0: Vec<RingElem>,
    acc: Option<PublicAccumulator>,
}

impl PofVerifier {
    pub fn new(max_changes: usize) -> Self {
        Self::with_kappa(max_changes, DEFAULT_KAPPA)
    }

    pub fn with_kappa(max_changes: usize, kappa: usize) -> Self {
        let (m, n) = {
            let c = PofCircuit::compile(max_changes);
            (c.ccs.m, c.ccs.n)
        };
        let n_r = (n + D - 1) / D;
        let n_f = n_r * D;
        let m_pow2 = m.max(n_f).next_power_of_two();
        let ell = m_pow2.trailing_zeros() as usize;
        let col0 = AjtaiParams::setup_col0(kappa, n_r, AJTAI_SEED);
        Self {
            m_pow2,
            ell,
            kappa,
            col0,
            acc: None,
        }
    }

    pub fn accumulator(&self) -> Option<&PublicAccumulator> {
        self.acc.as_ref()
    }

    pub fn load_accumulator(&mut self, acc: PublicAccumulator) {
        self.acc = Some(acc);
    }

    pub fn set_accumulator(&mut self, acc: Option<PublicAccumulator>) {
        self.acc = acc;
    }

    pub fn export_accumulator(&self) -> Option<Vec<u8>> {
        self.acc.as_ref().map(encode_accumulator)
    }

    pub fn import_accumulator(&mut self, bytes: &[u8]) -> Result<(), &'static str> {
        self.acc = Some(decode_accumulator(bytes)?);
        Ok(())
    }

    pub fn verify_block(
        &mut self,
        parent_root: Digest,
        new_root: Digest,
        daa_score: u64,
        supply_delta: i64,
        packet_bytes: &[u8],
    ) -> Result<(), &'static str> {
        let pub_in = header_public_inputs(parent_root, new_root, daa_score, supply_delta);
        let (priv_comm, proof) = decode_pose_packet(
            packet_bytes,
            &pub_in,
            &self.col0,
            self.acc.as_ref(),
            self.ell,
            self.kappa,
            DECOMP_K,
        )?;
        let next_acc = verify_ivc_step_bound(
            &proof,
            &pub_in,
            &priv_comm,
            &self.col0,
            self.acc.as_ref(),
            self.m_pow2,
            NORM_B,
            DECOMP_K,
        )?;
        self.acc = Some(next_acc);
        Ok(())
    }

    pub fn verify_parallel_blocks(
        &mut self,
        headers: &[(Digest, Digest, u64, i64)],
        packet_bytes: &[u8],
    ) -> Result<(), &'static str> {
        let pub_inputs: Vec<[Fp; PUBLIC_INPUT_LEN]> = headers
            .iter()
            .map(|&(p, n, daa, delta)| header_public_inputs(p, n, daa, delta))
            .collect();
        let (priv_comms, proof) = decode_pose_batch_packet(
            packet_bytes,
            &pub_inputs,
            &self.col0,
            self.acc.as_ref(),
            self.ell,
            self.kappa,
            DECOMP_K,
        )?;
        let next_acc = verify_ivc_batch_bound(
            &proof,
            &pub_inputs,
            &priv_comms,
            &self.col0,
            self.acc.as_ref(),
            self.m_pow2,
            NORM_B,
            DECOMP_K,
        )?;
        self.acc = Some(next_acc);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{decode_accumulator, encode_accumulator};
    use crate::merkle::{hash_account_state, IndexedMerkleTree};
    use crate::pof::circuit::PofAccountTransition;

    #[test]
    fn test_setup_col0_matches_full_setup() {
        let full = AjtaiParams::setup(DEFAULT_KAPPA, 16, AJTAI_SEED);
        let fast = AjtaiParams::setup_col0(DEFAULT_KAPPA, 16, AJTAI_SEED);
        assert_eq!(full.col0(), fast);
    }

    #[test]
    fn test_pose_engine_wire_roundtrip_and_tamper() {
        let mut prover = PofProver::new(2);
        let mut verifier = PofVerifier::new(2);
        let mut tree = IndexedMerkleTree::new();

        for block in 1u32..=3 {
            let parent_root = tree.root();
            let idx = block * 7;
            let sc = [block as u8; 32];
            let sib = tree.prove(idx);
            let leaf = hash_account_state(250, 0, 0, &sc);
            let new_root = tree.update(idx, leaf);

            let witness = PofBlockWitness {
                parent_root,
                new_root,
                daa_score: block as u64,
                supply_delta: 250,
                transitions: vec![PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists: false,
                    new_exists: true,
                    old_balance: 0,
                    new_balance: 250,
                    old_saras_index: 0,
                    new_saras_index: 0,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 0,
                    old_saras_commitment: [0u8; 32],
                    new_saras_commitment: sc,
                    siblings: sib,
                }],
            };

            let packet = prover.prove_block(&witness).expect("prove_block failed");

            if block == 2 {
                let mut tampered = packet.clone();
                tampered[0] ^= 1;
                assert!(verifier
                    .verify_block(parent_root, new_root, block as u64, 250, &tampered)
                    .is_err());

                let mut bad_root = new_root;
                bad_root[0] = bad_root[0].add(Fp::ONE);
                assert!(verifier
                    .verify_block(parent_root, bad_root, block as u64, 250, &packet)
                    .is_err());
            }

            verifier
                .verify_block(parent_root, new_root, block as u64, 250, &packet)
                .expect("verify_block failed");
        }

        let snap = encode_accumulator(verifier.accumulator().unwrap());
        let restored = decode_accumulator(&snap).expect("decode_accumulator failed");
        assert_eq!(restored.point, verifier.accumulator().unwrap().point);
        assert_eq!(restored.claims.len(), DECOMP_K);
    }
}
