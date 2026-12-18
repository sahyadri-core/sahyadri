use sahyadri_dhara::epoch_terminal::{
    decode_epoch_terminal, encode_epoch_terminal, EpochProver, EpochTerminalVerifier,
};
use sahyadri_dhara::field::Fp;
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::params::{AJTAI_SEED, DEFAULT_KAPPA};
use sahyadri_dhara::pof::augmented_circuit::compute_pp_digest;
use sahyadri_dhara::pof::block_circuit::{BlockStateTuple, BlockStepWitness};
use sahyadri_dhara::pof::circuit::PofAccountTransition;
use sahyadri_dhara::pof::consensus_gadget::{
    asert_compute_target_native, hash_block_header_native, sahyadrix_pow_finalize_native,
    DagMerkleTree, DAG_TREE_DEPTH,
};
use sahyadri_dhara::poseidon2::WIDTH_12;
use std::time::Instant;

fn rss_mb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        })
        .unwrap_or(0) as f64
        / 1024.0
}

fn main() {
    let kappa: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_KAPPA);
    let epochs: u64 = 3;
    let blocks_per_epoch: u64 = 65; // 4 x 16 fast + 1 seal
    let total_blocks = epochs * blocks_per_epoch;
    let pp_digest = compute_pp_digest(&AJTAI_SEED, kappa, 1);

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
    let mut blocks = Vec::with_capacity(total_blocks as usize);

    for s in 1..=total_blocks {
        let idx = ((s as u32) % 256) + 1;
        let sc = [(s & 0xff) as u8; 32];
        let sibs = imt.prove(idx);
        let new_state_root = imt.update(idx, hash_account_state(500, s, 0, &sc));
        let timestamp = anchor_time + s * 2;
        let (expected_target, _, _, _, _) =
            asert_compute_target_native(anchor_target, anchor_time, 0, timestamp, s);
        let mut pow_pre = [Fp::ZERO; WIDTH_12];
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
        blocks.push(BlockStepWitness {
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

    let wires: Vec<Vec<u8>> = {
        let t_init = Instant::now();
        let mut prover = EpochProver::with_kappa(kappa, gen_hash, gen_root);
        println!(
            "=== 3-EPOCH PLATEAU BENCH (kappa={}, F_block m_pow2={}, F_epoch vars={}, m_pow2={}) | startup={:.1}ms | RSS={:.1}MB ===",
            kappa,
            prover.block_circuit.m_pow2,
            prover.epoch_circuit.ccs.n,
            prover.epoch_circuit.m_pow2,
            t_init.elapsed().as_secs_f64() * 1000.0,
            rss_mb()
        );

        let mut out = Vec::new();
        for ep in 0..epochs {
            let base = (ep * blocks_per_epoch) as usize;
            let mut fast_times = Vec::new();
            for chunk in blocks[base..base + 64].chunks(16) {
                let tb = Instant::now();
                prover.prove_block_batch_fast(chunk).expect("fast batch=16 failed");
                fast_times.push(tb.elapsed().as_secs_f64() * 1000.0);
            }
            let avg_ms = fast_times.iter().sum::<f64>() / fast_times.len() as f64;
            prover
                .prove_block_batch(&blocks[base + 64..base + 65])
                .expect("seal batch=1 failed");
            let term = prover.seal_epoch().expect("seal_epoch failed");
            let wire = encode_epoch_terminal(&term).expect("encode DHET failed");
            println!(
                "  [Epoch {}] F_block={:.1}ms/blk ({:.1} BPS) | DHET={:.1}KB | Prover RSS={:.1}MB",
                ep + 1,
                avg_ms / 16.0,
                16000.0 / avg_ms,
                wire.len() as f64 / 1024.0,
                rss_mb()
            );
            out.push(wire);
        }
        out
    };

    // Prover dropped — isolated cold-sync verify for Epochs 1, 2, 3
    let verifier = EpochTerminalVerifier::with_kappa(kappa);
    for (idx, wire) in wires.iter().enumerate() {
        let tv = Instant::now();
        let dec = decode_epoch_terminal(wire).expect("decode DHET failed");
        verifier
            .verify(gen_hash, gen_root, &dec)
            .expect("cold verify failed");
        println!(
            "  [Epoch {} VERIFIED] DHET={:.1}KB | decode+COLD_VERIFY={:.2}ms | Verifier RSS={:.1}MB",
            idx + 1,
            wire.len() as f64 / 1024.0,
            tv.elapsed().as_secs_f64() * 1000.0,
            rss_mb()
        );
    }
}
