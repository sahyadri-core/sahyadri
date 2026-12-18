use sahyadri_dhara::field::Fp;
use sahyadri_dhara::genesis_terminal::{
    decode_genesis_terminal, encode_genesis_terminal, GenesisProver, GenesisTerminalVerifier,
};
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::pof::augmented_circuit::{
    AugmentedBlockWitness, IvcStateTuple, RealFoldWitness, AUG_MAX_BATCH,
};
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
    let total_rounds: u64 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let batch_size: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(AUG_MAX_BATCH)
        .clamp(1, AUG_MAX_BATCH);

    let mut prover = GenesisProver::new();
    let verifier = GenesisTerminalVerifier::new();
    let mut imt = IndexedMerkleTree::new();
    let genesis_root = imt.root();
    let genesis_hash = [Fp::new(101), Fp::new(202), Fp::new(303), Fp::new(404)];

    let mut dag = DagMerkleTree::new();
    dag.update(0, genesis_hash);

    let anchor_target = 1u64 << 40;
    let anchor_time = 1_700_000_000u64;
    let anchor_daa = 0u64;

    let mut prev_state = IvcStateTuple {
        pp_digest: prover.pp_digest,
        genesis_hash,
        genesis_root,
        tip_block_hash: genesis_hash,
        state_root: genesis_root,
        dag_root: dag.root(),
        step_count: 0,
        daa_score: 0,
        blue_work: 0,
        acc_digest: [Fp::ZERO; 4],
    };
    let mut prev_ivc_hash = [Fp::ZERO; 4];
    let mut peak_rss = 0.0f64;
    let mut block_num = 0u64;

    println!(
        "=== REAL V_FOLD PARALLEL DAG SCALE ({} rounds x batch={}, kappa=12, rows={}, vars={}, m_pow2={}) ===",
        total_rounds, batch_size, prover.circuit.ccs.m, prover.circuit.ccs.n, prover.m_pow2
    );

    for r in 1..=total_rounds {
        let mut batch = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            block_num += 1;
            let s = block_num;
            let idx = ((s as u32) % 256) + 1;
            let old_exists = s > 256;
            let old_bal = if old_exists { (s - 256) * 500 } else { 0 };
            let new_bal = s * 500;
            let old_sc = if old_exists { [((s - 256) & 0xff) as u8; 32] } else { [0u8; 32] };
            let sc = [(s & 0xff) as u8; 32];
            let sibs = imt.prove(idx);
            let new_leaf = hash_account_state(new_bal, s, 0, &sc);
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

            batch.push(AugmentedBlockWitness {
                pp_digest: prover.pp_digest,
                genesis_hash,
                genesis_root,
                prev_state: prev_state.clone(),
                new_state: new_state.clone(),
                prev_ivc_hash,
                new_ivc_hash,
                supply_delta: (new_bal as i64) - (old_bal as i64),
                transition: PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists,
                    new_exists: true,
                    old_balance: old_bal,
                    new_balance: new_bal,
                    old_saras_index: if old_exists { s - 256 } else { 0 },
                    new_saras_index: s,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 0,
                    old_saras_commitment: old_sc,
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
            });

            prev_state = new_state;
            prev_ivc_hash = new_ivc_hash;
        }

        let tp = Instant::now();
        prover.prove_batch(&mut batch).expect("prove_batch failed");
        let p_ms = tp.elapsed().as_secs_f64() * 1000.0;

        let last_w = batch.last().unwrap();
        prev_state = last_w.new_state.clone();
        prev_ivc_hash = last_w.new_ivc_hash;

        let rss = rss_mb();
        if rss > peak_rss {
            peak_rss = rss;
        }

        let term = prover.export_terminal().expect("export failed");
        let wire = encode_genesis_terminal(&term).expect("encode failed");
        let tv = Instant::now();
        let dec = decode_genesis_terminal(&wire).expect("decode failed");
        verifier
            .verify(genesis_hash, genesis_root, &dec)
            .expect("cold verify failed");
        let v_ms = tv.elapsed().as_secs_f64() * 1000.0;

        println!(
            "  Round {:3} ({:4} blks) | PROVE={:6.1}ms ({:6.1}ms/blk) | WIRE={:6.1}KB | COLD_VERIFY={:6.2}ms | RSS={:6.2} MB",
            r,
            block_num,
            p_ms,
            p_ms / (batch_size as f64),
            wire.len() as f64 / 1024.0,
            v_ms,
            rss_mb()
        );
    }

    println!("=== PEAK RSS across {} blocks: {:.2} MB ===", block_num, peak_rss);
}
