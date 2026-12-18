use sahyadri_dhara::engine::{PofProver, PofVerifier};
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::pof::circuit::{PofAccountTransition, PofBlockWitness};
use sahyadri_dhara::terminal::{decode_terminal, encode_terminal, TerminalVerifier};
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

fn make_witness(tree: &mut IndexedMerkleTree, block: u32, max_changes: usize) -> PofBlockWitness {
    let parent_root = tree.root();
    let mut transitions = Vec::with_capacity(max_changes);
    for i in 0..max_changes {
        let idx = block * 100 + (i as u32) + 1;
        let sc = [(block as u8).wrapping_add(i as u8); 32];
        let sib = tree.prove(idx);
        let leaf = hash_account_state(100, 0, 0, &sc);
        tree.update(idx, leaf);
        transitions.push(PofAccountTransition {
            index: idx,
            is_active: true,
            old_exists: false,
            new_exists: true,
            old_balance: 0,
            new_balance: 100,
            old_saras_index: 0,
            new_saras_index: 0,
            old_saras_bitmap: 0,
            new_saras_bitmap: 0,
            old_saras_commitment: [0u8; 32],
            new_saras_commitment: sc,
            siblings: sib,
        });
    }
    let new_root = tree.root();
    let delta = (max_changes as i64) * 100;
    PofBlockWitness {
        parent_root,
        new_root,
        daa_score: block as u64,
        supply_delta: delta,
        transitions,
    }
}

fn main() {
    let max_changes = 4usize;
    let batch_size = 4usize;
    let mut prover = PofProver::new(max_changes);
    let mut verifier = PofVerifier::new(max_changes);
    let mut tree = IndexedMerkleTree::new();
    let genesis_root = tree.root();

    println!(
        "=== SAHYADRI DHARA: PARALLEL DAG FOLDING (batch={}) + SINGLE-ROOT TERMINAL ===",
        batch_size
    );

    let mut block_num = 0u32;
    let mut total_batch_prove_ms = 0.0;
    let mut total_batch_verify_ms = 0.0;

    for round in 1..=5 {
        let mut witnesses = Vec::with_capacity(batch_size);
        let mut headers = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            block_num += 1;
            let w = make_witness(&mut tree, block_num, max_changes);
            headers.push((w.parent_root, w.new_root, w.daa_score, w.supply_delta));
            witnesses.push(w);
        }

        let tp = Instant::now();
        let pkt = prover
            .prove_parallel_blocks(&witnesses)
            .expect("parallel prove failed");
        let p_ms = tp.elapsed().as_secs_f64() * 1000.0;

        let tv = Instant::now();
        verifier
            .verify_parallel_blocks(&headers, &pkt)
            .expect("parallel verify failed");
        let v_ms = tv.elapsed().as_secs_f64() * 1000.0;

        if round > 1 {
            total_batch_prove_ms += p_ms;
            total_batch_verify_ms += v_ms;
        }

        println!(
            "  DAG Round {} ({} blocks) | PROVE={:6.1}ms ({:5.1}ms/blk) | VERIFY={:5.2}ms ({:4.2}ms/blk) | wire={:5.1}KB ({:5.1}KB/blk) | RSS={:5.2} MB",
            round,
            batch_size,
            p_ms,
            p_ms / batch_size as f64,
            v_ms,
            v_ms / batch_size as f64,
            pkt.len() as f64 / 1024.0,
            (pkt.len() as f64 / 1024.0) / batch_size as f64,
            rss_mb()
        );
    }

    let steady_rounds = 4.0;
    println!(
        "--- Steady-State Parallel DAG Avg: PROVE={:.1}ms/blk | VERIFY={:.2}ms/blk ---",
        (total_batch_prove_ms / steady_rounds) / batch_size as f64,
        (total_batch_verify_ms / steady_rounds) / batch_size as f64
    );

    // Single-Root Recursive Terminal export + cold-sync O(1) verify + tamper check
    let tip_root = tree.root();
    let t_exp = Instant::now();
    let terminal = prover
        .export_terminal(genesis_root, tip_root, block_num as u64, block_num as u64)
        .expect("export_terminal failed");
    let term_bytes = encode_terminal(&terminal).expect("encode_terminal failed");
    let exp_ms = t_exp.elapsed().as_secs_f64() * 1000.0;

    let term_verifier = TerminalVerifier::new(max_changes);
    let t_cold = Instant::now();
    let decoded_term = decode_terminal(&term_bytes).expect("decode_terminal failed");
    term_verifier
        .verify_terminal(&decoded_term)
        .expect("cold-sync terminal verify failed");
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

    // Tamper check: flip 1 bit in tip_root -> MUST fail
    let mut tampered = decoded_term.clone();
    tampered.tip_root[0] = tampered.tip_root[0].add(sahyadri_dhara::field::Fp::ONE);
    assert!(
        term_verifier.verify_terminal(&tampered).is_err(),
        "tampered tip_root MUST fail"
    );

    // Tamper check: flip 1 coeff in decider_witness -> MUST fail
    let mut tampered_w = decoded_term.clone();
    tampered_w.decider_witness[0].coeffs[0] =
        tampered_w.decider_witness[0].coeffs[0].add(sahyadri_dhara::field::Fp::ONE);
    assert!(
        term_verifier.verify_terminal(&tampered_w).is_err(),
        "tampered decider_witness MUST fail"
    );

    println!(
        "=== SINGLE-ROOT TERMINAL (after {} blocks): size={:.1}KB | export={:.1}ms | COLD-SYNC O(1) VERIFY={:.2}ms | tamper=REJECTED | RSS={:.2} MB ===",
        block_num,
        term_bytes.len() as f64 / 1024.0,
        exp_ms,
        cold_ms,
        rss_mb()
    );
}
