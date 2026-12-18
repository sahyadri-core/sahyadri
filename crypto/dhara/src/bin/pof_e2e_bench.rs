use sahyadri_dhara::codec::{decode_accumulator, encode_accumulator};
use sahyadri_dhara::engine::{PofProver, PofVerifier};
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::params::DEFAULT_KAPPA;
use sahyadri_dhara::pof::circuit::{PofAccountTransition, PofBlockWitness};
use std::time::Instant;

fn rss_mb() -> f64 {
    let kb: u64 = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0);
    kb as f64 / 1024.0
}

fn main() {
    let max_changes = 4usize;
    let mut prover = PofProver::new(max_changes);
    let mut verifier = PofVerifier::new(max_changes);
    let mut tree = IndexedMerkleTree::new();

    println!(
        "=== SAHYADRI DHARA PoF E2E (10 Blocks + Pruning Checkpoint, changes/blk={}, kappa={}) ===",
        max_changes, DEFAULT_KAPPA
    );

    let mut total_prove_ms = 0.0;
    let mut total_verify_ms = 0.0;

    for block in 1u32..=10 {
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
        let witness = PofBlockWitness {
            parent_root,
            new_root,
            daa_score: block as u64,
            supply_delta: delta,
            transitions,
        };

        let t_p = Instant::now();
        let packet = prover.prove_block(&witness).expect("prove failed");
        let prove_ms = t_p.elapsed().as_secs_f64() * 1000.0;

        let t_v = Instant::now();
        verifier
            .verify_block(parent_root, new_root, block as u64, delta, &packet)
            .expect("verify failed");
        let verify_ms = t_v.elapsed().as_secs_f64() * 1000.0;

        if block > 1 {
            total_prove_ms += prove_ms;
            total_verify_ms += verify_ms;
        }

        println!(
            "  Block {:2} | PROVE={:6.1}ms | VERIFY={:5.2}ms | wire={:5.1}KB | RSS={:5.2} MB",
            block,
            prove_ms,
            verify_ms,
            packet.len() as f64 / 1024.0,
            rss_mb()
        );
    }

    println!(
        "--- Steady-State Avg (Blocks 2..10): PROVE={:.1}ms | VERIFY={:.2}ms ---",
        total_prove_ms / 9.0,
        total_verify_ms / 9.0
    );

    // Pruning Checkpoint Export -> Cold Pruned Node Reload -> Block 11 Verify
    let t_snap = Instant::now();
    let checkpoint_bytes = encode_accumulator(verifier.accumulator().expect("acc missing"));
    let snap_encode_us = t_snap.elapsed().as_secs_f64() * 1_000_000.0;

    let t_reload = Instant::now();
    let decoded_acc = decode_accumulator(&checkpoint_bytes).expect("decode acc failed");
    let mut pruned_verifier = PofVerifier::new(max_changes);
    pruned_verifier.load_accumulator(decoded_acc);
    let snap_reload_us = t_reload.elapsed().as_secs_f64() * 1_000_000.0;

    let parent_root = tree.root();
    let idx = 1101;
    let sc = [0x55u8; 32];
    let sib = tree.prove(idx);
    let leaf = hash_account_state(500, 1, 1, &sc);
    tree.update(idx, leaf);
    let new_root = tree.root();
    let w11 = PofBlockWitness {
        parent_root,
        new_root,
        daa_score: 11,
        supply_delta: 500,
        transitions: vec![PofAccountTransition {
            index: idx,
            is_active: true,
            old_exists: false,
            new_exists: true,
            old_balance: 0,
            new_balance: 500,
            old_saras_index: 0,
            new_saras_index: 1,
            old_saras_bitmap: 0,
            new_saras_bitmap: 1,
            old_saras_commitment: [0u8; 32],
            new_saras_commitment: sc,
            siblings: sib,
        }],
    };
    let pkt11 = prover.prove_block(&w11).expect("block 11 prove failed");
    let t_v11 = Instant::now();
    pruned_verifier
        .verify_block(parent_root, new_root, 11, 500, &pkt11)
        .expect("pruned verifier block 11 failed");
    let v11_ms = t_v11.elapsed().as_secs_f64() * 1000.0;

    println!(
        "=== PRUNING CHECKPOINT: size={:.1}KB | encode={:.0}us | cold_reload={:.0}us | post-prune Block 11 VERIFY={:.2}ms | RSS={:.2} MB ===",
        checkpoint_bytes.len() as f64 / 1024.0,
        snap_encode_us,
        snap_reload_us,
        v11_ms,
        rss_mb()
    );
}
