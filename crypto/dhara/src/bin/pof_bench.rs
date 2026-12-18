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
    for &max_changes in &[1usize, 4] {
        let mut prover = PofProver::new(max_changes);
        let mut verifier = PofVerifier::new(max_changes);
        let mut tree = IndexedMerkleTree::new();

        println!("=== Production DHARA PoF (changes={}, kappa={}) ===", max_changes, DEFAULT_KAPPA);
        for block in 1u32..=3 {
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

            println!(
                "  Block {} | PROVE={:6.1}ms | VERIFY={:5.2}ms | wire={:5.1}KB | RSS={:.2} MB",
                block,
                prove_ms,
                verify_ms,
                packet.len() as f64 / 1024.0,
                rss_mb()
            );
        }
    }
}
