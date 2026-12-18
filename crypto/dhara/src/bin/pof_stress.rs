use sahyadri_dhara::engine::{PofProver, PofVerifier};
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::pof::circuit::{PofAccountTransition, PofBlockWitness};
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
    let total_blocks: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let max_changes = 4usize;

    let mut prover = PofProver::new(max_changes);
    let mut verifier = PofVerifier::new(max_changes);
    let mut tree = IndexedMerkleTree::new();

    println!(
        "=== DHARA PoF Stress: {} blocks (changes/blk={}) ===",
        total_blocks, max_changes
    );
    let t_all = Instant::now();
    let mut sum_p = 0.0;
    let mut sum_v = 0.0;
    let mut max_rss = 0.0f64;

    for block in 1..=total_blocks {
        let parent_root = tree.root();
        let idx = (block % 256) + 1;
        let sc = [(block & 0xff) as u8; 32];
        let sib = tree.prove(idx);

        let old_exists = block > 256;
        let old_bal = if old_exists { ((block - 256) as u64) * 10 } else { 0 };
        let new_bal = (block as u64) * 10;
        let old_sc = if old_exists {
            [((block - 256) & 0xff) as u8; 32]
        } else {
            [0u8; 32]
        };

        let leaf = hash_account_state(new_bal, block as u64, 0, &sc);
        tree.update(idx, leaf);
        let new_root = tree.root();
        let delta = (new_bal as i64) - (old_bal as i64);

        let w = PofBlockWitness {
            parent_root,
            new_root,
            daa_score: block as u64,
            supply_delta: delta,
            transitions: vec![PofAccountTransition {
                index: idx,
                is_active: true,
                old_exists,
                new_exists: true,
                old_balance: old_bal,
                new_balance: new_bal,
                old_saras_index: if old_exists { (block - 256) as u64 } else { 0 },
                new_saras_index: block as u64,
                old_saras_bitmap: 0,
                new_saras_bitmap: 0,
                old_saras_commitment: old_sc,
                new_saras_commitment: sc,
                siblings: sib,
            }],
        };

        let tp = Instant::now();
        let pkt = prover.prove_block(&w).expect("prove failed");
        let p_ms = tp.elapsed().as_secs_f64() * 1000.0;

        let tv = Instant::now();
        verifier
            .verify_block(parent_root, new_root, block as u64, delta, &pkt)
            .expect("verify failed");
        let v_ms = tv.elapsed().as_secs_f64() * 1000.0;

        if block > 1 {
            sum_p += p_ms;
            sum_v += v_ms;
        }
        let rss = rss_mb();
        if rss > max_rss {
            max_rss = rss;
        }

        if block == 1 || block == 10 || block % 25 == 0 || block == total_blocks {
            println!(
                "  Block {:5} | PROVE={:6.1}ms | VERIFY={:5.2}ms | wire={:5.1}KB | RSS={:5.2} MB",
                block,
                p_ms,
                v_ms,
                pkt.len() as f64 / 1024.0,
                rss
            );
        }
    }

    let n = (total_blocks.saturating_sub(1)).max(1) as f64;
    println!(
        "=== DONE {} blocks in {:.1}s | avg PROVE={:.1}ms | avg VERIFY={:.2}ms | peak RSS={:.2} MB ===",
        total_blocks,
        t_all.elapsed().as_secs_f64(),
        sum_p / n,
        sum_v / n,
        max_rss
    );
}
