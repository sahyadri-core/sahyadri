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

fn main() {
    let total_rounds: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(50); // 50 rounds * 4 blocks = 200 blocks (pass 250 for 1K blocks)
    let max_changes = 4usize;
    let batch_size = 4usize;

    let mut prover = PofProver::new(max_changes);
    let mut verifier = PofVerifier::new(max_changes);
    let term_verifier = TerminalVerifier::new(max_changes);
    let mut tree = IndexedMerkleTree::new();
    let genesis_root = tree.root();

    let mut block_num = 0u32;
    let mut peak_rss = 0.0f64;

    println!(
        "=== SCALE & MEMORY CHECK: {} rounds ({} blocks, batch={}) ===",
        total_rounds,
        total_rounds as usize * batch_size,
        batch_size
    );

    for round in 1..=total_rounds {
        let mut witnesses = Vec::with_capacity(batch_size);
        let mut headers = Vec::with_capacity(batch_size);
        for _ in 0..batch_size {
            block_num += 1;
            let parent_root = tree.root();
            let idx = (block_num % 256) + 1;
            let old_exists = block_num > 256;
            let old_bal = if old_exists { ((block_num - 256) as u64) * 10 } else { 0 };
            let new_bal = (block_num as u64) * 10;
            let old_sc = if old_exists { [((block_num - 256) & 0xff) as u8; 32] } else { [0u8; 32] };
            let sc = [(block_num & 0xff) as u8; 32];
            let sib = tree.prove(idx);
            let leaf = hash_account_state(new_bal, block_num as u64, 0, &sc);
            tree.update(idx, leaf);
            let new_root = tree.root();
            let delta = (new_bal as i64) - (old_bal as i64);

            headers.push((parent_root, new_root, block_num as u64, delta));
            witnesses.push(PofBlockWitness {
                parent_root,
                new_root,
                daa_score: block_num as u64,
                supply_delta: delta,
                transitions: vec![PofAccountTransition {
                    index: idx,
                    is_active: true,
                    old_exists,
                    new_exists: true,
                    old_balance: old_bal,
                    new_balance: new_bal,
                    old_saras_index: if old_exists { (block_num - 256) as u64 } else { 0 },
                    new_saras_index: block_num as u64,
                    old_saras_bitmap: 0,
                    new_saras_bitmap: 0,
                    old_saras_commitment: old_sc,
                    new_saras_commitment: sc,
                    siblings: sib,
                }],
            });
        }

        let tp = Instant::now();
        let pkt = prover.prove_parallel_blocks(&witnesses).expect("prove failed");
        let p_ms = tp.elapsed().as_secs_f64() * 1000.0;

        let tv = Instant::now();
        verifier.verify_parallel_blocks(&headers, &pkt).expect("verify failed");
        let v_ms = tv.elapsed().as_secs_f64() * 1000.0;

        let rss = rss_mb();
        if rss > peak_rss {
            peak_rss = rss;
        }

        if round == 5 || round == 25 || round % 50 == 0 || round == total_rounds {
            let term = prover
                .export_terminal(genesis_root, tree.root(), block_num as u64, block_num as u64)
                .expect("export failed");
            let bytes = encode_terminal(&term).expect("encode failed");
            let tc = Instant::now();
            let dec = decode_terminal(&bytes).expect("decode failed");
            term_verifier.verify_terminal(&dec).expect("terminal verify failed");
            let cold_ms = tc.elapsed().as_secs_f64() * 1000.0;

            println!(
                "  Blocks {:5} | PROVE={:5.1}ms/blk | VERIFY={:4.2}ms/blk | TERM={:.1}KB | COLD_VERIFY={:5.2}ms | RSS={:5.2} MB",
                block_num,
                p_ms / batch_size as f64,
                v_ms / batch_size as f64,
                bytes.len() as f64 / 1024.0,
                cold_ms,
                rss_mb()
            );
        }
    }
    println!("=== PEAK RSS across {} blocks: {:.2} MB ===", block_num, peak_rss);
}
