//! Proof size and time per block for different batch sizes (blocks folded in one pass).
use sahyadri_dhara::engine::{PofProver, PofVerifier};
use sahyadri_dhara::merkle::{hash_account_state, IndexedMerkleTree};
use sahyadri_dhara::pof::circuit::{PofAccountTransition, PofBlockWitness};
use std::time::Instant;

fn main() {
    let sizes: Vec<usize> = std::env::args().skip(1).filter_map(|s| s.parse().ok()).collect();
    let sizes = if sizes.is_empty() { vec![1, 2, 4, 8, 12] } else { sizes };
    let max_changes = 4usize;
    let mut prover = PofProver::new(max_changes);
    let mut verifier = PofVerifier::new(max_changes);
    let mut tree = IndexedMerkleTree::new();
    let mut block_num = 0u32;

    println!("batch | packet KB | KB/block | prove ms | prove ms/blk | verify ms | verify ms/blk | acc KB");
    for &p in sizes.iter().chain(sizes.iter()) {
        let mut witnesses = Vec::with_capacity(p);
        let mut headers = Vec::with_capacity(p);
        for _ in 0..p {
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
        let t = Instant::now();
        let pkt = prover.prove_parallel_blocks(&witnesses).expect("prove");
        let pm = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now();
        verifier.verify_parallel_blocks(&headers, &pkt).expect("verify");
        let vm = t.elapsed().as_secs_f64() * 1000.0;
        let kb = pkt.len() as f64 / 1024.0;
        let acc_kb = verifier.export_accumulator().map(|b| b.len() as f64 / 1024.0).unwrap_or(0.0);
        println!(
            "{:5} | {:9.1} | {:8.1} | {:8.0} | {:12.0} | {:9.1} | {:13.1} | {:6.1}",
            p, kb, kb / p as f64, pm, pm / p as f64, vm, vm / p as f64, acc_kb
        );
    }
}
