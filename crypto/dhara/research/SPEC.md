# DHARA - M0 specification (draft; nothing here is proven)
DHARA = DAG-aware Hierarchical Aggregation and Recursive Arithmetization.
Parts: DHARA-Stream (bounded-memory sumcheck prover), DHARA-Tree (mergeset aggregation), DHARA-Wrap (final recursive wrap).

## 0. Audit facts (2026-12-13)
- crates/sahyadri-fri-binius: 65 unit tests pass (0.63 s, small sizes). Base and challenge field are both BinaryField128 (GF(2^256) challenge field not wired). FRI over Cantor-basis domains, Poseidon2b MMCS. Verifier AIR files exist; completeness not audited.
- crypto/plonky3/src/sahyadrix_pow/binary_field_config.rs: Keccak-256 MMCS/challenger over BinaryField128 (separate stack from Poseidon2b).
- Goldilocks V32 chain prover (baseline B1): 2-step proof, peak RSS 11.9 GB regardless of threads (4/8/14), prove 58-82 s, wire ~589-599 KB, verify ~14.5 ms avg.

## 1. Statement (to fix)
Public: (block_hash, link, depth, state_root) start -> end, step_count (RecursiveChainStatement).
OPEN: the public statement carries no PoW target or cumulative work. Decide whether the proof binds PoW and block validity.

## 2. Hypotheses (each needs a test; none is a claim)
H1 Streaming sumcheck: bind the first (n-m) variables by re-streaming the trace each round, then fold tables once they fit a memory budget M=2^m. Expected memory O(M+n), time O(N(n-m))+O(M). Known technique family; novelty is NOT claimed.
H2 Incremental commitment: absorb the trace row by row into per-column hash states so commitment memory depends on columns, not rows. Needs an incremental-absorb leaf hash; check against the Poseidon2b MMCS API.
H3 DAG width: blocks of one mergeset are independent leaves; prove chunks in parallel and aggregate hierarchically (DHARA-Tree); recurse only above the top levels (DHARA-Wrap).

## 3. Soundness bookkeeping
Sumcheck over a 2^128 challenge field: error <= n*d/2^128 (n=30, d=3 gives about 2^-121). Total = min over sumcheck, FRI (queries, rate, grinding), hash collision. Quote no single number before each term is derived.

## 4. Deliverables
M0 = this spec + measured BASELINE.md. No performance claim before M0 numbers exist.
