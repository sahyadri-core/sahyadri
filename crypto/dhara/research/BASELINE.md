# DHARA baselines (measured numbers only)
Machine: Core Ultra 5 125H, 18 threads. Record per run: wall time, VmHWM, VmRSS after, proof bytes, verify ms. Report min of 3.
B1 Goldilocks V32 chain prover (existing): 2 steps, 58/67/82 s at 14/8/4 threads, peak 11.9 GB, wire 589-599 KB, verify 14.5 ms.
B2 fri-binius PCS commit+open at 2^k elements, k=16..24: TODO (harness in crypto/dhara/benches).
B3 DHARA-Stream prototype on the same trace: TODO.

B2 result (fri-binius FRI prove/verify, production params, release, one process per size):
log_n=10  prove 3.9 s   verify 92 ms   proof 68,404 B   peak 3.38 GB
log_n=12  prove 14.4 s  verify 128 ms  proof 94,844 B   peak 3.63 GB
log_n=14  prove 56.9 s  verify 169 ms  proof 125,124 B  peak 4.66 GB
log_n=16  prove 224 s   verify 220 ms  proof 159,244 B  peak 9.23 GB
Observed: ~3.5 ms per element (linear), ~3.3 GB fixed + ~90 KB per element. log_n>=18 not run (projected beyond RAM).
