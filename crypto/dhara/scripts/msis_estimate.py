#!/usr/bin/env python3
"""Module-SIS margin check for the DHARA commitment parameters.

Reads D, DEFAULT_KAPPA, NORM_B, DECOMP_K and TERMINAL_NORM_BOUND from the
source tree and estimates how large an extracted witness norm the commitment
can tolerate at 128-bit security, using a lattice-reduction cost model with
block size b (classical 0.292*b, quantum 0.265*b).

This does not derive the extractor norm of the folding argument. That value
has to be compared against the limit printed here.
"""
import math
import re
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
Q = 2**64 - 2**32 + 1
TARGET_BITS = 128
CLASSICAL = 0.292
QUANTUM = 0.265


def const(rel, name):
    text = (SRC / rel).read_text()
    m = re.search(rf"pub const {name}\s*:\s*[A-Za-z0-9_]+\s*=\s*([0-9_]+)", text)
    if not m:
        sys.exit(f"could not find {name} in {rel}")
    return int(m.group(1).replace("_", ""))


def log2_delta(b):
    base = (math.pi * b) ** (1.0 / b) * b / (2 * math.pi * math.e)
    return math.log2(base) / (2 * (b - 1))


def shortest_found(b, n):
    """log2 length of the shortest vector block size b finds, and the dimension used."""
    ld = log2_delta(b)
    log2q = math.log2(Q)
    d = max(math.sqrt(n * log2q / ld), n + 1)
    return d * ld + n * log2q / d, d


def attack_threshold(b, n):
    """log2 of the smallest max-norm bound an attack with block size b can reach."""
    length, d = shortest_found(b, n)
    return length - 0.5 * math.log2(d), d


def min_block(n, log2_beta):
    # threshold(b) falls as b grows; the attack works once threshold(b) <= log2_beta
    lo, hi = 60, 5000
    if attack_threshold(lo, n)[0] <= log2_beta:
        return lo
    if attack_threshold(hi, n)[0] > log2_beta:
        return None
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if attack_threshold(mid, n)[0] <= log2_beta:
            hi = mid
        else:
            lo = mid
    return hi


def tolerance(n, per_block):
    """Largest log2 max-norm bound for which the cost stays at or above TARGET_BITS."""
    b = math.ceil(TARGET_BITS / per_block) - 1
    return attack_threshold(b, n)


def main():
    d_ring = const("ring.rs", "D")
    kappa = const("params.rs", "DEFAULT_KAPPA")
    norm_b = const("params.rs", "NORM_B")
    decomp_k = const("params.rs", "DECOMP_K")
    term = const("terminal.rs", "TERMINAL_NORM_BOUND")

    field_text = (SRC / "field.rs").read_text().replace("_", "").lower()
    if "0xffffffff00000001" not in field_text:
        print("warning: modulus 2^64-2^32+1 not found in field.rs, check Q in this script")

    print(f"ring degree D        = {d_ring}")
    print(f"rank kappa           = {kappa}  (lattice rows n = {kappa * d_ring})")
    print(f"decomposition        = base {norm_b}, {decomp_k} digits, digit bound {norm_b // 2}")
    print(f"terminal norm bound  = {term}  (2^{math.log2(term):.1f})")
    print(f"modulus              = 2^64 - 2^32 + 1")
    print()

    print("largest tolerable extracted max-norm (log2) at 128-bit:")
    print("  kappa   rows    quantum   classical")
    for k in sorted({8, 12, 16, 20, kappa}):
        n = k * d_ring
        tq, _ = tolerance(n, QUANTUM)
        tc, _ = tolerance(n, CLASSICAL)
        mark = "   <- current" if k == kappa else ""
        print(f"  {k:5d}  {n:5d}   {tq:7.1f}   {tc:9.1f}{mark}")
    print()

    n = kappa * d_ring
    tq, dq = tolerance(n, QUANTUM)
    tc, _ = tolerance(n, CLASSICAL)
    print(f"security for kappa = {kappa} at some extracted norms:")
    print("  norm (log2)   block b   classical   quantum   what it is")
    rows = [
        (math.log2(term), "terminal bound"),
        (math.log2(2 * term), "difference of two terminal openings"),
        (20.0, ""),
        (26.0, ""),
        (30.0, ""),
        (34.0, ""),
    ]
    for lb, label in rows:
        b = min_block(n, lb)
        if b is None:
            print(f"  {lb:11.1f}   above the model range   {label}")
            continue
        print(f"  {lb:11.1f}   {b:7d}   {CLASSICAL * b:9.0f}   {QUANTUM * b:7.0f}   {label}")
    print()

    print(f"attack lattice dimension at the limit: about {dq:.0f} columns = {dq / d_ring:.0f} ring elements")
    print("the committed witness must be at least that wide for this model to apply")
    print()

    margin_q = tq - math.log2(2 * term)
    margin_c = tc - math.log2(2 * term)
    print(f"margin at 2 x terminal bound: {margin_q:.1f} bits (quantum), {margin_c:.1f} bits (classical)")
    print(f"digit bound {norm_b // 2} against base 4 (bound 2): a norm that grows with the digit")
    print(f"bound gains {math.log2((norm_b // 2) / 2):.2f} bit")
    print()
    print("Reading: if the extractor norm of the folding argument is below the limit above,")
    print("the chosen kappa holds at 128 bits under this model. Check that norm from the")
    print("argument itself; this script only shows how much room there is.")


if __name__ == "__main__":
    main()
