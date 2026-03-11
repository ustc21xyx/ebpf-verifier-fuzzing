# Benchmark Log

All results on **6.1.128-ebpf-fuzz-kasan** VM, mutation mode (`-m -q`), local disk (`/root/`).

Dedup uses `scripts/dedup_findings.py` on the `findings/` directory.

## Controlled comparison (same seed=12345, 10k, no -j)

| Version | Iters/s | Accept% | KCOV bits | WF | VP_INV | VP_MIS | Embed_S | Confirmed |
|---------|---------|---------|-----------|-----|--------|--------|---------|-----------|
| v6-baseline (SOCKET_FILTER only) | 390 | 76.5% | 3745 | 14 | 11 | 0 | 0 | 11 |
| v7-multi-prog-type (6 SKB types) | 238 | 83.8% | 3715 | 14 | 11 | 0 | 0 | 11 |

**Key observations (same seed):**
- KCOV: 3745 vs 3715 — effectively identical (-0.8%)
- WF/VP: 14/11 = 14/11 — identical (same programs, prog_type doesn't affect bounds tracking bugs)
- Accept: +7.3% — SCHED_CLS/LWT_* more permissive than SOCKET_FILTER
- Speed: -39% — more accepted programs → more oracle runs per iteration

## With JIT diff (-j flag, different seeds, 10k)

| Version | Date | Iters/s | Accept% | KCOV bits | WF | VP_INV | JIT_DIV | Confirmed | Dedup seeds | Dedup root causes |
|---------|------|---------|---------|-----------|-----|--------|---------|-----------|-------------|-------------------|
| v6-baseline + JIT | 2026-03-04 | 150 | 80.1% | 3665 | 16 | 16 | 629 | 645 | 9 | 2 (branch-refine+ALU32, branch-refine+ALU64) |
| v7-multi-PT + JIT | 2026-03-04 | 113 | 91.4% | 3699 | 4 | 4 | 822 | 826 | 1 | 1 (ALU32-chain-bitwise) |

**JIT diff observations:**
- JIT divergences: 822 vs 629 (+31%) — different prog types trigger different JIT code paths
- Multi-PT found a new root cause class: ALU32-chain-bitwise (MOD→ADD→OR)

## Analysis

### KCOV
Multi-prog-type does NOT significantly increase KCOV in 10k runs. The `is_valid_access()` path differences are small. True KCOV gain requires new *instruction types* or *program structures*, not just different prog_type parameters. 50k runs might show marginal improvement.

### Value
- Main benefit is **JIT differential testing** — +31% divergences from different JIT backends per prog type
- Accept rate improvement (+7-11%) means more programs reach oracle stack
- Zero generator changes required — pure configuration-level improvement
