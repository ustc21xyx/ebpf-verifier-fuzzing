/*
 * verifier_harness.c — Verifier fuzzing harness with Layer 1 oracle
 *
 * Main loop:
 *  1. Generate a random eBPF program (with oracle instrumentation)
 *  2. Load via bpf(PROG_LOAD) with verbose log capture
 *  3. If accepted: execute via PROG_TEST_RUN, read oracle map values
 *  4. Parse verifier log → extract declared register bounds
 *  5. Compare actual values vs declared bounds → detect violations
 *  6. Report statistics and any soundness bug candidates
 *
 * Usage:
 *   sudo ./verifier_harness [options]
 *
 * Options:
 *   -n <count>    Number of iterations (default: 10000)
 *   -s <seed>     Starting RNG seed (default: random)
 *   -t <template> Generator template: alu32, boundary, micro, random, all (default: all)
 *   -v            Verbose: print every accepted program's log
 *   -c <1|2|3>    Complexity: 1=short, 2=medium(default), 3=long
 *   -q            Quiet: only print violations
 *   -m            Mutation mode: coverage-guided mutation fuzzing
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>
#include <time.h>
#include <inttypes.h>

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include "src/common/verifier_log.h"
#include "src/generators/generator.h"
#include "src/verifier/state_embedding.h"
#include "src/verifier/soundness_witness.h"
#include "src/jit/jit_diff.h"

/* ── Forward declaration for mutation engine ─────────────────────── */

void coverage_guided_fuzz_loop(int num_iters, uint64_t start_seed,
                                int complexity, int verbose, int quiet,
                                const char *template_name);

/* ── Global state ────────────────────────────────────────────────── */

volatile int running = 1;
int jit_diff_enabled = 0;  /* set if JIT hardening diff is available */

/* ── SKB-compatible prog types for multi-prog-type fuzzing ───────── */

static const enum bpf_prog_type skb_prog_types[] = {
    BPF_PROG_TYPE_SOCKET_FILTER,   /*  1 */
    BPF_PROG_TYPE_SCHED_CLS,       /*  3 */
    BPF_PROG_TYPE_SCHED_ACT,       /*  4 */
    BPF_PROG_TYPE_LWT_IN,          /* 10 */
    BPF_PROG_TYPE_LWT_OUT,         /* 11 */
    BPF_PROG_TYPE_LWT_XMIT,       /* 12 */
};
#define NUM_SKB_PROG_TYPES (int)(sizeof(skb_prog_types) / sizeof(skb_prog_types[0]))

static const char *prog_type_name(enum bpf_prog_type pt)
{
    switch (pt) {
    case BPF_PROG_TYPE_SOCKET_FILTER: return "SOCKET_FILTER";
    case BPF_PROG_TYPE_SCHED_CLS:    return "SCHED_CLS";
    case BPF_PROG_TYPE_SCHED_ACT:    return "SCHED_ACT";
    case BPF_PROG_TYPE_LWT_IN:       return "LWT_IN";
    case BPF_PROG_TYPE_LWT_OUT:      return "LWT_OUT";
    case BPF_PROG_TYPE_LWT_XMIT:     return "LWT_XMIT";
    default:                          return "UNKNOWN";
    }
}

static void sigint_handler(int sig)
{
    (void)sig;
    running = 0;
}

/* ── Statistics ──────────────────────────────────────────────────── */

struct fuzz_stats {
    uint64_t total_iters;
    uint64_t accepted;
    uint64_t rejected;
    uint64_t test_run_ok;
    uint64_t test_run_fail;
    uint64_t oracle_checks;
    uint64_t oracle_violations;
    uint64_t gen_errors;
    uint64_t parse_errors;
    /* Well-formedness checks */
    uint64_t wf_checks;
    uint64_t wf_violations;
    /* Witness synthesis oracle stats */
    uint64_t witness_attempts;
    uint64_t witness_sink_reached;
    uint64_t witness_sound;
    uint64_t witness_soundness_bugs;
    uint64_t witness_inconclusive;
    uint64_t witness_errors;
    /* Value probe oracle stats */
    uint64_t vprobe_attempts;
    uint64_t vprobe_inverted;
    uint64_t vprobe_mismatch;
    uint64_t vprobe_cross_sign_gap;
    uint64_t vprobe_consistent;
    uint64_t vprobe_load_failed;
    uint64_t vprobe_run_failed;
    uint64_t vprobe_errors;
    /* State embedding oracle stats */
    uint64_t embed_sound;
    uint64_t embed_soundness_bugs;
    uint64_t embed_completeness_bugs;
    uint64_t embed_errors;
    /* JIT differential testing stats */
    uint64_t jit_diff_tests;
    uint64_t jit_diff_divergences;
    uint64_t jit_diff_load_mismatches;
    double   start_time;
};

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void print_stats(const struct fuzz_stats *st)
{
    double elapsed = now_sec() - st->start_time;
    double rate = st->total_iters / (elapsed > 0 ? elapsed : 1);

    printf("\n=== Fuzzing Statistics ===\n");
    printf("Elapsed:          %.1f s\n", elapsed);
    printf("Iterations:       %" PRIu64 " (%.1f/s)\n", st->total_iters, rate);
    printf("Accepted:         %" PRIu64 " (%.1f%%)\n",
           st->accepted,
           st->total_iters > 0 ? 100.0 * st->accepted / st->total_iters : 0);
    printf("Rejected:         %" PRIu64 "\n", st->rejected);
    printf("Test runs OK:     %" PRIu64 "\n", st->test_run_ok);
    printf("Test runs fail:   %" PRIu64 "\n", st->test_run_fail);
    printf("Oracle checks:    %" PRIu64 "\n", st->oracle_checks);
    printf("VIOLATIONS:       %" PRIu64 "\n", st->oracle_violations);
    printf("Gen errors:       %" PRIu64 "\n", st->gen_errors);
    printf("Parse errors:     %" PRIu64 "\n", st->parse_errors);
    printf("--- Well-formedness ---\n");
    printf("WF checks:        %" PRIu64 "\n", st->wf_checks);
    printf("WF VIOLATIONS:    %" PRIu64 "\n", st->wf_violations);
    printf("--- Witness Oracle ---\n");
    printf("Witness attempts: %" PRIu64 "\n", st->witness_attempts);
    printf("Witness sink hit: %" PRIu64 "\n", st->witness_sink_reached);
    printf("Witness sound:    %" PRIu64 "\n", st->witness_sound);
    printf("WITNESS BUGS:     %" PRIu64 "\n", st->witness_soundness_bugs);
    printf("Witness inconcl.: %" PRIu64 "\n", st->witness_inconclusive);
    printf("Witness errors:   %" PRIu64 "\n", st->witness_errors);
    printf("--- Value Probe Oracle ---\n");
    printf("VP attempts:      %" PRIu64 "\n", st->vprobe_attempts);
    printf("VP INVERTED:      %" PRIu64 "\n", st->vprobe_inverted);
    printf("VP MISMATCH:      %" PRIu64 "\n", st->vprobe_mismatch);
    printf("VP CROSS-SIGN:    %" PRIu64 "\n", st->vprobe_cross_sign_gap);
    printf("VP consistent:    %" PRIu64 "\n", st->vprobe_consistent);
    printf("VP load failed:   %" PRIu64 "\n", st->vprobe_load_failed);
    printf("VP run failed:    %" PRIu64 "\n", st->vprobe_run_failed);
    printf("VP errors:        %" PRIu64 "\n", st->vprobe_errors);
    printf("--- State Embedding Oracle ---\n");
    printf("Embed sound:      %" PRIu64 "\n", st->embed_sound);
    printf("EMBED SOUNDNESS:  %" PRIu64 "\n", st->embed_soundness_bugs);
    printf("EMBED COMPLETE:   %" PRIu64 "\n", st->embed_completeness_bugs);
    printf("Embed errors:     %" PRIu64 "\n", st->embed_errors);
    if (jit_diff_enabled) {
        printf("--- JIT Differential ---\n");
        printf("JIT diff tests:   %" PRIu64 "\n", st->jit_diff_tests);
        printf("JIT DIVERGENCES:  %" PRIu64 "\n", st->jit_diff_divergences);
        printf("JIT load mismatch:%" PRIu64 "\n", st->jit_diff_load_mismatches);
    }

    /* Final verdict: aggregate all oracle signals */
    uint64_t vp_confirmed = st->vprobe_inverted + st->vprobe_mismatch;
    uint64_t confirmed_bugs = vp_confirmed
                            + st->witness_soundness_bugs
                            + st->embed_soundness_bugs
                            + st->jit_diff_divergences;
    printf("=== Verdict ===\n");
    printf("  Confirmed soundness bugs:  %" PRIu64 "\n", confirmed_bugs);
    if (vp_confirmed > 0)
        printf("    Value Probe:  %" PRIu64 " (inverted=%" PRIu64 " mismatch=%" PRIu64 ")\n",
               vp_confirmed, st->vprobe_inverted, st->vprobe_mismatch);
    if (st->vprobe_cross_sign_gap > 0)
        printf("    VP cross-sign gap: %" PRIu64 " (runtime in s/u gap)\n",
               st->vprobe_cross_sign_gap);
    if (st->witness_soundness_bugs > 0)
        printf("    Witness:      %" PRIu64 "\n", st->witness_soundness_bugs);
    if (st->embed_soundness_bugs > 0)
        printf("    Embedding:    %" PRIu64 "\n", st->embed_soundness_bugs);
    if (st->jit_diff_divergences > 0)
        printf("    JIT diff:     %" PRIu64 "\n", st->jit_diff_divergences);
    if (confirmed_bugs == 0 && st->vprobe_cross_sign_gap == 0)
        printf("    (none)\n");
    printf("  Unconfirmed WF anomalies:  %" PRIu64 "\n",
           st->wf_violations > (vp_confirmed + st->vprobe_cross_sign_gap)
           ? st->wf_violations - (vp_confirmed + st->vprobe_cross_sign_gap)
           : 0);
    printf("==========================\n");
}

/* ── Violation reporting ─────────────────────────────────────────── */

static void save_violation(uint64_t seed, int insn_idx, int reg_num,
                           uint64_t actual, const struct reg_state *declared,
                           const struct gen_result *gen,
                           const char *vlog_buf)
{
    /* Create findings dir if needed */
    char filename[256];
    snprintf(filename, sizeof(filename),
             "findings/violation_%lu_insn%d_R%d.log",
             (unsigned long)seed, insn_idx, reg_num);

    FILE *f = fopen(filename, "w");
    if (!f) {
        fprintf(stderr, "Warning: cannot save violation to %s\n", filename);
        return;
    }

    fprintf(f, "=== VERIFIER SOUNDNESS VIOLATION ===\n");
    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
    fprintf(f, "Instruction index: %d\n", insn_idx);
    fprintf(f, "Register: R%d\n", reg_num);
    fprintf(f, "Actual value:   0x%" PRIx64 " (%" PRId64 ")\n",
            actual, (int64_t)actual);
    fprintf(f, "Declared bounds:\n");
    fprintf(f, "  smin=%" PRId64 " smax=%" PRId64 "\n",
            declared->smin_value, declared->smax_value);
    fprintf(f, "  umin=%" PRIu64 " umax=%" PRIu64 "\n",
            declared->umin_value, declared->umax_value);
    fprintf(f, "  s32_min=%d s32_max=%d\n",
            declared->s32_min_value, declared->s32_max_value);
    fprintf(f, "  u32_min=%u u32_max=%u\n",
            declared->u32_min_value, declared->u32_max_value);
    fprintf(f, "  tnum=(0x%" PRIx64 "; 0x%" PRIx64 ")\n",
            declared->tnum_value, declared->tnum_mask);

    fprintf(f, "\nProgram (%d insns):\n", gen->prog.len);
    for (int i = 0; i < gen->prog.len; i++) {
        const struct bpf_insn *in = &gen->prog.insns[i];
        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                i, in->code, in->dst_reg, in->src_reg, in->off, in->imm);
    }

    fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
    fclose(f);

    printf("  >>> Violation saved to %s\n", filename);
}

static void save_witness_result(uint64_t seed,
                                const struct witness_result *wr,
                                const struct gen_result *gen,
                                const char *vlog_buf)
{
    const char *tag = (wr->verdict == WSO_SOUNDNESS_BUG) ? "witness_bug" :
                      (wr->verdict == WSO_SOUND) ? "witness_sound" :
                      (wr->verdict == WSO_INCONCLUSIVE) ? "witness_inconclusive" :
                      "witness_error";

    char filename[256];
    snprintf(filename, sizeof(filename),
             "findings/%s_%lu_insn%d_R%d.log",
             tag, (unsigned long)seed,
             wr->cand.insn_idx, wr->cand.reg_num);

    FILE *f = fopen(filename, "w");
    if (!f) return;

    fprintf(f, "WITNESS ORACLE RESULT\n");
    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
    fprintf(f, "Verdict: %d\n", (int)wr->verdict);
    fprintf(f, "Candidate: insn=%d reg=R%d wf=0x%x\n",
            wr->cand.insn_idx, wr->cand.reg_num, wr->cand.wf_flags);
    fprintf(f, "u32 range: [%u, %u]\n", wr->cand.u32_min, wr->cand.u32_max);
    fprintf(f, "s32 range: [%d, %d]\n", wr->cand.s32_min, wr->cand.s32_max);
    fprintf(f, "Marker: load_ok=%d run_err=%d retval=%u sink_reached=%d len=%d\n",
            wr->marker_load_ok, wr->marker_run_err, wr->marker_retval,
            wr->sink_reached, wr->marker_len);
    fprintf(f, "Illegal: load_ok=%d len=%d\n",
            wr->illegal_load_ok, wr->illegal_len);
    if (wr->illegal_reject_reason[0])
        fprintf(f, "Illegal reject reason: %s\n", wr->illegal_reject_reason);

    fprintf(f, "\nProgram (%d insns):\n", gen->prog.len);
    for (int i = 0; i < gen->prog.len; i++) {
        const struct bpf_insn *in = &gen->prog.insns[i];
        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                i, in->code, in->dst_reg, in->src_reg, in->off, in->imm);
    }

    fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
    fclose(f);
}

/* ── Oracle check for one program ────────────────────────────────── */

/*
 * Sentinel value written to oracle map entries before each run.
 * If the oracle probe is on a dead code path (branch taken), the
 * BPF program never writes to the map, so the sentinel remains.
 * We detect this and skip the bounds check.
 */
#define ORACLE_SENTINEL 0xDEADC0DE5AFE1234ULL

static int run_oracle_check(int prog_fd, int oracle_map_fd,
                            const struct gen_result *gen,
                            const struct parsed_verifier_log *plog,
                            const char *vlog_buf,
                            uint64_t seed,
                            struct fuzz_stats *stats,
                            int verbose)
{
    /* Write sentinel to all oracle map entries before running.
     * If a probe path is dead code, the sentinel value will remain
     * and we'll know not to check bounds against stale data. */
    for (int i = 0; i < gen->num_oracle_points; i++) {
        uint32_t key = gen->oracle_map_keys[i];
        uint64_t sentinel = ORACLE_SENTINEL;
        bpf_map_update_elem(oracle_map_fd, &key, &sentinel, 0);
    }

    /* Execute the program */
    uint8_t dummy_data[64] = {0};
    struct prog_test_run_result tr = bpf_prog_test_run(
        prog_fd, dummy_data, sizeof(dummy_data), NULL, NULL, 1);

    if (tr.err != 0) {
        stats->test_run_fail++;
        return -1;
    }
    stats->test_run_ok++;

    int violations = 0;

    /* Read oracle values and check against declared bounds */
    for (int i = 0; i < gen->num_oracle_points; i++) {
        uint32_t key = gen->oracle_map_keys[i];
        uint64_t actual = 0;

        if (bpf_map_lookup_elem(oracle_map_fd, &key, &actual) != 0)
            continue;

        /* If sentinel is still present, the oracle probe was on a dead
         * code path (e.g., branch skipped it).  Skip this check. */
        if (actual == ORACLE_SENTINEL) {
            if (verbose)
                printf("    Oracle skip: insn=%d R%d (dead path)\n",
                       gen->oracle_insn_idxs[i], gen->oracle_reg_nums[i]);
            continue;
        }

        int insn_idx = gen->oracle_insn_idxs[i];
        int reg_num = gen->oracle_reg_nums[i];

        stats->oracle_checks++;

        /* Check bounds at the exact oracle probe instruction only.
         * Previously we searched delta=[0,2] which could match state
         * from BEFORE a branch — causing false positives when the probe
         * was on an un-taken fall-through path. */
        int detail = check_reg_bounds_detailed(plog, insn_idx,
                                               reg_num, actual);

        /* Fallback: try one instruction before (the verifier state line
         * is printed at the start of the instruction, so the state
         * "at insn N" describes registers BEFORE insn N executes) */
        if (detail == -1)
            detail = check_reg_bounds_detailed(plog, insn_idx - 1,
                                               reg_num, actual);

        if (detail > 0) {
            /* VIOLATION! Report which domains failed */
            violations++;
            stats->oracle_violations++;

            printf("\n!!! VIOLATION at seed=%lu insn=%d R%d !!!\n",
                   (unsigned long)seed, insn_idx, reg_num);
            printf("    Actual: 0x%" PRIx64 " (%" PRId64 ")\n",
                   actual, (int64_t)actual);
            printf("    Failed domains:");
            if (detail & DOMAIN_U64) printf(" u64");
            if (detail & DOMAIN_S64) printf(" s64");
            if (detail & DOMAIN_U32) printf(" u32");
            if (detail & DOMAIN_S32) printf(" s32");
            if (detail & DOMAIN_TNUM) printf(" tnum");
            printf("\n");

            /* Find the reg state for detailed report */
            for (int j = 0; j < plog->num_insns; j++) {
                if (plog->insns[j].insn_idx >= insn_idx - 1 &&
                    plog->insns[j].insn_idx <= insn_idx) {
                    const struct reg_state *rs = &plog->insns[j].regs[reg_num];
                    if (rs->present) {
                        save_violation(seed, insn_idx, reg_num,
                                       actual, rs, gen, vlog_buf);
                        break;
                    }
                }
            }
        } else if (detail == 0 && verbose) {
            printf("    Oracle OK: insn=%d R%d = 0x%" PRIx64 "\n",
                   insn_idx, reg_num, actual);
        }
    }

    return violations;
}

/* ── Main fuzzing loop ───────────────────────────────────────────── */

static void fuzz_loop(int num_iters, uint64_t start_seed,
                      const char *template_name, int complexity,
                      int verbose, int quiet)
{
    /* Create oracle map */
    int oracle_map_fd = bpf_create_oracle_map(64);
    if (oracle_map_fd < 0) {
        perror("Failed to create oracle map");
        return;
    }

    /* Set up verifier log buffer */
    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    /* Determine which generators to use */
    int use_alu32 = 1, use_boundary = 1, use_micro = 1, use_random = 1;
    if (template_name) {
        if (strcmp(template_name, "alu32") == 0) {
            use_boundary = 0; use_micro = 0; use_random = 0;
        } else if (strcmp(template_name, "boundary") == 0) {
            use_alu32 = 0; use_micro = 0; use_random = 0;
        } else if (strcmp(template_name, "micro") == 0) {
            use_alu32 = 0; use_boundary = 0; use_random = 0;
        } else if (strcmp(template_name, "random") == 0) {
            use_alu32 = 0; use_boundary = 0; use_micro = 0;
        }
    }

    int num_generators = use_alu32 + use_boundary + use_micro + use_random;
    generator_fn generators[4];
    const char *gen_names[4];
    int gi = 0;
    if (use_micro) {
        generators[gi] = gen_micro;
        gen_names[gi] = "micro";
        gi++;
    }
    if (use_alu32) {
        generators[gi] = gen_alu32_bitwise;
        gen_names[gi] = "alu32_bitwise";
        gi++;
    }
    if (use_boundary) {
        generators[gi] = gen_32_64_boundary;
        gen_names[gi] = "32_64_boundary";
        gi++;
    }
    if (use_random) {
        generators[gi] = gen_random_body;
        gen_names[gi] = "random_body";
        gi++;
    }

    /* Detect JIT diff capability — prefer interpreter-vs-JIT over harden */
    enum jit_diff_mode jit_mode = JIT_DIFF_HARDEN;
    if (jit_diff_enabled) {
        if (jit_diff_interp_available()) {
            jit_mode = JIT_DIFF_INTERP_JIT;
        } else if (jit_diff_harden_available()) {
            jit_mode = JIT_DIFF_HARDEN;
        } else {
            fprintf(stderr, "Warning: no JIT diff mode available, "
                            "disabling JIT diff\n");
            jit_diff_enabled = 0;
        }
    }

    struct fuzz_stats stats = { 0 };
    stats.start_time = now_sec();

    if (!quiet) {
        printf("Starting verifier fuzzing...\n");
        printf("  Iterations: %d\n", num_iters);
        printf("  Starting seed: %lu\n", (unsigned long)start_seed);
        printf("  Complexity: %d (%s)\n", complexity,
               complexity == 1 ? "short" : complexity == 3 ? "long" : "medium");
        printf("  Templates: %s%s%s%s\n",
               use_alu32 ? "alu32 " : "",
               use_boundary ? "boundary " : "",
               use_micro ? "micro " : "",
               use_random ? "random " : "");
        printf("  Oracle map fd: %d\n", oracle_map_fd);
        printf("  JIT diff: %s\n",
               jit_diff_enabled ?
               (jit_mode == JIT_DIFF_INTERP_JIT ? "ENABLED (interp vs JIT)" :
                "ENABLED (harden)") : "disabled");
        printf("  Press Ctrl+C to stop early\n\n");
    }

    for (int i = 0; i < num_iters && running; i++) {
        uint64_t seed = start_seed + i;

        /* Pick a generator */
        struct rng_state rng;
        rng_init(&rng, seed);
        int gen_idx = rng_range(&rng, num_generators);

        /* Generate program */
        struct gen_config cfg;
        gen_config_default(&cfg);
        cfg.seed = seed;
        cfg.oracle_map_fd = oracle_map_fd;
        cfg.complexity = complexity;

        struct gen_result gen;
        rng_init(&rng, seed);  /* reset RNG for reproducibility */

        int rc = generators[gen_idx](&cfg, &gen, &rng);
        if (rc != 0) {
            stats.gen_errors++;
            continue;
        }

        stats.total_iters++;

        /* Pick random prog type */
        enum bpf_prog_type prog_type = skb_prog_types[rng_range(&rng, NUM_SKB_PROG_TYPES)];

        /* Load program */
        verifier_log_reset(&vlog);
        struct prog_load_result res = bpf_prog_load(
            prog_type,
            gen.prog.insns, gen.prog.len,
            "GPL", &vlog);

        if (!res.accepted) {
            stats.rejected++;
            continue;
        }
        stats.accepted++;

        /* Parse verifier log */
        struct parsed_verifier_log plog;
        rc = parse_verifier_log(vlog.buf, &plog);
        if (rc != 0) {
            stats.parse_errors++;
            bpf_close_fd(res.fd);
            continue;
        }

        if (verbose && !quiet) {
            printf("[%d] seed=%lu gen=%s pt=%s accepted (%d insns, %d oracle pts)\n",
                   i, (unsigned long)seed, gen_names[gen_idx],
                   prog_type_name(prog_type),
                   gen.prog.len, gen.num_oracle_points);
        }

        /* Run well-formedness checks on all parsed register states.
         * Collect ALL VP-eligible candidates (up to 8) for multi-register probing. */
        #define HARNESS_MAX_VP_CANDS 8
        struct witness_candidate vp_cands[HARNESS_MAX_VP_CANDS];
        int num_vp_cands = 0;
        int first_witness_idx = -1;

        for (int j = 0; j < plog.num_insns; j++) {
            const struct insn_state *ist = &plog.insns[j];
            if (!ist->valid) continue;
            for (int r = 0; r < MAX_BPF_REGS; r++) {
                if (!ist->regs[r].present ||
                    ist->regs[r].type != REG_SCALAR_VALUE)
                    continue;
                stats.wf_checks++;
                int wf = check_reg_wellformedness(&ist->regs[r]);
                if (wf != 0) {
                    stats.wf_violations++;
                    if (num_vp_cands < HARNESS_MAX_VP_CANDS &&
                        (wf & (WF_U32_ORDER | WF_S32_ORDER |
                               WF_U64_ORDER | WF_S64_ORDER |
                               WF_CROSS_SIGN_U32 | WF_CROSS_SIGN_U64))) {
                        fill_candidate(&vp_cands[num_vp_cands], ist, r, wf,
                                       &ist->regs[r]);
                        if (first_witness_idx < 0)
                            first_witness_idx = num_vp_cands;
                        num_vp_cands++;
                    }
                    if (!quiet) {
                        printf("\n!!! WF VIOLATION seed=%lu insn=%d R%d flags=0x%x !!!\n",
                               (unsigned long)seed, ist->insn_idx, r, wf);
                        print_reg_state(&ist->regs[r], r);
                    }
                    /* Save to findings */
                    char fname[256];
                    snprintf(fname, sizeof(fname),
                             "findings/wf_violation_%lu_insn%d_R%d.log",
                             (unsigned long)seed, ist->insn_idx, r);
                    FILE *f = fopen(fname, "w");
                    if (f) {
                        fprintf(f, "WELL-FORMEDNESS VIOLATION\n");
                        fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                        fprintf(f, "Insn: %d, Register: R%d\n",
                                ist->insn_idx, r);
                        fprintf(f, "Flags: 0x%x\n", wf);
                        if (wf & WF_TNUM_OVERLAP)
                            fprintf(f, "  - tnum: (value & mask) != 0\n");
                        if (wf & WF_U64_ORDER)
                            fprintf(f, "  - umin > umax\n");
                        if (wf & WF_S64_ORDER)
                            fprintf(f, "  - smin > smax\n");
                        if (wf & WF_U32_ORDER)
                            fprintf(f, "  - u32_min > u32_max\n");
                        if (wf & WF_S32_ORDER)
                            fprintf(f, "  - s32_min > s32_max\n");
                        if (wf & WF_TNUM_UMIN)
                            fprintf(f, "  - umin < tnum_value\n");
                        if (wf & WF_TNUM_UMAX)
                            fprintf(f, "  - umax > tnum_value|tnum_mask\n");
                        if (wf & WF_TNUM_U32MIN)
                            fprintf(f, "  - u32_min < tnum32_value\n");
                        if (wf & WF_TNUM_U32MAX)
                            fprintf(f, "  - u32_max > tnum32_value|mask\n");
                        if (wf & WF_CROSS_SIGN_U64)
                            fprintf(f, "  - signed/unsigned 64-bit mismatch\n");
                        if (wf & WF_CROSS_SIGN_U32)
                            fprintf(f, "  - signed/unsigned 32-bit mismatch\n");
                        fprintf(f, "\nRegister state:\n");
                        const struct reg_state *rr = &ist->regs[r];
                        fprintf(f, "  smin=%" PRId64 " smax=%" PRId64 "\n",
                                rr->smin_value, rr->smax_value);
                        fprintf(f, "  umin=%" PRIu64 " umax=%" PRIu64 "\n",
                                rr->umin_value, rr->umax_value);
                        fprintf(f, "  s32_min=%d s32_max=%d\n",
                                rr->s32_min_value, rr->s32_max_value);
                        fprintf(f, "  u32_min=%u u32_max=%u\n",
                                rr->u32_min_value, rr->u32_max_value);
                        fprintf(f, "  tnum=(0x%" PRIx64 "; 0x%" PRIx64 ")\n",
                                rr->tnum_value, rr->tnum_mask);
                        fprintf(f, "\nVerifier log:\n%s\n",
                                vlog.buf ? vlog.buf : "(none)");
                        fclose(f);
                    }
                }
            }
        }

        /* Witness oracle on first candidate (slow — once per program) */
        if (first_witness_idx >= 0) {
            struct witness_candidate *w_cand = &vp_cands[first_witness_idx];
            stats.witness_attempts++;
            struct witness_result wr = run_witness_oracle(
                gen.prog.insns, gen.prog.len, w_cand, prog_type);

            if (wr.sink_reached)
                stats.witness_sink_reached++;

            switch (wr.verdict) {
            case WSO_SOUND:
                stats.witness_sound++;
                if (verbose) {
                    printf("[witness] sound seed=%lu insn=%d R%d wf=0x%x u32=[%u,%u] s32=[%d,%d] reject='%s'\n",
                           (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num,
                           w_cand->wf_flags, w_cand->u32_min, w_cand->u32_max,
                           w_cand->s32_min, w_cand->s32_max,
                           wr.illegal_reject_reason);
                }
                break;
            case WSO_SOUNDNESS_BUG:
                stats.witness_soundness_bugs++;
                if (!quiet) {
                    printf("\n!!! WITNESS SOUNDNESS BUG at seed=%lu !!!\n",
                           (unsigned long)seed);
                    printf("    Candidate: insn=%d R%d wf=0x%x u32=[%u,%u]\n",
                           w_cand->insn_idx, w_cand->reg_num, w_cand->wf_flags,
                           w_cand->u32_min, w_cand->u32_max);
                }
                break;
            case WSO_INCONCLUSIVE:
                stats.witness_inconclusive++;
                if (verbose) {
                    printf("[witness] inconclusive seed=%lu insn=%d R%d "
                           "(marker_load=%d run_err=%d retval=%u sink=%d illegal_load=%d)\n",
                           (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num,
                           wr.marker_load_ok, wr.marker_run_err, wr.marker_retval,
                           wr.sink_reached, wr.illegal_load_ok);
                }
                break;
            case WSO_ERROR:
                stats.witness_errors++;
                if (verbose) {
                    printf("[witness] error seed=%lu insn=%d R%d\n",
                           (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num);
                }
                break;
            }

            if (wr.verdict == WSO_SOUNDNESS_BUG)
                save_witness_result(seed, &wr, &gen, vlog.buf);
        }

        /* Value Probe on ALL candidates (fast — each is load + test_run) */
        for (int ci = 0; ci < num_vp_cands; ci++) {
            struct witness_candidate *cand = &vp_cands[ci];

            /* 32-bit VP */
            if (cand->wf_flags & (WF_U32_ORDER | WF_S32_ORDER | WF_CROSS_SIGN_U32)) {
                stats.vprobe_attempts++;
                struct vprobe_result vp = run_value_probe(
                    gen.prog.insns, gen.prog.len, cand, prog_type);

                switch (vp.verdict) {
                case VP_INVERTED_BOUNDS:
                    stats.vprobe_inverted++;
                    if (!quiet)
                        printf("  [VP] INVERTED seed=%lu insn=%d R%d "
                               "actual=0x%x decl=[%u,%u]\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num,
                               vp.runtime_u32_val, vp.declared_u32_min, vp.declared_u32_max);
                    break;
                case VP_BOUNDS_MISMATCH:
                    stats.vprobe_mismatch++;
                    if (!quiet) {
                        printf("\n!!! VP MISMATCH seed=%lu insn=%d R%d !!!\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num);
                        printf("    Actual: 0x%x (%u)  Declared u32: [%u, %u]\n",
                               vp.runtime_u32_val, vp.runtime_u32_val,
                               vp.declared_u32_min, vp.declared_u32_max);
                    }
                    break;
                case VP_CROSS_SIGN_GAP:
                    stats.vprobe_cross_sign_gap++;
                    if (!quiet)
                        printf("  [VP] CROSS-SIGN GAP seed=%lu insn=%d R%d "
                               "actual=0x%x (s32=%d) s32_decl=[%d,%d]\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num,
                               vp.runtime_u32_val, (int32_t)vp.runtime_u32_val,
                               cand->s32_min, cand->s32_max);
                    break;
                case VP_CONSISTENT:    stats.vprobe_consistent++; break;
                case VP_LOAD_FAILED:   stats.vprobe_load_failed++; break;
                case VP_RUN_FAILED:    stats.vprobe_run_failed++; break;
                case VP_ERROR:         stats.vprobe_errors++; break;
                }

                if (vp.verdict == VP_INVERTED_BOUNDS || vp.verdict == VP_BOUNDS_MISMATCH
                    || vp.verdict == VP_CROSS_SIGN_GAP) {
                    const char *tag = (vp.verdict == VP_INVERTED_BOUNDS) ?
                                      "vprobe_inverted" :
                                      (vp.verdict == VP_CROSS_SIGN_GAP) ?
                                      "vprobe_crosssign" : "vprobe_mismatch";
                    const char *label = (vp.verdict == VP_INVERTED_BOUNDS) ?
                                        "INVERTED BOUNDS" :
                                        (vp.verdict == VP_CROSS_SIGN_GAP) ?
                                        "CROSS-SIGN GAP" : "BOUNDS MISMATCH";
                    char fname[256];
                    snprintf(fname, sizeof(fname), "findings/%s_%lu_insn%d_R%d.log",
                             tag, (unsigned long)seed, cand->insn_idx, cand->reg_num);
                    FILE *f = fopen(fname, "w");
                    if (f) {
                        fprintf(f, "VALUE PROBE RESULT: %s\n", label);
                        fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                        fprintf(f, "Candidate: insn=%d R%d wf=0x%x\n",
                                cand->insn_idx, cand->reg_num, cand->wf_flags);
                        fprintf(f, "Runtime u32: 0x%x (%u) s32=%d\n",
                                vp.runtime_u32_val, vp.runtime_u32_val,
                                (int32_t)vp.runtime_u32_val);
                        fprintf(f, "Declared u32: [%u, %u]\n",
                                vp.declared_u32_min, vp.declared_u32_max);
                        fprintf(f, "Declared s32: [%d, %d]\n",
                                cand->s32_min, cand->s32_max);
                        fprintf(f, "\nOriginal program (%d insns):\n", gen.prog.len);
                        for (int k = 0; k < gen.prog.len; k++) {
                            const struct bpf_insn *in = &gen.prog.insns[k];
                            fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                                    k, in->code, in->dst_reg, in->src_reg, in->off, in->imm);
                        }
                        fprintf(f, "\nVerifier log:\n%s\n", vlog.buf ? vlog.buf : "(none)");
                        fclose(f);
                    }
                }
            }

            /* 64-bit VP */
            if (cand->wf_flags & (WF_U64_ORDER | WF_S64_ORDER | WF_CROSS_SIGN_U64)) {
                stats.vprobe_attempts++;
                struct vprobe_result vp64 = run_value_probe_64(
                    gen.prog.insns, gen.prog.len, cand, prog_type);

                switch (vp64.verdict) {
                case VP_INVERTED_BOUNDS:
                    stats.vprobe_inverted++;
                    if (!quiet)
                        printf("  [VP64] INVERTED seed=%lu insn=%d R%d "
                               "actual=0x%" PRIx64 " decl=[%" PRIu64 ",%" PRIu64 "]\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num,
                               vp64.runtime_u64_val, vp64.declared_u64_min, vp64.declared_u64_max);
                    break;
                case VP_BOUNDS_MISMATCH:
                    stats.vprobe_mismatch++;
                    if (!quiet) {
                        printf("\n!!! VP64 MISMATCH seed=%lu insn=%d R%d !!!\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num);
                        printf("    Actual: 0x%" PRIx64 "  Declared: [%" PRIu64 ", %" PRIu64 "]\n",
                               vp64.runtime_u64_val, vp64.declared_u64_min, vp64.declared_u64_max);
                    }
                    break;
                case VP_CROSS_SIGN_GAP:
                    stats.vprobe_cross_sign_gap++;
                    if (!quiet)
                        printf("  [VP64] CROSS-SIGN GAP seed=%lu insn=%d R%d "
                               "actual=0x%" PRIx64 " (s64=%" PRId64 ") "
                               "s64_decl=[%" PRId64 ",%" PRId64 "]\n",
                               (unsigned long)seed, cand->insn_idx, cand->reg_num,
                               vp64.runtime_u64_val, (int64_t)vp64.runtime_u64_val,
                               cand->s64_min, cand->s64_max);
                    break;
                case VP_CONSISTENT:    stats.vprobe_consistent++; break;
                case VP_LOAD_FAILED:   stats.vprobe_load_failed++; break;
                case VP_RUN_FAILED:    stats.vprobe_run_failed++; break;
                case VP_ERROR:         stats.vprobe_errors++; break;
                }

                if (vp64.verdict == VP_INVERTED_BOUNDS || vp64.verdict == VP_BOUNDS_MISMATCH
                    || vp64.verdict == VP_CROSS_SIGN_GAP) {
                    const char *tag = (vp64.verdict == VP_INVERTED_BOUNDS) ?
                                      "vprobe64_inverted" :
                                      (vp64.verdict == VP_CROSS_SIGN_GAP) ?
                                      "vprobe64_crosssign" : "vprobe64_mismatch";
                    const char *label64 = (vp64.verdict == VP_INVERTED_BOUNDS) ?
                                          "INVERTED BOUNDS" :
                                          (vp64.verdict == VP_CROSS_SIGN_GAP) ?
                                          "CROSS-SIGN GAP" : "BOUNDS MISMATCH";
                    char fname[256];
                    snprintf(fname, sizeof(fname), "findings/%s_%lu_insn%d_R%d.log",
                             tag, (unsigned long)seed, cand->insn_idx, cand->reg_num);
                    FILE *f = fopen(fname, "w");
                    if (f) {
                        fprintf(f, "64-BIT VALUE PROBE RESULT: %s\n", label64);
                        fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                        fprintf(f, "Candidate: insn=%d R%d wf=0x%x\n",
                                cand->insn_idx, cand->reg_num, cand->wf_flags);
                        fprintf(f, "Runtime u64: 0x%" PRIx64 " (%" PRIu64 ")\n",
                                vp64.runtime_u64_val, vp64.runtime_u64_val);
                        fprintf(f, "Declared u64: [%" PRIu64 ", %" PRIu64 "]\n",
                                vp64.declared_u64_min, vp64.declared_u64_max);
                        fprintf(f, "\nOriginal program (%d insns):\n", gen.prog.len);
                        for (int k = 0; k < gen.prog.len; k++) {
                            const struct bpf_insn *in = &gen.prog.insns[k];
                            fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                                    k, in->code, in->dst_reg, in->src_reg, in->off, in->imm);
                        }
                        fprintf(f, "\nVerifier log:\n%s\n", vlog.buf ? vlog.buf : "(none)");
                        fclose(f);
                    }
                }
            }
        }

        /* Run Layer 1 oracle check (log introspection) */
        if (gen.num_oracle_points > 0) {
            run_oracle_check(res.fd, oracle_map_fd, &gen, &plog,
                             vlog.buf, seed, &stats, verbose);
        }

        /* Run Layer 2 oracle: State Embedding (SEV approach)
         * Skip for programs with subfunctions (embedding modifies footer
         * which would break subfunc layout).
         * Detect subfunc: find MOV64_REG(R0,Rx)+EXIT footer; if more insns follow, has subfuncs. */
        int has_subfunc = 0;
        for (int si = 0; si + 1 < gen.prog.len; si++) {
            if (gen.prog.insns[si].code == (BPF_ALU64 | BPF_MOV | BPF_X) &&
                gen.prog.insns[si].dst_reg == BPF_REG_0 &&
                gen.prog.insns[si + 1].code == (BPF_JMP | BPF_EXIT)) {
                if (si + 2 < gen.prog.len) has_subfunc = 1;
                break;
            }
        }
        struct embedding_result emb;
        if (has_subfunc) {
            emb.verdict = EMBED_SOUND;  /* skip silently */
        } else {
            emb = run_state_embedding(
                gen.prog.insns, gen.prog.len, res.fd, oracle_map_fd, prog_type);
        }

        switch (emb.verdict) {
        case EMBED_SOUND:
            stats.embed_sound++;
            break;
        case EMBED_SOUNDNESS_BUG:
            stats.embed_soundness_bugs++;
            printf("\n!!! STATE EMBEDDING: SOUNDNESS BUG at seed=%lu !!!\n",
                   (unsigned long)seed);
            printf("    Expected fold: 0x%" PRIx64 "\n", emb.expected_fold);
            printf("    Embedded program: %d insns\n", emb.embedded_insn_cnt);
            /* Save details */
            {
                char fname[256];
                snprintf(fname, sizeof(fname),
                         "findings/embed_soundness_%lu.log",
                         (unsigned long)seed);
                FILE *f = fopen(fname, "w");
                if (f) {
                    fprintf(f, "SOUNDNESS BUG (State Embedding Oracle)\n");
                    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                    fprintf(f, "Expected fold: 0x%" PRIx64 "\n", emb.expected_fold);
                    fprintf(f, "Original program (%d insns):\n", gen.prog.len);
                    for (int j = 0; j < gen.prog.len; j++) {
                        const struct bpf_insn *in = &gen.prog.insns[j];
                        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                                j, in->code, in->dst_reg, in->src_reg, in->off, in->imm);
                    }
                    fprintf(f, "\nVerifier log:\n%s\n", vlog.buf ? vlog.buf : "(none)");
                    fclose(f);
                    printf("    Saved to %s\n", fname);
                }
            }
            break;
        case EMBED_COMPLETENESS_BUG:
            stats.embed_completeness_bugs++;
            if (verbose) {
                printf("[embed] completeness bug at seed=%lu: %s\n",
                       (unsigned long)seed, emb.reject_reason);
            }
            break;
        case EMBED_ERROR:
            stats.embed_errors++;
            break;
        }

        /* Run Layer 3 oracle: JIT Differential (harden=0 vs harden=2) */
        if (jit_diff_enabled) {
            struct jit_diff_result jdiff = run_jit_diff_test(
                gen.prog.insns, gen.prog.len,
                oracle_map_fd, gen.num_oracle_points,
                jit_mode, prog_type);
            stats.jit_diff_tests++;

            if (jdiff.load_a_ok != jdiff.load_b_ok) {
                stats.jit_diff_load_mismatches++;
                if (!quiet) {
                    printf("[jit-diff] load mismatch at seed=%lu "
                           "(unhardened=%s hardened=%s)\n",
                           (unsigned long)seed,
                           jdiff.load_a_ok ? "OK" : "FAIL",
                           jdiff.load_b_ok ? "OK" : "FAIL");
                }
            }

            if (jdiff.divergence) {
                stats.jit_diff_divergences++;
                printf("\n!!! JIT DIVERGENCE at seed=%lu !!!\n",
                       (unsigned long)seed);
                printf("    Unhardened retval: 0x%x\n", jdiff.retval_a);
                printf("    Hardened retval:   0x%x\n", jdiff.retval_b);
                printf("    Map divergences:   %d\n", jdiff.map_divergences);

                char fname[256];
                snprintf(fname, sizeof(fname),
                         "findings/jit_divergence_%lu.log",
                         (unsigned long)seed);
                FILE *f = fopen(fname, "w");
                if (f) {
                    fprintf(f, "JIT DIVERGENCE (harden=0 vs harden=2)\n");
                    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                    fprintf(f, "Unhardened retval: 0x%x\n", jdiff.retval_a);
                    fprintf(f, "Hardened retval:   0x%x\n", jdiff.retval_b);
                    fprintf(f, "Map divergences:   %d\n", jdiff.map_divergences);
                    fprintf(f, "\nProgram (%d insns):\n", gen.prog.len);
                    for (int j = 0; j < gen.prog.len; j++) {
                        const struct bpf_insn *in = &gen.prog.insns[j];
                        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d "
                                "off=%d imm=%d\n",
                                j, in->code, in->dst_reg, in->src_reg,
                                in->off, in->imm);
                    }
                    fprintf(f, "\nVerifier log:\n%s\n",
                            vlog.buf ? vlog.buf : "(none)");
                    fclose(f);
                    printf("    Saved to %s\n", fname);
                }
            }
        }

        bpf_close_fd(res.fd);

        /* Progress report every 1000 iterations */
        if (!quiet && stats.total_iters % 1000 == 0) {
            double elapsed = now_sec() - stats.start_time;
            printf("[progress] %" PRIu64 " iters, %" PRIu64 " accepted, "
                   "%" PRIu64 " oracle checks, %" PRIu64 " violations "
                   "(%.0f/s)\n",
                   stats.total_iters, stats.accepted,
                   stats.oracle_checks, stats.oracle_violations,
                   stats.total_iters / elapsed);
        }
    }

    print_stats(&stats);

    verifier_log_free(&vlog);
    close(oracle_map_fd);
}

/* ── Entry point ─────────────────────────────────────────────────── */

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options]\n"
        "  -n <count>    Number of iterations (default: 10000)\n"
        "  -s <seed>     Starting RNG seed (default: time-based)\n"
        "  -t <template> Generator: alu32, boundary, micro, random, all (default: all)\n"
        "                Works with both normal and mutation (-m) modes\n"
        "  -c <1|2|3>    Complexity: 1=short, 2=medium (default), 3=long programs\n"
        "  -m            Mutation mode: coverage-guided mutation fuzzing\n"
        "  -j            Enable JIT differential testing (harden=0 vs harden=2)\n"
        "  -v            Verbose output\n"
        "  -q            Quiet (only violations)\n"
        "  -h            Help\n",
        prog);
}

int main(int argc, char **argv)
{
    int num_iters = 10000;
    uint64_t seed = (uint64_t)time(NULL);
    const char *template_name = "all";
    int complexity = 2;
    int verbose = 0;
    int quiet = 0;
    int mutation_mode = 0;

    int opt;
    while ((opt = getopt(argc, argv, "n:s:t:c:mjvqh")) != -1) {
        switch (opt) {
        case 'n': num_iters = atoi(optarg); break;
        case 's': seed = (uint64_t)atol(optarg); break;
        case 't': template_name = optarg; break;
        case 'c': complexity = atoi(optarg);
                  if (complexity < 1) complexity = 1;
                  if (complexity > 3) complexity = 3;
                  break;
        case 'm': mutation_mode = 1; break;
        case 'j': jit_diff_enabled = 1; break;
        case 'v': verbose = 1; break;
        case 'q': quiet = 1; break;
        case 'h':
        default:
            usage(argv[0]);
            return opt == 'h' ? 0 : 1;
        }
    }

    signal(SIGINT, sigint_handler);

    /* Run exploit probe at startup to check kernel vulnerability */
    if (!quiet) {
        printf("--- Exploit Probe (CVE-2021-3490) ---\n");
        run_exploit_probe_battery(verbose);
        printf("-------------------------------------\n\n");
    }

    if (mutation_mode) {
        coverage_guided_fuzz_loop(num_iters, seed, complexity, verbose, quiet,
                                  template_name);
    } else {
        fuzz_loop(num_iters, seed, template_name, complexity, verbose, quiet);
    }

    return 0;
}
