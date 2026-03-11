/*
 * mutation_engine.c — Coverage-guided mutation fuzzing loop
 *
 * Reference: Buzzer (Google) coverage_based.go strategy
 *
 * Two-phase loop:
 *   Phase 1 (Seeding, first 5%): gen_random_body() to populate corpus
 *   Phase 2 (Mutation, remaining 95%): mutate top corpus entries
 *
 * Coverage integration:
 *   - KCOV wraps bpf_prog_load() to collect verifier code path PCs
 *   - Programs with new PC bits or new XOR fingerprint enter corpus
 *   - Without KCOV: all accepted programs enter corpus (fallback mode)
 *
 * Oracle stack runs on every accepted program:
 *   - Layer 0: Well-formedness checks on parsed verifier state
 *   - Layer 2: State embedding (SEV approach)
 *   - Layer 3: JIT differential (harden mode)
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <inttypes.h>
#include <sys/stat.h>

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include "src/common/verifier_log.h"
#include "src/common/kcov.h"
#include "src/generators/generator.h"
#include "src/verifier/coverage.h"
#include "src/verifier/mutation.h"
#include "src/verifier/state_embedding.h"
#include "src/verifier/soundness_witness.h"
#include "src/jit/jit_diff.h"

/* ── External running flag from harness ──────────────────────────── */

extern volatile int running;
extern int jit_diff_enabled;

/* ── SKB-compatible prog types for multi-prog-type fuzzing ───────── */

/*
 * All these types use __sk_buff as ctx, support bpf_prog_test_run_skb,
 * and don't require expected_attach_type or attach fd.
 * Changing prog_type exercises different is_valid_access() and helper
 * whitelists in the verifier without any generator changes.
 */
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

/* ── Statistics ──────────────────────────────────────────────────── */

struct mutation_stats {
    uint64_t total_iters;
    uint64_t seed_iters;
    uint64_t mutate_iters;
    uint64_t fresh_iters;      /* random programs during mutation phase */
    uint64_t accepted;
    uint64_t rejected;
    uint64_t mutations_applied;
    /* Coverage */
    uint64_t new_pc_bits;
    uint64_t new_fingerprints;
    uint64_t corpus_additions;
    /* Oracles */
    uint64_t wf_checks;
    uint64_t wf_violations;
    uint64_t witness_attempts;
    uint64_t witness_sink_reached;
    uint64_t witness_sound;
    uint64_t witness_soundness_bugs;
    uint64_t witness_inconclusive;
    uint64_t witness_errors;
    /* Value probe */
    uint64_t vprobe_attempts;
    uint64_t vprobe_inverted;
    uint64_t vprobe_mismatch;
    uint64_t vprobe_cross_sign_gap;
    uint64_t vprobe_consistent;
    uint64_t vprobe_load_failed;
    uint64_t vprobe_run_failed;
    uint64_t vprobe_errors;
    uint64_t embed_sound;
    uint64_t embed_soundness_bugs;
    uint64_t embed_completeness_bugs;
    uint64_t embed_errors;
    uint64_t jit_diff_tests;
    uint64_t jit_diff_divergences;
    uint64_t jit_diff_load_mismatches;
    double   start_time;
};

static double mutation_now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec * 1e-9;
}

static void print_mutation_stats(const struct mutation_stats *st,
                                  const struct corpus *corpus,
                                  const struct cov_bitmap *bm,
                                  int has_kcov)
{
    double elapsed = mutation_now_sec() - st->start_time;
    double rate = st->total_iters / (elapsed > 0 ? elapsed : 1);

    printf("\n=== Mutation Fuzzing Statistics ===\n");
    printf("Elapsed:          %.1f s\n", elapsed);
    printf("Iterations:       %" PRIu64 " (%.1f/s)\n", st->total_iters, rate);
    printf("  Seed phase:     %" PRIu64 "\n", st->seed_iters);
    printf("  Mutate phase:   %" PRIu64 "\n", st->mutate_iters);
    printf("  Fresh inject:   %" PRIu64 "\n", st->fresh_iters);
    printf("Accepted:         %" PRIu64 " (%.1f%%)\n",
           st->accepted,
           st->total_iters > 0 ? 100.0 * st->accepted / st->total_iters : 0);
    printf("Rejected:         %" PRIu64 "\n", st->rejected);
    printf("Mutations applied:%" PRIu64 "\n", st->mutations_applied);
    printf("--- Coverage ---\n");
    printf("KCOV:             %s\n", has_kcov ? "ENABLED" : "fallback (no KCOV)");
    printf("Bitmap bits:      %" PRIu64 "\n", bm->total_bits_set);
    printf("New PC bits:      %" PRIu64 "\n", st->new_pc_bits);
    printf("New fingerprints: %" PRIu64 "\n", st->new_fingerprints);
    printf("Corpus size:      %d / %d\n", corpus->size, CORPUS_MAX_SIZE);
    printf("Corpus additions: %" PRIu64 "\n", st->corpus_additions);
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
    printf("--- State Embedding ---\n");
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
    /* Unified verdict */
    uint64_t vp_confirmed = st->vprobe_inverted + st->vprobe_mismatch;
    uint64_t confirmed = vp_confirmed
                       + st->witness_soundness_bugs
                       + st->embed_soundness_bugs
                       + st->jit_diff_divergences;
    printf("=== Verdict ===\n");
    printf("  Confirmed soundness bugs:  %" PRIu64 "\n", confirmed);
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
    if (confirmed == 0 && st->vprobe_cross_sign_gap == 0)
        printf("    (none)\n");
    printf("  Unconfirmed WF anomalies:  %" PRIu64 "\n",
           st->wf_violations > (vp_confirmed + st->vprobe_cross_sign_gap)
           ? st->wf_violations - (vp_confirmed + st->vprobe_cross_sign_gap)
           : 0);
    printf("===================================\n");
}

/* ── Save WF violation ───────────────────────────────────────────── */

static void save_wf_violation(uint64_t seed, int insn_idx, int reg_num,
                               int wf_flags, const struct reg_state *rs,
                               const char *vlog_buf)
{
    char fname[256];
    snprintf(fname, sizeof(fname),
             "findings/mut_wf_%lu_insn%d_R%d.log",
             (unsigned long)seed, insn_idx, reg_num);
    FILE *f = fopen(fname, "w");
    if (!f) return;
    fprintf(f, "WELL-FORMEDNESS VIOLATION (mutation mode)\n");
    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
    fprintf(f, "Insn: %d, Register: R%d, Flags: 0x%x\n",
            insn_idx, reg_num, wf_flags);
    fprintf(f, "  smin=%" PRId64 " smax=%" PRId64 "\n",
            rs->smin_value, rs->smax_value);
    fprintf(f, "  umin=%" PRIu64 " umax=%" PRIu64 "\n",
            rs->umin_value, rs->umax_value);
    fprintf(f, "  s32_min=%d s32_max=%d\n",
            rs->s32_min_value, rs->s32_max_value);
    fprintf(f, "  u32_min=%u u32_max=%u\n",
            rs->u32_min_value, rs->u32_max_value);
    fprintf(f, "  tnum=(0x%" PRIx64 "; 0x%" PRIx64 ")\n",
            rs->tnum_value, rs->tnum_mask);
    fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
    fclose(f);
}

static void save_witness_result_mut(uint64_t seed,
                                    const struct witness_result *wr,
                                    const struct bpf_insn *insns, int insn_cnt,
                                    const char *vlog_buf)
{
    const char *tag = (wr->verdict == WSO_SOUNDNESS_BUG) ? "mut_witness_bug" :
                      (wr->verdict == WSO_SOUND) ? "mut_witness_sound" :
                      (wr->verdict == WSO_INCONCLUSIVE) ? "mut_witness_inconclusive" :
                      "mut_witness_error";

    char fname[256];
    snprintf(fname, sizeof(fname),
             "findings/%s_%lu_insn%d_R%d.log",
             tag, (unsigned long)seed,
             wr->cand.insn_idx, wr->cand.reg_num);
    FILE *f = fopen(fname, "w");
    if (!f) return;

    fprintf(f, "WITNESS ORACLE RESULT (mutation mode)\n");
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

    fprintf(f, "\nProgram (%d insns):\n", insn_cnt);
    for (int i = 0; i < insn_cnt; i++) {
        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                i, insns[i].code, insns[i].dst_reg,
                insns[i].src_reg, insns[i].off, insns[i].imm);
    }
    fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
    fclose(f);
}

/* ── Oracle stack on accepted program ────────────────────────────── */

#define MAX_VP_CANDIDATES 8  /* max registers to VP per program */

static void save_vp_finding(const char *tag, const char *label,
                             uint64_t seed,
                             const struct witness_candidate *cand,
                             const struct vprobe_result *vp,
                             const struct bpf_insn *insns, int insn_cnt,
                             const char *vlog_buf)
{
    char fname[256];
    snprintf(fname, sizeof(fname), "findings/%s_%lu_insn%d_R%d.log",
             tag, (unsigned long)seed, cand->insn_idx, cand->reg_num);
    FILE *f = fopen(fname, "w");
    if (!f) return;
    fprintf(f, "VALUE PROBE RESULT (mutation mode): %s\n", label);
    fprintf(f, "Seed: %lu\n", (unsigned long)seed);
    fprintf(f, "Candidate: insn=%d R%d wf=0x%x\n",
            cand->insn_idx, cand->reg_num, cand->wf_flags);
    if (vp->is_64bit) {
        fprintf(f, "Runtime u64: 0x%" PRIx64 " (%" PRIu64 ") s64=%" PRId64 "\n",
                vp->runtime_u64_val, vp->runtime_u64_val,
                (int64_t)vp->runtime_u64_val);
        fprintf(f, "Declared u64: [%" PRIu64 ", %" PRIu64 "]\n",
                vp->declared_u64_min, vp->declared_u64_max);
        fprintf(f, "Declared s64: [%" PRId64 ", %" PRId64 "]\n",
                cand->s64_min, cand->s64_max);
    } else {
        fprintf(f, "Runtime u32: 0x%x (%u) s32=%d\n",
                vp->runtime_u32_val, vp->runtime_u32_val,
                (int32_t)vp->runtime_u32_val);
        fprintf(f, "Declared u32: [%u, %u]\n",
                vp->declared_u32_min, vp->declared_u32_max);
        fprintf(f, "Declared s32: [%d, %d]\n",
                cand->s32_min, cand->s32_max);
    }
    fprintf(f, "Program: %d insns\n", insn_cnt);
    for (int k = 0; k < insn_cnt; k++) {
        fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                k, insns[k].code, insns[k].dst_reg,
                insns[k].src_reg, insns[k].off, insns[k].imm);
    }
    fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
    fclose(f);
}

static void process_vp_verdict(struct mutation_stats *stats,
                                const struct vprobe_result *vp,
                                const struct witness_candidate *cand,
                                const struct bpf_insn *insns, int insn_cnt,
                                uint64_t seed, const char *vlog_buf,
                                int quiet, int is_64bit)
{
    const char *prefix = is_64bit ? "VP64" : "VP";

    switch (vp->verdict) {
    case VP_INVERTED_BOUNDS:
        stats->vprobe_inverted++;
        if (!quiet) {
            if (is_64bit)
                printf("  [%s] INVERTED seed=%lu insn=%d R%d "
                       "actual=0x%" PRIx64 " decl=[%" PRIu64 ",%" PRIu64 "]\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num,
                       vp->runtime_u64_val, vp->declared_u64_min, vp->declared_u64_max);
            else
                printf("  [%s] INVERTED BOUNDS seed=%lu insn=%d R%d "
                       "actual=0x%x decl=[%u,%u]\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num,
                       vp->runtime_u32_val, vp->declared_u32_min, vp->declared_u32_max);
        }
        break;
    case VP_BOUNDS_MISMATCH:
        stats->vprobe_mismatch++;
        if (!quiet) {
            if (is_64bit) {
                printf("\n!!! %s MISMATCH seed=%lu insn=%d R%d !!!\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num);
                printf("    Actual: 0x%" PRIx64 "\n", vp->runtime_u64_val);
                printf("    Declared u64: [%" PRIu64 ", %" PRIu64 "]\n",
                       vp->declared_u64_min, vp->declared_u64_max);
            } else {
                printf("\n!!! %s MISMATCH seed=%lu insn=%d R%d !!!\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num);
                printf("    Actual: 0x%x (%u)\n",
                       vp->runtime_u32_val, vp->runtime_u32_val);
                printf("    Declared u32: [%u, %u]\n",
                       vp->declared_u32_min, vp->declared_u32_max);
            }
        }
        break;
    case VP_CROSS_SIGN_GAP:
        stats->vprobe_cross_sign_gap++;
        if (!quiet) {
            if (is_64bit)
                printf("  [%s] CROSS-SIGN GAP seed=%lu insn=%d R%d "
                       "actual=0x%" PRIx64 " (s64=%" PRId64 ") "
                       "s64_decl=[%" PRId64 ",%" PRId64 "]\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num,
                       vp->runtime_u64_val, (int64_t)vp->runtime_u64_val,
                       cand->s64_min, cand->s64_max);
            else
                printf("  [%s] CROSS-SIGN GAP seed=%lu insn=%d R%d "
                       "actual=0x%x (s32=%d) s32_decl=[%d,%d] u32_decl=[%u,%u]\n",
                       prefix, (unsigned long)seed, cand->insn_idx, cand->reg_num,
                       vp->runtime_u32_val, (int32_t)vp->runtime_u32_val,
                       cand->s32_min, cand->s32_max,
                       vp->declared_u32_min, vp->declared_u32_max);
        }
        break;
    case VP_CONSISTENT:
        stats->vprobe_consistent++;
        break;
    case VP_LOAD_FAILED:
        stats->vprobe_load_failed++;
        break;
    case VP_RUN_FAILED:
        stats->vprobe_run_failed++;
        break;
    case VP_ERROR:
        stats->vprobe_errors++;
        break;
    }

    /* Save finding */
    if (vp->verdict == VP_INVERTED_BOUNDS || vp->verdict == VP_BOUNDS_MISMATCH
        || vp->verdict == VP_CROSS_SIGN_GAP) {
        const char *tag = (vp->verdict == VP_INVERTED_BOUNDS) ?
                          "mut_vprobe_inverted" :
                          (vp->verdict == VP_CROSS_SIGN_GAP) ?
                          "mut_vprobe_crosssign" : "mut_vprobe_mismatch";
        const char *label = (vp->verdict == VP_INVERTED_BOUNDS) ?
                            "INVERTED BOUNDS" :
                            (vp->verdict == VP_CROSS_SIGN_GAP) ?
                            "CROSS-SIGN GAP" : "BOUNDS MISMATCH";
        save_vp_finding(tag, label, seed, cand, vp, insns, insn_cnt, vlog_buf);
    }
}

static void run_oracle_stack(const struct bpf_insn *insns, int insn_cnt,
                              int prog_fd, int oracle_map_fd,
                              const char *vlog_buf,
                              uint64_t seed,
                              struct mutation_stats *stats,
                              int verbose, int quiet,
                              enum jit_diff_mode jit_mode,
                              enum bpf_prog_type prog_type,
                              int has_subfunc)
{
    /* Layer 0: Well-formedness — collect ALL VP-eligible candidates */
    struct parsed_verifier_log plog;
    int rc = parse_verifier_log(vlog_buf, &plog);

    struct witness_candidate vp_cands[MAX_VP_CANDIDATES];
    int num_vp_cands = 0;
    int first_witness_idx = -1;  /* index of first candidate for witness oracle */

    if (rc == 0) {
        for (int j = 0; j < plog.num_insns; j++) {
            const struct insn_state *ist = &plog.insns[j];
            if (!ist->valid) continue;
            for (int r = 0; r < MAX_BPF_REGS; r++) {
                if (!ist->regs[r].present ||
                    ist->regs[r].type != REG_SCALAR_VALUE)
                    continue;
                stats->wf_checks++;
                int wf = check_reg_wellformedness(&ist->regs[r]);
                if (wf != 0) {
                    stats->wf_violations++;
                    /* Collect VP candidates (up to MAX_VP_CANDIDATES) */
                    if (num_vp_cands < MAX_VP_CANDIDATES &&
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
                    save_wf_violation(seed, ist->insn_idx, r, wf,
                                       &ist->regs[r], vlog_buf);
                }
            }
        }
    }

    /* Witness oracle on first candidate (slow — only run once per program) */
    if (first_witness_idx >= 0) {
        struct witness_candidate *w_cand = &vp_cands[first_witness_idx];
        stats->witness_attempts++;
        struct witness_result wr = run_witness_oracle(insns, insn_cnt, w_cand, prog_type);

        if (wr.sink_reached)
            stats->witness_sink_reached++;

        switch (wr.verdict) {
        case WSO_SOUND:
            stats->witness_sound++;
            if (verbose) {
                printf("[witness] sound seed=%lu insn=%d R%d\n",
                       (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num);
            }
            break;
        case WSO_SOUNDNESS_BUG:
            stats->witness_soundness_bugs++;
            if (!quiet) {
                printf("\n!!! WITNESS SOUNDNESS BUG at seed=%lu !!!\n",
                       (unsigned long)seed);
                printf("    Candidate: insn=%d R%d wf=0x%x u32=[%u,%u]\n",
                       w_cand->insn_idx, w_cand->reg_num, w_cand->wf_flags,
                       w_cand->u32_min, w_cand->u32_max);
            }
            break;
        case WSO_INCONCLUSIVE:
            stats->witness_inconclusive++;
            if (verbose) {
                printf("[witness] inconclusive seed=%lu insn=%d R%d "
                       "(marker_load=%d run_err=%d retval=%u sink=%d illegal_load=%d)\n",
                       (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num,
                       wr.marker_load_ok, wr.marker_run_err, wr.marker_retval,
                       wr.sink_reached, wr.illegal_load_ok);
            }
            break;
        case WSO_ERROR:
            stats->witness_errors++;
            if (verbose) {
                printf("[witness] error seed=%lu insn=%d R%d\n",
                       (unsigned long)seed, w_cand->insn_idx, w_cand->reg_num);
            }
            break;
        }

        if (wr.verdict == WSO_SOUNDNESS_BUG)
            save_witness_result_mut(seed, &wr, insns, insn_cnt, vlog_buf);
    }

    /* Value Probe on ALL candidates (fast — each is just load + test_run) */
    for (int ci = 0; ci < num_vp_cands; ci++) {
        struct witness_candidate *cand = &vp_cands[ci];

        /* 32-bit VP for u32/s32 inversions and cross-sign */
        if (cand->wf_flags & (WF_U32_ORDER | WF_S32_ORDER | WF_CROSS_SIGN_U32)) {
            stats->vprobe_attempts++;
            struct vprobe_result vp = run_value_probe(insns, insn_cnt, cand, prog_type);
            process_vp_verdict(stats, &vp, cand, insns, insn_cnt,
                               seed, vlog_buf, quiet, 0);
        }

        /* 64-bit VP for u64/s64 inversions and cross-sign */
        if (cand->wf_flags & (WF_U64_ORDER | WF_S64_ORDER | WF_CROSS_SIGN_U64)) {
            stats->vprobe_attempts++;
            struct vprobe_result vp64 = run_value_probe_64(insns, insn_cnt, cand, prog_type);
            process_vp_verdict(stats, &vp64, cand, insns, insn_cnt,
                               seed, vlog_buf, quiet, 1);
        }
    }

    /* Layer 2: State Embedding — skip for subfunc programs (embedding
     * modifies the footer, which would break subfunc layout) */
    struct embedding_result emb;
    if (has_subfunc) {
        emb.verdict = EMBED_SOUND;  /* skip silently, don't count as error */
    } else {
        emb = run_state_embedding(
            insns, insn_cnt, prog_fd, oracle_map_fd, prog_type);
    }

    switch (emb.verdict) {
    case EMBED_SOUND:
        stats->embed_sound++;
        break;
    case EMBED_SOUNDNESS_BUG:
        stats->embed_soundness_bugs++;
        if (!quiet) {
            printf("\n!!! STATE EMBEDDING: SOUNDNESS BUG at seed=%lu !!!\n",
                   (unsigned long)seed);
            printf("    Expected fold: 0x%" PRIx64 "\n", emb.expected_fold);
        }
        {
            char fname[256];
            snprintf(fname, sizeof(fname),
                     "findings/mut_embed_%lu.log",
                     (unsigned long)seed);
            FILE *f = fopen(fname, "w");
            if (f) {
                fprintf(f, "SOUNDNESS BUG (State Embedding, mutation mode)\n");
                fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                fprintf(f, "Expected fold: 0x%" PRIx64 "\n", emb.expected_fold);
                fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
                fclose(f);
            }
        }
        break;
    case EMBED_COMPLETENESS_BUG:
        stats->embed_completeness_bugs++;
        if (verbose)
            printf("[embed] completeness bug at seed=%lu: %s\n",
                   (unsigned long)seed, emb.reject_reason);
        break;
    case EMBED_ERROR:
        stats->embed_errors++;
        break;
    }

    /* Layer 3: JIT Differential */
    if (jit_diff_enabled) {
        struct jit_diff_result jdiff = run_jit_diff_test(
            insns, insn_cnt, oracle_map_fd, 0, jit_mode, prog_type);
        stats->jit_diff_tests++;

        if (jdiff.load_a_ok != jdiff.load_b_ok) {
            stats->jit_diff_load_mismatches++;
            if (!quiet) {
                printf("[jit-diff] load mismatch at seed=%lu\n",
                       (unsigned long)seed);
            }
        }
        if (jdiff.divergence) {
            stats->jit_diff_divergences++;
            if (!quiet) {
                printf("\n!!! JIT DIVERGENCE at seed=%lu !!!\n",
                       (unsigned long)seed);
                printf("    Mode A: 0x%x  Mode B: 0x%x\n",
                       jdiff.retval_a, jdiff.retval_b);
            }
            char fname[256];
            snprintf(fname, sizeof(fname),
                     "findings/mut_jit_div_%lu.log",
                     (unsigned long)seed);
            FILE *f = fopen(fname, "w");
            if (f) {
                fprintf(f, "JIT DIVERGENCE (mutation mode)\n");
                fprintf(f, "Seed: %lu\n", (unsigned long)seed);
                fprintf(f, "Mode A: 0x%x  Mode B: 0x%x\n",
                        jdiff.retval_a, jdiff.retval_b);
                fprintf(f, "\nProgram (%d insns):\n", insn_cnt);
                for (int j = 0; j < insn_cnt; j++) {
                    fprintf(f, "  [%3d] code=0x%02x dst=%d src=%d off=%d imm=%d\n",
                            j, insns[j].code, insns[j].dst_reg,
                            insns[j].src_reg, insns[j].off, insns[j].imm);
                }
                fprintf(f, "\nVerifier log:\n%s\n", vlog_buf ? vlog_buf : "(none)");
                fclose(f);
            }
        }
    }
}

/* ── Detect header_len and body_end in gen_random_body output ────── */

/*
 * gen_random_body generates:
 *   Header: 8 MOV64_IMM (R0,R2-R8) + 1 STX_MEM = 9 insns
 *   Body:   random instructions
 *   Footer: MOV64_REG(R0, R6) + EXIT = 2 insns
 *
 * We detect header/footer boundaries by pattern matching.
 */
static int detect_header_len(const struct bpf_insn *insns, int len)
{
    /*
     * Header patterns (in order):
     *   1. MOV64_IMM (register init)
     *   2. STX_MEM to FP (stack init)
     *   3. ST_MEM to FP (map key store)
     *   4. LD_MAP_FD (2 insns: code=0x18, followed by code=0x00)
     *   5. MOV64_REG (e.g., R2 = FP)
     *   6. ALU64_IMM(ADD) (e.g., R2 += -16)
     *   7. CALL (map_lookup_elem)
     *   8. JMP_IMM (NULL check)
     *   9. JMP_A (unconditional jump)
     *
     * Scan until we hit an instruction that doesn't match any header pattern.
     */
    int i = 0;
    while (i < len) {
        uint8_t code = insns[i].code;
        uint8_t cls = code & 0x07;

        if (code == (BPF_ALU64 | BPF_MOV | BPF_K)) {
            /* MOV64_IMM */
            i++;
        } else if (cls == BPF_STX && insns[i].dst_reg == BPF_REG_FP) {
            /* STX_MEM to stack */
            i++;
        } else if (cls == BPF_ST && insns[i].dst_reg == BPF_REG_FP) {
            /* ST_MEM to stack (key init) */
            i++;
        } else if (code == (BPF_LD | BPF_DW | BPF_IMM)) {
            /* LD_MAP_FD or LD_IMM64 — always 2 insns */
            i += 2;
        } else if (code == (BPF_ALU64 | BPF_MOV | BPF_X)) {
            /* MOV64_REG */
            i++;
        } else if (code == (BPF_ALU64 | BPF_ADD | BPF_K)) {
            /* ALU64_IMM(ADD) */
            i++;
        } else if (code == (BPF_JMP | BPF_CALL)) {
            /* CALL helper */
            i++;
        } else if (cls == BPF_JMP &&
                   (code == (BPF_JMP | BPF_JEQ | BPF_K) ||
                    code == (BPF_JMP | BPF_JNE | BPF_K) ||
                    code == (BPF_JMP | BPF_JA) ||
                    code == (BPF_JMP | BPF_EXIT))) {
            /* JEQ/JNE_IMM (NULL check), JA (unconditional), or EXIT (NULL path) */
            i++;
        } else {
            break;  /* not a header instruction */
        }
    }
    return i;
}

static int detect_body_end(const struct bpf_insn *insns, int len,
                            int subfunc_start)
{
    /* If subfunctions exist, the main footer is right before subfunc_start.
     * Footer = MOV64_REG(R0, Rx) + EXIT, so body_end = subfunc_start - 2. */
    if (subfunc_start > 0 && subfunc_start <= len) {
        if (subfunc_start >= 2 &&
            insns[subfunc_start - 1].code == (BPF_JMP | BPF_EXIT) &&
            insns[subfunc_start - 2].code == (BPF_ALU64 | BPF_MOV | BPF_X) &&
            insns[subfunc_start - 2].dst_reg == BPF_REG_0) {
            return subfunc_start - 2;
        }
        /* Fallback: footer is just EXIT */
        if (subfunc_start >= 1 &&
            insns[subfunc_start - 1].code == (BPF_JMP | BPF_EXIT)) {
            return subfunc_start - 1;
        }
        return subfunc_start;
    }

    /* No subfunctions: footer is at the end */
    if (len >= 2) {
        if (insns[len - 1].code == (BPF_JMP | BPF_EXIT) &&
            insns[len - 2].code == (BPF_ALU64 | BPF_MOV | BPF_X) &&
            insns[len - 2].dst_reg == BPF_REG_0) {
            return len - 2;
        }
    }
    /* Fallback: footer is just EXIT */
    if (len >= 1 && insns[len - 1].code == (BPF_JMP | BPF_EXIT)) {
        return len - 1;
    }
    return len;
}

/* ── Main coverage-guided loop ───────────────────────────────────── */

/* Helper: generate a program using the specified template name.
 * Returns 0 on success, -1 on error. */
static int generate_by_template(const char *template_name,
                                  const struct gen_config *cfg,
                                  struct gen_result *gen,
                                  struct rng_state *rng)
{
    if (strcmp(template_name, "alu32") == 0)
        return gen_alu32_bitwise(cfg, gen, rng);
    if (strcmp(template_name, "boundary") == 0)
        return gen_32_64_boundary(cfg, gen, rng);
    if (strcmp(template_name, "micro") == 0)
        return gen_micro(cfg, gen, rng);
    if (strcmp(template_name, "random") == 0)
        return gen_random_body(cfg, gen, rng);
    /* "all" or unrecognized → mixed */
    return -2;  /* sentinel: use mixed strategy */
}

void coverage_guided_fuzz_loop(int num_iters, uint64_t start_seed,
                                int complexity, int verbose, int quiet,
                                const char *template_name)
{
    /* Create oracle map */
    int oracle_map_fd = bpf_create_oracle_map(64);
    if (oracle_map_fd < 0) {
        perror("Failed to create oracle map");
        return;
    }

    /* Create fuzz map for PTR_TO_MAP_VALUE generation.
     * ARRAY map: key=uint32, value=64 bytes, 16 entries.
     * Pre-populate key 0 with a known pattern so reads return data. */
    int fuzz_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, 4, 64, 16);
    if (fuzz_map_fd < 0) {
        fprintf(stderr, "Warning: failed to create fuzz map (%s), "
                        "map operations disabled\n", strerror(errno));
    } else {
        uint32_t key = 0;
        uint8_t val[64];
        memset(val, 0xAA, sizeof(val));
        bpf_map_update_elem(fuzz_map_fd, &key, val, 0);
    }

    /* Set up verifier log */
    struct verifier_log vlog;
    verifier_log_init(&vlog, 2);

    /* Initialize KCOV */
    struct kcov_handle kcov;
    int has_kcov = (kcov_open(&kcov, 64 * 1024) == 0);

    /* Initialize coverage tracking */
    static struct cov_bitmap bitmap;  /* static: 32KB, avoid stack overflow */
    cov_bitmap_init(&bitmap);

    static struct fp_hashset fingerprints;  /* static: ~576KB */
    fp_hashset_init(&fingerprints);

    static struct corpus corpus;
    corpus_init(&corpus);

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

    /* Ensure findings directory exists */
    mkdir("findings", 0755);

    struct mutation_stats stats = {0};
    stats.start_time = mutation_now_sec();

    int seed_phase_end = num_iters / 20;  /* 5% seeding */
    if (seed_phase_end < 100) seed_phase_end = 100;
    if (seed_phase_end > num_iters) seed_phase_end = num_iters;

    if (!quiet) {
        printf("Starting coverage-guided mutation fuzzing...\n");
        printf("  Iterations:    %d (seed: %d, mutate: %d)\n",
               num_iters, seed_phase_end, num_iters - seed_phase_end);
        printf("  Starting seed: %lu\n", (unsigned long)start_seed);
        printf("  Complexity:    %d\n", complexity);
        printf("  KCOV:          %s\n", has_kcov ? "ENABLED" : "unavailable (fallback)");
        printf("  JIT diff:      %s\n", jit_diff_enabled ?
               (jit_mode == JIT_DIFF_INTERP_JIT ? "ENABLED (interp vs JIT)" :
                "ENABLED (harden)") : "disabled");
        printf("  Fuzz map:      %s\n", fuzz_map_fd >= 0 ? "ENABLED" : "disabled");
        printf("  Template:      %s\n", template_name);
        printf("  Mutation ops:  INSERT + REPLACE\n");
        printf("  Press Ctrl+C to stop early\n\n");
    }

    struct rng_state rng;
    struct mutation_buf mut_buf;

    for (int i = 0; i < num_iters && running; i++) {
        uint64_t seed = start_seed + i;
        rng_init(&rng, seed);

        const struct bpf_insn *prog_insns;
        int prog_len;
        int header_len = 0, body_end_idx = 0, subfunc_start_idx = 0;
        int is_mutated = 0;

        if (i < seed_phase_end) {
            /* ── Phase 1: Seeding ────────────────────────────────── */
            /*
             * Mix template programs into seed phase for diversity:
             *   60% random_body (broad coverage)
             *   20% alu32_bitwise (targets ALU32 bounds bugs)
             *   20% 32_64_boundary (targets cross-domain sync)
             */
            stats.seed_iters++;

            struct gen_config cfg;
            gen_config_default(&cfg);
            cfg.seed = seed;
            cfg.oracle_map_fd = -1;  /* no per-insn oracle for mutation mode */
            cfg.fuzz_map_fd = fuzz_map_fd;
            cfg.complexity = complexity;

            struct gen_result gen;
            gen_result_init(&gen);
            rng_init(&rng, seed);

            int rc = generate_by_template(template_name, &cfg, &gen, &rng);
            if (rc == -2) {
                /* "all" mode: mixed strategy */
                int template_choice = rng_range(&rng, 10);
                if (template_choice < 8)
                    rc = gen_random_body(&cfg, &gen, &rng);
                else if (template_choice < 9)
                    rc = gen_alu32_bitwise(&cfg, &gen, &rng);
                else
                    rc = gen_32_64_boundary(&cfg, &gen, &rng);
            }
            if (rc != 0) continue;

            /* Copy to mutation buffer for uniform handling */
            if (gen.prog.len > CORPUS_MAX_INSNS) continue;
            memcpy(mut_buf.insns, gen.prog.insns,
                   gen.prog.len * sizeof(struct bpf_insn));
            mut_buf.len = gen.prog.len;
            mut_buf.header_len = detect_header_len(gen.prog.insns, gen.prog.len);
            mut_buf.subfunc_start = detect_subfunc_start(gen.prog.insns, gen.prog.len);
            mut_buf.body_end = detect_body_end(gen.prog.insns, gen.prog.len,
                                                mut_buf.subfunc_start);
            mut_buf.has_map_ptr = detect_has_map_ptr(
                gen.prog.insns, mut_buf.header_len, gen.prog.len);

            prog_insns = mut_buf.insns;
            prog_len = mut_buf.len;
            header_len = mut_buf.header_len;
            body_end_idx = mut_buf.body_end;
            subfunc_start_idx = mut_buf.subfunc_start;

        } else {
            /* ── Phase 2: Mutation ───────────────────────────────── */

            /* 1/20 chance: inject fresh random program (escape local optima) */
            if (corpus.size == 0 || rng_range(&rng, 20) == 0) {
                stats.fresh_iters++;

                struct gen_config cfg;
                gen_config_default(&cfg);
                cfg.seed = seed;
                cfg.oracle_map_fd = -1;
                cfg.fuzz_map_fd = fuzz_map_fd;
                cfg.complexity = complexity;

                struct gen_result gen;
                gen_result_init(&gen);
                rng_init(&rng, seed);
                int rc = generate_by_template(template_name, &cfg, &gen, &rng);
                if (rc == -2)
                    rc = gen_random_body(&cfg, &gen, &rng);
                if (rc != 0) continue;

                if (gen.prog.len > CORPUS_MAX_INSNS) continue;
                memcpy(mut_buf.insns, gen.prog.insns,
                       gen.prog.len * sizeof(struct bpf_insn));
                mut_buf.len = gen.prog.len;
                mut_buf.header_len = detect_header_len(gen.prog.insns, gen.prog.len);
                mut_buf.subfunc_start = detect_subfunc_start(gen.prog.insns, gen.prog.len);
                mut_buf.body_end = detect_body_end(gen.prog.insns, gen.prog.len,
                                                    mut_buf.subfunc_start);
                mut_buf.has_map_ptr = detect_has_map_ptr(
                    gen.prog.insns, mut_buf.header_len, gen.prog.len);
            } else {
                stats.mutate_iters++;

                /* Pop highest-coverage parent from corpus */
                struct corpus_entry *parent = corpus_pop(&corpus);
                if (!parent) continue;

                mutation_buf_from_corpus(&mut_buf, parent);

                /* Apply 1-3 mutations + repair + repatch */
                mutate_and_repair(&mut_buf, &corpus, &rng);
                stats.mutations_applied++;
                is_mutated = 1;
            }

            prog_insns = mut_buf.insns;
            prog_len = mut_buf.len;
            header_len = mut_buf.header_len;
            body_end_idx = mut_buf.body_end;
            subfunc_start_idx = mut_buf.subfunc_start;
        }

        stats.total_iters++;

        /* ── Pick random prog type ───────────────────────────────── */
        enum bpf_prog_type prog_type = skb_prog_types[rng_range(&rng, NUM_SKB_PROG_TYPES)];

        /* ── Load program (with optional KCOV) ───────────────────── */
        verifier_log_reset(&vlog);

        if (has_kcov) {
            kcov_reset(&kcov);
            kcov_enable(&kcov);
        }

        struct prog_load_result res = bpf_prog_load(
            prog_type,
            prog_insns, prog_len,
            "GPL", &vlog);

        if (has_kcov) {
            kcov_disable(&kcov);
        }

        if (!res.accepted) {
            stats.rejected++;
            continue;
        }
        stats.accepted++;

        /* ── Collect coverage ────────────────────────────────────── */
        uint64_t new_bits = 0;
        uint64_t fp = 0, cov_size = 0;
        int is_interesting = 0;

        if (has_kcov) {
            uint64_t count = kcov_count(&kcov);
            new_bits = coverage_process(&bitmap, kcov.buf + 1, count,
                                         &fp, &cov_size);
            if (new_bits > 0) {
                stats.new_pc_bits += new_bits;
                is_interesting = 1;
            }
            if (fp != 0 && fp_hashset_insert(&fingerprints, fp)) {
                stats.new_fingerprints++;
                is_interesting = 1;
            }
        } else {
            /* No KCOV: in seed phase, all accepted programs are interesting.
             * In mutation phase, 1/5 accepted programs enter corpus. */
            if (i < seed_phase_end) {
                is_interesting = 1;
                cov_size = 1;  /* fake coverage to maintain heap order */
            } else if (rng_range(&rng, 5) == 0) {
                is_interesting = 1;
                cov_size = 1;
            }
        }

        /* Add to corpus if interesting */
        if (is_interesting && prog_len <= CORPUS_MAX_INSNS) {
            corpus_push(&corpus, prog_insns, prog_len,
                        header_len, body_end_idx, subfunc_start_idx,
                        fp, cov_size);
            stats.corpus_additions++;
        }

        if (verbose && !quiet) {
            printf("[%d] seed=%lu %s pt=%s accepted (%d insns%s) "
                   "cov=%" PRIu64 " new=%" PRIu64 " corpus=%d\n",
                   i, (unsigned long)seed,
                   is_mutated ? "mutated" : "fresh",
                   prog_type_name(prog_type),
                   prog_len, subfunc_start_idx > 0 ? " +subfunc" : "",
                   cov_size, new_bits, corpus.size);
        }

        /* ── Run oracle stack ────────────────────────────────────── */
        run_oracle_stack(prog_insns, prog_len, res.fd, oracle_map_fd,
                          vlog.buf, seed, &stats, verbose, quiet,
                          jit_mode, prog_type,
                          subfunc_start_idx > 0);

        bpf_close_fd(res.fd);

        /* ── Progress report ─────────────────────────────────────── */
        if (!quiet && stats.total_iters % 1000 == 0) {
            double elapsed = mutation_now_sec() - stats.start_time;
            printf("[progress] %" PRIu64 " iters, %" PRIu64 " accepted, "
                   "corpus=%d, cov_bits=%" PRIu64 ", "
                   "wf=%" PRIu64 " (%.0f/s)\n",
                   stats.total_iters, stats.accepted, corpus.size,
                   bitmap.total_bits_set, stats.wf_violations,
                   stats.total_iters / elapsed);
        }
    }

    print_mutation_stats(&stats, &corpus, &bitmap, has_kcov);

    /* Cleanup */
    if (has_kcov)
        kcov_close(&kcov);
    verifier_log_free(&vlog);
    close(oracle_map_fd);
    if (fuzz_map_fd >= 0)
        close(fuzz_map_fd);
}
