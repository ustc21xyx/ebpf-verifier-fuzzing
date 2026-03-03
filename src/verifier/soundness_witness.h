/*
 * soundness_witness.h — 32-bit witness synthesis oracle
 *
 * Goal:
 *   Turn 32-bit WF anomalies (e.g., u32_min > u32_max) into a concrete
 *   soundness check:
 *     1) Build marker witness P_A (sink returns 1)
 *     2) Build illegal witness P_B (sink writes R10=0)
 *     3) If P_A sink is reached and verifier accepts P_B => soundness bug
 */

#ifndef SOUNDNESS_WITNESS_H
#define SOUNDNESS_WITNESS_H

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include "src/common/verifier_log.h"
#include <stdint.h>
#include <string.h>
#include <limits.h>

enum witness_mode {
    WITNESS_MARKER_RETVAL = 0, /* sink returns 1 */
    WITNESS_ILLEGAL_SINK,      /* sink writes R10=0 */
};

enum witness_verdict {
    WSO_SOUND = 0,       /* sink reachable in P_A, P_B rejected */
    WSO_SOUNDNESS_BUG,   /* sink reachable in P_A, P_B accepted */
    WSO_INCONCLUSIVE,    /* marker not reached / load-run failed */
    WSO_ERROR,           /* internal construction error */
};

/* Value probe verdict: confirms verifier bounds are wrong at runtime */
enum vprobe_verdict {
    VP_CONSISTENT = 0,    /* runtime value within declared u32 bounds */
    VP_BOUNDS_MISMATCH,   /* runtime value outside declared u32 bounds */
    VP_INVERTED_BOUNDS,   /* u32_min > u32_max: empty range, any value mismatches */
    VP_LOAD_FAILED,       /* probe program rejected by verifier */
    VP_RUN_FAILED,        /* test_run failed */
    VP_ERROR,             /* construction error */
};

struct witness_candidate {
    int      insn_idx;    /* state point from verifier log */
    int      reg_num;     /* scalar register to guard */
    int      wf_flags;    /* WF_* bitmask */
    uint32_t u32_min;
    uint32_t u32_max;
    int32_t  s32_min;
    int32_t  s32_max;
};

struct witness_result {
    enum witness_verdict verdict;
    struct witness_candidate cand;
    int marker_len;
    int illegal_len;
    int marker_load_ok;
    int marker_run_err;
    uint32_t marker_retval;
    int sink_reached;
    int illegal_load_ok;
    char illegal_reject_reason[256];
};

struct vprobe_result {
    enum vprobe_verdict verdict;
    struct witness_candidate cand;
    int probe_len;
    int probe_load_ok;
    int probe_run_err;
    uint32_t runtime_u32_val;   /* actual (uint32_t)retval from test_run */
    /* Verifier's declared u32 bounds for R0 at EXIT, parsed from log */
    uint32_t declared_u32_min;
    uint32_t declared_u32_max;
};

/* ── Candidate selection from parsed verifier states ─────────────── */

static inline int find_witness_candidate(const struct parsed_verifier_log *plog,
                                         struct witness_candidate *out)
{
    if (!plog || !out)
        return -1;

    /* First pass: prefer unsigned 32-bit inversion (most direct for JMP32). */
    for (int pass = 0; pass < 2; pass++) {
        int wanted = (pass == 0) ? WF_U32_ORDER : WF_S32_ORDER;

        for (int i = 0; i < plog->num_insns; i++) {
            const struct insn_state *ist = &plog->insns[i];
            if (!ist->valid)
                continue;

            for (int r = 0; r < MAX_BPF_REGS; r++) {
                const struct reg_state *rs = &ist->regs[r];
                if (!rs->present || rs->type != REG_SCALAR_VALUE)
                    continue;

                int wf = check_reg_wellformedness(rs);
                if ((wf & wanted) == 0)
                    continue;

                out->insn_idx = ist->insn_idx;
                out->reg_num = r;
                out->wf_flags = wf;
                out->u32_min = rs->u32_min_value;
                out->u32_max = rs->u32_max_value;
                out->s32_min = rs->s32_min_value;
                out->s32_max = rs->s32_max_value;
                return 0;
            }
        }
    }

    return -1;
}

/* ── Witness builder ─────────────────────────────────────────────── */

/*
 * Build witness program by copying prefix [0, insn_idx), then appending:
 *
 *   if wR < u32_min goto sink
 *   if wR > u32_max goto sink
 *   goto safe
 * sink:
 *   mode=MARKER:  r0 = 1; exit
 *   mode=ILLEGAL: r10 = 0; r0 = 1; exit
 * safe:
 *   r0 = 0; exit
 *
 * Any EXIT in prefix is patched to jump into the guard block.
 */
static inline int build_witness_program(const struct bpf_insn *orig_insns,
                                        int orig_len,
                                        const struct witness_candidate *cand,
                                        enum witness_mode mode,
                                        struct bpf_prog_builder *out)
{
    if (!orig_insns || !cand || !out || orig_len <= 0)
        return -1;
    if (cand->reg_num < 0 || cand->reg_num >= 10) /* only R0-R9 are writable */
        return -1;

    int prefix_len = cand->insn_idx + 1; /* include the bug-triggering insn */
    if (prefix_len < 0)
        prefix_len = 0;
    if (prefix_len > orig_len)
        prefix_len = orig_len;

    prog_builder_init(out);

    int exit_pos[256];
    int num_exits = 0;

    for (int i = 0; i < prefix_len; i++) {
        struct bpf_insn insn = orig_insns[i];
        uint8_t cls = insn.code & 0x07;
        uint8_t op = insn.code & 0xf0;

        if (insn.code == (BPF_JMP | BPF_EXIT) && num_exits < 256)
            exit_pos[num_exits++] = out->len;

        /* Keep truncated prefix valid: zero out jumps that leave prefix. */
        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_CALL && op != BPF_EXIT) {
            int target = i + 1 + insn.off;
            if (target < 0 || target >= prefix_len)
                insn.off = 0;
        }

        if (prog_builder_emit(out, insn) != 0)
            return -1;
    }

    int guard_start = out->len;
    int reg = cand->reg_num;

    /*
     * Choose guard comparison type based on which domain is inverted:
     *   WF_U32_ORDER (u32_min > u32_max) → unsigned JLT/JGT with u32 values
     *   WF_S32_ORDER (s32_min > s32_max) → signed JSLT/JSGT with s32 values
     */
    int use_signed = (cand->wf_flags & WF_S32_ORDER) &&
                     !(cand->wf_flags & WF_U32_ORDER);
    int32_t lo_imm, hi_imm;
    int jlt_op, jgt_op;
    if (use_signed) {
        lo_imm = cand->s32_min;
        hi_imm = cand->s32_max;
        jlt_op = BPF_JSLT;
        jgt_op = BPF_JSGT;
    } else {
        lo_imm = (int32_t)cand->u32_min;
        hi_imm = (int32_t)cand->u32_max;
        jlt_op = BPF_JLT;
        jgt_op = BPF_JGT;
    }

    if (mode == WITNESS_MARKER_RETVAL) {
        if (prog_builder_emit(out, BPF_JMP32_IMM(jlt_op, reg, lo_imm, 2)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_JMP32_IMM(jgt_op, reg, hi_imm, 1)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_JMP_A(2)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_0, 1)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_EXIT_INSN()) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_0, 0)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_EXIT_INSN()) != 0)
            return -1;
    } else {
        if (prog_builder_emit(out, BPF_JMP32_IMM(jlt_op, reg, lo_imm, 2)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_JMP32_IMM(jgt_op, reg, hi_imm, 1)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_JMP_A(3)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_10, 0)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_0, 1)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_EXIT_INSN()) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_0, 0)) != 0)
            return -1;
        if (prog_builder_emit(out, BPF_EXIT_INSN()) != 0)
            return -1;
    }

    for (int i = 0; i < num_exits; i++) {
        int pos = exit_pos[i];
        int off = guard_start - pos - 1;
        if (off < INT16_MIN || off > INT16_MAX)
            return -1;
        out->insns[pos] = BPF_JMP_A((int16_t)off);
    }

    return 0;
}

/* ── Runtime oracle: marker + illegal pair ──────────────────────── */

static inline void witness_extract_last_line(const char *log,
                                             char *out, int out_sz)
{
    if (!out || out_sz <= 0) return;
    out[0] = '\0';
    if (!log || !*log) return;

    const char *p = log;
    const char *last = p;
    while (*p) {
        if (*p == '\n' && *(p + 1))
            last = p + 1;
        p++;
    }
    int len = (int)strlen(last);
    if (len >= out_sz) len = out_sz - 1;
    memcpy(out, last, (size_t)len);
    out[len] = '\0';
}

static inline struct witness_result
run_witness_oracle(const struct bpf_insn *orig_insns, int orig_len,
                   const struct witness_candidate *cand)
{
    struct witness_result res;
    memset(&res, 0, sizeof(res));
    if (cand)
        res.cand = *cand;
    res.verdict = WSO_INCONCLUSIVE;

    if (!orig_insns || orig_len <= 0 || !cand) {
        res.verdict = WSO_ERROR;
        return res;
    }

    struct bpf_prog_builder marker_prog;
    if (build_witness_program(orig_insns, orig_len, cand,
                              WITNESS_MARKER_RETVAL, &marker_prog) != 0) {
        res.verdict = WSO_ERROR;
        return res;
    }
    res.marker_len = marker_prog.len;

    struct verifier_log vlog_a;
    verifier_log_init(&vlog_a, 1);
    struct prog_load_result load_a = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        marker_prog.insns, marker_prog.len,
        "GPL", &vlog_a);

    res.marker_load_ok = load_a.accepted ? 1 : 0;
    if (load_a.accepted) {
        uint8_t dummy[64] = {0};
        struct prog_test_run_result tr = bpf_prog_test_run(
            load_a.fd, dummy, sizeof(dummy), NULL, NULL, 1);
        res.marker_run_err = tr.err;
        res.marker_retval = tr.retval;
        if (tr.err == 0 && tr.retval == 1)
            res.sink_reached = 1;
        bpf_close_fd(load_a.fd);
    }
    verifier_log_free(&vlog_a);

    struct bpf_prog_builder illegal_prog;
    if (build_witness_program(orig_insns, orig_len, cand,
                              WITNESS_ILLEGAL_SINK, &illegal_prog) != 0) {
        res.verdict = WSO_ERROR;
        return res;
    }
    res.illegal_len = illegal_prog.len;

    struct verifier_log vlog_b;
    verifier_log_init(&vlog_b, 1);
    struct prog_load_result load_b = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        illegal_prog.insns, illegal_prog.len,
        "GPL", &vlog_b);
    res.illegal_load_ok = load_b.accepted ? 1 : 0;

    if (load_b.accepted) {
        bpf_close_fd(load_b.fd);
    } else {
        witness_extract_last_line(vlog_b.buf, res.illegal_reject_reason,
                                  (int)sizeof(res.illegal_reject_reason));
    }
    verifier_log_free(&vlog_b);

    if (res.sink_reached && res.illegal_load_ok)
        res.verdict = WSO_SOUNDNESS_BUG;
    else if (res.sink_reached && !res.illegal_load_ok)
        res.verdict = WSO_SOUND;
    else
        res.verdict = WSO_INCONCLUSIVE;

    return res;
}

/* ── Value probe: no conditional jumps, avoids precise tracking ─── */

/*
 * Build a "value probe" program:
 *   prefix[0..insn_idx]     (includes the bug-triggering insn)
 *   w0 = w_R_cand           (MOV32: copies 32-bit value, propagates broken bounds)
 *   exit
 *
 * No conditional jumps → no precise tracking → broken u32 bounds persist.
 * The verifier log shows R0's declared bounds at EXIT.
 * Runtime test_run gives the actual value.
 * If actual value is outside declared u32 bounds → confirmed mismatch.
 */
static inline int build_value_probe(const struct bpf_insn *orig_insns,
                                     int orig_len,
                                     const struct witness_candidate *cand,
                                     struct bpf_prog_builder *out)
{
    if (!orig_insns || !cand || !out || orig_len <= 0)
        return -1;
    if (cand->reg_num < 0 || cand->reg_num >= 10)
        return -1;

    int prefix_len = cand->insn_idx + 1;
    if (prefix_len < 0)
        prefix_len = 0;
    if (prefix_len > orig_len)
        prefix_len = orig_len;

    prog_builder_init(out);

    int exit_pos[256];
    int num_exits = 0;

    for (int i = 0; i < prefix_len; i++) {
        struct bpf_insn insn = orig_insns[i];
        uint8_t cls = insn.code & 0x07;
        uint8_t op = insn.code & 0xf0;

        if (insn.code == (BPF_JMP | BPF_EXIT) && num_exits < 256)
            exit_pos[num_exits++] = out->len;

        if ((cls == BPF_JMP || cls == BPF_JMP32) &&
            op != BPF_CALL && op != BPF_EXIT) {
            int target = i + 1 + insn.off;
            if (target < 0 || target >= prefix_len)
                insn.off = 0;
        }

        if (prog_builder_emit(out, insn) != 0)
            return -1;
    }

    int tail_start = out->len;

    /* w0 = w_R_cand  (BPF_ALU32 | BPF_MOV | BPF_X) */
    if (prog_builder_emit(out, BPF_MOV32_REG(BPF_REG_0, cand->reg_num)) != 0)
        return -1;
    /* exit */
    if (prog_builder_emit(out, BPF_EXIT_INSN()) != 0)
        return -1;

    /* Patch prefix EXITs to jump to tail */
    for (int i = 0; i < num_exits; i++) {
        int pos = exit_pos[i];
        int off = tail_start - pos - 1;
        if (off < INT16_MIN || off > INT16_MAX)
            return -1;
        out->insns[pos] = BPF_JMP_A((int16_t)off);
    }

    return 0;
}

/*
 * Run value probe: load program, run with test_run, compare actual value
 * against the CANDIDATE's declared bounds from the original program.
 *
 * We use the candidate's bounds (not the probe's verifier log) because:
 * - MOV32 (w0 = w_R) triggers zext_32_to_64() which re-derives 32-bit bounds
 *   from (correct) 64-bit bounds, effectively "fixing" the broken state
 * - The candidate's bounds reflect the verifier's actual broken internal state
 *   at the bug-triggering instruction in the original program
 */
static inline struct vprobe_result
run_value_probe(const struct bpf_insn *orig_insns, int orig_len,
                const struct witness_candidate *cand)
{
    struct vprobe_result res;
    memset(&res, 0, sizeof(res));
    if (cand)
        res.cand = *cand;
    res.verdict = VP_ERROR;

    if (!orig_insns || orig_len <= 0 || !cand)
        return res;

    /* Use the candidate's declared u32 bounds from the original program */
    res.declared_u32_min = cand->u32_min;
    res.declared_u32_max = cand->u32_max;

    struct bpf_prog_builder probe;
    if (build_value_probe(orig_insns, orig_len, cand, &probe) != 0)
        return res;
    res.probe_len = probe.len;

    /* Load with minimal log (no need to parse probe's bounds) */
    struct verifier_log vlog;
    verifier_log_init(&vlog, 0);
    struct prog_load_result load = bpf_prog_load(
        BPF_PROG_TYPE_SOCKET_FILTER,
        probe.insns, probe.len,
        "GPL", &vlog);

    res.probe_load_ok = load.accepted ? 1 : 0;
    if (!load.accepted) {
        verifier_log_free(&vlog);
        res.verdict = VP_LOAD_FAILED;
        return res;
    }
    verifier_log_free(&vlog);

    /* Run the probe program */
    uint8_t dummy[64] = {0};
    struct prog_test_run_result tr = bpf_prog_test_run(
        load.fd, dummy, sizeof(dummy), NULL, NULL, 1);
    bpf_close_fd(load.fd);

    res.probe_run_err = tr.err;
    if (tr.err != 0) {
        res.verdict = VP_RUN_FAILED;
        return res;
    }

    res.runtime_u32_val = (uint32_t)tr.retval;

    /* Check: is the runtime value within the verifier's declared u32 range?
     * We compare against the ORIGINAL program's declared bounds for the
     * register at the WF-violated instruction. */
    if (res.declared_u32_min > res.declared_u32_max) {
        /* Inverted bounds: empty range, any runtime value is a mismatch.
         * This directly proves the verifier's abstract state doesn't
         * over-approximate: it claims no value is possible, but the
         * register holds a concrete value. */
        res.verdict = VP_INVERTED_BOUNDS;
    } else if (res.runtime_u32_val < res.declared_u32_min ||
               res.runtime_u32_val > res.declared_u32_max) {
        res.verdict = VP_BOUNDS_MISMATCH;
    } else {
        res.verdict = VP_CONSISTENT;
    }

    return res;
}

#endif /* SOUNDNESS_WITNESS_H */
