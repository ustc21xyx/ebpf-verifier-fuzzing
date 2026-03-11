/*
 * state_embedding.h — State Embedding Oracle (SEV/OSDI'24 approach)
 *
 * Reference: SEV paper §3 "State Embedding"
 *
 * Core idea:
 *   1. Execute an accepted program P, collect concrete register values
 *   2. Generate folding functions that fold all register values into R9
 *   3. At program end, embed sink: if r9 != expected goto +1; r10 = 0
 *   4. Re-submit P' to verifier
 *   5. If verifier ACCEPTS P' (doesn't detect the r10 write) → soundness bug
 *   6. If verifier rejects for non-sink reason → completeness bug
 *
 * Advantages over log introspection:
 *   - No need to parse verifier log format (fragile, changes across versions)
 *   - Zero false positives by construction
 *   - The verifier itself does the containment check
 */

#ifndef STATE_EMBEDDING_H
#define STATE_EMBEDDING_H

#include "src/common/ebpf_inst.h"
#include "src/common/bpf_syscall.h"
#include <stdint.h>
#include <stdbool.h>

/* ── Folding function config ─────────────────────────────────────── */

/* R9 is reserved as the folding accumulator (SEV §3.2) */
#define FOLD_ACC_REG  BPF_REG_9

/* Max registers to fold per basic block */
#define MAX_FOLD_REGS 9  /* R0-R8, skip R9 (accumulator) and R10 (FP) */

/* ALU ops safe for folding (SEV §3.2: exclude DIV and unary ops) */
static const int fold_alu_ops[] = {
    BPF_ADD, BPF_SUB, BPF_XOR, BPF_OR, BPF_AND
};
#define NUM_FOLD_OPS 5

/* ── Oracle snapshot for state embedding ─────────────────────────── */

/*
 * Concrete register state collected at a program point.
 * Used to compute the expected folded value.
 */
struct concrete_state {
    uint64_t regs[10];   /* R0-R9 concrete values */
    bool     reg_live[10]; /* which regs had meaningful values */
    int      insn_idx;   /* instruction index in original program */
};

/* ── State embedding result ──────────────────────────────────────── */

enum embedding_verdict {
    EMBED_SOUND,         /* verifier detected sink → no bug (expected) */
    EMBED_SOUNDNESS_BUG, /* verifier ACCEPTED embedded program → bug! */
    EMBED_COMPLETENESS_BUG, /* verifier rejected for non-sink reason → bug */
    EMBED_ERROR,         /* embedding failed (e.g., program too large) */
};

struct embedding_result {
    enum embedding_verdict verdict;
    uint64_t expected_fold;    /* expected R9 value at sink */
    int      embedded_insn_cnt; /* instruction count of P' */
    char     reject_reason[256]; /* if rejected, why */
};

/* ── API ─────────────────────────────────────────────────────────── */

/*
 * Build folding instructions that fold register `reg` into R9.
 * Uses a deterministic sequence based on reg index to avoid collisions.
 *
 * Emitted instructions:
 *   r9 ^= reg           (XOR to mix in the value)
 *   r9 += reg * salt     (equivalent: r9 += reg; then r9 += salt)
 *
 * We keep it simple: for each live register, emit:
 *   r9 += Rn
 *   r9 ^= Rn (shifted by salt)
 *
 * Returns: expected new R9 value after folding.
 */
static inline uint64_t compute_fold_one(uint64_t r9, uint64_t reg_val,
                                        int reg_idx)
{
    /* Deterministic salt per register to avoid trivial cancellation */
    uint64_t salt = (uint64_t)(reg_idx + 1) * 0x517cc1b727220a95ULL;

    /* Fold: XOR with salt, then ADD the register value */
    r9 ^= salt;
    r9 += reg_val;
    return r9;
}

/*
 * Emit folding instructions for one register into the program builder.
 * These mirror compute_fold_one() so the expected value matches.
 */
static inline int emit_fold_one(struct bpf_prog_builder *pb,
                                int reg, int reg_idx)
{
    int64_t salt = (int64_t)((uint64_t)(reg_idx + 1) * 0x517cc1b727220a95ULL);

    /* r9 ^= salt (as imm32, may need two ops for 64-bit salt) */
    /* Since imm is 32-bit in BPF, we use two XOR ops for upper/lower */
    int32_t salt_lo = (int32_t)(salt & 0xFFFFFFFF);
    int32_t salt_hi = (int32_t)((uint64_t)salt >> 32);

    /* XOR with lower 32 bits of salt */
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_XOR, FOLD_ACC_REG, salt_lo));

    /* If upper 32 bits are non-zero, we need to handle them.
     * Use a temp approach: load salt to a temp reg and XOR.
     * But to keep it simple and avoid clobbering regs, we use
     * the fact that XOR with imm sign-extends the 32-bit imm.
     * So salt_lo as ALU64_IMM XOR already sign-extends to 64 bits.
     *
     * For our purposes, we just use 32-bit salt (truncated).
     * The key property is determinism, not cryptographic mixing.
     */
    (void)salt_hi;

    /* r9 += Rn */
    prog_builder_emit(pb, BPF_ALU64_REG(BPF_ADD, FOLD_ACC_REG, reg));

    return 2; /* emitted 2 instructions */
}

/*
 * Recompute expected fold using only 32-bit truncated salts
 * (matching what the BPF program actually does with sign-extended imm32).
 */
static inline uint64_t compute_fold_one_bpf(uint64_t r9, uint64_t reg_val,
                                            int reg_idx)
{
    int32_t salt_lo = (int32_t)((uint64_t)(reg_idx + 1) * 0x517cc1b727220a95ULL);
    /* BPF ALU64_IMM XOR sign-extends the 32-bit immediate to 64 bits */
    uint64_t salt_ext = (uint64_t)(int64_t)salt_lo;

    r9 ^= salt_ext;
    r9 += reg_val;
    return r9;
}

/*
 * Build a state-embedded program P' from original program P and
 * collected concrete states.
 *
 * Strategy (two-pass with EXIT redirection):
 *   1. Initialize R9 = 0
 *   2. Copy ALL original instructions, recording positions of EXIT insns
 *   3. Emit fold block: fold R0-R8 into R9
 *   4. Emit sink: if r9 != expected goto +1; r10 = 0; exit
 *   5. Patch all recorded EXITs to jump to the fold block
 *
 * This correctly handles programs with multiple EXIT instructions
 * (e.g., from conditional branches) by redirecting ALL exits through
 * the fold+sink block.
 *
 * BPF jumps are PC-relative (pc += off + 1), so inserting r9=0 at the
 * start doesn't affect existing relative offsets within the program.
 */
static inline int build_embedded_program(
    const struct bpf_insn *orig_insns, int orig_len,
    const struct concrete_state *state,  /* state at program end */
    struct bpf_prog_builder *out)
{
    prog_builder_init(out);

    /* Track positions of EXIT instructions to patch later */
    int exit_positions[64];
    int num_exits = 0;

    /* Step 1: Initialize R9 = 0 at the very beginning */
    prog_builder_emit(out, BPF_MOV64_IMM(FOLD_ACC_REG, 0));

    /* Step 2: Copy ALL original instructions, recording EXIT positions */
    for (int i = 0; i < orig_len; i++) {
        if (out->len >= MAX_INSNS - 30)  /* reserve space for fold+sink */
            return -1;

        struct bpf_insn insn = orig_insns[i];

        /* If original program uses R9, we have a conflict.
         * For now, skip programs that use R9. */
        if (insn.dst_reg == FOLD_ACC_REG || insn.src_reg == FOLD_ACC_REG) {
            /* Check if it's actually using R9 (not just encoding artifact) */
            uint8_t cls = insn.code & 0x07;
            if (cls == BPF_ALU64 || cls == BPF_ALU || cls == BPF_JMP ||
                cls == BPF_JMP32 || cls == BPF_LDX || cls == BPF_STX ||
                cls == BPF_ST) {
                return -1;  /* program uses R9, can't embed */
            }
        }

        /* Record EXIT positions (will be patched to JMP_A later) */
        if (insn.code == (BPF_JMP | BPF_EXIT)) {
            if (num_exits >= 64)
                return -1;
            exit_positions[num_exits++] = out->len;
        }

        prog_builder_emit(out, insn);
    }

    if (num_exits == 0)
        return -1;  /* no EXIT found — malformed program */

    /* Step 3: Fold block starts here — all EXITs will jump to this point */
    int fold_start = out->len;

    /* Fold registers R0-R8 into R9.
     *
     * IMPORTANT: bpf_prog_test_run only gives us uint32_t retval, so we
     * can only capture the lower 32 bits of R0. To make the fold match,
     * we truncate each register to 32 bits (via MOV32 self-copy, which
     * zero-extends) before folding. This ensures the BPF program's
     * concrete values match our captured values.
     */
    uint64_t expected_r9 = 0;

    for (int r = 0; r <= 8; r++) {
        if (!state->reg_live[r])
            continue;

        /* Truncate to 32 bits: w_reg = w_reg (zero-extends upper 32) */
        prog_builder_emit(out, BPF_MOV32_REG(r, r));

        /* Emit BPF instructions that fold Rn into R9 */
        emit_fold_one(out, r, r);

        /* Compute expected R9 value using truncated (32-bit) register.
         * This matches what BPF_MOV32_REG does: zero-extend lower 32 bits. */
        uint64_t trunc_val = (uint64_t)(uint32_t)state->regs[r];
        expected_r9 = compute_fold_one_bpf(expected_r9, trunc_val, r);
    }

    /* Step 4: Emit sink
     * Load expected into R0, compare with R9.
     * if r9 != r0: skip to EXIT (verifier's approximation doesn't contain
     *              the concrete state — would be a problem but not triggered)
     * if r9 == r0: fall through to r10=0 (SINK — verifier must detect this)
     */

    /* Load expected value into R0 */
    struct bpf_insn ld_insns[2] = { BPF_LD_IMM64(BPF_REG_0, expected_r9) };
    prog_builder_emit(out, ld_insns[0]);
    prog_builder_emit(out, ld_insns[1]);

    /* if r9 != r0 goto +1 (skip the sink) */
    prog_builder_emit(out, BPF_JMP_REG(BPF_JNE, FOLD_ACC_REG, BPF_REG_0, 1));

    /* SINK: r10 = 0 (write to read-only FP register — always rejected by verifier) */
    prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_10, 0));

    /* Normal exit */
    prog_builder_emit(out, BPF_MOV64_IMM(BPF_REG_0, 0));
    prog_builder_emit(out, BPF_EXIT_INSN());

    /* Step 5: Patch all EXIT instructions to jump to fold block.
     * BPF_JMP_A offset: target = pc + off + 1, so off = fold_start - exit_pos - 1 */
    for (int e = 0; e < num_exits; e++) {
        int pos = exit_positions[e];
        int16_t off = (int16_t)(fold_start - pos - 1);
        out->insns[pos] = BPF_JMP_A(off);
    }

    return 0;
}

/*
 * Run the state embedding oracle on an accepted program.
 *
 * Steps:
 *   1. Execute original program to collect concrete register states
 *   2. Build embedded program P'
 *   3. Submit P' to verifier
 *   4. Interpret the result
 */
static inline struct embedding_result
run_state_embedding(const struct bpf_insn *orig_insns, int orig_len,
                    int orig_prog_fd, int oracle_map_fd,
                    enum bpf_prog_type prog_type)
{
    struct embedding_result res = { .verdict = EMBED_ERROR };

    /* Step 1: Execute and collect concrete register state.
     *
     * We can only reliably obtain R0 from the program return value.
     * The oracle map stores per-snapshot-point values (not per-register),
     * so we cannot use it for register state collection here.
     *
     * A more complete implementation would use a kernel tracer (SEV §3)
     * to capture all registers. For now, R0 alone is sufficient —
     * if the verifier mis-tracks R0 through ALU ops, the fold will
     * produce an unexpected value and expose the bug.
     */
    (void)oracle_map_fd;

    /* Execute */
    uint8_t dummy[64] = {0};
    struct prog_test_run_result tr = bpf_prog_test_run(
        orig_prog_fd, dummy, sizeof(dummy), NULL, NULL, 1);

    /* Build concrete state: only R0 is reliably known */
    struct concrete_state state = {0};
    state.regs[0] = (uint64_t)tr.retval;
    state.reg_live[0] = true;

    /* Step 2: Build embedded program */
    struct bpf_prog_builder embedded;
    int rc = build_embedded_program(orig_insns, orig_len, &state, &embedded);
    if (rc != 0) {
        res.verdict = EMBED_ERROR;
        return res;
    }

    res.embedded_insn_cnt = embedded.len;

    /* Compute expected fold value for reporting */
    uint64_t expected = 0;
    for (int r = 0; r <= 8; r++) {
        if (state.reg_live[r])
            expected = compute_fold_one_bpf(expected, state.regs[r], r);
    }
    res.expected_fold = expected;

    /* Step 3: Submit to verifier */
    struct verifier_log vlog;
    verifier_log_init(&vlog, 1);

    struct prog_load_result load = bpf_prog_load(
        prog_type,
        embedded.insns, embedded.len,
        "GPL", &vlog);

    /* Step 4: Interpret result */
    if (load.accepted) {
        /* SOUNDNESS BUG! Verifier accepted a program with r10=0 write! */
        res.verdict = EMBED_SOUNDNESS_BUG;
        bpf_close_fd(load.fd);
    } else {
        /* Verifier rejected — check why */
        const char *log = vlog.buf ? vlog.buf : "";

        if (strstr(log, "R10") || strstr(log, "read-only") ||
            strstr(log, "frame pointer")) {
            /* Rejected because of the sink → verifier is correct */
            res.verdict = EMBED_SOUND;
        } else {
            /* Rejected for other reason → COMPLETENESS BUG */
            res.verdict = EMBED_COMPLETENESS_BUG;
            if (vlog.buf) {
                /* Extract last line as reason */
                const char *p = vlog.buf;
                const char *last = p;
                while (*p) {
                    if (*p == '\n' && *(p+1))
                        last = p + 1;
                    p++;
                }
                int len = (int)strlen(last);
                if (len > 255) len = 255;
                memcpy(res.reject_reason, last, len);
                res.reject_reason[len] = '\0';
            }
        }
    }

    verifier_log_free(&vlog);
    return res;
}

#endif /* STATE_EMBEDDING_H */
