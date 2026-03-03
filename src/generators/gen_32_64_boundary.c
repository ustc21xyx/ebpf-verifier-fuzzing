/*
 * gen_32_64_boundary.c — 32-bit / 64-bit boundary synchronization fuzzer
 *
 * Targets CVE-2020-8835 and CVE-2020-27194 patterns:
 *  - ALU32 sets narrow 32-bit bounds → ALU64 reads wider 64-bit value
 *  - scalar32_min_max_or mishandles 64-bit values
 *
 * Strategy:
 *  1. Create a value where 32-bit sub-register has constrained bounds
 *     but 64-bit value retains wider range
 *  2. Use ALU32 to narrow bounds on the sub-register
 *  3. Then read via ALU64 path, checking if verifier correctly tracks
 *     the full 64-bit value
 *
 * Verifier hot spots:
 *  - coerce_reg_to_size() — width truncation
 *  - __reg_bound_offset() — multi-domain sync
 *  - scalar32_min_max_* — 32-bit sub-register range functions
 */

#include "src/generators/generator.h"

/*
 * Pattern 1: MOV32 truncation confusion
 *
 * r6 = 0x1_0000_0100   (64-bit value > 32-bit range)
 * w6 = w6              (MOV32 — zero-extends, should clear upper 32)
 * [oracle snapshot]    (should be 0x100, but verifier might think 0x1_0000_0100)
 */
static int pattern_mov32_trunc(const struct gen_config *cfg,
                               struct gen_result *result,
                               struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int work_reg = rng_callee_saved(rng);
    int tmp_reg = (work_reg == BPF_REG_6) ? BPF_REG_7 : BPF_REG_6;

    /* Load a value with significant upper 32 bits via two MOV+ADD ops */
    int32_t lo = rng_interesting_imm(rng);
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, lo));

    /* Add a large value to potentially overflow into upper 32 bits,
     * or use shift to set upper bits */
    if (rng_range(rng, 2)) {
        int32_t add = rng_interesting_imm(rng);
        prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, work_reg, add));
    }

    /* MOV32 self-assignment (w_reg = w_reg) — zero-extends upper 32 bits */
    prog_builder_emit(pb, BPF_MOV32_REG(work_reg, work_reg));

    /* Oracle snapshot */
    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    /* Now do a 64-bit operation — verifier should know upper 32 = 0 */
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, work_reg, rng_interesting_imm(rng)));

    /* Second oracle snapshot */
    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, work_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    (void)tmp_reg;
    return 0;
}

/*
 * Pattern 2: ALU32 narrow bounds then ALU64 widen
 *
 * r6 = large_value
 * w6 &= 0xff        (32-bit AND: sub-reg bounded [0, 255])
 * r6 += r6           (64-bit ADD: should double [0, 510] or verifier might lose track)
 * r6 >>= 1           (might restore but verifier precision could slip)
 * [oracle]
 */
static int pattern_narrow_then_widen(const struct gen_config *cfg,
                                     struct gen_result *result,
                                     struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int work_reg = rng_callee_saved(rng);

    /* Start with a value */
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, rng_interesting_imm(rng)));

    /* ALU32 narrow: constrain 32-bit sub-register */
    int32_t narrow_mask;
    switch (rng_range(rng, 4)) {
    case 0: narrow_mask = 0xff;     break;
    case 1: narrow_mask = 0xf;      break;
    case 2: narrow_mask = 0xffff;   break;
    default: narrow_mask = 0x7f;    break;
    }
    prog_builder_emit(pb, BPF_ALU32_IMM(BPF_AND, work_reg, narrow_mask));

    /* ALU64 operations that should stay within bounds if verifier tracks correctly */
    int num_ops = 1 + rng_range(rng, 3);
    for (int i = 0; i < num_ops; i++) {
        int alu64_op;
        int32_t alu64_imm;

        switch (rng_range(rng, 4)) {
        case 0:
            alu64_op = BPF_ADD;
            alu64_imm = rng_range(rng, 256);
            break;
        case 1:
            alu64_op = BPF_SUB;
            alu64_imm = rng_range(rng, 128);
            break;
        case 2:
            alu64_op = BPF_LSH;
            alu64_imm = rng_range(rng, 8);
            break;
        default:
            alu64_op = BPF_RSH;
            alu64_imm = 1 + rng_range(rng, 4);
            break;
        }

        prog_builder_emit(pb, BPF_ALU64_IMM(alu64_op, work_reg, alu64_imm));

        /* Oracle snapshot after each */
        if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
            int snap_insn_idx = pb->len;
            emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
            result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
            result->oracle_reg_nums[result->num_oracle_points] = work_reg;
            result->oracle_map_keys[result->num_oracle_points] = oracle_key;
            result->num_oracle_points++;
            oracle_key++;
        }
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, work_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 3: Scalar32 OR with 64-bit (CVE-2020-27194 style)
 *
 * r6 = known_value
 * w6 |= large_imm32   (ALU32 OR — scalar32_min_max_or)
 * [oracle]
 * r6 |= imm64         (ALU64 OR — potential mismatch with 32-bit tracking)
 * [oracle]
 */
static int pattern_scalar32_or(const struct gen_config *cfg,
                               struct gen_result *result,
                               struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int work_reg = rng_callee_saved(rng);

    /* Init */
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, rng_interesting_imm(rng)));

    /* ALU32 OR with interesting mask */
    int32_t or_mask32;
    switch (rng_range(rng, 4)) {
    case 0: or_mask32 = (int32_t)0x80000000; break;  /* set sign bit */
    case 1: or_mask32 = 0x7fffffff;           break;  /* all but sign */
    case 2: or_mask32 = (int32_t)0xffff0000;  break;  /* upper half */
    default: or_mask32 = rng_interesting_imm(rng); break;
    }
    prog_builder_emit(pb, BPF_ALU32_IMM(BPF_OR, work_reg, or_mask32));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    /* ALU64 OR — should update both 32 and 64 bit ranges */
    int32_t or_mask64 = rng_interesting_imm(rng);
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_OR, work_reg, or_mask64));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    /* Mix: ALU32 XOR after 64-bit OR */
    prog_builder_emit(pb, BPF_ALU32_IMM(BPF_XOR, work_reg, rng_interesting_imm(rng)));

    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, work_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/* ── Main entry ──────────────────────────────────────────────────── */

int gen_32_64_boundary(const struct gen_config *cfg,
                       struct gen_result *result,
                       struct rng_state *rng)
{
    gen_result_init(result);

    int pattern = rng_range(rng, 3);

    switch (pattern) {
    case 0: return pattern_mov32_trunc(cfg, result, rng);
    case 1: return pattern_narrow_then_widen(cfg, result, rng);
    case 2: return pattern_scalar32_or(cfg, result, rng);
    default: return pattern_narrow_then_widen(cfg, result, rng);
    }
}
