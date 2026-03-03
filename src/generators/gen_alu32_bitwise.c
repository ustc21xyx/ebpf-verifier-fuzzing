/*
 * gen_alu32_bitwise.c — ALU32 bitwise bounds tracking fuzzer
 *
 * Targets CVE-2021-3490 pattern: ALU32 AND/OR/XOR with sub-register
 * boundary inconsistencies between 32-bit and 64-bit tracking.
 *
 * Strategy:
 *  1. Set up a register with a known 64-bit range (via MOV64 + arithmetic)
 *  2. Apply ALU32 bitwise operations (AND/OR/XOR) to create 32-bit sub-reg state
 *  3. Mix ALU32 and ALU64 operations to stress 32/64 synchronization
 *  4. Use the result as an index/offset to test verifier's bounds inference
 *  5. Insert oracle snapshots to capture actual register values
 *
 * Verifier hot spots targeted:
 *  - adjust_reg_min_max_vals() — ALU32 bitwise branches
 *  - coerce_reg_to_size() — register width truncation
 *  - __reg_bound_offset() / reg_bounds_sync() — multi-domain sync
 */

#include "src/generators/generator.h"

/*
 * Pattern 1: Simple ALU32 bitwise with boundary values
 *
 * r6 = large_64bit_value     (sets up 64-bit range)
 * w6 &= mask32               (ALU32 AND — should constrain 32-bit sub-reg)
 * [oracle snapshot r6]
 * r0 = r6                    (use result)
 * exit
 */
static int pattern_simple_alu32_and(const struct gen_config *cfg,
                                    struct gen_result *result,
                                    struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;

    /* Pick a callee-saved register to work with */
    int work_reg = rng_callee_saved(rng);

    /* Step 1: Load a 64-bit value that has interesting upper bits */
    int64_t init_val;
    switch (rng_range(rng, 4)) {
    case 0: init_val = 0x100000000LL | rng_range(rng, 0x1000); break;
    case 1: init_val = (int64_t)(int32_t)rng_interesting_imm(rng); break;
    case 2: init_val = rng_range(rng, 0xffff); break;
    default: init_val = 0x7fffffffLL + rng_range(rng, 100); break;
    }
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, (int32_t)init_val));

    /* Optionally add a 64-bit offset to create upper-32 state */
    if (rng_range(rng, 2)) {
        int32_t add_val = rng_interesting_imm(rng);
        prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, work_reg, add_val));
    }

    /* Step 2: ALU32 bitwise operation */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    int32_t mask;
    switch (rng_range(rng, 5)) {
    case 0: mask = 0xff;         break;
    case 1: mask = 0xffff;       break;
    case 2: mask = 0x7fffffff;   break;
    case 3: mask = rng_interesting_imm(rng); break;
    default: mask = (int32_t)rng_next(rng); break;
    }
    prog_builder_emit(pb, BPF_ALU32_IMM(op, work_reg, mask));

    /* Step 3: Oracle snapshot */
    if (cfg->oracle_map_fd >= 0) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    /* Step 4: Use result as return value */
    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, work_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 2: ALU32-then-ALU64 chain (32/64 sync stress)
 *
 * r6 = value
 * w6 OP1= imm1      (ALU32 — updates 32-bit bounds)
 * r6 OP2= imm2      (ALU64 — should sync with 32-bit state)
 * [oracle snapshot]
 * w6 OP3= imm3      (ALU32 again — reads back 64-bit state into 32-bit)
 * [oracle snapshot]
 * exit
 */
static int pattern_mixed_32_64(const struct gen_config *cfg,
                               struct gen_result *result,
                               struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int work_reg = rng_callee_saved(rng);

    /* Init with known value */
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, rng_interesting_imm(rng)));

    /* Chain of mixed 32/64 operations */
    int chain_len = 2 + rng_range(rng, 4);
    for (int i = 0; i < chain_len; i++) {
        int use_alu32 = rng_range(rng, 2);
        int op;

        if (rng_range(rng, 3) == 0) {
            /* Bitwise ops (high priority target) */
            op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
        } else {
            /* Mix in arithmetic too */
            int ops[] = { BPF_ADD, BPF_SUB, BPF_AND, BPF_OR, BPF_XOR, BPF_LSH, BPF_RSH };
            op = ops[rng_range(rng, 7)];
        }

        int32_t imm = rng_interesting_imm(rng);

        /* Avoid division by zero, shift by >= 32/64 */
        if (op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH) {
            imm = rng_range(rng, use_alu32 ? 32 : 64);
        }

        if (use_alu32)
            prog_builder_emit(pb, BPF_ALU32_IMM(op, work_reg, imm));
        else
            prog_builder_emit(pb, BPF_ALU64_IMM(op, work_reg, imm));

        /* Oracle snapshot after each op */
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
 * Pattern 3: ALU32 bitwise + conditional branch (bounds refinement stress)
 *
 * r6 = value
 * w6 &= mask       (constrain 32-bit)
 * if r6 > bound goto skip  (64-bit comparison refines bounds)
 * [oracle: verifier should have tight bounds here]
 * skip:
 * exit
 */
static int pattern_alu32_branch(const struct gen_config *cfg,
                                struct gen_result *result,
                                struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int work_reg = rng_callee_saved(rng);

    /* Init */
    prog_builder_emit(pb, BPF_MOV64_IMM(work_reg, rng_interesting_imm(rng)));

    /* Optional ALU64 to set up upper bits */
    if (rng_range(rng, 2)) {
        prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, work_reg,
                                            rng_interesting_imm(rng)));
    }

    /* ALU32 bitwise */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    int32_t mask = rng_interesting_imm(rng);
    prog_builder_emit(pb, BPF_ALU32_IMM(op, work_reg, mask));

    /* Conditional branch — use 64-bit comparison */
    int jmp_op_choices[] = { BPF_JGT, BPF_JGE, BPF_JLT, BPF_JLE,
                             BPF_JSGT, BPF_JSGE, BPF_JSLT, BPF_JSLE,
                             BPF_JEQ, BPF_JNE };
    int jmp_op = jmp_op_choices[rng_range(rng, 10)];
    int32_t bound = rng_interesting_imm(rng);

    /* Calculate jump offset: skip oracle block + exit to the other exit */
    int oracle_insns = (cfg->oracle_map_fd >= 0) ? 11 : 0;  /* approximate */
    int skip_offset = oracle_insns + 2;  /* oracle + mov r0 + exit */

    prog_builder_emit(pb, BPF_JMP_IMM(jmp_op, work_reg, bound, skip_offset));

    /* Fall-through path: oracle snapshot + exit */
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

    /* Jump target: exit with 0 */
    prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, 0));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 4: Two-register ALU32 bitwise
 *
 * r6 = val1, r7 = val2
 * w6 OP= w7        (reg-to-reg ALU32 bitwise)
 * [oracle snapshot both]
 */
static int pattern_two_reg_alu32(const struct gen_config *cfg,
                                 struct gen_result *result,
                                 struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;

    int reg1 = BPF_REG_6;
    int reg2 = BPF_REG_7;

    /* Init both registers */
    prog_builder_emit(pb, BPF_MOV64_IMM(reg1, rng_interesting_imm(rng)));
    prog_builder_emit(pb, BPF_MOV64_IMM(reg2, rng_interesting_imm(rng)));

    /* Optional pre-conditioning */
    if (rng_range(rng, 2))
        prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, reg1, rng_interesting_imm(rng)));
    if (rng_range(rng, 2))
        prog_builder_emit(pb, BPF_ALU32_IMM(BPF_AND, reg2, rng_interesting_imm(rng)));

    /* ALU32 reg-to-reg bitwise */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    prog_builder_emit(pb, BPF_ALU32_REG(op, reg1, reg2));

    /* Oracle snapshots for both registers */
    if (cfg->oracle_map_fd >= 0) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, reg1, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = reg1;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;

        if (oracle_key < 64) {
            snap_insn_idx = pb->len;
            emit_oracle_snapshot(pb, reg2, cfg->oracle_map_fd, oracle_key);
            result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
            result->oracle_reg_nums[result->num_oracle_points] = reg2;
            result->oracle_map_keys[result->num_oracle_points] = oracle_key;
            result->num_oracle_points++;
            oracle_key++;
        }
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, reg1));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 5: Unknown scalar with ALU32 bitwise (CVE-2021-3490 trigger)
 *
 * This pattern creates a register where the 32-bit sub-register is known
 * but the 64-bit value is unknown, then applies ALU32 bitwise operations.
 *
 * Bug mechanism:
 *   scalar32_min_max_and/or/xor returns early when both subregs are const,
 *   WITHOUT updating u32/s32 bounds. Then __update_reg_bounds tightens
 *   u32_min from tnum but u32_max is stale → u32_min > u32_max.
 *
 * Sequence:
 *   r0 = bpf_get_prandom_u32()     ; unknown 32-bit
 *   r6 = r0
 *   r6 <<= 32                      ; upper 32 unknown, lower 32 = 0
 *   r6 |= known_val                ; lower 32 = known (subreg const)
 *                                   ; 64-bit NOT const → bug trigger!
 *   w6 OP= mask                    ; ALU32 bitwise
 *   [oracle snapshot]
 *   exit
 */
static int pattern_unknown_subreg(const struct gen_config *cfg,
                                   struct gen_result *result,
                                   struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;

    /* Use a callee-saved register (not R9, reserved for embedding) */
    int work_reg = 6 + (int)rng_range(rng, 3); /* R6, R7, or R8 */

    /* Step 1: Get unknown 32-bit value */
    prog_builder_emit(pb, BPF_EMIT_CALL(BPF_FUNC_get_prandom_u32));
    prog_builder_emit(pb, BPF_MOV64_REG(work_reg, BPF_REG_0));

    /* Step 2: Shift to upper 32 bits → lower 32 = 0, upper 32 = unknown */
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_LSH, work_reg, 32));

    /* Step 3: OR with known lower value → subreg const, 64-bit NOT const */
    int32_t known_lower;
    switch (rng_range(rng, 5)) {
    case 0: known_lower = 1;                     break;
    case 1: known_lower = 0xff;                   break;
    case 2: known_lower = 0x1234;                 break;
    case 3: known_lower = rng_interesting_imm(rng); break;
    default: known_lower = (int32_t)(rng_range(rng, 0xffff) + 1); break;
    }
    /* Ensure known_lower > 0 so the WF violation is visible
     * (u32_min = known_lower > 0 = stale u32_max) */
    if (known_lower <= 0)
        known_lower = 1;
    prog_builder_emit(pb, BPF_ALU64_IMM(BPF_OR, work_reg, known_lower));

    /* Step 4: Apply ALU32 bitwise (or/and/xor) — each triggers the bug */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    int32_t mask;
    switch (rng_range(rng, 4)) {
    case 0: mask = 0xff;       break;
    case 1: mask = 0xffff;     break;
    case 2: mask = 0x7fffffff; break;
    default: mask = (int32_t)(rng_range(rng, 0xffff) + 1); break;
    }
    prog_builder_emit(pb, BPF_ALU32_IMM(op, work_reg, mask));

    /* Step 5: Oracle snapshot */
    if (cfg->oracle_map_fd >= 0 && oracle_key < 64) {
        int snap_insn_idx = pb->len;
        emit_oracle_snapshot(pb, work_reg, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = snap_insn_idx;
        result->oracle_reg_nums[result->num_oracle_points] = work_reg;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key;
        result->num_oracle_points++;
        oracle_key++;
    }

    /* Optional: chain another ALU32 op to further stress */
    if (rng_range(rng, 2)) {
        int op2 = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
        int32_t mask2 = rng_interesting_imm(rng);
        prog_builder_emit(pb, BPF_ALU32_IMM(op2, work_reg, mask2));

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

/* ── Main entry point ────────────────────────────────────────────── */

int gen_alu32_bitwise(const struct gen_config *cfg,
                      struct gen_result *result,
                      struct rng_state *rng)
{
    gen_result_init(result);

    /* Pick a pattern — weight unknown_subreg higher for CVE-2021-3490 */
    int pattern = rng_range(rng, 5);

    switch (pattern) {
    case 0: return pattern_simple_alu32_and(cfg, result, rng);
    case 1: return pattern_mixed_32_64(cfg, result, rng);
    case 2: return pattern_alu32_branch(cfg, result, rng);
    case 3: return pattern_two_reg_alu32(cfg, result, rng);
    case 4: return pattern_unknown_subreg(cfg, result, rng);
    default: return pattern_unknown_subreg(cfg, result, rng);
    }
}
