/*
 * gen_micro.c — Micro-program generator (1-5 instructions)
 *
 * Reference: Agni (CAV'23) §5.3 — 97% of soundness bugs manifest
 * with 1-3 instruction programs. Branch→ALU is the richest pattern.
 *
 * Patterns:
 *   1. Single ALU (1 insn): mov + alu + exit
 *   2. Branch→ALU (2-3 insns): mov + jmp + alu + exit
 *   3. ALU chain (2-3 insns): mov + alu + alu + exit
 *   4. Mixed width (2 insns): alu32 + alu64 + exit
 *
 * Register restriction (BpfChecker §4.2): uses only R6-R8 (3 regs)
 * to increase per-register operation density.
 */

#include "src/generators/generator.h"

/* Restricted register set — only 3 callee-saved regs */
static int micro_reg(struct rng_state *rng)
{
    return 6 + (int)rng_range(rng, 3);  /* R6, R7, R8 */
}

/*
 * Pattern 1: Single ALU32 bitwise
 *
 * r6 = imm
 * w6 OP= imm2
 * [oracle]
 * r0 = r6; exit
 */
static int pattern_single_alu(const struct gen_config *cfg,
                              struct gen_result *result,
                              struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int wr = micro_reg(rng);

    /* Init with interesting value */
    prog_builder_emit(pb, BPF_MOV64_IMM(wr, rng_interesting_imm(rng)));

    /* Single ALU32 bitwise op */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    prog_builder_emit(pb, BPF_ALU32_IMM(op, wr, rng_interesting_imm(rng)));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0) {
        int idx = pb->len;
        emit_oracle_snapshot(pb, wr, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = idx;
        result->oracle_reg_nums[result->num_oracle_points] = wr;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key++;
        result->num_oracle_points++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, wr));
    prog_builder_emit(pb, BPF_EXIT_INSN());
    return 0;
}

/*
 * Pattern 2: Branch → ALU (Agni's most productive pattern)
 *
 * r6 = imm
 * if r6 COND bound goto skip   (branch refines abstract state)
 * w6 OP= imm2                  (ALU on refined state — bug trigger)
 * [oracle]
 * r0 = r6; exit
 * skip: r0 = 0; exit
 */
static int pattern_branch_alu(const struct gen_config *cfg,
                              struct gen_result *result,
                              struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int wr = micro_reg(rng);

    /* Init */
    prog_builder_emit(pb, BPF_MOV64_IMM(wr, rng_interesting_imm(rng)));

    /* Conditional branch — use signed or unsigned comparison */
    int jmp_ops_all[] = {
        BPF_JGT, BPF_JGE, BPF_JLT, BPF_JLE,
        BPF_JSGT, BPF_JSGE, BPF_JSLT, BPF_JSLE,
        BPF_JEQ, BPF_JNE
    };
    int jop = jmp_ops_all[rng_range(rng, 10)];
    int32_t bound = rng_interesting_imm(rng);

    /* Choose between 64-bit and 32-bit jump (JMP vs JMP32) */
    int use_jmp32 = rng_range(rng, 2);

    /* Calculate skip offset */
    int oracle_size = (cfg->oracle_map_fd >= 0) ? 10 : 0;
    int skip = 1 + oracle_size + 2;  /* alu + oracle + mov+exit */

    if (use_jmp32)
        prog_builder_emit(pb, BPF_JMP32_IMM(jop, wr, bound, skip));
    else
        prog_builder_emit(pb, BPF_JMP_IMM(jop, wr, bound, skip));

    /* Fall-through: ALU on refined state */
    int use_alu32 = rng_range(rng, 2);
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    int32_t alu_imm = rng_interesting_imm(rng);

    if (use_alu32)
        prog_builder_emit(pb, BPF_ALU32_IMM(op, wr, alu_imm));
    else
        prog_builder_emit(pb, BPF_ALU64_IMM(op, wr, alu_imm));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0) {
        int idx = pb->len;
        emit_oracle_snapshot(pb, wr, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = idx;
        result->oracle_reg_nums[result->num_oracle_points] = wr;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key++;
        result->num_oracle_points++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, wr));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    /* Skip target */
    prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, 0));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 3: Mixed-width ALU chain
 *
 * r6 = imm
 * w6 OP1= imm1   (ALU32)
 * r6 OP2= imm2   (ALU64)
 * [oracle]
 * r0 = r6; exit
 */
static int pattern_mixed_width(const struct gen_config *cfg,
                               struct gen_result *result,
                               struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int wr = micro_reg(rng);

    prog_builder_emit(pb, BPF_MOV64_IMM(wr, rng_interesting_imm(rng)));

    /* ALU32 */
    int op1 = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    prog_builder_emit(pb, BPF_ALU32_IMM(op1, wr, rng_interesting_imm(rng)));

    /* ALU64 */
    int op2_choices[] = { BPF_ADD, BPF_SUB, BPF_AND, BPF_OR, BPF_XOR };
    int op2 = op2_choices[rng_range(rng, 5)];
    prog_builder_emit(pb, BPF_ALU64_IMM(op2, wr, rng_interesting_imm(rng)));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0) {
        int idx = pb->len;
        emit_oracle_snapshot(pb, wr, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = idx;
        result->oracle_reg_nums[result->num_oracle_points] = wr;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key++;
        result->num_oracle_points++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, wr));
    prog_builder_emit(pb, BPF_EXIT_INSN());
    return 0;
}

/*
 * Pattern 4: Two-register branch→ALU
 *
 * r6 = imm1, r7 = imm2
 * if r6 COND r7 goto skip    (reg-to-reg comparison)
 * w6 OP= w7                  (ALU32 reg-to-reg on refined state)
 * [oracle]
 * r0 = r6; exit
 * skip: r0 = 0; exit
 */
static int pattern_two_reg_branch_alu(const struct gen_config *cfg,
                                      struct gen_result *result,
                                      struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int r1 = BPF_REG_6;
    int r2 = BPF_REG_7;

    prog_builder_emit(pb, BPF_MOV64_IMM(r1, rng_interesting_imm(rng)));
    prog_builder_emit(pb, BPF_MOV64_IMM(r2, rng_interesting_imm(rng)));

    /* Reg-to-reg comparison */
    int jmp_ops_all[] = {
        BPF_JGT, BPF_JGE, BPF_JLT, BPF_JLE,
        BPF_JSGT, BPF_JSGE, BPF_JSLT, BPF_JSLE,
        BPF_JEQ, BPF_JNE
    };
    int jop = jmp_ops_all[rng_range(rng, 10)];

    int oracle_size = (cfg->oracle_map_fd >= 0) ? 10 : 0;
    int skip = 1 + oracle_size + 2;

    int use_jmp32 = rng_range(rng, 2);
    if (use_jmp32)
        prog_builder_emit(pb, BPF_JMP32_REG(jop, r1, r2, skip));
    else
        prog_builder_emit(pb, BPF_JMP_REG(jop, r1, r2, skip));

    /* ALU32 reg-to-reg */
    int op = alu_bitwise_ops[rng_range(rng, NUM_BITWISE_OPS)];
    prog_builder_emit(pb, BPF_ALU32_REG(op, r1, r2));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0) {
        int idx = pb->len;
        emit_oracle_snapshot(pb, r1, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = idx;
        result->oracle_reg_nums[result->num_oracle_points] = r1;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key++;
        result->num_oracle_points++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, r1));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, 0));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}

/*
 * Pattern 5: MOV32 truncation (CVE-2020-8835 style)
 *
 * r6 = large_signed_imm
 * w6 = w6            (MOV32 self — zero-extends upper 32)
 * [oracle]
 * r0 = r6; exit
 */
static int pattern_mov32_trunc_micro(const struct gen_config *cfg,
                                     struct gen_result *result,
                                     struct rng_state *rng)
{
    struct bpf_prog_builder *pb = &result->prog;
    int oracle_key = 0;
    int wr = micro_reg(rng);

    /* Start with a negative value (sign-extended to 64 bits) */
    int32_t neg_vals[] = { -1, -2, -128, -256, -32768,
                           (int32_t)0x80000000, (int32_t)0xffffffff };
    int32_t init = neg_vals[rng_range(rng, 7)];
    prog_builder_emit(pb, BPF_MOV64_IMM(wr, init));

    /* MOV32 self: w_reg = w_reg → zero-extends upper 32 bits */
    prog_builder_emit(pb, BPF_MOV32_REG(wr, wr));

    /* Oracle */
    if (cfg->oracle_map_fd >= 0) {
        int idx = pb->len;
        emit_oracle_snapshot(pb, wr, cfg->oracle_map_fd, oracle_key);
        result->oracle_insn_idxs[result->num_oracle_points] = idx;
        result->oracle_reg_nums[result->num_oracle_points] = wr;
        result->oracle_map_keys[result->num_oracle_points] = oracle_key++;
        result->num_oracle_points++;
    }

    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, wr));
    prog_builder_emit(pb, BPF_EXIT_INSN());
    return 0;
}

/* ── Main entry ──────────────────────────────────────────────────── */

int gen_micro(const struct gen_config *cfg,
              struct gen_result *result,
              struct rng_state *rng)
{
    gen_result_init(result);

    int pattern = rng_range(rng, 5);

    switch (pattern) {
    case 0: return pattern_single_alu(cfg, result, rng);
    case 1: return pattern_branch_alu(cfg, result, rng);
    case 2: return pattern_mixed_width(cfg, result, rng);
    case 3: return pattern_two_reg_branch_alu(cfg, result, rng);
    case 4: return pattern_mov32_trunc_micro(cfg, result, rng);
    default: return pattern_branch_alu(cfg, result, rng);
    }
}
