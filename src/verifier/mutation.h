/*
 * mutation.h — 7 mutation operators + repair + jump repatch
 *
 * Reference: Buzzer (Google) mutation strategy, syzkaller mutation ops
 *
 * All mutations operate on the "body" region only (between header_len
 * and body_end). Header and footer are preserved to maintain register
 * initialization and EXIT, keeping accept rate high.
 *
 * After mutation, repair_program() fixes:
 *   - Uninitialized register reads (replace with live reg)
 *   - DIV/MOD by zero (imm=0 → imm=1)
 *   - Out-of-range stack offsets (clamp to [-512, -8], 8-byte aligned)
 *
 * repatch_jumps() reassigns all conditional jump offsets (forward, capped
 * at 10) to ensure valid control flow after insertion/deletion.
 */

#ifndef MUTATION_H
#define MUTATION_H

#include "src/common/ebpf_inst.h"
#include "src/generators/generator.h"
#include "src/verifier/coverage.h"
#include <string.h>

/* ── Mutation types ──────────────────────────────────────────────── */

enum mutation_type {
    MUT_INSERT,        /* insert a random insn into body */
    MUT_DELETE,        /* delete a random body insn */
    MUT_REPLACE,       /* replace a random body insn */
    MUT_SPLICE,        /* splice body from two corpus entries */
    MUT_IMM_FLIP,      /* flip 1-3 bits in imm field */
    MUT_IMM_BOUNDARY,  /* replace imm with interesting boundary value */
    MUT_SWAP,          /* swap two body instructions */
    MUT_ALU32_CHAIN,     /* insert ALU32 bitwise chain (targets CVE-2021-3490 pattern) */
    MUT_BRANCH_REFINE,   /* insert conditional branch for bounds refinement */
    MUT_CONVERGE_PATHS,  /* insert diamond if-else-merge for state pruning */
    MUT_REFINE_CHAIN,    /* insert 2-4 cascading conditional branches for accumulated refinement */
    NUM_MUTATION_TYPES
};

/* Weights: INSERT + REPLACE only (Buzzer-style, proven most effective) */
static const int mutation_weights[NUM_MUTATION_TYPES] = {
    50,  /* INSERT */
    0,   /* DELETE */
    50,  /* REPLACE */
    0,   /* SPLICE */
    0,   /* IMM_FLIP */
    0,   /* IMM_BOUNDARY */
    0,   /* SWAP */
    0,   /* ALU32_CHAIN */
    0,   /* BRANCH_REFINE */
    0,   /* CONVERGE_PATHS */
    0,   /* REFINE_CHAIN */
};
#define MUTATION_TOTAL_WEIGHT 100

static inline enum mutation_type pick_mutation(struct rng_state *rng)
{
    int r = rng_range(rng, MUTATION_TOTAL_WEIGHT);
    int cumul = 0;
    for (int i = 0; i < NUM_MUTATION_TYPES; i++) {
        cumul += mutation_weights[i];
        if (r < cumul)
            return (enum mutation_type)i;
    }
    return MUT_REPLACE;
}

/* ── Random single instruction generation ────────────────────────── */

/*
 * Generate a single random BPF instruction suitable for the body.
 * Simplified version of gen_random_body.c's emit_random_insn — produces
 * one instruction without needing the full reg/stack tracker context.
 */

/* ALU ops (no DIV/MOD to keep it simple; repair fixes div-by-zero anyway) */
static const int mut_alu_ops[] = {
    BPF_ADD, BPF_SUB, BPF_MUL, BPF_OR, BPF_AND,
    BPF_LSH, BPF_RSH, BPF_XOR, BPF_MOV, BPF_ARSH,
    BPF_DIV, BPF_MOD
};
#define NUM_MUT_ALU_OPS 12

static inline struct bpf_insn random_body_insn(struct rng_state *rng)
{
    int category = rng_range(rng, 100);

    if (category < 30) {
        /* ALU imm (30%) */
        int op = mut_alu_ops[rng_range(rng, NUM_MUT_ALU_OPS)];
        int dst;
        if (rng_range(rng, 3) < 2)
            dst = 6 + (int)rng_range(rng, 3);
        else {
            int choices[] = {0, 2, 3, 4, 5};
            dst = choices[rng_range(rng, 5)];
        }
        int is32 = rng_range(rng, 2);
        int32_t imm;
        if (op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)
            imm = (int32_t)rng_range(rng, is32 ? 32 : 64);
        else if (op == BPF_DIV || op == BPF_MOD)
            imm = (int32_t)(rng_range(rng, 255) + 1);
        else
            imm = rng_range(rng, 10) < 7 ? rng_interesting_imm(rng) :
                  (int32_t)rng_next(rng);
        if (is32)
            return BPF_ALU32_IMM(op, dst, imm);
        else
            return BPF_ALU64_IMM(op, dst, imm);

    } else if (category < 55) {
        /* ALU reg (25%) */
        int op = mut_alu_ops[rng_range(rng, NUM_MUT_ALU_OPS)];
        int dst = 6 + rng_range(rng, 3);
        int src = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];
        int is32 = rng_range(rng, 2);
        if (is32)
            return BPF_ALU32_REG(op, dst, src);
        else
            return BPF_ALU64_REG(op, dst, src);

    } else if (category < 70) {
        /* JMP imm (15%) — offset=0, will be patched by repatch_jumps */
        int op = jmp_ops[rng_range(rng, NUM_JMP_OPS)];
        int dst = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];
        int32_t imm = rng_range(rng, 10) < 7 ? rng_interesting_imm(rng) :
                      (int32_t)rng_next(rng);
        int is32 = rng_range(rng, 3) == 0;
        if (is32)
            return BPF_JMP32_IMM(op, dst, imm, 0);
        else
            return BPF_JMP_IMM(op, dst, imm, 0);

    } else if (category < 80) {
        /* MOV imm (10%) */
        int dst = 6 + rng_range(rng, 3);
        int32_t imm = rng_range(rng, 10) < 7 ? rng_interesting_imm(rng) :
                      (int32_t)rng_next(rng);
        int is32 = rng_range(rng, 3) == 0;
        if (is32)
            return BPF_MOV32_IMM(dst, imm);
        else
            return BPF_MOV64_IMM(dst, imm);

    } else if (category < 87) {
        /* STX to stack (7%) */
        int src = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];
        int16_t off = (int16_t)(-24 + -(int)(rng_range(rng, 8)) * 8);
        return BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off);

    } else if (category < 94) {
        /* LDX from stack (7%) */
        int dst = 6 + rng_range(rng, 3);
        int16_t off = (int16_t)(-24 + -(int)(rng_range(rng, 8)) * 8);
        return BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, off);

    } else if (category < 97) {
        /* CTX load from __sk_buff (3%) — exercises check_ctx_access() */
        int dst = 6 + rng_range(rng, 3);
        static const int ctx_offsets[] = {0,4,8,12,16,20,24,28,32,36,40,44,48,52,56,60,64,68};
        int16_t off = (int16_t)ctx_offsets[rng_range(rng, 18)];
        return BPF_LDX_MEM(BPF_W, dst, BPF_REG_1, off);

    } else {
        /* Atomic XADD on stack (3%) — exercises check_atomic() */
        int src = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];
        int16_t off = (int16_t)(-24 + -(int)(rng_range(rng, 8)) * 8);
        return BPF_ATOMIC_OP(BPF_DW, BPF_ADD, BPF_REG_FP, src, off);
    }
}

/* ── Mutation operators ──────────────────────────────────────────── */

/*
 * Working buffer for mutations. Holds the program being mutated.
 */
/* Map value constants (must match gen_random_body.c) */
#define MUT_MAP_VALUE_SIZE  64
#define MUT_MAP_VALUE_SLOTS (MUT_MAP_VALUE_SIZE / 8)
#define MUT_MAP_PTR_REG     BPF_REG_7

struct mutation_buf {
    struct bpf_insn insns[CORPUS_MAX_INSNS + 16]; /* extra room for INSERT */
    int len;
    int header_len;
    int body_end;
    int has_map_ptr;    /* header contains map_lookup_elem → R7 = PTR_TO_MAP_VALUE */
    int subfunc_start;  /* index of first subfunc insn, 0 if none */
};

/*
 * Detect whether the program header contains a map_lookup_elem call
 * (indicating R7 = PTR_TO_MAP_VALUE in the body).
 * Scans the header for CALL(map_lookup_elem) instruction.
 */
static inline int detect_has_map_ptr(const struct bpf_insn *insns,
                                      int header_len, int len)
{
    for (int i = 0; i < header_len && i < len; i++) {
        if (insns[i].code == (BPF_JMP | BPF_CALL) &&
            insns[i].imm == BPF_FUNC_map_lookup_elem)
            return 1;
    }
    return 0;
}

/*
 * Detect the start of subfunctions in a program.
 * Subfunctions are placed after the main function's footer (MOV+EXIT).
 * The main footer is: MOV64_REG(R0, Rx) + EXIT.
 *
 * We find this pattern (skipping early EXIT in headers, e.g., map NULL path).
 * If there are instructions after the main EXIT, they are subfunctions.
 *
 * Returns the index of the first subfunc instruction, or 0 if none.
 */
static inline int detect_subfunc_start(const struct bpf_insn *insns, int len)
{
    /* Scan for MOV64_REG(R0, Rx) + EXIT pattern.
     * The main footer is the first such pattern after the header. */
    for (int i = 0; i + 1 < len; i++) {
        if (insns[i].code == (BPF_ALU64 | BPF_MOV | BPF_X) &&
            insns[i].dst_reg == BPF_REG_0 &&
            insns[i + 1].code == (BPF_JMP | BPF_EXIT)) {
            /* Found main footer at i, i+1 */
            if (i + 2 < len)
                return i + 2;
            return 0;  /* no subfunctions */
        }
    }
    return 0;
}

static inline void mutation_buf_from_corpus(struct mutation_buf *mb,
                                             const struct corpus_entry *e)
{
    memcpy(mb->insns, e->insns, e->len * sizeof(struct bpf_insn));
    mb->len = e->len;
    mb->header_len = e->header_len;
    mb->body_end = e->body_end;
    mb->has_map_ptr = detect_has_map_ptr(e->insns, e->header_len, e->len);
    mb->subfunc_start = e->subfunc_start;
}

/* Body length helpers */
static inline int body_len(const struct mutation_buf *mb)
{
    return mb->body_end - mb->header_len;
}

static inline int footer_len(const struct mutation_buf *mb)
{
    return mb->len - mb->body_end;
}

/*
 * INSERT: insert one random instruction at a random body position.
 */
static inline void mutate_insert(struct mutation_buf *mb, struct rng_state *rng)
{
    int bl = body_len(mb);
    if (mb->len >= CORPUS_MAX_INSNS) return;

    int pos = mb->header_len + rng_range(rng, bl + 1);
    struct bpf_insn new_insn = random_body_insn(rng);

    /* Shift everything after pos right by 1 */
    memmove(&mb->insns[pos + 1], &mb->insns[pos],
            (mb->len - pos) * sizeof(struct bpf_insn));
    mb->insns[pos] = new_insn;
    mb->len++;
    mb->body_end++;
}

/*
 * DELETE: remove one random body instruction.
 */
static inline void mutate_delete(struct mutation_buf *mb, struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 1) return;  /* keep at least one body insn */

    int pos = mb->header_len + rng_range(rng, bl);

    /* Shift everything after pos left by 1 */
    memmove(&mb->insns[pos], &mb->insns[pos + 1],
            (mb->len - pos - 1) * sizeof(struct bpf_insn));
    mb->len--;
    mb->body_end--;
}

/*
 * REPLACE: replace one random body instruction with a new random one.
 */
static inline void mutate_replace(struct mutation_buf *mb, struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 0) return;

    int pos = mb->header_len + rng_range(rng, bl);
    mb->insns[pos] = random_body_insn(rng);
}

/*
 * SPLICE: take the first half of this program's body and the second
 * half from another corpus entry's body.
 */
static inline void mutate_splice(struct mutation_buf *mb,
                                  const struct corpus *corpus,
                                  struct rng_state *rng)
{
    if (corpus->size < 2) return;

    const struct corpus_entry *other = corpus_random(corpus, rng_range(rng, corpus->size));
    int other_bl = other->body_end - other->header_len;
    if (other_bl <= 0) return;

    int my_bl = body_len(mb);
    if (my_bl <= 0) return;

    /* Take first half of my body, second half of other's body */
    int my_cut = my_bl / 2;
    int other_start = other_bl / 2;
    int other_take = other_bl - other_start;

    /* Check we won't exceed max */
    int new_body_len = my_cut + other_take;
    int new_total = mb->header_len + new_body_len + footer_len(mb);
    if (new_total > CORPUS_MAX_INSNS) {
        other_take = CORPUS_MAX_INSNS - mb->header_len - my_cut - footer_len(mb);
        if (other_take <= 0) return;
        new_body_len = my_cut + other_take;
        new_total = mb->header_len + new_body_len + footer_len(mb);
    }

    /* Save footer */
    int fl = footer_len(mb);
    struct bpf_insn footer_save[16];
    if (fl > 16) fl = 16;
    memcpy(footer_save, &mb->insns[mb->body_end], fl * sizeof(struct bpf_insn));

    /* Copy other's body portion after my cut */
    memcpy(&mb->insns[mb->header_len + my_cut],
           &other->insns[other->header_len + other_start],
           other_take * sizeof(struct bpf_insn));

    /* Restore footer */
    int new_body_end = mb->header_len + new_body_len;
    memcpy(&mb->insns[new_body_end], footer_save, fl * sizeof(struct bpf_insn));

    mb->body_end = new_body_end;
    mb->len = new_body_end + fl;
}

/*
 * IMM_FLIP: flip 1-3 random bits in the imm field of a random body instruction.
 */
static inline void mutate_imm_flip(struct mutation_buf *mb, struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 0) return;

    int pos = mb->header_len + rng_range(rng, bl);
    int num_flips = 1 + rng_range(rng, 3);
    for (int i = 0; i < num_flips; i++) {
        int bit = rng_range(rng, 32);
        mb->insns[pos].imm ^= (1 << bit);
    }
}

/*
 * IMM_BOUNDARY: replace the imm field of a random body instruction
 * with an interesting boundary value.
 */
static inline void mutate_imm_boundary(struct mutation_buf *mb,
                                        struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 0) return;

    int pos = mb->header_len + rng_range(rng, bl);
    mb->insns[pos].imm = rng_interesting_imm(rng);
}

/*
 * SWAP: swap two random body instructions.
 */
static inline void mutate_swap(struct mutation_buf *mb, struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 1) return;

    int pos1 = mb->header_len + rng_range(rng, bl);
    int pos2 = mb->header_len + rng_range(rng, bl);
    if (pos1 == pos2) return;

    struct bpf_insn tmp = mb->insns[pos1];
    mb->insns[pos1] = mb->insns[pos2];
    mb->insns[pos2] = tmp;
}

/*
 * ALU32_CHAIN: insert a 2-4 insn chain of mixed ALU32/ALU64 ops at a
 * random body position. Stresses cross-domain (32/64-bit) bounds
 * synchronization by alternating register widths and op types.
 */
static inline void mutate_alu32_chain(struct mutation_buf *mb,
                                       struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 0 || mb->len + 4 > CORPUS_MAX_INSNS) return;

    int pos = mb->header_len + rng_range(rng, bl + 1);

    /* Pick a register to stress (prefer R6-R8) */
    int dst = 6 + rng_range(rng, 3);

    /* Generate 2-4 instruction chain */
    int chain_len = 2 + rng_range(rng, 3);
    if (mb->len + chain_len > CORPUS_MAX_INSNS)
        chain_len = CORPUS_MAX_INSNS - mb->len;
    if (chain_len <= 0) return;

    /* Shift everything after pos right */
    memmove(&mb->insns[pos + chain_len], &mb->insns[pos],
            (mb->len - pos) * sizeof(struct bpf_insn));

    /* General ALU ops — covers bitwise, arithmetic, and shifts */
    static const int chain_ops[] = {
        BPF_AND, BPF_OR, BPF_XOR,       /* bitwise */
        BPF_ADD, BPF_SUB,                /* arithmetic */
        BPF_LSH, BPF_RSH, BPF_ARSH,     /* shifts */
    };
    #define NUM_CHAIN_OPS 8

    for (int i = 0; i < chain_len; i++) {
        int op = chain_ops[rng_range(rng, NUM_CHAIN_OPS)];
        int32_t imm;

        /* Shifts need clamped immediates */
        if (op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)
            imm = (int32_t)rng_range(rng, 33);  /* 0-32 for ALU32 safety */
        else
            imm = rng_interesting_imm(rng);

        /* Alternate between ALU32 and ALU64 to stress 32/64 sync */
        if (rng_range(rng, 2) == 0)
            mb->insns[pos + i] = BPF_ALU64_IMM(op, dst, imm);
        else
            mb->insns[pos + i] = BPF_ALU32_IMM(op, dst, imm);
    }

    mb->len += chain_len;
    mb->body_end += chain_len;
    #undef NUM_CHAIN_OPS
}

/*
 * BRANCH_REFINE: insert a conditional branch that creates an opportunity
 * for bounds refinement. Targets regs_refine_cond_op() and the
 * subsequent reg_bounds_sync() call.
 *
 * Pattern: if (wR <op> imm) goto +N
 * The fall-through path gets tighter bounds, the taken path gets
 * complementary bounds. This stresses the verifier's path-sensitive
 * bounds narrowing logic.
 */
static inline void mutate_branch_refine(struct mutation_buf *mb,
                                          struct rng_state *rng)
{
    int bl = body_len(mb);
    if (bl <= 0 || mb->len + 1 > CORPUS_MAX_INSNS) return;

    int pos = mb->header_len + rng_range(rng, bl + 1);

    /* Pick a register that's likely live */
    int reg = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];

    /* Pick comparison op — mix signed/unsigned and 32/64-bit */
    int jmp_ops_mixed[] = {
        BPF_JGT, BPF_JGE, BPF_JLT, BPF_JLE,    /* unsigned */
        BPF_JSGT, BPF_JSGE, BPF_JSLT, BPF_JSLE,  /* signed */
        BPF_JEQ, BPF_JNE, BPF_JSET                /* equality/bitset */
    };
    int op = jmp_ops_mixed[rng_range(rng, 11)];
    int32_t imm = rng_interesting_imm(rng);

    /* Use JMP32 2/3 of the time to stress 32-bit path refinement */
    int use_jmp32 = (rng_range(rng, 3) < 2);

    /* Insert: shift right by 1 */
    memmove(&mb->insns[pos + 1], &mb->insns[pos],
            (mb->len - pos) * sizeof(struct bpf_insn));

    /* offset=0 placeholder, repatch_jumps will fix it */
    if (use_jmp32)
        mb->insns[pos] = BPF_JMP32_IMM(op, reg, imm, 0);
    else
        mb->insns[pos] = BPF_JMP_IMM(op, reg, imm, 0);

    mb->len++;
    mb->body_end++;
}

/*
 * CONVERGE_PATHS: insert a diamond if-else-merge pattern to create
 * path convergence. Two execution paths modify the same register
 * differently, then merge — forcing verifier state pruning via
 * regsafe()/states_equal().
 *
 * Layout:  [cond_branch] [PATH_B...] [JA skip_A] [PATH_A...] [MERGE]
 * - cond_branch taken → PATH_A; fall-through → PATH_B → JA → MERGE
 * - Both paths modify target_reg with different ALU ops
 */
static inline void mutate_converge_paths(struct mutation_buf *mb,
                                          struct rng_state *rng)
{
    int bl = body_len(mb);
    int path_a_len = 1 + rng_range(rng, 3);  /* 1-3 insns */
    int path_b_len = 1 + rng_range(rng, 3);  /* 1-3 insns */
    int total_insert = 1 + path_b_len + 1 + path_a_len;  /* cond + B + JA + A */

    if (bl <= 0 || mb->len + total_insert > CORPUS_MAX_INSNS) return;

    int pos = mb->header_len + rng_range(rng, bl + 1);

    /* Target register(s): both paths modify a register (R6-R8).
     * 30% of the time, use different registers per path to stress
     * regsafe() on multiple register dimensions at merge point. */
    int target_reg_a = 6 + rng_range(rng, 3);
    int target_reg_b;
    if (rng_range(rng, 10) < 3) {
        /* Multi-register mode: different reg per path */
        target_reg_b = 6 + rng_range(rng, 3);
        if (target_reg_b == target_reg_a)
            target_reg_b = 6 + (target_reg_a - 6 + 1) % 3;
    } else {
        target_reg_b = target_reg_a;  /* Same register (original behavior) */
    }
    /* Condition register: used in the branch (any live reg) */
    int cond_reg = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];

    /* Shift everything after pos right */
    memmove(&mb->insns[pos + total_insert], &mb->insns[pos],
            (mb->len - pos) * sizeof(struct bpf_insn));

    int idx = pos;

    /* 1. Conditional branch: taken → skip over PATH_B + JA → PATH_A */
    int jmp_offset = path_b_len + 1;  /* skip PATH_B and the JA insn */
    int op = jmp_ops[rng_range(rng, NUM_JMP_OPS)];
    int use_jmp32 = (rng_range(rng, 3) < 2);
    int32_t imm = rng_interesting_imm(rng);
    if (use_jmp32)
        mb->insns[idx] = BPF_JMP32_IMM(op, cond_reg, imm, (int16_t)jmp_offset);
    else
        mb->insns[idx] = BPF_JMP_IMM(op, cond_reg, imm, (int16_t)jmp_offset);
    idx++;

    /* 2. PATH_B: fall-through path — ALU ops on target_reg_b */
    for (int i = 0; i < path_b_len; i++) {
        int alu_op = mut_alu_ops[rng_range(rng, NUM_MUT_ALU_OPS)];
        int32_t alu_imm = rng_interesting_imm(rng);
        if (alu_op == BPF_LSH || alu_op == BPF_RSH || alu_op == BPF_ARSH)
            alu_imm = (int32_t)rng_range(rng, 32);
        else if (alu_op == BPF_DIV || alu_op == BPF_MOD)
            alu_imm = (int32_t)(rng_range(rng, 255) + 1);
        if (rng_range(rng, 2))
            mb->insns[idx] = BPF_ALU32_IMM(alu_op, target_reg_b, alu_imm);
        else
            mb->insns[idx] = BPF_ALU64_IMM(alu_op, target_reg_b, alu_imm);
        idx++;
    }

    /* 3. JA: unconditional jump over PATH_A to merge point */
    mb->insns[idx] = BPF_JMP_A(path_a_len);
    idx++;

    /* 4. PATH_A: taken path — ALU ops on target_reg_a */
    for (int i = 0; i < path_a_len; i++) {
        int alu_op = mut_alu_ops[rng_range(rng, NUM_MUT_ALU_OPS)];
        int32_t alu_imm = rng_interesting_imm(rng);
        if (alu_op == BPF_LSH || alu_op == BPF_RSH || alu_op == BPF_ARSH)
            alu_imm = (int32_t)rng_range(rng, 32);
        else if (alu_op == BPF_DIV || alu_op == BPF_MOD)
            alu_imm = (int32_t)(rng_range(rng, 255) + 1);
        if (rng_range(rng, 2))
            mb->insns[idx] = BPF_ALU32_IMM(alu_op, target_reg_a, alu_imm);
        else
            mb->insns[idx] = BPF_ALU64_IMM(alu_op, target_reg_a, alu_imm);
        idx++;
    }

    mb->len += total_insert;
    mb->body_end += total_insert;
}

/*
 * REFINE_CHAIN: insert 2-4 consecutive conditional branches on the same
 * register. All taken paths jump to the end of the chain, creating
 * N+1 converging paths with progressively tighter bounds on the
 * fall-through path. Stresses regs_refine_cond_op() accumulation
 * and multi-path state pruning.
 *
 * Layout:  [cond1 R→end] [cond2 R→end] ... [condN R→end] [MERGE]
 * Fall-through of all N conditions → MERGE with maximally refined bounds.
 * Each taken path i → MERGE with only conditions 1..i-1 applied.
 */
static inline void mutate_refine_chain(struct mutation_buf *mb,
                                        struct rng_state *rng)
{
    int bl = body_len(mb);
    int chain_len = 2 + rng_range(rng, 3);  /* 2-4 conditional branches */

    if (bl <= 0 || mb->len + chain_len > CORPUS_MAX_INSNS) return;

    int pos = mb->header_len + rng_range(rng, bl + 1);

    /* All branches test the same register */
    int reg = (int[]){0, 2, 3, 4, 5, 6, 7, 8}[rng_range(rng, 8)];

    /* Shift everything after pos right */
    memmove(&mb->insns[pos + chain_len], &mb->insns[pos],
            (mb->len - pos) * sizeof(struct bpf_insn));

    /* Mixed comparison ops for maximum refinement diversity */
    static const int refine_ops[] = {
        BPF_JGT, BPF_JGE, BPF_JLT, BPF_JLE,      /* unsigned */
        BPF_JSGT, BPF_JSGE, BPF_JSLT, BPF_JSLE,    /* signed */
        BPF_JEQ, BPF_JNE, BPF_JSET                  /* equality/bitset */
    };
    #define NUM_REFINE_OPS 11

    for (int i = 0; i < chain_len; i++) {
        int op = refine_ops[rng_range(rng, NUM_REFINE_OPS)];
        int32_t imm = rng_interesting_imm(rng);

        /* All taken paths jump to the first instruction after the chain.
         * Offset = chain_len - 1 - i (number of remaining jumps to skip).
         * The last jump gets off=0, which repatch_jumps will fix to a
         * random forward offset — creating additional path diversity. */
        int16_t off = (int16_t)(chain_len - 1 - i);

        /* Mix JMP32 (2/3) and JMP64 (1/3) for cross-width stress */
        if (rng_range(rng, 3) < 2)
            mb->insns[pos + i] = BPF_JMP32_IMM(op, reg, imm, off);
        else
            mb->insns[pos + i] = BPF_JMP_IMM(op, reg, imm, off);
    }

    mb->len += chain_len;
    mb->body_end += chain_len;
    #undef NUM_REFINE_OPS
}

/*
 * Apply a single mutation (dispatcher).
 */
static inline void apply_mutation(struct mutation_buf *mb,
                                   const struct corpus *corpus,
                                   struct rng_state *rng)
{
    enum mutation_type mt = pick_mutation(rng);

    /* If SPLICE but corpus too small, fall back to REPLACE */
    if (mt == MUT_SPLICE && corpus->size < 2)
        mt = MUT_REPLACE;

    switch (mt) {
    case MUT_INSERT:        mutate_insert(mb, rng); break;
    case MUT_DELETE:         mutate_delete(mb, rng); break;
    case MUT_REPLACE:        mutate_replace(mb, rng); break;
    case MUT_SPLICE:         mutate_splice(mb, corpus, rng); break;
    case MUT_IMM_FLIP:       mutate_imm_flip(mb, rng); break;
    case MUT_IMM_BOUNDARY:   mutate_imm_boundary(mb, rng); break;
    case MUT_SWAP:           mutate_swap(mb, rng); break;
    case MUT_ALU32_CHAIN:    mutate_alu32_chain(mb, rng); break;
    case MUT_BRANCH_REFINE:  mutate_branch_refine(mb, rng); break;
    case MUT_CONVERGE_PATHS: mutate_converge_paths(mb, rng); break;
    case MUT_REFINE_CHAIN:   mutate_refine_chain(mb, rng); break;
    default: break;
    }
}

/* ── Repair helpers ──────────────────────────────────────────────── */

/* Byte count for a BPF memory size code */
static inline int mut_mem_size_bytes(int code)
{
    switch (code & 0x18) {
    case BPF_B: return 1;
    case BPF_H: return 2;
    case BPF_W: return 4;
    default:    return 8;
    }
}

/* Max valid __sk_buff field offset for SOCKET_FILTER CTX access */
#define MUT_CTX_MAX_OFFSET 68

/* Check if an atomic operation code is valid */
static inline int is_valid_atomic_op(int imm)
{
    switch (imm) {
    case BPF_ADD: case BPF_AND: case BPF_OR: case BPF_XOR:
    case BPF_ADD | BPF_FETCH: case BPF_AND | BPF_FETCH:
    case BPF_OR  | BPF_FETCH: case BPF_XOR | BPF_FETCH:
    case BPF_XCHG: case BPF_CMPXCHG:
        return 1;
    default:
        return 0;
    }
}

/* ── Repair: fix common rejection causes ─────────────────────────── */

/*
 * Rebuild register liveness from the header, then scan body for reads
 * of uninitialized registers and replace them with live ones.
 * Also fix div-by-zero and out-of-range stack offsets.
 */
static inline void repair_program(struct mutation_buf *mb)
{
    /* Build liveness from header: track MOV64_IMM destinations */
    int live[10] = {0};
    int live_list[10];
    int num_live = 0;
    int has_map = mb->has_map_ptr;

    for (int i = 0; i < mb->header_len && i < mb->len; i++) {
        struct bpf_insn *insn = &mb->insns[i];
        uint8_t cls = insn->code & 0x07;
        uint8_t op = insn->code & 0xf0;

        /* MOV64_IMM or MOV32_IMM → dst becomes live */
        if ((cls == BPF_ALU64 || cls == BPF_ALU) && op == BPF_MOV &&
            (insn->code & 0x08) == BPF_K) {
            int dst = insn->dst_reg;
            if (dst >= 0 && dst < 10 && !live[dst]) {
                live[dst] = 1;
                live_list[num_live++] = dst;
            }
        }
    }

    /* R7 is always live in map mode (holds PTR_TO_MAP_VALUE) */
    if (has_map && !live[MUT_MAP_PTR_REG]) {
        live[MUT_MAP_PTR_REG] = 1;
        live_list[num_live++] = MUT_MAP_PTR_REG;
    }

    /* If no live registers found, assume R6 is live (header always inits it) */
    if (num_live == 0) {
        live[6] = 1;
        live_list[0] = 6;
        num_live = 1;
    }

    /* Scan body for fixups */
    for (int i = mb->header_len; i < mb->body_end && i < mb->len; i++) {
        struct bpf_insn *insn = &mb->insns[i];
        uint8_t cls = insn->code & 0x07;
        uint8_t op = insn->code & 0xf0;
        uint8_t src_type = insn->code & 0x08;

        /* Fix source register reads of uninitialized regs */
        if (src_type == BPF_X) {
            int src = insn->src_reg;
            if (src >= 0 && src < 10 && !live[src] && src != BPF_REG_FP) {
                /* Replace with a random live register */
                insn->src_reg = live_list[0]; /* simplest: use first live */
            }
        }

        /* Fix dst reads in JMP (both dst and src are read) */
        if (cls == BPF_JMP || cls == BPF_JMP32) {
            if (op != BPF_JA && op != BPF_CALL && op != BPF_EXIT) {
                int dst = insn->dst_reg;
                if (dst >= 0 && dst < 10 && !live[dst]) {
                    insn->dst_reg = live_list[0];
                }
            }
        }

        /* Fix LDX source */
        if (cls == BPF_LDX) {
            if (insn->src_reg == BPF_REG_1) {
                /* CTX access (__sk_buff): force BPF_W, fix to valid field offset */
                insn->code = BPF_LDX | BPF_MEM | BPF_W;
                int16_t off = insn->off;
                if (off < 0) off = 0;
                if (off > MUT_CTX_MAX_OFFSET) off = MUT_CTX_MAX_OFFSET;
                off = (int16_t)((off / 4) * 4);  /* 4-byte align */
                insn->off = off;
                if (has_map && insn->dst_reg == MUT_MAP_PTR_REG)
                    insn->dst_reg = BPF_REG_6;
            } else if (has_map && insn->src_reg == MUT_MAP_PTR_REG) {
                /* Map value access: size-aware offset clamping */
                int bytes = mut_mem_size_bytes(insn->code);
                int16_t off = insn->off;
                if (off < 0) off = 0;
                int max_off = MUT_MAP_VALUE_SIZE - bytes;
                if (max_off < 0) max_off = 0;
                if (off > max_off) off = (int16_t)max_off;
                if (bytes > 1) off = (int16_t)(off - (off % bytes));
                insn->off = off;
                /* Don't overwrite R7 with LDX result */
                if (insn->dst_reg == MUT_MAP_PTR_REG)
                    insn->dst_reg = BPF_REG_6;
            } else if (insn->src_reg != BPF_REG_FP) {
                /* If src is not FP and not live, change to FP with valid offset */
                int src = insn->src_reg;
                if (src >= 0 && src < 10 && !live[src]) {
                    insn->src_reg = BPF_REG_FP;
                    insn->off = -24;
                }
            }
        }

        /* Fix STX (regular and atomic) */
        if (cls == BPF_STX) {
            int is_atomic = ((insn->code & 0xe0) == BPF_ATOMIC);

            if (is_atomic) {
                /* ── Atomic instruction repair ── */
                /* Validate atomic operation code */
                if (!is_valid_atomic_op(insn->imm))
                    insn->imm = BPF_ADD;
                /* CMPXCHG reads R0: if R0 not live, downgrade to XADD */
                if (insn->imm == BPF_CMPXCHG && !live[0])
                    insn->imm = BPF_ADD;
                /* Fix src_reg liveness */
                int asrc = insn->src_reg;
                if (asrc >= 0 && asrc < 10 && !live[asrc] && asrc != BPF_REG_FP)
                    insn->src_reg = live_list[0];
                /* Protect R7 from FETCH write-back */
                if (has_map && (insn->imm & BPF_FETCH) &&
                    insn->src_reg == MUT_MAP_PTR_REG)
                    insn->src_reg = (num_live > 1) ? live_list[1] : BPF_REG_6;
                /* Fix destination and offset */
                if (has_map && insn->dst_reg == MUT_MAP_PTR_REG) {
                    /* Atomic on map value: size-aware offset */
                    int bytes = mut_mem_size_bytes(insn->code);
                    int16_t off = insn->off;
                    if (off < 0) off = 0;
                    int max_off = MUT_MAP_VALUE_SIZE - bytes;
                    if (max_off < 0) max_off = 0;
                    if (off > max_off) off = (int16_t)max_off;
                    if (bytes > 1) off = (int16_t)(off - (off % bytes));
                    insn->off = off;
                } else {
                    /* Atomic on stack: force DW, fix offset */
                    insn->dst_reg = BPF_REG_FP;
                    insn->code = BPF_STX | BPF_DW | BPF_ATOMIC;
                    int16_t off = insn->off;
                    if (off > -8) off = -8;
                    if (off < -504) off = -504;
                    off = (int16_t)(off & ~7);
                    if (off > -8) off = -8;
                    insn->off = off;
                }
                /* FETCH/XCHG/CMPXCHG write to src_reg or R0 — update liveness */
                if (insn->imm & BPF_FETCH) {
                    int sr = insn->src_reg;
                    if (sr >= 0 && sr < 10 && !live[sr]) {
                        live[sr] = 1;
                        if (num_live < 10) live_list[num_live++] = sr;
                    }
                }
            } else {
                /* ── Regular STX repair ── */
                int src = insn->src_reg;
                if (src >= 0 && src < 10 && !live[src] && src != BPF_REG_FP)
                    insn->src_reg = live_list[0];
                /* Map value store: size-aware offset clamping */
                if (has_map && insn->dst_reg == MUT_MAP_PTR_REG) {
                    int bytes = mut_mem_size_bytes(insn->code);
                    int16_t off = insn->off;
                    if (off < 0) off = 0;
                    int max_off = MUT_MAP_VALUE_SIZE - bytes;
                    if (max_off < 0) max_off = 0;
                    if (off > max_off) off = (int16_t)max_off;
                    if (bytes > 1) off = (int16_t)(off - (off % bytes));
                    insn->off = off;
                }
            }
        }

        /* Protect R7: ALU/MOV writing to R7 would destroy the map ptr */
        if (has_map) {
            if ((cls == BPF_ALU || cls == BPF_ALU64 || cls == BPF_LDX) &&
                insn->dst_reg == MUT_MAP_PTR_REG) {
                /* Redirect to R6 */
                insn->dst_reg = BPF_REG_6;
            }
        }

        /* DIV/MOD with imm=0 → imm=1 */
        if ((cls == BPF_ALU || cls == BPF_ALU64) &&
            (op == BPF_DIV || op == BPF_MOD) &&
            src_type == BPF_K && insn->imm == 0) {
            insn->imm = 1;
        }

        /* Fix CALL: if imm_flip corrupted the helper ID, fix to a valid one.
         * Only allow helpers known to work with SOCKET_FILTER.
         * BPF_PSEUDO_CALL (src_reg=1) is a subfunction call — leave it alone
         * but validate the offset points within the program. */
        if (cls == BPF_JMP && op == BPF_CALL) {
            if (insn->src_reg == BPF_PSEUDO_CALL) {
                /* Subfunction call: validate imm points within program.
                 * Target PC = i + insn->imm + 1.
                 * If out of bounds, fix to point to body_end (where subfuncs start).
                 * repatch_subcalls in mutation_engine will re-fix these. */
                int target = i + insn->imm + 1;
                if (target < 0 || target >= mb->len) {
                    /* Point to after body_end (where subfunctions should be) */
                    if (mb->body_end < mb->len)
                        insn->imm = mb->body_end + 2 - i - 1;  /* +2 to skip footer */
                    else
                        insn->imm = mb->len - 1 - i - 1;
                }
                /* CALL clobbers R0-R5 */
                live[0] = 0; live[1] = 0; live[2] = 0;
                live[3] = 0; live[4] = 0; live[5] = 0;
            } else {
                int hid = insn->imm;
                if (hid != BPF_FUNC_get_prandom_u32 &&
                    hid != BPF_FUNC_ktime_get_ns &&
                    hid != BPF_FUNC_get_smp_processor_id &&
                    hid != BPF_FUNC_map_lookup_elem &&
                    hid != BPF_FUNC_map_update_elem &&
                    hid != BPF_FUNC_map_delete_elem) {
                    /* Replace with a safe zero-arg helper */
                    static const int safe_helpers[] = {
                        BPF_FUNC_get_prandom_u32,
                        BPF_FUNC_ktime_get_ns,
                        BPF_FUNC_get_smp_processor_id,
                    };
                    insn->imm = safe_helpers[hid < 0 ? 0 : (hid % 3)];
                }
                /* CALL clobbers R0-R5 — mark them as needing re-init */
                live[0] = 0; live[1] = 0; live[2] = 0;
                live[3] = 0; live[4] = 0; live[5] = 0;
            }
        }

        /* Stack offset repair for LDX/STX with FP base */
        if ((cls == BPF_LDX || cls == BPF_STX) &&
            insn->src_reg == BPF_REG_FP) {
            int16_t off = insn->off;
            if (off > -8) off = -8;
            if (off < -504) off = -504;
            /* Align to 8 bytes */
            off = (int16_t)(off & ~7);
            if (off > -8) off = -8;
            insn->off = off;
        }
        if (cls == BPF_STX && insn->dst_reg == BPF_REG_FP) {
            int16_t off = insn->off;
            if (off > -8) off = -8;
            if (off < -504) off = -504;
            off = (int16_t)(off & ~7);
            if (off > -8) off = -8;
            insn->off = off;
        }

        /* Update liveness for ALU/MOV destinations (body insns can create live regs too) */
        if ((cls == BPF_ALU || cls == BPF_ALU64) ||
            cls == BPF_LDX) {
            int dst = insn->dst_reg;
            if (dst >= 0 && dst < 10 && !live[dst]) {
                live[dst] = 1;
                live_list[num_live++] = dst;
            }
        }
    }
}

/* ── Repatch jumps: reassign forward offsets ─────────────────────── */

/*
 * Scan body for all conditional jump instructions and assign valid
 * forward offsets (1 to min(10, remaining_body)).
 * Uses a simple deterministic scheme: offset = min(3, remaining).
 * This ensures all jumps land within the body or at the footer start.
 */
static inline void repatch_jumps(struct mutation_buf *mb, struct rng_state *rng)
{
    for (int i = mb->header_len; i < mb->body_end && i < mb->len; i++) {
        struct bpf_insn *insn = &mb->insns[i];
        uint8_t cls = insn->code & 0x07;
        uint8_t op = insn->code & 0xf0;

        /* Skip non-jump instructions */
        if (cls != BPF_JMP && cls != BPF_JMP32)
            continue;

        /* Skip CALL, EXIT */
        if (op == BPF_CALL || op == BPF_EXIT)
            continue;

        /* Preserve valid non-zero offsets (e.g. diamond pattern jumps).
         * Only randomize if offset is 0 (placeholder from random_body_insn)
         * or if the target is out of bounds (broken by INSERT/DELETE). */
        if (insn->off != 0) {
            int target = i + 1 + insn->off;
            if (target >= i + 1 && target <= mb->body_end)
                continue;  /* valid offset, preserve it */
            /* else: broken offset, fall through to repatch */
        }

        /* Placeholder (off=0) or broken jump — assign random forward offset */
        int max_off = mb->body_end - i - 1;
        if (max_off < 1) {
            insn->off = 0;
        } else {
            int cap = max_off;
            if (cap > 10) cap = 10;
            int off = 1 + rng_range(rng, cap);
            if (off > max_off) off = max_off;
            insn->off = (int16_t)off;
        }
    }
}

/* ── Full mutation pipeline ──────────────────────────────────────── */

/*
 * Apply 1-3 mutations, then repair and repatch.
 * Returns the mutated program in mb.
 */
static inline void mutate_and_repair(struct mutation_buf *mb,
                                      const struct corpus *corpus,
                                      struct rng_state *rng)
{
    int num_mutations = 1 + rng_range(rng, 3);  /* 1-3 mutations */
    for (int i = 0; i < num_mutations; i++) {
        apply_mutation(mb, corpus, rng);
    }
    repair_program(mb);
    repatch_jumps(mb, rng);
}

#endif /* MUTATION_H */
