/*
 * gen_random_body.c — Random body program generator (Buzzer-style)
 *
 * Reference: Buzzer (Google) Header/Body/Footer architecture
 *            Scannell eBPF fuzzing — 80% ALU / 20% branch distribution
 *
 * Unlike template-based generators, this generator creates structurally
 * diverse programs by randomly selecting each instruction from the full
 * eBPF ISA (ALU32/ALU64/JMP/JMP32/MEM/MOV/SHIFT/ENDIAN).
 *
 * Key design:
 *   - Header: initialize N working registers with interesting values
 *   - Body: random-length sequence of random instructions
 *   - Footer: r0 = result; exit
 *   - Forward-only jumps to ensure DAG control flow (no back-edges)
 *   - Stack memory operations (LDX/STX) for memory coverage
 *   - Register liveness tracking to avoid using uninitialized registers
 *   - R1 (ctx pointer) never used in ALU to avoid pointer arithmetic errors
 */

#include "src/generators/generator.h"

/* ── Register liveness tracking ──────────────────────────────────── */

/*
 * Track which registers contain scalar values (safe for ALU/JMP).
 * R1 is ctx pointer at entry — NOT scalar.
 * R0, R2-R5 are uninitialized at entry.
 * R6-R9 are callee-saved, uninitialized at entry.
 * R10 = frame pointer, never writable.
 */
struct reg_tracker {
    int live[10];      /* 1 = contains scalar, safe as source */
    int live_regs[10]; /* list of live register numbers */
    int num_live;      /* count of live registers */
};

static void tracker_init(struct reg_tracker *t)
{
    for (int i = 0; i < 10; i++)
        t->live[i] = 0;
    t->num_live = 0;
}

static void tracker_mark_live(struct reg_tracker *t, int reg)
{
    if (reg < 0 || reg >= 10) return;
    if (!t->live[reg]) {
        t->live[reg] = 1;
        t->live_regs[t->num_live++] = reg;
    }
}

/* Pick a random register that is already initialized as scalar */
static int tracker_pick_live(struct reg_tracker *t, struct rng_state *rng)
{
    if (t->num_live == 0)
        return BPF_REG_6;  /* shouldn't happen, but safe fallback */
    return t->live_regs[rng_range(rng, t->num_live)];
}

/* ── Instruction categories ──────────────────────────────────────── */

enum insn_category {
    CAT_ALU_IMM,       /* ALU reg OP= imm (32 or 64 bit) */
    CAT_ALU_REG,       /* ALU reg OP= reg (32 or 64 bit) */
    CAT_JMP_IMM,       /* conditional jump reg vs imm */
    CAT_JMP_REG,       /* conditional jump reg vs reg */
    CAT_MEM_STORE,     /* store reg to stack */
    CAT_MEM_LOAD,      /* load from stack to reg */
    CAT_MOV_IMM,       /* mov reg = imm */
    CAT_MOV_REG,       /* mov reg = reg */
    CAT_ENDIAN,        /* byte swap */
    NUM_CATEGORIES
};

/*
 * Weighted category selection.
 * ~65% ALU (imm+reg), ~15% JMP, ~10% MOV, ~10% MEM/other
 */
static const int category_weights[] = { 25, 20, 10, 5, 5, 5, 12, 12, 6 };
#define TOTAL_WEIGHT 100

static enum insn_category pick_category(struct rng_state *rng)
{
    int r = rng_range(rng, TOTAL_WEIGHT);
    int cumul = 0;
    for (int i = 0; i < NUM_CATEGORIES; i++) {
        cumul += category_weights[i];
        if (r < cumul)
            return (enum insn_category)i;
    }
    return CAT_ALU_IMM;
}

/* ── Register selection (liveness-aware) ─────────────────────────── */

/*
 * Pick a destination register.
 * 70% callee-saved (R6-R8, skip R9 = fold accumulator),
 * 30% caller-saved (R0-R5 excluding R1 = ctx pointer).
 */
static int pick_dst_reg(struct rng_state *rng)
{
    if (rng_range(rng, 10) < 7)
        return 6 + (int)rng_range(rng, 3);  /* R6-R8 */
    else {
        int choices[] = { 0, 2, 3, 4, 5 };
        return choices[rng_range(rng, 5)];
    }
}

/*
 * Pick a source register from already-initialized scalar registers.
 */
static int pick_src_reg(struct reg_tracker *t, struct rng_state *rng)
{
    return tracker_pick_live(t, rng);
}

/* ── ALU operation selection ─────────────────────────────────────── */

static const int alu_all[] = {
    BPF_ADD, BPF_SUB, BPF_MUL, BPF_OR, BPF_AND,
    BPF_LSH, BPF_RSH, BPF_XOR, BPF_MOV, BPF_ARSH
};
#define NUM_ALU_ALL 10

static int pick_alu_op(struct rng_state *rng)
{
    /* 95% normal ops, 5% div/mod (non-zero imm only) */
    if (rng_range(rng, 20) == 0)
        return rng_range(rng, 2) ? BPF_DIV : BPF_MOD;
    return alu_all[rng_range(rng, NUM_ALU_ALL)];
}

/* ── Immediate value generation ──────────────────────────────────── */

static int32_t pick_imm(struct rng_state *rng)
{
    if (rng_range(rng, 10) < 7)
        return rng_interesting_imm(rng);
    else
        return (int32_t)rng_next(rng);
}

static int32_t pick_shift_imm(struct rng_state *rng, int is_32bit)
{
    int max = is_32bit ? 31 : 63;
    int32_t candidates[] = { 0, 1, max - 1, max, max / 2 };
    if (rng_range(rng, 2))
        return candidates[rng_range(rng, 5)];
    else
        return (int32_t)rng_range(rng, max + 1);
}

/* ── Stack slot management ───────────────────────────────────────── */

#define STACK_SLOT_BASE  (-24)
#define STACK_SLOT_STEP  (-8)
#define MAX_STACK_SLOTS  60

/* Track which stack slots have been written to */
struct stack_tracker {
    int written[MAX_STACK_SLOTS]; /* 1 = slot has been written (DW) */
    int written_slots[MAX_STACK_SLOTS];
    int num_written;
};

static void stack_tracker_init(struct stack_tracker *st)
{
    for (int i = 0; i < MAX_STACK_SLOTS; i++)
        st->written[i] = 0;
    st->num_written = 0;
}

static int16_t stack_tracker_pick_writable(struct rng_state *rng, int num_slots)
{
    if (num_slots <= 0) num_slots = 1;
    if (num_slots > MAX_STACK_SLOTS) num_slots = MAX_STACK_SLOTS;
    int slot = rng_range(rng, num_slots);
    return (int16_t)(STACK_SLOT_BASE + slot * STACK_SLOT_STEP);
}

static void stack_tracker_mark(struct stack_tracker *st, int16_t off)
{
    int slot = (off - STACK_SLOT_BASE) / STACK_SLOT_STEP;
    if (slot >= 0 && slot < MAX_STACK_SLOTS && !st->written[slot]) {
        st->written[slot] = 1;
        st->written_slots[st->num_written++] = slot;
    }
}

static int16_t stack_tracker_pick_readable(struct stack_tracker *st,
                                           struct rng_state *rng)
{
    if (st->num_written == 0)
        return STACK_SLOT_BASE; /* fallback */
    int idx = rng_range(rng, st->num_written);
    return (int16_t)(STACK_SLOT_BASE + st->written_slots[idx] * STACK_SLOT_STEP);
}

/* ── Endian ──────────────────────────────────────────────────────── */

static int32_t pick_endian_size(struct rng_state *rng)
{
    int32_t sizes[] = { 16, 32, 64 };
    return sizes[rng_range(rng, 3)];
}

/* ── Body instruction emission ───────────────────────────────────── */

static int emit_random_insn(struct bpf_prog_builder *pb,
                            struct rng_state *rng,
                            struct reg_tracker *regs,
                            struct stack_tracker *stack,
                            int remaining_body_insns,
                            int *jump_positions,
                            int *num_jumps,
                            int num_stack_slots)
{
    enum insn_category cat = pick_category(rng);

    /* Near end of body: no jumps (can't jump forward enough) */
    if (remaining_body_insns <= 2 &&
        (cat == CAT_JMP_IMM || cat == CAT_JMP_REG))
        cat = CAT_ALU_IMM;

    /* Need at least 1 live register for reg-to-reg ops */
    if (regs->num_live == 0 &&
        (cat == CAT_ALU_REG || cat == CAT_JMP_REG || cat == CAT_MOV_REG))
        cat = CAT_MOV_IMM;

    /* Need written stack slots for load */
    if (stack->num_written == 0 && cat == CAT_MEM_LOAD)
        cat = CAT_MOV_IMM;

    int dst, src, op, is_32bit;

    switch (cat) {
    case CAT_ALU_IMM:
        dst = pick_dst_reg(rng);
        op = pick_alu_op(rng);
        is_32bit = rng_range(rng, 2);
        {
            int32_t imm;
            if (op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)
                imm = pick_shift_imm(rng, is_32bit);
            else if (op == BPF_DIV || op == BPF_MOD)
                imm = (int32_t)(rng_range(rng, 255) + 1);
            else
                imm = pick_imm(rng);

            if (is_32bit)
                prog_builder_emit(pb, BPF_ALU32_IMM(op, dst, imm));
            else
                prog_builder_emit(pb, BPF_ALU64_IMM(op, dst, imm));
            tracker_mark_live(regs, dst);
        }
        return 1;

    case CAT_ALU_REG:
        dst = pick_dst_reg(rng);
        src = pick_src_reg(regs, rng);
        op = pick_alu_op(rng);
        is_32bit = rng_range(rng, 2);

        if (is_32bit)
            prog_builder_emit(pb, BPF_ALU32_REG(op, dst, src));
        else
            prog_builder_emit(pb, BPF_ALU64_REG(op, dst, src));
        tracker_mark_live(regs, dst);
        return 1;

    case CAT_JMP_IMM:
        /* Use a live register for comparison */
        dst = pick_src_reg(regs, rng);
        op = jmp_ops[rng_range(rng, NUM_JMP_OPS)];
        is_32bit = rng_range(rng, 3) == 0;
        {
            int32_t imm = pick_imm(rng);
            if (is_32bit)
                prog_builder_emit(pb, BPF_JMP32_IMM(op, dst, imm, 0));
            else
                prog_builder_emit(pb, BPF_JMP_IMM(op, dst, imm, 0));

            if (*num_jumps < 64)
                jump_positions[(*num_jumps)++] = pb->len - 1;
        }
        return 1;

    case CAT_JMP_REG:
        dst = pick_src_reg(regs, rng);
        src = pick_src_reg(regs, rng);
        op = jmp_ops[rng_range(rng, NUM_JMP_OPS)];
        is_32bit = rng_range(rng, 3) == 0;

        if (is_32bit)
            prog_builder_emit(pb, BPF_JMP32_REG(op, dst, src, 0));
        else
            prog_builder_emit(pb, BPF_JMP_REG(op, dst, src, 0));

        if (*num_jumps < 64)
            jump_positions[(*num_jumps)++] = pb->len - 1;
        return 1;

    case CAT_MEM_STORE:
        src = pick_src_reg(regs, rng);
        {
            int16_t off = stack_tracker_pick_writable(rng, num_stack_slots);
            /* Always store DW so reads are safe */
            prog_builder_emit(pb, BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off));
            stack_tracker_mark(stack, off);
        }
        return 1;

    case CAT_MEM_LOAD:
        dst = pick_dst_reg(rng);
        {
            int16_t off = stack_tracker_pick_readable(stack, rng);
            prog_builder_emit(pb, BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, off));
            tracker_mark_live(regs, dst);
        }
        return 1;

    case CAT_MOV_IMM:
        dst = pick_dst_reg(rng);
        is_32bit = rng_range(rng, 3) == 0;
        if (is_32bit)
            prog_builder_emit(pb, BPF_MOV32_IMM(dst, pick_imm(rng)));
        else
            prog_builder_emit(pb, BPF_MOV64_IMM(dst, pick_imm(rng)));
        tracker_mark_live(regs, dst);
        return 1;

    case CAT_MOV_REG:
        dst = pick_dst_reg(rng);
        src = pick_src_reg(regs, rng);
        is_32bit = rng_range(rng, 3) == 0;
        if (is_32bit)
            prog_builder_emit(pb, BPF_MOV32_REG(dst, src));
        else
            prog_builder_emit(pb, BPF_MOV64_REG(dst, src));
        tracker_mark_live(regs, dst);
        return 1;

    case CAT_ENDIAN:
        /* Need live register for endian swap */
        dst = pick_src_reg(regs, rng);
        prog_builder_emit(pb, BPF_ENDIAN(BPF_TO_LE, dst, pick_endian_size(rng)));
        return 1;

    default:
        return 0;
    }
}

/* ── Main generator ──────────────────────────────────────────────── */

int gen_random_body(const struct gen_config *cfg,
                    struct gen_result *result,
                    struct rng_state *rng)
{
    gen_result_init(result);
    struct bpf_prog_builder *pb = &result->prog;

    /* Decide program shape based on complexity:
     *   1 = short (3-10 body insns) — quick exploration, fast iterations
     *   2 = medium (3-25 body insns) — balanced (default)
     *   3 = long (10-80 body insns) — stress state pruning, deep accumulation
     */
    int min_body, max_body;
    switch (cfg->complexity) {
    case 1: min_body = 3;  max_body = 10; break;
    case 3: min_body = 10; max_body = 80; break;
    default: min_body = 3;  max_body = 25; break;
    }

    int body_len = min_body + rng_range(rng, max_body - min_body + 1);
    int num_stack_slots = 2 + rng_range(rng, 7);  /* 2-8 */

    struct reg_tracker regs;
    tracker_init(&regs);

    struct stack_tracker stack;
    stack_tracker_init(&stack);

    /* ── HEADER: Initialize working registers ────────────────────── */

    /*
     * Initialize usable registers in the header.
     * This prevents "uninitialized register" rejections on paths
     * where a conditional jump skips body instructions.
     * Skip R1 (ctx pointer), R9 (reserved for state embedding fold
     * accumulator), and R10 (frame pointer).
     */
    int init_regs[] = { 0, 2, 3, 4, 5, 6, 7, 8 };
    int num_inited = 8;

    for (int i = 0; i < num_inited; i++) {
        int reg = init_regs[i];
        prog_builder_emit(pb, BPF_MOV64_IMM(reg, pick_imm(rng)));
        tracker_mark_live(&regs, reg);
    }

    /* Pre-initialize one stack slot */
    int16_t init_slot = stack_tracker_pick_writable(rng, num_stack_slots);
    prog_builder_emit(pb, BPF_STX_MEM(BPF_DW, BPF_REG_FP, BPF_REG_6, init_slot));
    stack_tracker_mark(&stack, init_slot);

    /* ── BODY: Random instructions ───────────────────────────────── */

    int jump_positions[64];
    int num_jumps = 0;

    for (int i = 0; i < body_len; i++) {
        if (pb->len >= MAX_INSNS - 30)
            break;
        emit_random_insn(pb, rng, &regs, &stack,
                         body_len - i, jump_positions, &num_jumps,
                         num_stack_slots);
    }

    int body_end = pb->len;

    /* ── Patch forward jumps ─────────────────────────────────────── */

    for (int j = 0; j < num_jumps; j++) {
        int jpos = jump_positions[j];
        int max_offset = body_end - jpos - 1;

        if (max_offset < 1) {
            pb->insns[jpos].off = 0;
        } else {
            int cap = max_offset;
            if (cap > 10) cap = 10;
            int off = 1 + rng_range(rng, cap);
            if (off > max_offset) off = max_offset;
            pb->insns[jpos].off = (int16_t)off;
        }
    }

    /* ── FOOTER: exit ───────────────────────────────────────────── */

    /*
     * No oracle snapshots for random_body programs.
     * Log introspection (Layer 1) is unreliable with complex control flow
     * due to state pruning — the verifier may not annotate all paths.
     * Instead, rely on:
     *   - Layer 0: Well-formedness checks (always valid)
     *   - Layer 2: State embedding oracle (uses R9 as fold accumulator)
     *   - Layer 3: JIT differential testing
     */
    (void)cfg;  /* oracle_map_fd intentionally unused */

    int result_reg = BPF_REG_6;
    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, result_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    return 0;
}
