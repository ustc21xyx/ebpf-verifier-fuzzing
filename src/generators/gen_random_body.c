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
#include <string.h>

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
    CAT_PTR_ARITH,     /* pointer arithmetic on map value ptr */
    CAT_HELPER_CALL,   /* call a simple BPF helper (prandom/ktime/smp_id) */
    CAT_CTX_LOAD,      /* load from R1 (PTR_TO_CTX / __sk_buff) */
    CAT_ATOMIC,        /* atomic memory ops (XADD/XCHG/CMPXCHG) */
    CAT_SUBFUNC_CALL,  /* BPF-to-BPF subfunction call (BPF_PSEUDO_CALL) */
    NUM_CATEGORIES
};

/*
 * Weighted category selection.
 * ~55% ALU, ~13% JMP, ~10% MOV, ~8% MEM, ~4% ptr arith, ~3% helper
 * ~3% ctx load, ~3% atomic, ~4% subfunc call
 */
static const int category_weights[] = {
    25, 20, 10, 5, 5, 5, 12, 12, 6, 4, 3, 3, 3, 5
};
#define TOTAL_WEIGHT 118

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
 * When has_map_ptr is set, skip R7 (holds PTR_TO_MAP_VALUE).
 */
static int pick_dst_reg_ex(struct rng_state *rng, int has_map_ptr)
{
    if (rng_range(rng, 10) < 7) {
        if (has_map_ptr) {
            /* R6 or R8 only (skip R7 = map ptr) */
            return rng_range(rng, 2) ? BPF_REG_8 : BPF_REG_6;
        }
        return 6 + (int)rng_range(rng, 3);  /* R6-R8 */
    } else {
        int choices[] = { 0, 2, 3, 4, 5 };
        return choices[rng_range(rng, 5)];
    }
}

static int pick_dst_reg(struct rng_state *rng)
{
    return pick_dst_reg_ex(rng, 0);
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

/* ── Memory access size selection ────────────────────────────────── */

/*
 * Pick a random BPF memory access size.
 * Biased toward DW (50%) to keep programs valid, but also
 * generates B/H/W to trigger coerce_reg_to_size() in verifier.
 */
static int pick_mem_size(struct rng_state *rng)
{
    int r = rng_range(rng, 4);
    switch (r) {
    case 0: return BPF_B;   /* 1 byte */
    case 1: return BPF_H;   /* 2 bytes */
    case 2: return BPF_W;   /* 4 bytes */
    default: return BPF_DW; /* 8 bytes */
    }
}

/* Byte count for a BPF size code */
static int mem_size_bytes(int sz)
{
    switch (sz) {
    case BPF_B: return 1;
    case BPF_H: return 2;
    case BPF_W: return 4;
    default:    return 8;
    }
}

/* ── CTX (__sk_buff) valid field offsets for SOCKET_FILTER ────────── */

/*
 * __sk_buff fields readable by BPF_PROG_TYPE_SOCKET_FILTER.
 * Excluded: tc_classid, data, data_meta, data_end, family..local_port,
 *           tstamp, wire_len, hwtstamp.
 * All listed fields are __u32, so read with BPF_W at these offsets.
 */
static const int sk_buff_read_offsets[] = {
    0,   /* len */
    4,   /* pkt_type */
    8,   /* mark */
    12,  /* queue_mapping */
    16,  /* protocol */
    20,  /* vlan_present */
    24,  /* vlan_tci */
    28,  /* vlan_proto */
    32,  /* priority */
    36,  /* ingress_ifindex */
    40,  /* ifindex */
    44,  /* tc_index */
    48,  /* cb[0] */
    52,  /* cb[1] */
    56,  /* cb[2] */
    60,  /* cb[3] */
    64,  /* cb[4] */
    68,  /* hash */
};
#define NUM_SK_BUFF_OFFSETS (sizeof(sk_buff_read_offsets) / sizeof(sk_buff_read_offsets[0]))

/* ── Map value size (64 bytes = 8 DW slots) ─────────────────────── */

#define MAP_VALUE_SIZE  64
#define MAP_VALUE_SLOTS (MAP_VALUE_SIZE / 8)  /* 8 DW slots: offsets 0,8,...,56 */
#define MAP_PTR_REG     BPF_REG_7

/* ── Body instruction emission ───────────────────────────────────── */

static int emit_random_insn(struct bpf_prog_builder *pb,
                            struct rng_state *rng,
                            struct reg_tracker *regs,
                            struct stack_tracker *stack,
                            int remaining_body_insns,
                            int *jump_positions,
                            int *num_jumps,
                            int num_stack_slots,
                            int has_map_ptr,
                            int has_subfunc)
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

    /* PTR_ARITH needs map ptr and enough room for 4-insn sequence */
    if (cat == CAT_PTR_ARITH && (!has_map_ptr || remaining_body_insns < 4))
        cat = CAT_ALU_IMM;

    /* HELPER_CALL needs 7 insns (call + save retval + restore R0,R2-R5) */
    if (cat == CAT_HELPER_CALL && remaining_body_insns < 7)
        cat = CAT_ALU_IMM;

    /* ATOMIC needs a live src register */
    if (cat == CAT_ATOMIC && regs->num_live == 0)
        cat = CAT_MOV_IMM;

    /* SUBFUNC_CALL needs has_subfunc enabled and room for call + restore (8 insns) */
    if (cat == CAT_SUBFUNC_CALL && (!has_subfunc || remaining_body_insns < 8))
        cat = CAT_ALU_IMM;

    int dst, src, op, is_32bit;

    switch (cat) {
    case CAT_ALU_IMM:
        dst = pick_dst_reg_ex(rng, has_map_ptr);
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
        dst = pick_dst_reg_ex(rng, has_map_ptr);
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
        if (has_map_ptr && rng_range(rng, 3) == 0) {
            /* Store to map value via PTR_TO_MAP_VALUE (variable size) */
            int sz = pick_mem_size(rng);
            int bytes = mem_size_bytes(sz);
            int max_off = (MAP_VALUE_SIZE - bytes) / bytes;
            if (max_off < 1) max_off = 1;
            int16_t off = (int16_t)(rng_range(rng, max_off + 1) * bytes);
            prog_builder_emit(pb, BPF_STX_MEM(sz, MAP_PTR_REG, src, off));
        } else {
            int16_t off = stack_tracker_pick_writable(rng, num_stack_slots);
            /* Stack stores: always DW to keep stack slot fully initialized */
            prog_builder_emit(pb, BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off));
            stack_tracker_mark(stack, off);
        }
        return 1;

    case CAT_MEM_LOAD:
        dst = pick_dst_reg_ex(rng, has_map_ptr);
        if (has_map_ptr && rng_range(rng, 3) == 0) {
            /* Load from map value (variable size → triggers coerce_reg_to_size) */
            int sz = pick_mem_size(rng);
            int bytes = mem_size_bytes(sz);
            int max_off = (MAP_VALUE_SIZE - bytes) / bytes;
            if (max_off < 1) max_off = 1;
            int16_t off = (int16_t)(rng_range(rng, max_off + 1) * bytes);
            if (dst == MAP_PTR_REG)
                dst = BPF_REG_6;
            prog_builder_emit(pb, BPF_LDX_MEM(sz, dst, MAP_PTR_REG, off));
            tracker_mark_live(regs, dst);
        } else {
            /* Stack load: always DW (stack was written as DW) */
            int16_t off = stack_tracker_pick_readable(stack, rng);
            prog_builder_emit(pb, BPF_LDX_MEM(BPF_DW, dst, BPF_REG_FP, off));
            tracker_mark_live(regs, dst);
        }
        return 1;

    case CAT_MOV_IMM:
        dst = pick_dst_reg_ex(rng, has_map_ptr);
        is_32bit = rng_range(rng, 3) == 0;
        if (is_32bit)
            prog_builder_emit(pb, BPF_MOV32_IMM(dst, pick_imm(rng)));
        else
            prog_builder_emit(pb, BPF_MOV64_IMM(dst, pick_imm(rng)));
        tracker_mark_live(regs, dst);
        return 1;

    case CAT_MOV_REG:
        dst = pick_dst_reg_ex(rng, has_map_ptr);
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

    case CAT_HELPER_CALL:
        /* Call a zero-argument BPF helper, save return value to a
         * callee-saved register, and restore clobbered R0,R2-R5.
         *
         * Available helpers for SOCKET_FILTER:
         *   get_prandom_u32 (7)  — returns unknown u32, wide bounds
         *   ktime_get_ns (5)     — returns unknown u64
         *   get_smp_processor_id (8) — returns small u32
         *
         * This introduces runtime-unknown scalars, stressing verifier
         * bounds tracking (unlike MOV64_IMM which has known values).
         */
        {
            static const int simple_helpers[] = {
                BPF_FUNC_get_prandom_u32,       /* 7 */
                BPF_FUNC_ktime_get_ns,          /* 5 */
                BPF_FUNC_get_smp_processor_id,  /* 8 */
            };
            int helper = simple_helpers[rng_range(rng, 3)];
            prog_builder_emit(pb, BPF_EMIT_CALL(helper));
            /* Save return value to callee-saved register */
            dst = pick_dst_reg_ex(rng, has_map_ptr);
            prog_builder_emit(pb, BPF_MOV64_REG(dst, BPF_REG_0));
            tracker_mark_live(regs, dst);
            /* Restore caller-saved regs clobbered by the call */
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_2, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_3, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_4, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_5, pick_imm(rng)));
            return 7;
        }

    case CAT_PTR_ARITH:
        /* ptr + scalar offset → LDX → restore ptr.
         * Exercises sanitize_ptr_alu() and check_mem_access() with
         * adjusted pointer registers. */
        {
            /* Save original ptr in R3 (caller-saved, will be restored by verifier) */
            prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_3, MAP_PTR_REG));
            /* Add a bounded offset to the map ptr */
            int off_val = (int)(rng_range(rng, MAP_VALUE_SLOTS - 1) * 8);
            prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, MAP_PTR_REG, off_val));
            /* Read through adjusted pointer */
            dst = pick_dst_reg(rng);
            if (dst == MAP_PTR_REG) dst = BPF_REG_6;
            if (dst == BPF_REG_3) dst = BPF_REG_6;
            prog_builder_emit(pb, BPF_LDX_MEM(BPF_DW, dst, MAP_PTR_REG, 0));
            tracker_mark_live(regs, dst);
            /* Restore ptr */
            prog_builder_emit(pb, BPF_MOV64_REG(MAP_PTR_REG, BPF_REG_3));
            return 4;
        }

    case CAT_CTX_LOAD:
        /* Load a field from R1 (PTR_TO_CTX = __sk_buff).
         * Exercises check_ctx_access() and check_mem_access() CTX path.
         * All __sk_buff fields are u32, so always read BPF_W at 4-byte offsets. */
        {
            dst = pick_dst_reg_ex(rng, has_map_ptr);
            int ctx_off = sk_buff_read_offsets[rng_range(rng, NUM_SK_BUFF_OFFSETS)];
            prog_builder_emit(pb, BPF_LDX_MEM(BPF_W, dst, BPF_REG_1, ctx_off));
            tracker_mark_live(regs, dst);
            return 1;
        }

    case CAT_ATOMIC:
        /* Atomic memory operation on stack or map value.
         * Exercises check_atomic() in verifier — validates operand sizes,
         * pointer types, CMPXCHG R0 handling, and pointer leak detection. */
        {
            static const int atomic_ops[] = {
                BPF_ADD,                  /* XADD */
                BPF_AND,                  /* atomic AND */
                BPF_OR,                   /* atomic OR */
                BPF_XOR,                  /* atomic XOR */
                BPF_ADD | BPF_FETCH,      /* fetch-add */
                BPF_AND | BPF_FETCH,      /* fetch-and */
                BPF_OR  | BPF_FETCH,      /* fetch-or */
                BPF_XOR | BPF_FETCH,      /* fetch-xor */
                BPF_XCHG,                /* exchange */
                BPF_CMPXCHG,             /* compare-and-exchange (uses R0) */
            };
            int num_atomic_ops = sizeof(atomic_ops) / sizeof(atomic_ops[0]);
            int atomic_op = atomic_ops[rng_range(rng, num_atomic_ops)];
            /* Pick W or DW size */
            int sz = rng_range(rng, 2) ? BPF_DW : BPF_W;
            src = pick_src_reg(regs, rng);

            if (has_map_ptr && rng_range(rng, 2) == 0) {
                /* Atomic on map value */
                int bytes = (sz == BPF_DW) ? 8 : 4;
                int max_off = (MAP_VALUE_SIZE - bytes) / bytes;
                if (max_off < 1) max_off = 1;
                int16_t off = (int16_t)(rng_range(rng, max_off + 1) * bytes);
                prog_builder_emit(pb, ((struct bpf_insn) {
                    .code = BPF_STX | sz | BPF_ATOMIC,
                    .dst_reg = MAP_PTR_REG,
                    .src_reg = src,
                    .off = off,
                    .imm = atomic_op,
                }));
            } else {
                /* Atomic on stack (DW-aligned) */
                int16_t off = stack_tracker_pick_writable(rng, num_stack_slots);
                if (stack->num_written == 0) {
                    /* Need at least one written slot; write first */
                    off = (int16_t)(STACK_SLOT_BASE);
                    prog_builder_emit(pb, BPF_STX_MEM(BPF_DW, BPF_REG_FP, src, off));
                    stack_tracker_mark(stack, off);
                    /* Use DW for stack atomics (slot must be initialized as DW) */
                    sz = BPF_DW;
                }
                prog_builder_emit(pb, ((struct bpf_insn) {
                    .code = BPF_STX | sz | BPF_ATOMIC,
                    .dst_reg = BPF_REG_FP,
                    .src_reg = src,
                    .off = off,
                    .imm = atomic_op,
                }));
            }
            /* FETCH variants and XCHG/CMPXCHG write to src_reg (or R0 for CMPXCHG) */
            if (atomic_op & BPF_FETCH)
                tracker_mark_live(regs, src);
            return (stack->num_written == 0) ? 2 : 1;  /* 2 if we had to init stack */
        }

    case CAT_SUBFUNC_CALL:
        /* BPF-to-BPF subfunction call.
         * Emit: CALL subfunc, save R0, restore all caller-saved regs.
         * imm is placeholder (0), will be patched by repatch_subcalls().
         * R1-R5 and R0 are clobbered by the call (callee frame). */
        {
            /* Placeholder PSEUDO_CALL — offset fixed later */
            prog_builder_emit(pb, BPF_CALL_SUBFUNC(0));
            /* Save return value to callee-saved register */
            dst = pick_dst_reg_ex(rng, has_map_ptr);
            prog_builder_emit(pb, BPF_MOV64_REG(dst, BPF_REG_0));
            tracker_mark_live(regs, dst);
            /* Restore all caller-saved regs clobbered by the call */
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_2, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_3, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_4, pick_imm(rng)));
            prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_5, pick_imm(rng)));
            return 8;
        }

    default:
        return 0;
    }
}

/* ── Subfunction generation ──────────────────────────────────────── */

/*
 * Generate a simple BPF subfunction: 2-5 ALU/MOV insns on R0-R5 + EXIT.
 * Caller passes R1-R5 as arguments; callee returns via R0.
 * R6-R9 are callee-saved (preserved across call), so subfunc avoids them.
 *
 * Returns number of instructions emitted.
 */
static int gen_subfunc(struct bpf_prog_builder *pb, struct rng_state *rng)
{
    int body_len = 2 + rng_range(rng, 4);  /* 2-5 insns */
    int start = pb->len;

    /* Initialize R0 with an immediate value (NOT from R1 which may be a
     * pointer passed through by the verifier's set_callee_state).
     * Using imm ensures R0 is a known scalar for safe ALU operations. */
    prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, rng_interesting_imm(rng)));

    for (int i = 1; i < body_len; i++) {
        if (pb->len >= MAX_INSNS - 2)
            break;
        int op = alu_all_ops[rng_range(rng, NUM_ALU_OPS)];
        /* Avoid DIV/MOD for simplicity */
        if (op == BPF_DIV || op == BPF_MOD)
            op = BPF_ADD;
        int32_t imm;
        if (op == BPF_LSH || op == BPF_RSH || op == BPF_ARSH)
            imm = (int32_t)rng_range(rng, 32);
        else
            imm = rng_interesting_imm(rng);

        /* Alternate ALU32/ALU64 on R0 to stress cross-domain bounds */
        if (rng_range(rng, 2))
            prog_builder_emit(pb, BPF_ALU32_IMM(op, BPF_REG_0, imm));
        else
            prog_builder_emit(pb, BPF_ALU64_IMM(op, BPF_REG_0, imm));
    }

    prog_builder_emit(pb, BPF_EXIT_INSN());
    return pb->len - start;
}

/*
 * Patch all BPF_PSEUDO_CALL instructions in the body to point to the
 * first subfunction (at subfunc_start).
 * If no PSEUDO_CALL exists but has_subfunc, insert one before the footer.
 */
static void repatch_subcalls(struct bpf_prog_builder *pb,
                              int header_len, int body_end,
                              int subfunc_start)
{
    int found = 0;
    for (int i = header_len; i < body_end; i++) {
        struct bpf_insn *insn = &pb->insns[i];
        if (insn->code == (BPF_JMP | BPF_CALL) &&
            insn->src_reg == BPF_PSEUDO_CALL) {
            /* Set imm = target_pc - current_pc - 1 */
            insn->imm = subfunc_start - i - 1;
            found = 1;
        }
    }

    /* If no PSEUDO_CALL was generated in body, insert one before footer.
     * We need room: shift footer + subfuncs right by 1. */
    if (!found && body_end < pb->len && pb->len < MAX_INSNS - 1) {
        int insert_pos = body_end;
        memmove(&pb->insns[insert_pos + 1], &pb->insns[insert_pos],
                (pb->len - insert_pos) * sizeof(struct bpf_insn));
        pb->insns[insert_pos] = BPF_CALL_SUBFUNC(subfunc_start - insert_pos - 1 + 1);
        /* +1 because subfunc_start shifted right by 1 */
        pb->len++;
        /* Re-fix: the new insn is at insert_pos, subfunc moved to subfunc_start+1 */
        pb->insns[insert_pos].imm = (subfunc_start + 1) - insert_pos - 1;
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

    /* ── Optional Map Lookup (50% when fuzz_map_fd available) ──── */

    /*
     * When enabled, perform map_lookup_elem in the header to get
     * PTR_TO_MAP_VALUE in R7. This enables body instructions to
     * exercise check_mem_access(), sanitize_ptr_alu(), and
     * PTR_TO_MAP_VALUE type tracking in the verifier.
     *
     * Layout:
     *   ST_MEM(W, FP, -16, 0)           // key = 0
     *   LD_MAP_FD(R1, fuzz_map_fd)       // 2 insns
     *   MOV64_REG(R2, FP)
     *   ALU64_IMM(ADD, R2, -16)          // R2 = &key
     *   CALL map_lookup_elem             // R0 = ptr or NULL
     *   JEQ_IMM(R0, 0, +1)              // NULL check → skip MOV
     *   MOV64_REG(R7, R0)               // R7 = PTR_TO_MAP_VALUE
     *   // Restore caller-saved regs (R0, R2-R5)
     */
    int has_map_ptr = 0;
    if (cfg->fuzz_map_fd >= 0 && rng_range(rng, 2) == 0) {
        /* key = 0 at FP-16 */
        prog_builder_emit(pb, BPF_ST_MEM(BPF_W, BPF_REG_FP, -16, 0));
        /* R1 = map_fd (2 insns) */
        prog_builder_emit_map_fd(pb, BPF_REG_1, cfg->fuzz_map_fd);
        /* R2 = &key */
        prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_2, BPF_REG_FP));
        prog_builder_emit(pb, BPF_ALU64_IMM(BPF_ADD, BPF_REG_2, -16));
        /* call map_lookup_elem */
        prog_builder_emit(pb, BPF_EMIT_CALL(BPF_FUNC_map_lookup_elem));
        /* NULL check: if NOT NULL, skip the early exit (2 insns) */
        prog_builder_emit(pb, BPF_JMP_IMM(BPF_JNE, BPF_REG_0, 0, 2));
        /* NULL path: exit immediately (body requires non-NULL R7) */
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, 0));
        prog_builder_emit(pb, BPF_EXIT_INSN());
        /* Non-NULL path: R7 = PTR_TO_MAP_VALUE (guaranteed) */
        prog_builder_emit(pb, BPF_MOV64_REG(MAP_PTR_REG, BPF_REG_0));
        /* Restore caller-saved regs clobbered by the helper call */
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_0, pick_imm(rng)));
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_2, pick_imm(rng)));
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_3, pick_imm(rng)));
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_4, pick_imm(rng)));
        prog_builder_emit(pb, BPF_MOV64_IMM(BPF_REG_5, pick_imm(rng)));
        has_map_ptr = 1;
    }

    /* ── Decide on subfunctions (30% of programs) ──────────────── */

    int has_subfunc = (rng_range(rng, 10) < 3) && (pb->len < MAX_INSNS - 50);

    /* ── BODY: Random instructions ───────────────────────────────── */

    int jump_positions[64];
    int num_jumps = 0;

    for (int i = 0; i < body_len; i++) {
        if (pb->len >= MAX_INSNS - 30)
            break;
        emit_random_insn(pb, rng, &regs, &stack,
                         body_len - i, jump_positions, &num_jumps,
                         num_stack_slots, has_map_ptr, has_subfunc);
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
    (void)has_map_ptr;  /* suppress unused warning if no map path taken */

    int result_reg = BPF_REG_6;
    prog_builder_emit(pb, BPF_MOV64_REG(BPF_REG_0, result_reg));
    prog_builder_emit(pb, BPF_EXIT_INSN());

    /* ── SUBFUNCTIONS: appended after main EXIT ──────────────────── */

    if (has_subfunc && pb->len < MAX_INSNS - 20) {
        int subfunc_start = pb->len;

        /* Generate exactly 1 subfunction.
         * Multiple subfunctions require each to be reachable (called),
         * which adds complexity. Single subfunc keeps it simple. */
        gen_subfunc(pb, rng);

        /* Patch all PSEUDO_CALL imm offsets in body to point to first subfunc.
         * Scan the entire body region (between body start and body_end).
         * body_end was set before footer emission, so it marks the start
         * of the footer (MOV+EXIT). */
        repatch_subcalls(pb, 0, body_end, subfunc_start);
    }

    return 0;
}
